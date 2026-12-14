#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use homelan_engine::{ApiState, server};
use std::{
    fs::{self, File},
    io,
    net::Ipv4Addr,
    process::Stdio,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU16, Ordering},
    },
    time::Duration,
};
use tauri::{
    Manager, Url, WebviewUrl, WebviewWindow, WebviewWindowBuilder, webview::NewWindowResponse,
};
use tokio::{
    io::{AsyncBufReadExt, BufReader},
    net::TcpListener,
    process::{Child, Command},
    sync::Mutex,
    time::timeout,
};

#[derive(Default)]
struct Services {
    child: Mutex<Option<Child>>,
    port: AtomicU16,
    started: AtomicBool,
}

fn secret() -> io::Result<String> {
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|_| io::Error::other("Randomness unavailable"))?;
    Ok(key.iter().map(|b| format!("{b:02x}")).collect())
}

fn allowed(url: &Url, port: u16) -> bool {
    if port == 0 {
        return url.scheme() == "tauri" || url.host_str() == Some("tauri.localhost");
    }
    url.scheme() == "http" && url.host_str() == Some("127.0.0.1") && url.port() == Some(port)
}

async fn stop(services: &Services) {
    if let Some(mut child) = services.child.lock().await.take() {
        // EOF is also delivered if the desktop process exits unexpectedly.
        drop(child.stdin.take());
        if timeout(Duration::from_secs(2), child.wait()).await.is_err() {
            let _ = child.kill().await;
        }
    }
}

async fn serve(
    window: &WebviewWindow,
    services: &Services,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let data = window.path().app_local_data_dir()?;
    fs::create_dir_all(&data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&data, fs::Permissions::from_mode(0o700))?;
    }
    let lock = File::create(data.join("desktop.lock"))?;
    lock.try_lock()
        .map_err(|_| io::Error::other("Homelan is already open"))?;
    let token = secret()?;
    let setup = secret()?;
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await?;
    let engine_url = format!("http://{}", listener.local_addr()?);
    let state = Arc::new(ApiState::new(token.clone()));
    let binary = std::env::current_exe()?
        .with_file_name(format!("homelan-server{}", std::env::consts::EXE_SUFFIX));
    let mut command = Command::new(binary);
    command
        .current_dir(&data)
        .env_clear()
        .env("PORTWATCH_DATA_DIR", &data)
        .env("HOMELAN_DESKTOP_KEY", &setup)
        .env("HOMELAN_ENGINE_URL", engine_url)
        .env("HOMELAN_ENGINE_TOKEN", token)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true);
    #[cfg(windows)]
    command.creation_flags(0x08000000).env(
        "SystemRoot",
        std::env::var_os("SystemRoot").unwrap_or_default(),
    );
    let mut child = command.spawn()?;
    let mut lines = BufReader::new(child.stdout.take().unwrap()).lines();
    *services.child.lock().await = Some(child);
    let engine = tokio::spawn(server::serve(listener, state));

    // Ignore routine backend logging. Only accept a port and known mode
    // from our child's private pipe, never an arbitrary navigation URL.
    let ready = timeout(Duration::from_secs(30), async {
        while let Some(line) = lines.next_line().await? {
            if let Some(details) = line.strip_prefix("HOMELAN_READY ") {
                return Ok(details.to_owned());
            }
        }
        Err(io::Error::other("Local server exited during startup"))
    })
    .await??;
    let (port, mode) = ready.split_once(' ').ok_or("Invalid readiness message")?;
    let port = port.parse::<u16>()?;
    if port == 0 || !matches!(mode, "setup" | "login") {
        return Err("Invalid local server configuration".into());
    }
    let mut url = Url::parse(&format!("http://127.0.0.1:{port}/"))?;
    if mode == "setup" {
        url.set_fragment(Some(&format!("setup={setup}")));
    }
    services.port.store(port, Ordering::Release);
    window.navigate(url)?;
    tokio::select! {
        _ = engine => Err("Network engine stopped".into()),
        _ = async { while let Ok(Some(_)) = lines.next_line().await {} } =>
            Err("Local server stopped".into()),
    }
}

fn main() {
    let services = Arc::new(Services::default());
    let startup = services.clone();
    tauri::Builder::default()
        .setup(move |app| {
            let navigation = startup.clone();
            WebviewWindowBuilder::new(app, "main", WebviewUrl::default())
                .title("Homelan")
                .inner_size(1240., 820.)
                .min_inner_size(760., 560.)
                .center()
                .on_navigation(move |url| allowed(url, navigation.port.load(Ordering::Acquire)))
                .on_new_window(|_, _| NewWindowResponse::Deny)
                .on_page_load(move |window, payload| {
                    if payload.event() != tauri::webview::PageLoadEvent::Finished
                        || startup.started.swap(true, Ordering::AcqRel) {
                        return;
                    }
                    let services = startup.clone();
                    tauri::async_runtime::spawn(async move {
                        let message = match serve(&window, &services).await {
                            Ok(()) => return,
                            Err(error) => {
                                eprintln!("Homelan: {error}");
                                if error.to_string() == "Homelan is already open" {
                                    "Homelan is already open. Switch to the existing window."
                                } else {
                                    "Local services stopped. Close Homelan and reopen it. Check that the bundled server is installed and the data directory is writable."
                                }
                            }
                        };
                        stop(&services).await;
                        let _ = window.eval(format!("document.body.textContent = '{message}'"));
                    });
                })
                .build()?;
            Ok(())
        })
        .build(tauri::generate_context!())
        .expect("could not run Homelan")
        .run(move |_, event| {
            if matches!(event, tauri::RunEvent::Exit) {
                tauri::async_runtime::block_on(stop(&services));
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn navigation_is_locked_to_the_child_origin() {
        let permits = |url: &str, port| allowed(&Url::parse(url).unwrap(), port);
        assert!(permits("tauri://localhost/", 0));
        assert!(permits("http://127.0.0.1:43100/#/devices", 43100));
        assert!(!permits("http://127.0.0.1:43101/", 43100));
        assert!(!permits("http://localhost:43100/", 43100));
        assert!(!permits("https://example.org/", 43100));
        assert!(!permits("tauri://localhost/", 43100));
    }
}
