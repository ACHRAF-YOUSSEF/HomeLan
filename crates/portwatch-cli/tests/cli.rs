//! End-to-end CLI tests exercising the real `portwatch` binary on
//! loopback-only, user-owned networks (127.0.0.0/8).

use std::process::{Command, Output, Stdio};

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_portwatch"))
        .args(args)
        .output()
        .expect("failed to spawn portwatch binary")
}

fn stdout(text: &Output) -> String {
    String::from_utf8_lossy(&text.stdout).into_owned()
}

/// Builds the `watch` command under test with piped output, on a tiny
/// loopback-only subnet so nothing external is touched.
fn watch_command(history_arg: &str) -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_portwatch"));
    command
        .args([
            "watch",
            "--subnet",
            "127.0.0.0/30",
            "--timeout",
            "0.25",
            "--interval",
            "1",
            "--history",
            history_arg,
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    command
}

#[test]
fn help_exits_zero_and_lists_commands() {
    let out = run(&["--help"]);
    assert!(out.status.success());
    let text = stdout(&out);
    for word in ["info", "discover", "ports", "history", "watch"] {
        assert!(text.contains(word), "--help should mention `{word}`");
    }
}

#[test]
fn version_exits_zero() {
    let out = run(&["--version"]);
    assert!(out.status.success());
    assert!(stdout(&out).contains("portwatch"));
}

#[test]
fn invalid_subnet_is_rejected_with_nonzero_exit() {
    for bad in ["not-an-ip", "10.0.0.999/24", "999.999.999.999"] {
        let out = run(&["discover", "--subnet", bad, "--history", "/dev/null"]);
        assert!(!out.status.success(), "`{bad}` should be rejected");
    }
}

#[test]
fn oversized_subnet_is_refused() {
    // A /8 (16.7M addresses) far exceeds the 65k safety cap; discovery must
    // fail before probing anything. Note: a bare /16 is *allowed* by design
    // (65,534 <= 65,536), so it deliberately does not appear here — the CLI
    // may legitimately scan one if the user asks for it.
    let out = run(&["discover", "--subnet", "10.0.0.0/8", "--timeout", "0.05"]);
    assert!(!out.status.success());
    // The refusal message goes to stderr; keep both streams in view.
    let text = format!("{}{}", stdout(&out), String::from_utf8_lossy(&out.stderr)).to_lowercase();
    assert!(
        text.contains("exceeds") || text.contains("safety"),
        "oversized subnet should be refused with a clear message, got: {text}"
    );
}

#[test]
fn closed_port_reports_closed_on_loopback() {
    // Port 1 on loopback is (almost certainly) not listening; we only assert
    // the CLI reports it as closed and still exits cleanly.
    let out = run(&["ports", "--host", "127.0.0.1", "--ports", "1"]);
    assert!(out.status.success());
    assert!(stdout(&out).contains("closed"));
}

#[test]
fn open_port_reports_open_on_loopback() {
    // Grab an ephemeral listening port by binding, then probe it while the
    // listener is still alive.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();

    let out = run(&["ports", "--host", "127.0.0.1", "--ports", &port.to_string()]);
    drop(listener);

    assert!(out.status.success());
    let text = stdout(&out);
    assert!(
        text.contains("open"),
        "expected port {port} to read as open: {text}"
    );
}

#[test]
fn discover_json_flag_emits_a_parseable_document() {
    let history = std::env::temp_dir().join(format!(
        "portwatch_disc_json_it_{}.json",
        std::process::id()
    ));
    let history_str = history.to_string_lossy().into_owned();

    let out = run(&[
        "discover",
        "--subnet",
        "127.0.0.0/30",
        "--timeout",
        "0.25",
        "--json",
        "--history",
        &history_str,
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // stdout must be exactly one parseable JSON document — this is the
    // contract the Bun backend relies on.
    let value: serde_json::Value =
        serde_json::from_str(&stdout(&out)).expect("discover --json stdout must be valid JSON");
    assert_eq!(value["subnet"], "127.0.0.0/30");
    assert!(value["scanned_at"].as_str().is_some());
    assert!(value["device_count"].as_u64().is_some());
    assert!(value["devices"].as_array().is_some());

    std::fs::remove_file(&history).ok();
}

#[test]
fn ports_json_flag_reports_port_state() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    let port = listener.local_addr().expect("local addr").port();

    let out = run(&[
        "ports",
        "--host",
        "127.0.0.1",
        "--ports",
        &port.to_string(),
        "--json",
    ]);
    assert!(out.status.success());
    drop(listener);

    let value: serde_json::Value =
        serde_json::from_str(&stdout(&out)).expect("ports --json stdout must be valid JSON");
    assert_eq!(value["host"], "127.0.0.1");
    assert_eq!(value["open_count"].as_u64(), Some(1));
    assert_eq!(value["results"][0]["port"].as_u64(), Some(port as u64));
    assert_eq!(value["results"][0]["open"], true);
}

#[test]
fn discover_and_history_roundtrip_on_loopback() {
    // 127.0.0.0/30 is a tiny, entirely local block (2 usable addresses).
    // Nothing listening on loopback ports 22/80/443 is guaranteed, so we
    // assert on stable facts (scan records + subnet), not discovered devices.
    let history = std::env::temp_dir().join(format!("portwatch_it_{}.json", std::process::id()));
    let history_str = history.to_string_lossy().into_owned();

    for _ in 0..2 {
        let out = run(&[
            "discover",
            "--subnet",
            "127.0.0.0/30",
            "--timeout",
            "0.25",
            "--history",
            &history_str,
        ]);
        assert!(out.status.success(), "{}", stdout(&out));
    }

    // The history file must exist and record both scans under the subnet.
    let raw = std::fs::read_to_string(&history).expect("history file should exist");
    assert!(
        raw.contains("127.0.0.0/30"),
        "subnet should be recorded: {raw}"
    );
    assert_eq!(
        raw.matches("\"timestamp\"").count(),
        2,
        "two scans expected: {raw}"
    );

    let out = run(&["history", "--history", &history_str]);
    assert!(out.status.success());
    let text = stdout(&out);
    assert!(
        text.contains("2 scan(s) recorded"),
        "summary should count both scans: {text}"
    );

    std::fs::remove_file(&history).ok();
}

#[test]
fn missing_history_file_is_not_an_error() {
    let dir = std::env::temp_dir().join(format!("portwatch_missing_it_{}", std::process::id()));
    let missing = dir.join("no_such_history.json");
    let missing_str = missing.to_string_lossy().into_owned();

    // A fresh `history` run against a path that does not exist yet must
    // behave like an empty history, not fail.
    let out = run(&["history", "--history", &missing_str]);
    assert!(out.status.success(), "{}", stdout(&out));
    assert!(
        stdout(&out).contains("No scans recorded"),
        "expected empty-history notice"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn watch_runs_a_cycle_and_shuts_down_gracefully_on_sigint() {
    let history =
        std::env::temp_dir().join(format!("portwatch_watch_it_{}.json", std::process::id()));
    let history_str = history.to_string_lossy().into_owned();

    // Spawn watch on a tiny loopback subnet; give it ~2.5s to complete at
    // least one 1s-interval cycle, then interrupt it and require output from
    // its first cycle — proving the scan loop runs and shutdown is graceful.
    #[cfg(not(target_os = "linux"))]
    let mut child = watch_command(&history_str)
        .spawn()
        .expect("failed to spawn watch");
    #[cfg(target_os = "linux")]
    let child = watch_command(&history_str)
        .spawn()
        .expect("failed to spawn watch");

    std::thread::sleep(std::time::Duration::from_millis(2500));

    #[cfg(target_os = "linux")]
    {
        // SIGINT is equivalent to Ctrl-C; the CLI must catch it and exit 0.
        let _ = Command::new("kill")
            .args(["-INT", &child.id().to_string()])
            .status();
    }
    #[cfg(not(target_os = "linux"))]
    {
        // Portable fallback: force-quit; graceful-shutdown is only asserted on Unix.
        child.kill().ok();
    }

    let out = child
        .wait_with_output()
        .expect("failed to collect watch output");
    std::fs::remove_file(&history).ok();

    #[cfg(target_os = "linux")]
    assert!(
        out.status.success(),
        "watch should exit 0 after SIGINT, got {:?}",
        out.status
    );

    // The first cycle always prints a baseline even when nothing was found.
    let text = stdout(&out);
    assert!(
        !text.is_empty(),
        "watch should produce output within its first cycle"
    );
}
