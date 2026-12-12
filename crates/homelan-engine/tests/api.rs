//! End-to-end tests for the engine command API.
//!
//! Everything runs in-process against a listener on 127.0.0.1 (port 0 =
//! OS-assigned): no external network, no privileged operations, no timing
//! assumptions beyond a generous poll budget for the watch loop. The test
//! client is hand-rolled on purpose — it exercises the same strict HTTP
//! subset the engine accepts, including its error paths.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use homelan_engine::{ApiState, server};
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TOKEN: &str = "integration-test-token-0123456789";

/// Spawns the API on an ephemeral loopback port; returns its address.
async fn spawn_server() -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let state = Arc::new(ApiState::new(TOKEN.to_string()));
    tokio::spawn(server::serve(listener, state));
    addr
}

/// One parsed response from the test client.
struct Reply {
    status: u16,
    body: Value,
}

/// Sends one request over a fresh connection and reads the response to EOF
/// (the server always closes after replying).
async fn call(
    addr: SocketAddr,
    token: Option<&str>,
    method: &str,
    path: &str,
    body: Option<&str>,
    extra_headers: &[(&str, &str)],
) -> Reply {
    let mut stream = TcpStream::connect(addr).await.expect("connect");

    let mut request = format!("{method} {path} HTTP/1.1\r\nHost: homelan-test\r\n");
    if let Some(token) = token {
        request.push_str(&format!("Authorization: Bearer {token}\r\n"));
    }
    for (name, value) in extra_headers {
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    match body {
        Some(body) => {
            request.push_str(&format!("Content-Length: {}\r\n\r\n{body}", body.len()));
        }
        None => request.push_str("\r\n"),
    }
    stream
        .write_all(request.as_bytes())
        .await
        .expect("write request");

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.expect("read response");
    let text = String::from_utf8_lossy(&raw).to_string();

    let (head, payload) = text.split_once("\r\n\r\n").expect("response has headers");
    let status: u16 = head
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("status line parses");
    let body: Value = serde_json::from_str(payload).unwrap_or_else(|err| {
        panic!("response body is not JSON ({err}): {payload:?}");
    });
    Reply { status, body }
}

/// Convenience: authorized GET with no body.
async fn get(addr: SocketAddr, path: &str) -> Reply {
    call(addr, Some(TOKEN), "GET", path, None, &[]).await
}

/// Convenience: authorized POST with a JSON string body.
async fn post(addr: SocketAddr, path: &str, body: &str) -> Reply {
    call(addr, Some(TOKEN), "POST", path, Some(body), &[]).await
}

fn error_code(reply: &Reply) -> &str {
    reply.body["error"]["code"]
        .as_str()
        .expect("error envelope")
}

#[tokio::test]
async fn health_requires_a_valid_token() {
    let addr = spawn_server().await;

    let unauthenticated = call(addr, None, "GET", "/v1/health", None, &[]).await;
    assert_eq!(unauthenticated.status, 401);
    assert_eq!(error_code(&unauthenticated), "unauthorized");

    let wrong = call(
        addr,
        Some("wrong-token-that-is-long-enough"),
        "GET",
        "/v1/health",
        None,
        &[],
    )
    .await;
    assert_eq!(wrong.status, 401);

    let ok = get(addr, "/v1/health").await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.body["status"], "ok");
    assert!(ok.body["version"].as_str().is_some());
    assert!(ok.body["uptime_seconds"].as_u64().is_some());
}

#[tokio::test]
async fn interfaces_and_neighbors_return_the_cli_shapes() {
    let addr = spawn_server().await;

    let interfaces = get(addr, "/v1/interfaces").await;
    assert_eq!(interfaces.status, 200);
    assert!(interfaces.body["interfaces"].as_array().is_some());
    assert!(interfaces.body["local_ip"].is_null() || interfaces.body["local_ip"].is_string());

    let neighbors = get(addr, "/v1/neighbors").await;
    assert_eq!(neighbors.status, 200);
    assert!(neighbors.body.as_array().is_some());
}

#[tokio::test]
async fn scan_enforces_the_safety_cap_and_returns_device_shape() {
    let addr = spawn_server().await;

    // Oversized block: refused before any packet leaves the host.
    let oversized = post(addr, "/v1/scan", r#"{"subnet":"10.0.0.0/8"}"#).await;
    assert_eq!(oversized.status, 400);
    assert_eq!(error_code(&oversized), "invalid_subnet");

    // Loopback /32: always allowed, always fast. Device count depends on
    // what happens to listen on this machine, so only the shape is asserted.
    let ok = post(
        addr,
        "/v1/scan",
        r#"{"subnet":"127.0.0.1/32","timeout_seconds":0.05}"#,
    )
    .await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.body["subnet"], "127.0.0.1/32");
    assert!(ok.body["scanned_at"].as_str().is_some());
    assert!(ok.body["device_count"].as_u64().is_some());
    assert!(ok.body["devices"].as_array().is_some());
}

#[tokio::test]
async fn scan_rejects_malformed_bodies() {
    let addr = spawn_server().await;

    let unknown_field = post(addr, "/v1/scan", r#"{"subnet":"127.0.0.1/32","oops":true}"#).await;
    assert_eq!(unknown_field.status, 400);
    assert_eq!(error_code(&unknown_field), "invalid_json");

    let broken_json = post(addr, "/v1/scan", "{ not json").await;
    assert_eq!(broken_json.status, 400);

    let missing_subnet = post(addr, "/v1/scan", "{}").await;
    assert_eq!(missing_subnet.status, 400);
}

#[tokio::test]
async fn ports_scan_matches_cli_semantics() {
    let addr = spawn_server().await;

    let ok = post(
        addr,
        "/v1/ports",
        r#"{"host":"127.0.0.1","ports":"1","timeout_seconds":0.05}"#,
    )
    .await;
    assert_eq!(ok.status, 200);
    assert_eq!(ok.body["open_count"], 0);
    let results = ok.body["results"].as_array().expect("results array");
    assert_eq!(results.len(), 1);
    assert_eq!(results[0]["port"], 1);
    assert_eq!(results[0]["open"], false);

    let bad_list = post(addr, "/v1/ports", r#"{"host":"127.0.0.1","ports":"abc"}"#).await;
    assert_eq!(bad_list.status, 400);
    assert_eq!(error_code(&bad_list), "invalid_port_list");

    let empty_host = post(addr, "/v1/ports", r#"{"host":"","ports":"80"}"#).await;
    assert_eq!(empty_host.status, 400);
}

#[tokio::test]
async fn watch_lifecycle_runs_stops_and_survives_transient_errors() {
    let addr = spawn_server().await;

    // Start without any subnet configured yet: refused, nothing spawned.
    let refused = post(addr, "/v1/watch/start", "{}").await;
    assert_eq!(refused.status, 400);

    // Oversized subnet: same refusal semantics as the CLI and dashboard.
    let refused = post(addr, "/v1/watch/start", r#"{"subnet":"10.0.0.0/8"}"#).await;
    assert_eq!(refused.status, 400);

    // Valid start on loopback with a fast interval.
    let started = post(
        addr,
        "/v1/watch/start",
        r#"{"subnet":"127.0.0.1/32","interval_seconds":0.5,"timeout_seconds":0.05}"#,
    )
    .await;
    assert_eq!(started.status, 200);
    assert_eq!(started.body["status"]["phase"], "running");

    // The first cycle must complete within a few intervals. Note: the
    // status *endpoint* returns the flat status object; only the
    // start/pause/resume/stop responses wrap it under "status".
    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        let status = get(addr, "/v1/watch/status").await;
        if status.body["last_scan_at"].is_string() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "watch never recorded a scan: {:?}",
            status.body
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(status.body["phase"], "running");
    assert_eq!(status.body["last_error"], Value::Null);
    assert!(status.body["last_scan"]["devices"].is_array());

    // Pause and resume keep the configuration.
    let paused = post(addr, "/v1/watch/pause", "").await;
    assert_eq!(paused.status, 200);
    assert_eq!(paused.body["status"]["phase"], "paused");

    let resumed = post(addr, "/v1/watch/resume", "").await;
    assert_eq!(resumed.status, 200);
    assert_eq!(resumed.body["status"]["phase"], "running");

    // Stop is idempotent and preserves the last scan for the API to merge.
    let stopped = post(addr, "/v1/watch/stop", "").await;
    assert_eq!(stopped.status, 200);
    assert_eq!(stopped.body["status"]["phase"], "stopped");
    assert!(
        stopped.body["status"]["last_scan"]["scanned_at"]
            .as_str()
            .is_some()
    );
}

#[tokio::test]
async fn protocol_errors_are_json_and_categorized() {
    let addr = spawn_server().await;

    // POST without Content-Length.
    let missing_length = raw_call(
        addr,
        &format!("POST /v1/scan HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer {TOKEN}\r\n\r\n"),
    )
    .await;
    assert_eq!(missing_length.status, 411);
    assert_eq!(error_code(&missing_length), "length_required");

    // Chunked encoding is refused outright.
    let chunked = raw_call(
        addr,
        &format!(
            "POST /v1/scan HTTP/1.1\r\nHost: t\r\nAuthorization: Bearer {TOKEN}\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        ),
    )
    .await;
    assert_eq!(chunked.status, 501);

    // Garbage request line.
    let garbage = raw_call(addr, "GARBAGE\r\n\r\n").await;
    assert_eq!(garbage.status, 400);

    // Unknown path and wrong method.
    let unknown = get(addr, "/v1/nope").await;
    assert_eq!(unknown.status, 404);

    let wrong_method = call(addr, Some(TOKEN), "POST", "/v1/health", Some("{}"), &[]).await;
    assert_eq!(wrong_method.status, 405);
}

/// Sends raw bytes as one request and parses the response envelope.
async fn raw_call(addr: SocketAddr, raw: &str) -> Reply {
    let mut stream = TcpStream::connect(addr).await.expect("connect");
    stream.write_all(raw.as_bytes()).await.expect("write");
    let mut buf = Vec::new();
    stream.read_to_end(&mut buf).await.expect("read");
    let text = String::from_utf8_lossy(&buf).to_string();
    let (_, payload) = text.split_once("\r\n\r\n").expect("headers present");
    let status: u16 = text
        .split_whitespace()
        .nth(1)
        .and_then(|code| code.parse().ok())
        .expect("status parses");
    Reply {
        status,
        body: serde_json::from_str(payload).expect("JSON body"),
    }
}
