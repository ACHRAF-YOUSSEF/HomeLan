//! The command API: routing, bearer-token authentication, request
//! validation, and handlers.
//!
//! Response shapes intentionally mirror the CLI's `--json` contracts
//! (`discover`, `ports`, `info`) so both surfaces speak the same dialect;
//! the only deliberate omission is `changes_since_previous_scan`, which the
//! CLI derives from its history file — the engine never persists, the API
//! backend does the diffing in SQLite.

use std::sync::Arc;
use std::time::Instant;

use portwatch_core::discovery;
use portwatch_core::ip::Cidr;
use portwatch_core::netinfo::{self, NetworkInfo};
use portwatch_core::probing;
use portwatch_core::time::now_rfc3339;
use serde::Deserialize;
use serde_json::{Value, json};

use crate::capture::{self, CaptureService, DEFAULT_FLOW_LIMIT, MAX_FLOW_LIMIT, parse_rfc3339_ms};
use crate::watch::{WatchService, WatchStatus};

/// Shared state for all requests.
pub struct ApiState {
    token: String,
    started: Instant,
    pub watch: Arc<WatchService>,
    pub capture: Arc<CaptureService>,
}

impl ApiState {
    #[must_use]
    pub fn new(token: String) -> Self {
        Self {
            token,
            started: Instant::now(),
            watch: WatchService::new(),
            capture: CaptureService::new(),
        }
    }
}

/// Dispatches one parsed request. Returns `(status, json body)`; every
/// response — including protocol-level failures — is a JSON object.
pub async fn route(
    state: &Arc<ApiState>,
    method: &str,
    path: &str,
    authorization: Option<&String>,
    body: &[u8],
) -> (u16, Value) {
    if !authorized(authorization, &state.token) {
        return error(401, "unauthorized", "a valid bearer token is required");
    }

    // The target may carry a query string; only `/v1/flows` takes parameters.
    let (path, query) = match path.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (path, None),
    };

    match (method, path) {
        ("GET", "/v1/health") => (200, health(state)),
        ("GET", "/v1/interfaces") => (200, interfaces()),
        ("GET", "/v1/neighbors") => (200, neighbors()),
        ("POST", "/v1/scan") => scan(body).await,
        ("POST", "/v1/ports") => ports(body).await,
        ("GET", "/v1/watch/status") => (200, watch_status(state).await),
        ("POST", "/v1/watch/start") => watch_start(state, body).await,
        ("POST", "/v1/watch/pause") => watch_pause(state).await,
        ("POST", "/v1/watch/resume") => watch_resume(state).await,
        ("POST", "/v1/watch/stop") => watch_stop(state).await,
        ("GET", "/v1/capture/status") => capture_status(state),
        ("POST", "/v1/capture/start") => capture_start(state, body),
        ("POST", "/v1/capture/stop") => capture_stop(state),
        ("GET", "/v1/flows") => flows(state, query),
        ("GET", "/v1/anomalies") => anomalies(state),

        // Known endpoints with the wrong verb, then everything else.
        (
            _,
            "/v1/health" | "/v1/interfaces" | "/v1/neighbors" | "/v1/scan" | "/v1/ports"
            | "/v1/watch/status" | "/v1/watch/start" | "/v1/watch/pause" | "/v1/watch/resume"
            | "/v1/watch/stop" | "/v1/capture/status" | "/v1/capture/start" | "/v1/capture/stop"
            | "/v1/flows" | "/v1/anomalies",
        ) => error(
            405,
            "method_not_allowed",
            "this endpoint does not accept that method",
        ),
        _ => error(404, "not_found", "unknown endpoint"),
    }
}

// ---------------------------------------------------------------------------
// authentication
// ---------------------------------------------------------------------------

/// Constant-time bearer-token check. Length comparison short-circuits (token
/// length is not the secret; the content is), the content comparison folds
/// every byte difference so timing does not reveal the first mismatch.
fn authorized(provided: Option<&String>, token: &str) -> bool {
    let Some(provided) = provided else {
        return false;
    };
    let Some(candidate) = provided.strip_prefix("Bearer ") else {
        return false;
    };
    constant_time_eq(candidate.as_bytes(), token.as_bytes())
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b) {
        diff |= x ^ y;
    }
    diff == 0
}

// ---------------------------------------------------------------------------
// request bodies
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanRequest {
    subnet: String,
    #[serde(default)]
    timeout_seconds: Option<f64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PortsRequest {
    host: String,
    /// Comma-separated list, same syntax as the CLI (e.g. `"22,80,443"`).
    ports: String,
    #[serde(default)]
    timeout_seconds: Option<f64>,
    #[serde(default)]
    max_concurrency: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WatchStartRequest {
    #[serde(default)]
    subnet: Option<String>,
    #[serde(default)]
    interval_seconds: Option<f64>,
    #[serde(default)]
    timeout_seconds: Option<f64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CaptureStartRequest {
    /// Defaults to the interface owning the default route.
    #[serde(default)]
    interface: Option<String>,
}

/// Parses a POST body as JSON into `T`. An empty body decodes to `{}`-shaped
/// defaults where the struct allows them; malformed or unknown-field JSON is
/// a 400.
fn parse_body<T: for<'de> Deserialize<'de>>(body: &[u8]) -> Result<T, (u16, Value)> {
    if body.is_empty() {
        // Empty bodies are only meaningful for parameterless endpoints; the
        // caller passes `b"{}"` when defaults are wanted.
        return Err(error(
            400,
            "invalid_json",
            "request body is required (send a JSON object)",
        ));
    }
    serde_json::from_slice(body).map_err(|err| {
        error(
            400,
            "invalid_json",
            &format!("request body is not valid JSON: {err}"),
        )
    })
}

fn error(status: u16, code: &str, message: &str) -> (u16, Value) {
    (
        status,
        json!({ "error": { "code": code, "message": message } }),
    )
}

// ---------------------------------------------------------------------------
// handlers
// ---------------------------------------------------------------------------

fn health(state: &ApiState) -> Value {
    json!({
        "status": "ok",
        "version": env!("CARGO_PKG_VERSION"),
        "uptime_seconds": state.started.elapsed().as_secs(),
    })
}

fn interfaces() -> Value {
    // Same shape as `portwatch info --json`.
    let info: NetworkInfo = netinfo::collect();
    json!({
        "local_ip": info.local_ip.map(|ip| ip.to_string()),
        "gateway": info.default_gateway.map(|gateway| json!({
            "address": gateway.address.to_string(),
            "interface": gateway.interface,
        })),
        "interfaces": info.interfaces.iter().map(|interface| json!({
            "name": interface.name,
            "address": interface.address.to_string(),
            "netmask": interface.netmask.map(|mask| mask.to_string()),
        })).collect::<Vec<_>>(),
    })
}

fn neighbors() -> Value {
    let entries = discovery::read_arp_cache();
    json!(
        entries
            .into_iter()
            .map(|(ip, mac)| json!({ "ip": ip.to_string(), "mac": mac }))
            .collect::<Vec<_>>()
    )
}

async fn scan(body: &[u8]) -> (u16, Value) {
    let request: ScanRequest = match parse_body(body) {
        Ok(request) => request,
        Err(err) => return err,
    };

    let cidr = match Cidr::parse(&request.subnet) {
        Ok(cidr) => cidr,
        Err(err) => return error(400, "invalid_subnet", &err.to_string()),
    };
    if let Err(err) = cidr.check_scan_size(&request.subnet) {
        return error(400, "invalid_subnet", &err.to_string());
    }
    let timeout = match validate_timeout(request.timeout_seconds) {
        Ok(timeout) => timeout,
        Err(message) => return error(400, "invalid_timeout", &message),
    };

    // Same call the CLI makes; same guard against oversized blocks.
    // OUI facts are engine-side enrichment — the shared sweep stays pure.
    match discovery::discover(&cidr, timeout).await {
        Ok(devices) => {
            let devices = crate::enrich::enrich_oui(devices);
            let device_count = devices.len();
            (
                200,
                json!({
                    "subnet": request.subnet,
                    "scanned_at": now_rfc3339(),
                    "device_count": device_count,
                    "devices": devices,
                }),
            )
        }
        Err(err) => error(500, "scan_failed", &err.to_string()),
    }
}

async fn ports(body: &[u8]) -> (u16, Value) {
    let request: PortsRequest = match parse_body(body) {
        Ok(request) => request,
        Err(err) => return err,
    };

    if request.host.trim().is_empty() {
        return error(400, "invalid_request", "host is required");
    }
    let port_list = match probing::parse_port_list(&request.ports) {
        Ok(ports) => ports,
        Err(err) => return error(400, "invalid_port_list", &err.to_string()),
    };
    let timeout = match validate_timeout(request.timeout_seconds) {
        Ok(timeout) => timeout,
        Err(message) => return error(400, "invalid_timeout", &message),
    };
    let max_concurrency = match request.max_concurrency {
        None => 256,
        Some(value) if (1..=1024).contains(&value) => value,
        Some(_) => {
            return error(
                400,
                "invalid_request",
                "max_concurrency must be between 1 and 1024",
            );
        }
    };

    let started = Instant::now();
    // Identical to the CLI's ports path: same parser, same scanner.
    let results = probing::scan_ports(&request.host, &port_list, timeout, max_concurrency).await;
    let duration_ms = started.elapsed().as_millis() as u64;
    let open_count = results.iter().filter(|(_, open)| *open).count();

    (
        200,
        json!({
            "host": request.host,
            "timeout_seconds": timeout.as_secs_f64(),
            "duration_ms": duration_ms,
            "open_count": open_count,
            "results": results
                .into_iter()
                .map(|(port, open)| json!({ "port": port, "open": open }))
                .collect::<Vec<_>>(),
        }),
    )
}

async fn watch_status(state: &Arc<ApiState>) -> Value {
    let status: WatchStatus = state.watch.status().await;
    serde_json::to_value(status).unwrap_or_else(|_| json!({ "error": "status_unserializable" }))
}

async fn watch_start(state: &Arc<ApiState>, body: &[u8]) -> (u16, Value) {
    // An empty body means "restart with the stored configuration".
    let payload = if body.is_empty() {
        b"{}".to_vec()
    } else {
        body.to_vec()
    };
    let request: WatchStartRequest = match parse_body(&payload) {
        Ok(request) => request,
        Err(err) => return err,
    };

    match WatchService::start(
        Arc::clone(&state.watch),
        request.subnet,
        request.interval_seconds,
        request.timeout_seconds,
    )
    .await
    {
        Ok(()) => (200, json!({ "status": state.watch.status().await })),
        // Validation failures are client errors, matching the dashboard's
        // pre-spawn refusals.
        Err(message) => error(400, "invalid_watch_request", &message),
    }
}

async fn watch_pause(state: &Arc<ApiState>) -> (u16, Value) {
    WatchService::pause(Arc::clone(&state.watch)).await;
    (200, json!({ "status": state.watch.status().await }))
}

async fn watch_resume(state: &Arc<ApiState>) -> (u16, Value) {
    WatchService::resume(Arc::clone(&state.watch)).await;
    (200, json!({ "status": state.watch.status().await }))
}

async fn watch_stop(state: &Arc<ApiState>) -> (u16, Value) {
    WatchService::stop(Arc::clone(&state.watch)).await;
    (200, json!({ "status": state.watch.status().await }))
}

// ---------------------------------------------------------------------------
// capture handlers (Phase 4)
// ---------------------------------------------------------------------------

fn capture_status(state: &Arc<ApiState>) -> (u16, Value) {
    (200, json!({ "status": state.capture.status() }))
}

fn capture_start(state: &Arc<ApiState>, body: &[u8]) -> (u16, Value) {
    // An empty body means "capture on the default interface".
    let payload = if body.is_empty() {
        b"{}".to_vec()
    } else {
        body.to_vec()
    };
    let request: CaptureStartRequest = match parse_body(&payload) {
        Ok(request) => request,
        Err(err) => return err,
    };

    match state.capture.start(request.interface) {
        Ok(status) => (200, json!({ "status": status })),
        // Unknown interface, missing CAP_NET_RAW, device errors: the reason
        // is in the message, and nothing was started. Never a fake success.
        Err(message) => error(500, "capture_failed", &message),
    }
}

fn capture_stop(state: &Arc<ApiState>) -> (u16, Value) {
    match state.capture.stop() {
        Ok(status) => (200, json!({ "status": status })),
        Err(message) => error(400, "invalid_capture_request", &message),
    }
}

/// Reads one `key=value` pair from a query string. Values are taken
/// literally: the dashboard sends plain RFC3339 timestamps and integers,
/// and unknown keys are ignored rather than rejected.
fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (name, value) = pair.split_once('=')?;
        (name == key).then_some(value)
    })
}

fn flows(state: &Arc<ApiState>, query: Option<&str>) -> (u16, Value) {
    let mut since_ms = None;
    if let Some(value) = query
        .and_then(|q| query_param(q, "since"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        match parse_rfc3339_ms(value) {
            Some(ms) => since_ms = Some(ms),
            None => {
                return error(
                    400,
                    "invalid_since",
                    "since must be an RFC3339 timestamp (e.g. 2026-12-13T00:00:00Z)",
                );
            }
        }
    }

    let limit = match query
        .and_then(|q| query_param(q, "limit"))
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        None => DEFAULT_FLOW_LIMIT,
        Some(value) => match value.parse::<usize>() {
            Ok(value) if (1..=MAX_FLOW_LIMIT).contains(&value) => value,
            _ => {
                return error(
                    400,
                    "invalid_limit",
                    &format!("limit must be between 1 and {MAX_FLOW_LIMIT}"),
                );
            }
        },
    };

    let rows = state.capture.flows(since_ms, limit);
    (
        200,
        json!({
            "flows": rows,
            "count": rows.len(),
            // The §18 visibility limits travel with the data itself.
            "visibility_note": capture::VISIBILITY_NOTE,
        }),
    )
}

/// Anomaly findings from the current capture session (Phase 5). Every row
/// is a heuristic suspicion carrying a confidence label — the engine never
/// claims a confirmed attack (audit §14.8) — and the §18 visibility note
/// travels with the data, since what the detectors can see is bounded by
/// what the capture can see.
fn anomalies(state: &Arc<ApiState>) -> (u16, Value) {
    let rows = state.capture.anomalies();
    let count = rows.len();
    (
        200,
        json!({
            "anomalies": rows,
            "count": count,
            "visibility_note": capture::VISIBILITY_NOTE,
        }),
    )
}

fn validate_timeout(value: Option<f64>) -> Result<std::time::Duration, String> {
    use crate::watch::{MAX_TIMEOUT_S, MIN_TIMEOUT_S};
    match value {
        None => Ok(std::time::Duration::from_secs_f64(1.0)),
        Some(seconds) if (MIN_TIMEOUT_S..=MAX_TIMEOUT_S).contains(&seconds) => {
            Ok(std::time::Duration::from_secs_f64(seconds))
        }
        Some(_) => Err(format!(
            "timeout must be between {MIN_TIMEOUT_S} and {MAX_TIMEOUT_S} seconds"
        )),
    }
}
