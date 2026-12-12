//! Minimal HTTP/1.1 server for the engine's command API.
//!
//! Deliberately hand-rolled with a deliberately tiny feature set, because
//! this listener can be bound to a LAN address and hand-rolling *securely*
//! means hand-rolling *little*:
//!
//! - one request per connection, always `Connection: close`;
//! - `Content-Length` bodies only — chunked encoding is refused (501);
//! - hard caps on header (16 KiB) and body (64 KiB) sizes;
//! - a 10 s deadline on the entire read phase;
//! - JSON in, JSON out, on every path including protocol errors.
//!
//! Anything outside this subset never reaches the API layer, so the parsing
//! surface stays small enough to audit — and it is covered by tests,
//! including malformed-input cases.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};

use crate::api::{self, ApiState};

/// Total accepted header section size, including the request line.
pub const MAX_HEADER_BYTES: usize = 16 * 1024;
/// Largest accepted JSON request body.
pub const MAX_BODY_BYTES: usize = 64 * 1024;
/// Deadline for the complete read phase (request line + headers + body).
pub const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// A fully parsed, validated request.
#[derive(Debug)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub headers: HashMap<String, String>,
    pub body: Vec<u8>,
}

/// Protocol-level failures detected before/at parsing time.
#[derive(Debug)]
pub enum HttpError {
    BadRequest(String),
    HeadersTooLarge,
    LengthRequired,
    PayloadTooLarge,
    NotSupported(String),
}

impl HttpError {
    fn status(&self) -> u16 {
        match self {
            HttpError::BadRequest(_) => 400,
            HttpError::HeadersTooLarge => 431,
            HttpError::LengthRequired => 411,
            HttpError::PayloadTooLarge => 413,
            HttpError::NotSupported(_) => 501,
        }
    }

    fn code(&self) -> &'static str {
        match self {
            HttpError::BadRequest(_) => "bad_request",
            HttpError::HeadersTooLarge => "headers_too_large",
            HttpError::LengthRequired => "length_required",
            HttpError::PayloadTooLarge => "payload_too_large",
            HttpError::NotSupported(_) => "not_supported",
        }
    }

    fn message(&self) -> String {
        match self {
            HttpError::BadRequest(message) => message.clone(),
            HttpError::HeadersTooLarge => {
                format!("request headers exceed {MAX_HEADER_BYTES} bytes")
            }
            HttpError::LengthRequired => "a Content-Length header is required".to_string(),
            HttpError::PayloadTooLarge => {
                format!("request body exceeds {MAX_BODY_BYTES} bytes")
            }
            HttpError::NotSupported(message) => message.clone(),
        }
    }

    fn json(&self) -> Value {
        json!({ "error": { "code": self.code(), "message": self.message() } })
    }
}

impl From<std::io::Error> for HttpError {
    fn from(_: std::io::Error) -> Self {
        // The peer vanished mid-request; the reply likely goes nowhere, but
        // this keeps the read path total.
        HttpError::BadRequest("connection error while reading the request".to_string())
    }
}

/// Accepts connections until the process exits.
///
/// # Errors
///
/// Propagates `accept` failures (e.g. the listener was closed); individual
/// connection errors are logged and do not stop the loop.
pub async fn serve(listener: TcpListener, state: Arc<ApiState>) -> std::io::Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            if let Err(err) = handle_connection(stream, state, peer).await {
                println!("homelan-engine: connection error from {peer}: {err}");
            }
        });
    }
}

async fn handle_connection(
    mut stream: TcpStream,
    state: Arc<ApiState>,
    peer: std::net::SocketAddr,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(&mut stream);

    let request = match tokio::time::timeout(READ_TIMEOUT, read_request(&mut reader)).await {
        Ok(Ok(request)) => request,
        Ok(Err(err)) => {
            write_json(&mut stream, err.status(), &err.json()).await?;
            return Ok(());
        }
        Err(_) => {
            let err = HttpError::BadRequest("request read timed out".to_string());
            write_json(&mut stream, err.status(), &err.json()).await?;
            return Ok(());
        }
    };

    let (status, body) = api::route(
        &state,
        &request.method,
        &request.path,
        request.headers.get("authorization"),
        &request.body,
    )
    .await;

    println!(
        "homelan-engine: {peer} {} {} -> {status}",
        request.method, request.path
    );
    write_json(&mut stream, status, &body).await
}

/// Parses one request (line + headers + optional body) from `reader`.
async fn read_request<R>(reader: &mut BufReader<R>) -> Result<Request, HttpError>
where
    R: AsyncReadExt + Unpin,
{
    // Request line + header lines, bounded by MAX_HEADER_BYTES in total.
    let mut lines: Vec<String> = Vec::new();
    let mut total = 0usize;
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).await?;
        total += read;
        if read == 0 {
            return Err(HttpError::BadRequest(
                "connection closed before the header section completed".to_string(),
            ));
        }
        if total > MAX_HEADER_BYTES {
            return Err(HttpError::HeadersTooLarge);
        }
        if line == "\r\n" || line == "\n" {
            break;
        }
        lines.push(line.trim_end_matches(['\r', '\n']).to_string());
    }

    if lines.is_empty() {
        return Err(HttpError::BadRequest("empty request line".to_string()));
    }

    // Request line: exactly METHOD SPACE TARGET SPACE VERSION.
    let parts: Vec<&str> = lines[0].split(' ').collect();
    if parts.len() != 3 {
        return Err(HttpError::BadRequest("malformed request line".to_string()));
    }
    let method = parts[0].to_ascii_uppercase();
    let path = parts[1].to_string();
    if !parts[2].starts_with("HTTP/1.") {
        return Err(HttpError::BadRequest(format!(
            "unsupported HTTP version `{}` (HTTP/1.x only)",
            parts[2]
        )));
    }

    // Headers: names lowercased; the first occurrence of each name wins.
    let mut headers: HashMap<String, String> = HashMap::new();
    for line in &lines[1..] {
        let Some((name, value)) = line.split_once(':') else {
            return Err(HttpError::BadRequest(format!(
                "malformed header line `{line}`"
            )));
        };
        let name = name.trim().to_ascii_lowercase();
        let value = value.trim().to_string();

        if name == "transfer-encoding" {
            return Err(HttpError::NotSupported(
                "chunked transfer encoding is not supported; send a Content-Length body"
                    .to_string(),
            ));
        }
        if name == "content-length" {
            if headers.contains_key(&name) {
                // Ambiguous framing is a request-smuggling vector; refuse it.
                return Err(HttpError::BadRequest(
                    "duplicate Content-Length header".to_string(),
                ));
            }
            if value.parse::<u64>().is_err() {
                return Err(HttpError::BadRequest("invalid Content-Length".to_string()));
            }
        }
        headers.entry(name).or_insert(value);
    }

    // Body: POST requires a valid, bounded Content-Length.
    let body = if method == "POST" {
        let Some(length) = headers.get("content-length") else {
            return Err(HttpError::LengthRequired);
        };
        let length: u64 = length
            .parse()
            .map_err(|_| HttpError::BadRequest("invalid Content-Length".to_string()))?;
        if length > MAX_BODY_BYTES as u64 {
            return Err(HttpError::PayloadTooLarge);
        }
        let mut buffer = vec![0u8; length as usize];
        reader.read_exact(&mut buffer).await?;
        buffer
    } else {
        Vec::new()
    };

    Ok(Request {
        method,
        path,
        headers,
        body,
    })
}

/// Writes one JSON response and closes the connection.
async fn write_json<W>(stream: &mut W, status: u16, body: &Value) -> std::io::Result<()>
where
    W: AsyncWriteExt + Unpin,
{
    let payload = serde_json::to_vec(body).unwrap_or_else(|_| b"{}".to_vec());
    let head = format!(
        "HTTP/1.1 {} {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        status,
        reason_phrase(status),
        payload.len()
    );
    stream.write_all(head.as_bytes()).await?;
    stream.write_all(&payload).await?;
    stream.shutdown().await
}

fn reason_phrase(status: u16) -> &'static str {
    match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        411 => "Length Required",
        413 => "Payload Too Large",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        _ => "OK",
    }
}
