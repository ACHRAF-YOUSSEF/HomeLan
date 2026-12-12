//! Low-level TCP port probing shared by discovery and the `ports` command.

use crate::error::{Error, Result};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// Default connect timeout used for all probes.
pub const DEFAULT_TIMEOUT: Duration = Duration::from_secs(1);

/// Attempts a TCP connection to `host:port`.
///
/// Returns `true` iff the connection completes within `connect_timeout`.
/// Any other outcome (refused, filtered, DNS failure, timeout) is treated as
/// "not open" — this function never panics and never distinguishes cases.
pub async fn probe(host: &str, port: u16, connect_timeout: Duration) -> bool {
    matches!(
        timeout(connect_timeout, TcpStream::connect((host, port))).await,
        Ok(Ok(_))
    )
}

/// Scans `ports` on `host`, running at most `max_concurrency` probes at once.
///
/// Returns `(port, open)` pairs sorted by port number. A join error from a
/// spawned task (only possible if one panics) degrades to "closed" for that
/// port; the function itself never panics.
pub async fn scan_ports(
    host: &str,
    ports: &[u16],
    connect_timeout: Duration,
    max_concurrency: usize,
) -> Vec<(u16, bool)> {
    let semaphore = Arc::new(Semaphore::new(max_concurrency.max(1)));
    let mut handles = Vec::with_capacity(ports.len());

    for &port in ports {
        // `acquire_owned` only fails if the semaphore was closed; it never is
        // here, but handle it anyway to keep the function total.
        let Ok(permit) = Arc::clone(&semaphore).acquire_owned().await else {
            break;
        };
        let host = host.to_string();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            probe(&host, port, connect_timeout).await
        }));
    }

    // Awaits are in spawn order, so index `i` below always matches `ports[i]`.
    let mut results = Vec::with_capacity(ports.len());
    for (i, handle) in handles.into_iter().enumerate() {
        if i >= ports.len() {
            break; // defensive; handles.len() <= ports.len() by construction
        }
        // A cancelled or panicked task yields no result; treat it as closed.
        let open: bool = handle.await.unwrap_or_default();
        results.push((ports[i], open));
    }

    results.sort_by_key(|(port, _)| *port);
    results
}

/// Parses a comma-separated port list such as `"22,80,443"`.
///
/// Duplicate entries are collapsed; order of first appearance is kept.
///
/// # Errors
///
/// Returns [`Error::InvalidPortList`] on empty input, non-numeric or
/// out-of-range (`1..=65535`) entries.
pub fn parse_port_list(input: &str) -> Result<Vec<u16>> {
    if input.trim().is_empty() {
        return Err(Error::InvalidPortList(
            input.to_string(),
            "empty port list".to_string(),
        ));
    }

    let mut ports: Vec<u16> = Vec::new();
    for token in input.split(',') {
        let token = token.trim();
        if token.is_empty() {
            return Err(Error::InvalidPortList(
                input.to_string(),
                format!("empty entry in port list `{input}`"),
            ));
        }
        let port: u16 = token.parse().map_err(|_| {
            Error::InvalidPortList(
                input.to_string(),
                format!("`{token}` is not a valid number"),
            )
        })?;
        if !(1..=65535).contains(&port) {
            return Err(Error::InvalidPortList(
                input.to_string(),
                format!("port {port} out of range (expected 1..=65535)"),
            ));
        }
        if !ports.contains(&port) {
            ports.push(port);
        }
    }

    Ok(ports)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_simple_port_list() {
        assert_eq!(parse_port_list("22,80,443").unwrap(), vec![22, 80, 443]);
    }

    #[test]
    fn parses_with_whitespace_and_duplicates() {
        assert_eq!(parse_port_list(" 80 , 443 ,80 ").unwrap(), vec![80, 443]);
    }

    #[test]
    fn rejects_bad_entries() {
        for bad in ["", " ", "22,", ",22", "abc", "0", "65536", "-1", "70000"] {
            assert!(
                parse_port_list(bad).is_err(),
                "expected rejection of {bad:?}"
            );
        }
    }

    #[tokio::test]
    async fn probes_closed_port_on_loopback() {
        // Port 1 on loopback is almost certainly closed; the connect should be
        // refused well within the (real) timeout.
        let open = probe("127.0.0.1", 1, Duration::from_millis(500)).await;
        assert!(!open);
    }

    #[tokio::test]
    async fn scan_ports_sorts_and_returns_every_port() {
        let results = scan_ports("127.0.0.1", &[443, 22], Duration::from_millis(500), 64).await;
        assert_eq!(
            results.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
            vec![22, 443]
        );
    }

    #[tokio::test]
    async fn concurrency_cap_returns_all_results_without_deadlock() {
        // A semaphore cap below the number of probes must not deadlock and
        // should return a result for every requested port.
        let results =
            scan_ports("127.0.0.1", &[80, 443, 8080], Duration::from_millis(500), 2).await;
        assert_eq!(results.len(), 3);
    }
}
