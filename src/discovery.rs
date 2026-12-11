//! Host discovery for a user-authorized IPv4 block.
//!
//! Method (deliberately non-root): TCP-connect probes to a handful of common
//! ports with a bounded concurrency cap, cross-referenced with the local
//! ARP cache so devices that never answer a probe still appear, then enriched
//! with hostnames from `/etc/hosts` and — on Linux only — reverse DNS.

use crate::error::Result;
use crate::history::DeviceEntry;
use crate::ip::Cidr;
use crate::netinfo;
use crate::probing;
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::str::FromStr;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::spawn_blocking;
use tokio::time::timeout;

/// Ports probed during discovery. A host answering any of these counts as
/// discovered; probing stops at the first open port per host.
const PROBE_PORTS: [u16; 3] = [22, 80, 443];

/// Upper bound on in-flight TCP connections during a sweep.
const MAX_CONCURRENCY: usize = 256;

/// Time budget for a single reverse-DNS lookup (enrichment only).
const HOSTNAME_TIMEOUT: Duration = Duration::from_millis(300);

/// Concurrent reverse-DNS lookups allowed at once.
const DNS_CONCURRENCY: usize = 16;

/// Scans `cidr` and returns every device found, sorted by IP.
///
/// A device is included if it answers a TCP probe on any of [`PROBE_PORTS`]
/// **or** appears in the local ARP cache for this block (useful for hosts
/// that only speak UDP or are asleep to TCP). Host names are resolved from
/// `/etc/hosts` first, then reverse DNS where available.
pub async fn discover(cidr: &Cidr, connect_timeout: Duration) -> Result<Vec<DeviceEntry>> {
    cidr.check_scan_size(&cidr.to_string())?;

    let hosts = cidr.hosts();
    let mut found: BTreeMap<Ipv4Addr, Option<String>> = BTreeMap::new(); // ip -> mac

    // Cross-reference the local ARP cache (world-readable on Linux; empty
    // elsewhere or on read failure). This never errors discovery out.
    for (ip, mac) in read_arp_cache() {
        if cidr.contains(ip) {
            found.entry(ip).or_insert(Some(mac));
        }
    }

    let semaphore = Arc::new(Semaphore::new(MAX_CONCURRENCY));
    let mut handles = Vec::with_capacity(hosts.len());

    for ip in hosts {
        // Skip hosts already seen via ARP; probing them anyway adds latency.
        if found.contains_key(&ip) {
            continue;
        }

        let Ok(permit) = Arc::clone(&semaphore).acquire_owned().await else {
            break; // semaphore is never closed; be total regardless
        };

        let host = ip.to_string();
        handles.push(tokio::spawn(async move {
            let _permit = permit;
            for port in PROBE_PORTS {
                if probing::probe(&host, port, connect_timeout).await {
                    return Some(ip);
                }
            }
            None
        }));
    }

    for handle in handles {
        // Join errors would mean a panic; treat as "not discovered".
        if let Ok(Some(ip)) = handle.await {
            found.entry(ip).or_insert(None);
        }
    }

    let devices: Vec<DeviceEntry> = found
        .into_iter()
        .map(|(ip, mac)| DeviceEntry {
            ip,
            hostname: None,
            mac,
        })
        .collect();

    Ok(enrich_with_hostnames(devices).await)
}

/// Adds hostnames where they can be resolved locally. Async glue around
/// [`netinfo::load_hosts_file`] and reverse DNS; never fails.
async fn enrich_with_hostnames(mut devices: Vec<DeviceEntry>) -> Vec<DeviceEntry> {
    if devices.is_empty() {
        return devices;
    }

    let hosts_map = netinfo::load_hosts_file().unwrap_or_default();
    for device in &mut devices {
        if device.hostname.is_none() {
            if let Some(name) = hosts_map.get(&device.ip) {
                device.hostname = Some(name.clone());
            }
        }
    }

    // Collect what still needs reverse DNS as owned data so nothing borrows
    // `devices` across the await points below.
    let pending: Vec<(usize, Ipv4Addr)> = devices
        .iter()
        .enumerate()
        .filter(|(_, device)| device.hostname.is_none())
        .map(|(index, device)| (index, device.ip))
        .collect();

    // The semaphore bounds how many blocking resolver calls run at once; if a
    // lookup outlives its timeout the waiter is dropped but the blocking task
    // stays bounded by both gates.
    let gate = Arc::new(Semaphore::new(DNS_CONCURRENCY));
    let mut handles = Vec::with_capacity(pending.len());

    for (index, ip) in pending {
        let Ok(permit) = Arc::clone(&gate).acquire_owned().await else {
            break; // semaphore is never closed; be total regardless
        };

        handles.push((
            index,
            tokio::spawn(async move {
                let _permit = permit;
                match timeout(
                    HOSTNAME_TIMEOUT,
                    spawn_blocking(move || netinfo::hostname_via_reverse_dns_blocking(ip)),
                )
                .await
                {
                    // Not elapsed and join succeeded: take the name if any.
                    Ok(Ok(name)) => name,
                    // Elapsed or the blocking task was cancelled: stay unnamed.
                    _ => None,
                }
            }),
        ));
    }

    for (index, handle) in handles {
        if let Ok(Some(name)) = handle.await {
            devices[index].hostname = Some(name);
        }
    }

    devices
}

// ---------------------------------------------------------------------------
// ARP cache
// ---------------------------------------------------------------------------

/// Reads MAC addresses from the local ARP cache, best effort.
/// On non-Linux systems this returns an empty list (no root-free portable
/// source); on read failure it degrades to empty rather than erroring out.
#[must_use]
pub fn read_arp_cache() -> Vec<(Ipv4Addr, String)> {
    #[cfg(target_os = "linux")]
    if let Ok(text) = std::fs::read_to_string("/proc/net/arp") {
        return parse_arp_table(&text);
    }

    // Unavailable or unreadable on this platform: no MAC information.
    Vec::new()
}

/// Parses `/proc/net/arp` formatted text into `(ip, mac)` pairs.
/// Header rows, malformed lines and invalid MAC formats are skipped.
#[must_use]
pub fn parse_arp_table(text: &str) -> Vec<(Ipv4Addr, String)> {
    let mut entries = Vec::new();

    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        // Real rows have exactly six columns (IP, HW type, Flags, HW address,
        // Mask, Device); require at least that many and ignore junk lines.
        if cols.len() < 6 {
            continue;
        }

        let Ok(ip) = Ipv4Addr::from_str(cols[0]) else {
            continue;
        };
        // Column layout: IP, HW type, Flags, HW address, Mask, Device[, ...]
        if !is_valid_mac(cols[3]) {
            continue;
        }

        entries.push((ip, cols[3].to_ascii_lowercase()));
    }

    entries
}

/// Validates `aa:bb:cc:dd:ee:ff` format (case-insensitive hex groups).
fn is_valid_mac(mac: &str) -> bool {
    let mut parts = mac.split(':');
    (0..6).all(|_| matches!(parts.next(), Some(part) if part.len() == 2 && is_hex_pair(part)))
        // Reject extra groups such as a 7-tuple colon string.
        && parts.next().is_none()
}

fn is_hex_pair(part: &str) -> bool {
    part.bytes().all(|b| b.is_ascii_hexdigit())
}

// ---------------------------------------------------------------------------
// Terminal output helpers (presentation only; safe to keep here)
// ---------------------------------------------------------------------------

/// Renders one device as `IP (hostname, mac)` with optional parts elided.
#[must_use]
pub fn describe_device(device: &DeviceEntry) -> String {
    let mut extras = Vec::new();
    if let Some(name) = &device.hostname {
        extras.push(name.clone());
    }
    if let Some(mac) = &device.mac {
        extras.push(mac.clone());
    }

    if extras.is_empty() {
        device.ip.to_string()
    } else {
        format!("{} ({})", device.ip, extras.join(", "))
    }
}

/// Prints a padded three-column table of discovered devices.
pub fn print_device_table(devices: &[DeviceEntry]) {
    if devices.is_empty() {
        println!("No devices found.");
        return;
    }

    // Column widths consider both the data and the header text so short
    // hostnames/mac addresses still line up under their headers. Two spaces
    // separate columns everywhere, gaps included in the rule length.
    const GAP: usize = 2;
    let mut ip_width = "IP".len();
    let mut mac_width = "MAC".len();
    let mut hostname_width = "HOSTNAME".len();

    for device in devices {
        ip_width = ip_width.max(device.ip.to_string().len());
        mac_width = mac_width.max(device.mac.as_deref().unwrap_or("-").len());
        hostname_width = hostname_width.max(device.hostname.as_deref().unwrap_or("-").len());
    }

    let rule_len = ip_width + mac_width + hostname_width + GAP * 2;

    println!(
        "{ip_header:<ip_width$}  {mac_header:<mac_width$}  HOSTNAME",
        ip_header = "IP",
        mac_header = "MAC",
        ip_width = ip_width,
        mac_width = mac_width,
    );
    println!("{}", "-".repeat(rule_len));

    for device in devices {
        let ip = device.ip.to_string();
        let mac = device.mac.as_deref().unwrap_or("-");
        let hostname = device.hostname.as_deref().unwrap_or("-");
        println!("{ip:<ip_width$}  {mac:<mac_width$}  {hostname}");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARP_SAMPLE: &str = "\
IP address       HW type     Flags       HW address            Mask     Device
192.168.1.1      0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
192.168.1.254    0x1         0x2         FF:FF:FF:FF:FF:FF     *        wlan0
garbage line without enough columns
192.168.1.300    0x1         0x2         aa:bb:cc:dd:ee:ff     *        eth0
not.an.ip        0x1         0x2         zz:zz:zz:zz:zz:zz     *        eth0";

    #[test]
    fn parses_valid_arp_rows_only() {
        let entries = parse_arp_table(ARP_SAMPLE);
        assert_eq!(entries.len(), 2);
        assert_eq!(entries[0].0, Ipv4Addr::new(192, 168, 1, 1));
        assert_eq!(entries[0].1, "aa:bb:cc:dd:ee:ff");
        // MACs are lowercased for stable comparisons.
        assert_eq!(entries[1].0, Ipv4Addr::new(192, 168, 1, 254));
        assert_eq!(entries[1].1, "ff:ff:ff:ff:ff:ff");
    }

    #[test]
    fn empty_arp_table_yields_no_entries() {
        assert!(parse_arp_table("").is_empty());
        // Header-only table.
        let header_only = "\
IP address       HW type     Flags       HW address            Mask     Device";
        assert!(parse_arp_table(header_only).is_empty());
    }

    #[test]
    fn mac_validation_rejects_wrong_shapes() {
        assert!(is_valid_mac("aa:bb:cc:dd:ee:ff"));
        assert!(is_valid_mac("AA:BB:CC:DD:EE:FF")); // case-insensitive
        assert!(!is_valid_mac("aa-bb-cc-dd-ee-ff")); // wrong separator
        assert!(!is_valid_mac("aa:bb:cc:dd:ee")); // five groups
        assert!(!is_valid_mac("aa:bb:cc:dd:ee:ff:00")); // seven groups
        assert!(!is_valid_mac("zz:zz:zz:zz:zz:zz"));
        assert!(!is_valid_mac("aabbccddeeff")); // no separators
    }

    #[test]
    fn describe_device_formats_optional_parts() {
        let full = DeviceEntry {
            ip: Ipv4Addr::new(192, 168, 1, 7),
            hostname: Some("router.lan".to_string()),
            mac: Some("aa:bb:cc:dd:ee:ff".to_string()),
        };
        assert_eq!(
            describe_device(&full),
            "192.168.1.7 (router.lan, aa:bb:cc:dd:ee:ff)"
        );

        let bare = DeviceEntry::new(Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(describe_device(&bare), "10.0.0.1");
    }

    #[tokio::test]
    async fn discovery_on_tiny_loopback_block_returns_devices() {
        // 127.0.0.1/32: a single address; probing closed loopback ports must
        // not error out and simply produce zero devices.
        let cidr = Cidr::parse("127.0.0.1/32").unwrap();
        let result = discover(&cidr, Duration::from_millis(50)).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn oversized_blocks_are_refused() {
        let cidr = Cidr::parse("10.0.0.0/8").unwrap();
        let result = discover(&cidr, Duration::from_millis(50)).await;
        assert!(result.is_err());
    }
}
