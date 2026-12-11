//! Platform-specific network information: local address, default gateway,
//! interface list, and hostname resolution helpers.
//!
//! Linux gets the full treatment (procfs for routing, `getifaddrs` for
//! interfaces, `getnameinfo` for reverse DNS). Other platforms degrade
//! gracefully to whatever can be derived without root privileges; nothing in
//! this module ever requires elevated permissions.

use std::collections::HashMap;
use std::net::{Ipv4Addr, UdpSocket};
use std::path::PathBuf;
use std::str::FromStr;

/// Default gateway with the interface it was learned from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefaultGateway {
    pub interface: String,
    pub address: Ipv4Addr,
}

/// IPv4-capable network interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub name: String,
    pub address: Ipv4Addr,
    pub netmask: Option<Ipv4Addr>,
}

/// Snapshot of the host's networking information for `portwatch info`.
#[derive(Debug, Default)]
pub struct NetworkInfo {
    pub local_ip: Option<Ipv4Addr>,
    pub default_gateway: Option<DefaultGateway>,
    pub interfaces: Vec<InterfaceInfo>,
}

/// Collects everything [`NetworkInfo`] can report on this platform.
#[must_use]
pub fn collect() -> NetworkInfo {
    let interfaces = platform_interfaces();
    NetworkInfo {
        local_ip: probed_local_ipv4().or_else(|| first_usable(&interfaces)),
        default_gateway: platform_default_gateway(),
        interfaces,
    }
}

fn first_usable(interfaces: &[InterfaceInfo]) -> Option<Ipv4Addr> {
    interfaces
        .iter()
        .find(|i| !i.address.is_loopback() && !i.address.is_unspecified())
        .map(|i| i.address)
}

/// Asks the kernel which local address it would use to reach `8.8.8.8`.
/// A UDP `connect` never sends traffic, so this works fully offline and needs
/// no privileges.
fn probed_local_ipv4() -> Option<Ipv4Addr> {
    use std::net::IpAddr;

    let socket = UdpSocket::bind("0.0.0.0:0").ok()?;
    if socket.connect("8.8.8.8:80").is_err() {
        return None; // no route to any default destination
    }
    match socket.local_addr().ok()?.ip() {
        IpAddr::V4(ip) if !ip.is_unspecified() => Some(ip),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// Default gateway (Linux: /proc/net/route)
// ---------------------------------------------------------------------------

/// Parses a `/proc/net/route` style table, returning the default route with
/// the lowest metric. Pure so it can be unit-tested with fixture data.
///
/// Columns of interest: `Iface Destination Gateway ... Metric ...`. The hex
/// fields are printed raw; on little-endian hosts their byte pairs appear
/// reversed compared to dotted-quad notation, which [`hex_field_to_ipv4`]
/// corrects for. Lines that fail to decode are skipped rather than aborting
/// the whole table.
pub fn parse_route_table(table: &str) -> Option<DefaultGateway> {
    let mut best: Option<(u64, DefaultGateway)> = None;

    for line in table.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 8 || cols[1] != "00000000" {
            continue; // header row or non-default route
        }

        let Some(gateway) = hex_field_to_ipv4(cols[2]) else {
            continue; // undecodable gateway field
        };
        if gateway.is_unspecified() {
            continue; // no next hop: not a usable default route
        }

        let metric = cols
            .get(6)
            .and_then(|m| m.parse::<u64>().ok())
            .unwrap_or(u64::MAX);

        let entry = DefaultGateway {
            interface: cols[0].to_string(),
            address: gateway,
        };
        if best
            .as_ref()
            .is_none_or(|(best_metric, _)| metric < *best_metric)
        {
            best = Some((metric, entry));
        }
    }

    best.map(|(_, gw)| gw)
}

/// Decodes a raw `/proc/net/route` hex field to an IPv4 address.
fn hex_field_to_ipv4(hex: &str) -> Option<Ipv4Addr> {
    let value = u32::from_str_radix(hex, 16).ok()?;
    Some(Ipv4Addr::from(
        // On little-endian hosts the kernel prints the raw u32 whose memory
        // image matches network byte order, so octets come out reversed.
        if cfg!(target_endian = "little") {
            value.swap_bytes()
        } else {
            value
        },
    ))
}

#[cfg(target_os = "linux")]
fn platform_default_gateway() -> Option<DefaultGateway> {
    let table = std::fs::read_to_string("/proc/net/route").ok()?;
    parse_route_table(&table)
}

#[cfg(not(target_os = "linux"))]
fn platform_default_gateway() -> Option<DefaultGateway> {
    None // no portable, root-free route source on this platform
}

// ---------------------------------------------------------------------------
// Interfaces (Linux: getifaddrs)
// ---------------------------------------------------------------------------

#[cfg(target_os = "linux")]
fn platform_interfaces() -> Vec<InterfaceInfo> {
    use std::ffi::CStr;

    let mut out = Vec::new();

    // # Safety: `getifaddrs` fills the linked list pointed to by `raw`; we
    // walk it while it is alive and release it exactly once below. Each
    // `ifa_name` / `inet_ntoa` result is copied into owned Rust strings
    // before its owner (the kernel buffer or thread-static storage) is
    // dropped or overwritten.
    unsafe {
        let mut raw: *mut libc::ifaddrs = std::ptr::null_mut();
        if libc::getifaddrs(&mut raw) != 0 {
            return out;
        }

        let mut entry = raw;
        while !entry.is_null() {
            let item = &*entry;

            // `sockaddr_to_ipv4` rejects non-IPv4 and null pointers itself.
            if let Some(address) = sockaddr_to_ipv4(item.ifa_addr) {
                // `ifa_name` is NUL-terminated for every live getifaddrs node.
                let name = CStr::from_ptr(item.ifa_name).to_string_lossy().into_owned();
                out.push(InterfaceInfo {
                    name,
                    address,
                    netmask: sockaddr_to_ipv4(item.ifa_netmask),
                });
            }

            entry = item.ifa_next;
        }

        libc::freeifaddrs(raw);
    }

    out.sort_by(|a, b| a.name.cmp(&b.name));
    out
}

/// Converts a `sockaddr` to an [`Ipv4Addr`], or `None` when it is null or not
/// AF_INET. Decodes the address straight out of the sockaddr — no string
/// round-trip through `inet_ntoa`'s thread-static buffer needed.
#[cfg(target_os = "linux")]
fn sockaddr_to_ipv4(sa: *const libc::sockaddr) -> Option<Ipv4Addr> {
    // # Safety: callers pass pointers obtained from a live `getifaddrs` list,
    // or null. A non-null AF_INET pointer points at a valid `sockaddr_in`, so
    // reading `sa_family` and the following `sin_addr` field is in bounds and
    // properly aligned; no user-controlled data is involved beyond kernel
    // interface state.
    unsafe {
        if sa.is_null() || (*sa).sa_family as i32 != libc::AF_INET {
            return None;
        }

        let sin = &*(sa as *const libc::sockaddr_in);
        let value = sin.sin_addr.s_addr;

        // The kernel stores `s_addr` in network byte order. Reading it as a
        // host u32 reverses the octets on little-endian machines, so swap
        // them back before constructing the address. On big-endian hosts the
        // raw value is already correct.
        Some(Ipv4Addr::from(if cfg!(target_endian = "little") {
            value.swap_bytes()
        } else {
            value
        }))
    }
}

#[cfg(not(target_os = "linux"))]
fn platform_interfaces() -> Vec<InterfaceInfo> {
    // Root-free interface enumeration is not portable to this platform.
    vec![]
}

// ---------------------------------------------------------------------------
// Hostnames: /etc/hosts + optional reverse DNS (Linux only)
// ---------------------------------------------------------------------------

/// Path of the local hosts file on this platform, if known.
#[must_use]
pub fn hosts_file_path() -> Option<PathBuf> {
    #[cfg(target_os = "windows")]
    return Some(
        std::env::var("SystemRoot")
            .ok()?
            .join(r"System32\drivers\etc\hosts"),
    );

    #[cfg(not(target_os = "windows"))]
    return Some(PathBuf::from("/etc/hosts"));
}

/// Parses hosts-file text into an IPv4 → first-name mapping.
/// Pure so it can be unit-tested with fixture data. Comment lines, malformed
/// addresses and IPv6 entries are skipped; earlier names always win over
/// later duplicates.
pub fn hosts_map_from_str(text: &str) -> HashMap<Ipv4Addr, String> {
    let mut map = HashMap::new();

    for line in text.lines() {
        // Strip inline comments first.
        let line = line.split('#').next().unwrap_or(line).trim();
        if line.is_empty() {
            continue;
        }

        let mut tokens = line.split_whitespace();
        let Some(address) = tokens.next().and_then(|t| Ipv4Addr::from_str(t).ok()) else {
            continue; // malformed or IPv6 entry: not interesting for us
        };
        if let Some(name) = tokens.next() {
            map.entry(address).or_insert_with(|| name.to_string());
        }
    }

    map
}

/// Reads the local hosts file. Returns `None` when unreadable (minimal
/// systems, missing file); never fails loudly.
#[must_use]
pub fn load_hosts_file() -> Option<HashMap<Ipv4Addr, String>> {
    let path = hosts_file_path()?;
    let text = std::fs::read_to_string(path).ok()?;
    Some(hosts_map_from_str(&text))
}

/// Blocking reverse-DNS lookup of an IPv4 address.
///
/// Intended to be called from a `spawn_blocking` task with an external
/// timeout. Returns the canonical name when the resolver knows it, otherwise
/// `None`. On non-Linux platforms this always returns `None`: doing it safely
/// and portably would require extra unsafe FFI or third-party crates, which
/// is out of scope for PortWatch.
pub fn hostname_via_reverse_dns_blocking(ip: Ipv4Addr) -> Option<String> {
    #[cfg(target_os = "linux")]
    return linux_hostname_via_getnameinfo(ip);

    #[cfg(not(target_os = "linux"))]
    {
        let _ = ip;
        None
    }
}

/// Linux implementation of [`hostname_via_reverse_dns_blocking`] built on
/// `getnameinfo` with `NI_NAMEREQD` (fails instead of returning a numeric
/// string when no name is known). This function blocks; callers must run it
/// in `spawn_blocking` behind a timeout.
#[cfg(target_os = "linux")]
fn linux_hostname_via_getnameinfo(ip: Ipv4Addr) -> Option<String> {
    use std::ffi::CStr;

    // # Safety: buffers are caller-owned, correctly sized (NUL-terminated on
    // success), and `getnameinfo` is declared by the `libc` crate with a
    // signature matching glibc. `NI_NAMEREQD` guarantees that on a zero
    // return value the hostname buffer contains a NUL-terminated string of at
    // most `host_buf.len() - 1` bytes written before this call.
    let mut host_buf: [libc::c_char; 256] = [0; 256];

    unsafe {
        let sa = libc::sockaddr_in {
            sin_family: libc::AF_INET as libc::sa_family_t,
            sin_port: 0, // ignored (name-only lookup)
            // Store the address in network byte order regardless of host
            // endianness.
            sin_addr: libc::in_addr {
                s_addr: u32::from_ne_bytes(ip.octets()),
            },
            sin_zero: [0; 8],
        };

        let result = libc::getnameinfo(
            &sa as *const _ as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            host_buf.as_mut_ptr(),
            host_buf.len() as libc::socklen_t,
            std::ptr::null_mut(), // no service lookup
            0,
            libc::NI_NAMEREQD | libc::NI_NUMERICSERV,
        );

        if result == 0 {
            let name = CStr::from_ptr(host_buf.as_ptr())
                .to_string_lossy()
                .into_owned();
            if !name.is_empty() { Some(name) } else { None }
        } else {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_table_selects_default_route_with_lowest_metric() {
        let table = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT
eth0\t00000000\t0102A8C0\t00000003\t0\t0\t100\tFFFFFF00\t0\t0\t0
wlan0\t00000000\tFEA9A8C0\t00000003\t0\t0\t50\tFFFFFF00\t0\t0\t0
eth0\t0102A8C0\t00000000\t00000003\t0\t0\t4278190067\t0100F0A8\t0\t0\t0";

        // wlan0 wins on metric 50; its gateway field decodes (LE swap) to
        // FEA9A8C0 -> C0A8A9FE = 192.168.169.254.
        assert_eq!(
            parse_route_table(table),
            Some(DefaultGateway {
                interface: "wlan0".to_string(),
                address: Ipv4Addr::new(192, 168, 169, 254),
            })
        );
    }

    #[test]
    fn route_table_without_default_route_returns_none() {
        let table = "\
Iface\tDestination\tGateway \tFlags
lo\t0180A8C0\t00000000\t00000001";
        assert_eq!(parse_route_table(table), None);
    }

    #[test]
    fn route_table_skips_zero_gateway_default_lines() {
        let table = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\t00000000\t00000000\t00000002\t0\t0\t10\tFFFFFF00\t0\t0\t0";
        assert_eq!(parse_route_table(table), None);
    }

    #[test]
    fn route_table_skips_undecodable_lines() {
        let table = "\
Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT
eth0\tzzzzzzzz\t0102A8C0\t00000003\t0\t0\t10\tFFFFFF00\t0\t0\t0";
        // Bad destination hex on a non-default line: still no default route.
        assert_eq!(parse_route_table(table), None);
    }

    #[cfg(target_endian = "little")]
    #[test]
    fn hex_field_decoding_swaps_octets() {
        // /proc/net/route shows 192.168.2.1 as "0102A8C0" on little-endian.
        assert_eq!(
            hex_field_to_ipv4("0102A8C0"),
            Some(Ipv4Addr::new(192, 168, 2, 1))
        );
    }

    #[cfg(target_endian = "big")]
    #[test]
    fn hex_field_decoding_keeps_octets() {
        // On big-endian hosts the kernel prints octets in order.
        assert_eq!(
            hex_field_to_ipv4("C0A80101"),
            Some(Ipv4Addr::new(192, 168, 1, 1))
        );
    }

    #[test]
    fn hosts_map_skips_comments_and_junk() {
        let map = hosts_map_from_str(
            "\
# managed by network manager
127.0.0.1 localhost
::1 ip6-localhost   # IPv6 entry, ignored
192.168.1.5 router.lan backup-name
garbage line without address",
        );

        assert_eq!(map.len(), 2);
        assert_eq!(map[&Ipv4Addr::new(127, 0, 0, 1)], "localhost");
        // First name on a line wins over later duplicates.
        assert_eq!(map[&Ipv4Addr::new(192, 168, 1, 5)], "router.lan");
    }

    #[test]
    fn hosts_map_keeps_first_duplicate() {
        let map = hosts_map_from_str("10.0.0.1 first.example\n10.0.0.1 second.example");
        assert_eq!(map[&Ipv4Addr::new(10, 0, 0, 1)], "first.example");
    }

    #[test]
    fn empty_hosts_text_yields_empty_map() {
        assert!(hosts_map_from_str("").is_empty());
    }
}
