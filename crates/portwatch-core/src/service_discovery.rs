//! On-demand service-discovery enrichment: mDNS, SSDP, and NetBIOS.
//!
//! After the TCP/ARP phase of a sweep, every device still without a
//! hostname is worth one more look. Three lightweight, non-root queries run
//! against the discovered hosts inside a single bounded window:
//!
//! * **mDNS** — a reverse PTR query per unnamed host to `224.0.0.251:5353`.
//!   Only devices that answer reverse mDNS lookups respond (many do — Apple
//!   mDNSResponder and avahi configurations included — but not all); the
//!   query itself uses an ephemeral source port, so no privileged bind is
//!   needed and responses come back to us unicast.
//! * **NetBIOS** — a name query for the wildcard name `*` (the same packet
//!   nbtscan sends) to each unnamed host on UDP/137. Only hosts with
//!   NetBIOS-over-TCP/IP enabled respond; on modern Windows that is often
//!   off, so silence here means nothing either way.
//! * **SSDP** — one `M-SEARCH` (`ST: ssdp:all`) to `239.255.255.250:1900`.
//!   UPnP responders inside the scanned block are added as devices the TCP
//!   phase missed; server strings are product banners, not hostnames, so
//!   SSDP never invents a hostname — it only widens the device list.
//!
//! Honesty rules this module holds to:
//!
//! * everything is best effort — a failed send, a missing route, or a silent
//!   host never errors a sweep; enrichment only ever *adds* information;
//! * existing hostnames are never overwritten, and the precedence is
//!   hosts-file > mDNS > NetBIOS > reverse DNS (callers apply the layers in
//!   that order; see `crate::discovery::discover`);
//! * no passive listening: sockets exist only for the duration of the
//!   window and are closed afterwards (persistent listening arrives with the
//!   Phase 4 capture pipeline);
//! * per-host queries are capped so a huge block cannot turn one sweep into
//!   thousands of packets.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};

use crate::discovery::DeviceEntry;
use crate::ip::Cidr;

/// Time budget shared by all three collectors in one sweep. SSDP devices
/// honour the `MX: 1` header within about a second; mDNS and NetBIOS answers
/// on a LAN arrive far faster. The window bounds the worst case, not a
/// promise that anything will answer.
pub const ENRICHMENT_WINDOW: Duration = Duration::from_millis(1500);

/// mDNS multicast group and port.
const MDNS_GROUP: &str = "224.0.0.251:5353";

/// SSDP multicast group and port.
const SSDP_GROUP: &str = "239.255.255.250:1900";

/// NetBIOS name service port.
const NETBIOS_PORT: u16 = 137;

/// Upper bound on hosts receiving per-host queries in one sweep. Keeps a
/// huge (but allowed) block from generating thousands of UDP packets.
const MAX_QUERIED_HOSTS: usize = 512;

/// Read buffers — generous for LAN traffic, still bounded.
const MDNS_BUF: usize = 4096;
const SSDP_BUF: usize = 4096;

// ---------------------------------------------------------------------------
// orchestration
// ---------------------------------------------------------------------------

/// Binds an ephemeral-port UDP socket, or `None` if the bind fails (the
/// enrichment degrades, the sweep does not).
async fn bind_ephemeral() -> Option<Arc<UdpSocket>> {
    UdpSocket::bind("0.0.0.0:0").await.ok().map(Arc::new)
}

/// Enriches `devices` with service-discovery observations. Never fails and
/// never removes or rewrites anything: hosts keep their order-agnostic IP,
/// existing hostnames are preserved, and the result may grow (SSDP
/// responders) with entries the TCP/ARP phase missed.
#[must_use]
pub async fn enrich(cidr: &Cidr, devices: Vec<DeviceEntry>, window: Duration) -> Vec<DeviceEntry> {
    if devices.is_empty() {
        // Nothing discovered: no per-host queries to send. SSDP could in
        // theory still find something, but paying the window on every empty
        // sweep is not a trade worth making; empty segments stay empty.
        return devices;
    }

    // Only hosts without a hostname benefit from per-host queries; that also
    // bounds the query count naturally on well-behaved networks.
    let unnamed: Vec<Ipv4Addr> = devices
        .iter()
        .filter(|device| device.hostname.is_none())
        .map(|device| device.ip)
        .collect();
    let queried = &unnamed[..unnamed.len().min(MAX_QUERIED_HOSTS)];

    // One socket per protocol: concurrent collectors must not compete for
    // the same receive queue (a packet handed to the wrong collector would
    // be lost to both). Ephemeral ports everywhere — no privileged binds.
    let (Some(mdns), Some(netbios), Some(ssdp)) = (
        bind_ephemeral().await,
        bind_ephemeral().await,
        bind_ephemeral().await,
    ) else {
        return devices; // no sockets, no enrichment — never fail a sweep over this
    };

    let deadline = Instant::now() + window;
    // The group constants are literals we control; a parse failure here is a
    // programming error, not a runtime condition.
    let mdns_group: SocketAddr = MDNS_GROUP.parse().expect("valid mDNS group address");
    let ssdp_group: SocketAddr = SSDP_GROUP.parse().expect("valid SSDP group address");
    let (mdns_names, netbios_names, ssdp_responders) = tokio::join!(
        collect_mdns(&mdns, queried, mdns_group, deadline),
        collect_netbios(&netbios, queried, NETBIOS_PORT, deadline),
        collect_ssdp(&ssdp, ssdp_group, deadline),
    );

    apply_enrichment(cidr, devices, mdns_names, netbios_names, ssdp_responders)
}

/// Pure merge of collector results into the device list — the part of
/// [`enrich`] that decides *what* an observation means, separated from the
/// part that puts packets on the wire (and therefore directly testable).
fn apply_enrichment(
    cidr: &Cidr,
    devices: Vec<DeviceEntry>,
    mdns_names: Vec<(Ipv4Addr, String)>,
    netbios_names: Vec<(Ipv4Addr, String)>,
    ssdp_responders: Vec<Ipv4Addr>,
) -> Vec<DeviceEntry> {
    // mDNS wins over NetBIOS; neither may overwrite a name already present
    // on the device (hosts-file names arrive via an earlier layer).
    let mut names: BTreeMap<Ipv4Addr, String> = BTreeMap::new();
    for (ip, name) in mdns_names {
        names.entry(ip).or_insert(name);
    }
    for (ip, name) in netbios_names {
        names.entry(ip).or_insert(name);
    }

    let mut devices: Vec<DeviceEntry> = devices
        .into_iter()
        .map(|mut device| {
            if device.hostname.is_none() {
                if let Some(name) = names.get(&device.ip) {
                    device.hostname = Some(name.clone());
                }
            }
            device
        })
        .collect();

    // SSDP responders may be devices the TCP/ARP phase missed entirely.
    // Only those inside the scanned block are added; the hostname field
    // stays empty because SSDP carries product banners, not hostnames.
    let mut known: BTreeSet<Ipv4Addr> = devices.iter().map(|device| device.ip).collect();
    for ip in ssdp_responders {
        if cidr.contains(ip) && known.insert(ip) {
            devices.push(DeviceEntry::new(ip));
        }
    }

    devices.sort_by_key(|device| device.ip);
    devices
}

// ---------------------------------------------------------------------------
// mDNS
// ---------------------------------------------------------------------------

/// Queries every target with a reverse PTR lookup and maps responder IP to
/// the first usable name it returns. `dest` is injected so tests can point
/// the collector at a loopback fake instead of the multicast group.
async fn collect_mdns(
    socket: &Arc<UdpSocket>,
    targets: &[Ipv4Addr],
    dest: SocketAddr,
    deadline: Instant,
) -> Vec<(Ipv4Addr, String)> {
    let target_set: BTreeSet<Ipv4Addr> = targets.iter().copied().collect();
    let mut names: Vec<(Ipv4Addr, String)> = Vec::new();

    for ip in targets {
        // Best effort: without a multicast route the send fails and this
        // host simply stays unnamed — never an error.
        let _ = socket.send_to(&build_mdns_reverse_query(*ip), dest).await;
    }

    let mut buf = [0u8; MDNS_BUF];
    loop {
        let Ok(Ok((len, src))) = timeout_at(deadline, socket.recv_from(&mut buf)).await else {
            break; // deadline elapsed, or the socket broke: stop listening
        };
        let IpAddr::V4(src_ip) = src.ip() else {
            continue; // IPv6 source: outside this module's IPv4-only world
        };
        if !target_set.contains(&src_ip) {
            continue;
        }
        if names.iter().any(|(seen, _)| *seen == src_ip) {
            continue; // first answer per host wins
        }
        if let Some(raw) = parse_mdns_ptr_response(&buf[..len]) {
            if let Some(name) = sanitize_hostname(&raw) {
                names.push((src_ip, name));
            }
        }
    }

    names
}

/// Builds a DNS query asking for the PTR record of `ip`'s reverse name
/// (`5.0.0.10.in-addr.arpa` for 10.0.0.5) — the reverse lookup mDNS
/// implementations that support it answer.
fn build_mdns_reverse_query(ip: Ipv4Addr) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&[0, 0]); // ID: mDNS queries use 0
    out.extend_from_slice(&[0, 0]); // flags: standard query
    out.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 0]); // QDCOUNT=1, other counts zero

    // QNAME: octets reversed, then in-addr.arpa, then the root label.
    for octet in ip.octets().iter().rev() {
        push_dns_label(&mut out, &octet.to_string());
    }
    push_dns_label(&mut out, "in-addr");
    push_dns_label(&mut out, "arpa");
    out.push(0); // root

    out.extend_from_slice(&[0x00, 0x0C]); // QTYPE = PTR
    out.extend_from_slice(&[0x00, 0x01]); // QCLASS = IN
    out
}

fn push_dns_label(out: &mut Vec<u8>, label: &str) {
    out.push(label.len() as u8);
    out.extend_from_slice(label.as_bytes());
}

/// Extracts the first PTR name from a DNS response packet. Returns `None`
/// for malformed, truncated, or answer-less packets; the parser is bounded
/// (no unbounded loops, no unbounded recursion) so junk cannot hang it.
fn parse_mdns_ptr_response(packet: &[u8]) -> Option<String> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    if ancount == 0 {
        return None;
    }

    let mut reader = DnsReader::new(packet);
    reader.skip(12)?; // fixed-size DNS header: ID, flags, four count fields
    for _ in 0..qdcount {
        reader.skip_name()?;
        reader.skip(4)?; // QTYPE + QCLASS
    }
    for _ in 0..ancount {
        reader.skip_name()?;
        let rtype = reader.u16()?;
        reader.skip(6)?; // CLASS (2) + TTL (4)
        let rdlength = reader.u16()? as usize;
        if rtype == 0x000C {
            // PTR: RDATA is a DNS name.
            return reader.read_name_string();
        }
        reader.skip(rdlength)?;
    }
    None
}

/// A cursor over a DNS packet. Name reads handle compression pointers with
/// a hop limit so a cyclic pointer cannot spin forever.
struct DnsReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> DnsReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn u16(&mut self) -> Option<u16> {
        if self.pos + 2 > self.buf.len() {
            return None;
        }
        let value = u16::from_be_bytes([self.buf[self.pos], self.buf[self.pos + 1]]);
        self.pos += 2;
        Some(value)
    }

    fn skip(&mut self, len: usize) -> Option<()> {
        if self.pos + len > self.buf.len() {
            return None;
        }
        self.pos += len;
        Some(())
    }

    /// Advances past a name, accepting the root label. Returns `None` only
    /// for malformed input (truncation, reserved bit patterns, pointer
    /// cycles).
    fn skip_name(&mut self) -> Option<()> {
        self.read_name_parts()?;
        Some(())
    }

    /// Reads a name as a dotted string; the root name yields `None` because
    /// an empty string is never a useful hostname.
    fn read_name_string(&mut self) -> Option<String> {
        let parts = self.read_name_parts()?;
        if parts.is_empty() {
            return None;
        }
        Some(parts.join("."))
    }

    fn read_name_parts(&mut self) -> Option<Vec<String>> {
        let mut parts = Vec::new();
        let mut pos = self.pos;
        let mut jumped = false;
        let mut hops = 0;

        loop {
            if pos >= self.buf.len() {
                return None;
            }
            let len = self.buf[pos];
            if len == 0 {
                // End of name. Without a jump this byte terminates the
                // name at the call site; with a jump, the call site already
                // consumed the 2-byte pointer.
                if !jumped {
                    self.pos = pos + 1;
                }
                break;
            }
            if len & 0xC0 == 0xC0 {
                // Compression pointer: 2 bytes at the call site, then the
                // read continues at the target.
                hops += 1;
                if hops > 16 || pos + 2 > self.buf.len() {
                    return None; // cycle guard / truncation
                }
                let offset = usize::from(u16::from_be_bytes([len, self.buf[pos + 1]]) & 0x3FFF);
                if !jumped {
                    self.pos = pos + 2;
                }
                pos = offset;
                jumped = true;
                continue;
            }
            if len >= 0x40 {
                return None; // reserved label lengths
            }
            if pos + 1 + len as usize > self.buf.len() {
                return None;
            }
            let label = std::str::from_utf8(&self.buf[pos + 1..pos + 1 + len as usize]).ok()?;
            parts.push(label.to_string());
            pos += 1 + len as usize;
        }

        Some(parts)
    }
}

// ---------------------------------------------------------------------------
// NetBIOS
// ---------------------------------------------------------------------------

/// The wildcard name `*` in first-level NetBIOS encoding: every nibble maps
/// to `nibble + 0x41`, so `*` (0x2A) encodes to `CK` followed by padding.
/// This is the query nbtscan broadcasts to ask "who are you?".
const NETBIOS_WILDCARD: [u8; 32] = *b"CKAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

/// Queries every target on UDP/`port` (137 in production) for the wildcard
/// name and maps responder IP to its NetBIOS name.
async fn collect_netbios(
    socket: &Arc<UdpSocket>,
    targets: &[Ipv4Addr],
    port: u16,
    deadline: Instant,
) -> Vec<(Ipv4Addr, String)> {
    let target_set: BTreeSet<Ipv4Addr> = targets.iter().copied().collect();
    let mut names: Vec<(Ipv4Addr, String)> = Vec::new();

    for (index, ip) in targets.iter().enumerate() {
        let dest = SocketAddr::new(IpAddr::V4(*ip), port);
        // Transaction id doubles as a per-host marker; responses are
        // filtered by source IP anyway.
        let query = build_netbios_wildcard_query(index as u16);
        let _ = socket.send_to(&query, dest).await;
    }

    let mut buf = [0u8; MDNS_BUF];
    loop {
        let Ok(Ok((len, src))) = timeout_at(deadline, socket.recv_from(&mut buf)).await else {
            break;
        };
        let IpAddr::V4(src_ip) = src.ip() else {
            continue;
        };
        if !target_set.contains(&src_ip) {
            continue;
        }
        if names.iter().any(|(seen, _)| *seen == src_ip) {
            continue;
        }
        if let Some(name) = parse_netbios_response(&buf[..len]) {
            if let Some(name) = sanitize_hostname(&name) {
                names.push((src_ip, name));
            }
        }
    }

    names
}

/// Builds a NetBIOS name-service query for the wildcard name `*` — the
/// packet that makes a host reveal its own name (nbtscan's technique).
/// Flags mirror the conventional query flags (0x0110); responders parse the
/// question section, which is what matters.
fn build_netbios_wildcard_query(id: u16) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x10]); // flags: query, recursion desired
    out.extend_from_slice(&[0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]); // QDCOUNT=1, rest zero
    out.push(0x20); // first-level name encoding marker
    out.extend_from_slice(&NETBIOS_WILDCARD);
    out.extend_from_slice(&[0x00, 0x20]); // QTYPE = NB
    out.extend_from_slice(&[0x00, 0x01]); // QCLASS = NM (NB is always this class)
    out
}

/// Extracts the responder's NetBIOS name from a name-query response. The
/// name lives in the first answer's RDATA (16 bytes: 15 name bytes + the
/// service suffix); question and answer NAME fields are echoes and are
/// skipped without being trusted.
fn parse_netbios_response(packet: &[u8]) -> Option<String> {
    if packet.len() < 12 {
        return None;
    }
    let qdcount = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    let ancount = u16::from_be_bytes([packet[6], packet[7]]) as usize;
    if ancount == 0 {
        return None;
    }

    let mut pos = 12;
    for _ in 0..qdcount {
        pos = skip_netbios_name(packet, pos)? + 4; // + QTYPE + QCLASS
    }
    for _ in 0..ancount.min(16) {
        pos = skip_netbios_name(packet, pos)?;
        if pos + 10 > packet.len() {
            return None;
        }
        let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
        let rdlength = u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]) as usize;
        pos += 10; // TYPE + CLASS + TTL + RDLENGTH
        if pos + rdlength > packet.len() {
            return None;
        }
        if rtype == 0x20 && rdlength >= 16 {
            if let Some(name) = netbios_name_from_rdata(&packet[pos..pos + 16]) {
                return Some(name);
            }
        }
        pos += rdlength;
    }
    None
}

/// Skips one first-level-encoded NetBIOS name, returning the position after
/// it. Handles the 0x20 length marker and the rare 2-byte compression form.
fn skip_netbios_name(packet: &[u8], pos: usize) -> Option<usize> {
    if pos >= packet.len() {
        return None;
    }
    let first = packet[pos];
    if first == 0xC0 {
        return Some(pos + 2); // compression pointer (unused by standard responders)
    }
    if first > 63 || pos + 1 + first as usize > packet.len() {
        return None;
    }
    Some(pos + 1 + first as usize)
}

/// Pulls the host name out of a 16-byte NetBIOS name field: everything
/// before the first NUL, with trailing padding (spaces or NULs) trimmed.
fn netbios_name_from_rdata(rdata: &[u8]) -> Option<String> {
    let name_bytes = &rdata[..rdata.len().min(15)];
    let end = name_bytes
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(name_bytes.len());
    let name = std::str::from_utf8(&name_bytes[..end]).ok()?.trim_end();
    if name.is_empty() {
        None
    } else {
        Some(name.to_string())
    }
}

// ---------------------------------------------------------------------------
// SSDP
// ---------------------------------------------------------------------------

/// Sends one M-SEARCH for all devices and collects the IPs of everything
/// that answers. No hostname is extracted: SSDP headers carry product
/// banners, and putting a banner in a hostname field would be a lie.
async fn collect_ssdp(
    socket: &Arc<UdpSocket>,
    dest: SocketAddr,
    deadline: Instant,
) -> Vec<Ipv4Addr> {
    let _ = socket.send_to(&build_ssdp_msearch(), dest).await;

    let mut responders: Vec<Ipv4Addr> = Vec::new();
    let mut buf = [0u8; SSDP_BUF];
    loop {
        let Ok(Ok((len, src))) = timeout_at(deadline, socket.recv_from(&mut buf)).await else {
            break;
        };
        if parse_ssdp_response(&buf[..len]).is_none() {
            continue; // not a well-formed SSDP response
        }
        let IpAddr::V4(ip) = src.ip() else {
            continue;
        };
        if !responders.contains(&ip) {
            responders.push(ip);
        }
    }

    responders
}

/// The discovery M-SEARCH, CRLF-terminated per the SSDP specification.
fn build_ssdp_msearch() -> Vec<u8> {
    b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nST: ssdp:all\r\nMX: 1\r\n\r\n"
        .to_vec()
}

/// Parses the header block of an SSDP response. Header names are matched
/// case-insensitively; a response with none of the identifying headers
/// (server/usn/location) is rejected as noise.
fn parse_ssdp_response(packet: &[u8]) -> Option<SsdpHeaders> {
    let text = std::str::from_utf8(packet).ok()?;
    let mut lines = text.split("\r\n");
    // First line is the status line ("HTTP/1.1 200 OK"); anything else means
    // this is not an SSDP response at all.
    if !lines.next()?.starts_with("HTTP/") {
        return None;
    }

    let mut server = None;
    let mut usn = None;
    let mut location = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim().to_string();
        match name.trim().to_ascii_lowercase().as_str() {
            "server" => server = Some(value),
            "usn" => usn = Some(value),
            "location" => location = Some(value),
            _ => {}
        }
    }

    if server.is_none() && usn.is_none() && location.is_none() {
        return None;
    }
    Some(SsdpHeaders {
        server,
        usn,
        location,
    })
}

/// The subset of SSDP headers this module cares about.
#[derive(Debug, PartialEq, Eq)]
struct SsdpHeaders {
    server: Option<String>,
    usn: Option<String>,
    location: Option<String>,
}

// ---------------------------------------------------------------------------
// shared hygiene
// ---------------------------------------------------------------------------

/// Decides whether a discovered string is safe to present as a hostname:
/// printable DNS-ish characters, bounded length, no dots-only names, and
/// never the echo of our own reverse-query name.
fn sanitize_hostname(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return None;
    }
    if trimmed.eq_ignore_ascii_case("in-addr.arpa")
        || trimmed.to_ascii_lowercase().ends_with(".in-addr.arpa")
    {
        return None; // echo of the reverse query — not an identity
    }
    if !trimmed
        .chars()
        .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '.' || c == '_')
    {
        return None;
    }
    Some(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(o1: u8, o2: u8, o3: u8, o4: u8) -> Ipv4Addr {
        Ipv4Addr::new(o1, o2, o3, o4)
    }

    // -- builders ------------------------------------------------------------

    #[test]
    fn mdns_reverse_query_encodes_reversed_octets() {
        let query = build_mdns_reverse_query(ip(10, 0, 0, 5));
        let expected: Vec<u8> = vec![
            0, 0, // ID
            0, 0, // flags
            0, 1, 0, 0, 0, 0, 0, 0, // QDCOUNT=1, other counts zero
            1, b'5', 1, b'0', 1, b'0', 2, b'1', b'0', // 5.0.0.10
            7, b'i', b'n', b'-', b'a', b'd', b'd', b'r', // in-addr
            4, b'a', b'r', b'p', b'a', // arpa
            0,    // root
            0x00, 0x0C, // QTYPE PTR
            0x00, 0x01, // QCLASS IN
        ];
        assert_eq!(query, expected);
    }

    #[test]
    fn netbios_wildcard_query_is_the_nbtscan_shape() {
        let query = build_netbios_wildcard_query(0x1234);
        assert_eq!(&query[..2], &[0x12, 0x34]); // transaction id
        assert_eq!(&query[2..4], &[0x01, 0x10]); // conventional query flags
        assert_eq!(&query[4..12], &[0, 1, 0, 0, 0, 0, 0, 0]); // QDCOUNT=1, rest zero
        assert_eq!(query[12], 0x20); // first-level marker
        assert_eq!(&query[13..45], &NETBIOS_WILDCARD);
        assert_eq!(&query[45..47], &[0x00, 0x20]); // QTYPE NB
        assert_eq!(&query[47..49], &[0x00, 0x01]); // QCLASS NM
        assert_eq!(query.len(), 49);
        // The wildcard encodes as CK + 30 padding bytes.
        assert_eq!(&NETBIOS_WILDCARD[..2], b"CK");
        assert!(NETBIOS_WILDCARD[2..].iter().all(|byte| *byte == b'A'));
    }

    #[test]
    fn ssdp_msearch_is_well_formed() {
        let msearch = String::from_utf8(build_ssdp_msearch()).unwrap();
        assert!(msearch.starts_with("M-SEARCH * HTTP/1.1\r\n"));
        assert!(msearch.contains("HOST: 239.255.255.250:1900\r\n"));
        assert!(msearch.contains("MAN: \"ssdp:discover\"\r\n"));
        assert!(msearch.contains("ST: ssdp:all\r\n"));
        assert!(msearch.contains("MX: 1\r\n"));
        assert!(msearch.ends_with("\r\n\r\n"));
    }

    // -- parsers -------------------------------------------------------------

    /// A minimal mDNS response carrying one PTR answer with the given name.
    fn mdns_ptr_response(name: &str) -> Vec<u8> {
        let mut rdata = Vec::new();
        for label in name.split('.') {
            rdata.push(label.len() as u8);
            rdata.extend_from_slice(label.as_bytes());
        }
        rdata.push(0);

        let mut out = vec![0, 0, 0x84, 0x00]; // id, flags
        out.extend_from_slice(&[0, 0, 0, 1]); // QDCOUNT=0, ANCOUNT=1
        out.extend_from_slice(&[0, 0, 0, 0]);
        out.push(0); // answer NAME: root
        out.extend_from_slice(&[0x00, 0x0C]); // TYPE PTR
        out.extend_from_slice(&[0x00, 0x01]); // CLASS IN
        out.extend_from_slice(&100u32.to_be_bytes()); // TTL
        out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
        out.extend_from_slice(&rdata);
        out
    }

    #[test]
    fn mdns_response_yields_the_first_ptr_name() {
        assert_eq!(
            parse_mdns_ptr_response(&mdns_ptr_response("living-room.local")),
            Some("living-room.local".to_string())
        );
    }

    #[test]
    fn mdns_response_without_answers_is_none() {
        let mut packet = mdns_ptr_response("x.local");
        packet[7] = 0; // ANCOUNT = 0
        assert_eq!(parse_mdns_ptr_response(&packet), None);
    }

    #[test]
    fn mdns_truncated_packet_is_none() {
        let packet = mdns_ptr_response("x.local");
        assert_eq!(parse_mdns_ptr_response(&packet[..5]), None);
    }

    #[test]
    fn mdns_answer_name_may_be_a_compression_pointer() {
        // Question section defines "test.arpa"; the answer NAME points at it.
        let mut packet: Vec<u8> = vec![0, 0, 0x84, 0x00];
        packet.extend_from_slice(&[0, 1, 0, 1]); // QDCOUNT=1, ANCOUNT=1
        packet.extend_from_slice(&[0, 0, 0, 0]);
        packet.extend_from_slice(&[4, b't', b'e', b's', b't', 4, b'a', b'r', b'p', b'a', 0]);
        // (the array above spells: "test" "arpa" <root>)
        packet.extend_from_slice(&[0x00, 0x0C, 0x00, 0x01]); // QTYPE PTR, QCLASS IN
        packet.extend_from_slice(&[0xC0, 0x0C]); // answer NAME -> offset 12
        packet.extend_from_slice(&[0x00, 0x0C]); // TYPE PTR
        packet.extend_from_slice(&[0x00, 0x01]); // CLASS IN
        packet.extend_from_slice(&[0, 0, 0, 60]); // TTL
        packet.extend_from_slice(&[0, 5]); // RDLENGTH
        packet.extend_from_slice(&[3, b'p', b'o', b'd', 0]); // "pod"
        assert_eq!(parse_mdns_ptr_response(&packet), Some("pod".to_string()));
    }

    #[test]
    fn dns_reader_handles_pointer_cycles_by_giving_up() {
        // A pointer to itself: the hop guard must stop it.
        let buf = [0xC0, 0x00];
        let mut reader = DnsReader::new(&buf);
        assert_eq!(reader.skip_name(), None);
    }

    /// A minimal NetBIOS response carrying the given 16-byte name field.
    fn netbios_response(name_field: [u8; 16]) -> Vec<u8> {
        let mut out = vec![0xAB, 0xCD, 0x85, 0x80]; // id, flags
        out.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 0]); // QDCOUNT=1, ANCOUNT=1
        out.push(0x20);
        out.extend_from_slice(&NETBIOS_WILDCARD); // echoed question name
        out.extend_from_slice(&[0x00, 0x20, 0x00, 0x01]); // QTYPE NB, QCLASS NM
        out.push(0x20);
        out.extend_from_slice(&[b'A'; 32]); // echoed answer name
        out.extend_from_slice(&[0x00, 0x20, 0x00, 0x01]); // TYPE NB, CLASS NM
        out.extend_from_slice(&[0, 0, 0, 60]); // TTL
        out.extend_from_slice(&[0x00, 0x10]); // RDLENGTH 16
        out.extend_from_slice(&name_field);
        out
    }

    #[test]
    fn netbios_response_extracts_the_name_field() {
        let mut field = [0u8; 16];
        field[..9].copy_from_slice(b"OFFICENAS");
        assert_eq!(
            parse_netbios_response(&netbios_response(field)),
            Some("OFFICENAS".to_string())
        );
    }

    #[test]
    fn netbios_name_trims_space_padding() {
        let mut field = [b' '; 16];
        field[..3].copy_from_slice(b"NAS");
        field[3..15].copy_from_slice(&[b' '; 12]);
        assert_eq!(
            parse_netbios_response(&netbios_response(field)),
            Some("NAS".to_string())
        );
    }

    #[test]
    fn netbios_response_without_answers_is_none() {
        let mut packet = netbios_response([0u8; 16]);
        packet[7] = 0; // ANCOUNT = 0
        assert_eq!(parse_netbios_response(&packet), None);
    }

    #[test]
    fn netbios_empty_name_field_is_none() {
        assert_eq!(parse_netbios_response(&netbios_response([0u8; 16])), None);
    }

    #[test]
    fn ssdp_headers_parse_case_insensitively() {
        let packet = b"HTTP/1.1 200 OK\r\nSERVER: Test/1.0 UPnP/1.0\r\nusN: uuid:42\r\n\r\n";
        assert_eq!(
            parse_ssdp_response(packet),
            Some(SsdpHeaders {
                server: Some("Test/1.0 UPnP/1.0".to_string()),
                usn: Some("uuid:42".to_string()),
                location: None,
            })
        );
    }

    #[test]
    fn ssdp_noise_is_rejected() {
        // Not HTTP at all.
        assert_eq!(parse_ssdp_response(b"garbage\r\n\r\n"), None);
        // HTTP but without any identifying header.
        assert_eq!(
            parse_ssdp_response(b"HTTP/1.1 200 OK\r\nX-Thing: 1\r\n\r\n"),
            None
        );
    }

    // -- hygiene -------------------------------------------------------------

    #[test]
    fn sanitize_hostname_rejects_junk_and_echoes() {
        assert_eq!(sanitize_hostname("tv.local"), Some("tv.local".to_string()));
        assert_eq!(sanitize_hostname("TRIM-ME.."), Some("TRIM-ME".to_string()));
        assert_eq!(sanitize_hostname(""), None);
        assert_eq!(sanitize_hostname("5.0.0.10.in-addr.arpa"), None); // our own echo
        assert_eq!(sanitize_hostname("bad name!"), None);
        assert_eq!(sanitize_hostname(&"x".repeat(254)), None);
    }

    // -- merge logic ---------------------------------------------------------

    #[test]
    fn apply_enrichment_merges_names_and_adds_ssdp_responders() {
        let cidr = Cidr::parse("10.0.0.0/24").unwrap();
        let devices = vec![
            DeviceEntry::new(ip(10, 0, 0, 5)),
            DeviceEntry::new(ip(10, 0, 0, 6)),
        ];

        let merged = apply_enrichment(
            &cidr,
            devices,
            vec![(ip(10, 0, 0, 5), "tv.local".to_string())],
            vec![(ip(10, 0, 0, 6), "NAS".to_string())],
            vec![ip(10, 0, 0, 7), ip(192, 168, 1, 1)], // one inside, one outside
        );

        assert_eq!(merged.len(), 3);
        assert_eq!(merged[0].ip, ip(10, 0, 0, 5));
        assert_eq!(merged[0].hostname.as_deref(), Some("tv.local"));
        assert_eq!(merged[1].hostname.as_deref(), Some("NAS"));
        assert_eq!(merged[2].ip, ip(10, 0, 0, 7));
        assert_eq!(merged[2].hostname, None); // SSDP never invents hostnames
    }

    #[test]
    fn apply_enrichment_never_overwrites_or_duplicates() {
        let cidr = Cidr::parse("10.0.0.0/24").unwrap();
        let mut existing = DeviceEntry::new(ip(10, 0, 0, 5));
        existing.hostname = Some("from-hosts-file".to_string());
        // The same IP arrives via mDNS and again via SSDP.
        let merged = apply_enrichment(
            &cidr,
            vec![existing],
            vec![(ip(10, 0, 0, 5), "mdns-name".to_string())],
            vec![],
            vec![ip(10, 0, 0, 5)],
        );
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].hostname.as_deref(), Some("from-hosts-file"));
    }

    #[test]
    fn apply_enrichment_mdns_beats_netbios() {
        let cidr = Cidr::parse("10.0.0.0/24").unwrap();
        let merged = apply_enrichment(
            &cidr,
            vec![DeviceEntry::new(ip(10, 0, 0, 5))],
            vec![(ip(10, 0, 0, 5), "mdns.local".to_string())],
            vec![(ip(10, 0, 0, 5), "netbios-name".to_string())],
            vec![],
        );
        assert_eq!(merged[0].hostname.as_deref(), Some("mdns.local"));
    }

    // -- live loopback round trips ------------------------------------------

    #[tokio::test]
    async fn mdns_collector_round_trips_over_loopback() {
        let client = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let device_addr = device.local_addr().unwrap();
        let device_ip = Ipv4Addr::LOCALHOST;

        let responder = {
            let device = device;
            tokio::spawn(async move {
                let mut buf = [0u8; MDNS_BUF];
                let Ok((len, src)) = device.recv_from(&mut buf).await else {
                    return;
                };
                // Sanity: the query must end with QTYPE=PTR, QCLASS=IN.
                assert!(len >= 4);
                assert_eq!(&buf[len - 4..len], &[0x00, 0x0C, 0x00, 0x01]);
                let _ = device
                    .send_to(&mdns_ptr_response("test-box.local"), src)
                    .await;
            })
        };

        let names = collect_mdns(
            &client,
            &[device_ip],
            device_addr,
            Instant::now() + Duration::from_secs(2),
        )
        .await;
        assert_eq!(names, vec![(device_ip, "test-box.local".to_string())]);
        responder.await.unwrap();
    }

    #[tokio::test]
    async fn netbios_collector_round_trips_over_loopback() {
        let client = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let device_addr = device.local_addr().unwrap();
        let device_ip = Ipv4Addr::LOCALHOST;

        let responder = {
            let device = device;
            tokio::spawn(async move {
                let mut buf = [0u8; MDNS_BUF];
                let Ok((_, src)) = device.recv_from(&mut buf).await else {
                    return;
                };
                let mut field = [0u8; 16];
                field[..6].copy_from_slice(b"SAMBAP");
                let _ = device.send_to(&netbios_response(field), src).await;
            })
        };

        let names = collect_netbios(
            &client,
            &[device_ip],
            device_addr.port(),
            Instant::now() + Duration::from_secs(2),
        )
        .await;
        assert_eq!(names, vec![(device_ip, "SAMBAP".to_string())]);
        responder.await.unwrap();
    }

    #[tokio::test]
    async fn ssdp_collector_round_trips_over_loopback() {
        let client = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let device_addr = device.local_addr().unwrap();
        let device_ip = Ipv4Addr::LOCALHOST;

        let responder = {
            let device = device;
            tokio::spawn(async move {
                let mut buf = [0u8; SSDP_BUF];
                let Ok((_, src)) = device.recv_from(&mut buf).await else {
                    return;
                };
                let response = b"HTTP/1.1 200 OK\r\nST: urn:schemas-upnp-org:device:1\r\nUSN: uuid:test\r\n\r\n";
                let _ = device.send_to(response, src).await;
            })
        };

        let responders = collect_ssdp(
            &client,
            device_addr,
            Instant::now() + Duration::from_secs(2),
        )
        .await;
        assert_eq!(responders, vec![device_ip]);
        responder.await.unwrap();
    }

    #[tokio::test]
    async fn enrich_is_best_effort_and_never_fails() {
        // A device on an address nothing will ever answer: the multicast
        // sends may fail (no route in a sandbox) or be ignored; either way
        // enrich must return the devices intact, well within the window.
        let cidr = Cidr::parse("192.0.2.0/24").unwrap();
        let devices = vec![DeviceEntry::new(ip(192, 0, 2, 1))];
        let merged = enrich(&cidr, devices, Duration::from_millis(60)).await;
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].ip, ip(192, 0, 2, 1));
        assert_eq!(merged[0].hostname, None);
    }
}
