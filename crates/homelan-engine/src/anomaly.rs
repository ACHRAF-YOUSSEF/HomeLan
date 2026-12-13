//! L2 anomaly detection for the capture session (Phase 5, audit §14/§15).
//!
//! The capture reader hands every frame to [`extract`], which pulls the two
//! observations a switched-LAN engine can honestly make about L2 identity:
//! ARP sender bindings (MAC ↔ IPv4) and the BOOTP fixed header of DHCP
//! messages (op, chaddr, yiaddr — §14.6 fixed-header parsing only, options
//! and payload are never touched). [`AnomalyTracker`] folds those into a
//! bounded ring of *suspicions*:
//!
//! - `ip_conflict` — two different MAC addresses claimed the same IPv4
//!   address inside the conflict window.
//! - `rogue_dhcp` — two different servers handed out the same IPv4 address.
//!
//! Honesty invariants (audit §14.8): every finding is labelled with a
//! confidence level and worded as a suspicion — a NIC swap, a VM/container
//! migration, proxy ARP, or two legitimate DHCP servers sharing a pool can
//! all look exactly like this. The engine never says "confirmed attack",
//! and it never persists anything: the Bun security loop polls
//! `/v1/anomalies` and decides what deserves an alert.
//!
//! Visibility (audit §18) is the capture session's limitation, not this
//! module's: on a switched LAN the engine sees broadcast/multicast and its
//! own host's unicast only, so a rogue server that never answers *this*
//! host is simply not observed. The `/v1/anomalies` response carries the
//! same visibility note the flows do.

use std::collections::{HashMap, VecDeque};
use std::net::Ipv4Addr;

use etherparse::{ArpHardwareId, ArpPacket, Ethernet2Header, IpNumber, Ipv4Header, UdpHeader};
use serde::Serialize;
use serde_json::{Value, json};

use portwatch_core::time::unix_to_rfc3339;

/// Kind of the address-conflict suspicion. Matches the alert vocabulary
/// (`web/src/shared/types.ts` `AlertKind`) so the security loop can map
/// findings to alerts one-to-one.
pub const KIND_IP_CONFLICT: &str = "ip_conflict";
/// Kind of the rogue-DHCP suspicion. Also in the alert vocabulary.
pub const KIND_ROGUE_DHCP: &str = "rogue_dhcp";

/// Every finding here is a heuristic suspicion, so every finding carries
/// this confidence — never `None` (that is reserved for deterministic
/// evidence, audit §14.8) and never a "confirmed" label.
pub const CONFIDENCE: &str = "medium";

/// What produced the underlying observation, recorded in every finding's
/// evidence so downstream consumers know where the data came from.
pub const OBSERVED_VIA: &str = "engine_capture";

/// How close together two claims on one address must be to count as a
/// conflict signal. A MAC change after a gap this long is a rebind (a
/// device swapped its NIC, a VM moved), not a conflict — re-tracked quietly.
pub const CONFLICT_WINDOW_MS: u64 = 600_000; // 10 minutes

/// A finding already in the ring is refreshed, never duplicated; this is
/// the cooldown for a finding that aged out of the ring and fires again.
pub const RAISE_COOLDOWN_MS: u64 = 60_000; // 1 minute

/// Hard cap on the event ring. Past this, the oldest finding is evicted —
/// an honest bound, never silent growth (the engine never persists).
pub const MAX_ANOMALIES: usize = 256;

/// Bounds on the internal state. The ARP map is sized for a /24 plus
/// slack; DHCP servers are few by nature.
const MAX_ARP_BINDINGS: usize = 1_024;
const MAX_DHCP_SERVERS: usize = 64;
const MAX_RAISED_KEYS: usize = 1_024;

/// BOOTP/DHCP ports, both directions (client 68 ↔ server 67).
const BOOTP_PORT: u16 = 67;
const DHCP_CLIENT_PORT: u16 = 68;

/// BOOTP fixed header (236 bytes) plus the 4-byte DHCP magic cookie. A
/// datagram shorter than this is not DHCP and is rejected, not guessed at.
const DHCP_MIN_LEN: usize = 240;

// ---------------------------------------------------------------------------
// L2 observations
// ---------------------------------------------------------------------------

/// One ARP frame, reduced to the sender binding. Requests and replies both
/// carry a sender claim; the operation is kept so downstream can tell them
/// apart even though the conflict detector treats both as claims.
#[derive(Debug, Clone, Copy)]
pub struct ArpObservation {
    /// ARP opcode: 1 = request, 2 = reply, anything else is kept verbatim.
    pub operation: u16,
    pub sender_mac: [u8; 6],
    pub sender_ip: Ipv4Addr,
}

/// One DHCP/BOOTP message, fixed-header fields only (§14.6): the opcode,
/// the client hardware address (`chaddr`), and the assigned address
/// (`yiaddr`). The Ethernet source MAC is the wire-level sender — for a
/// server reply, that is the server. Options (message type, server id,
/// requested address) are never parsed.
#[derive(Debug, Clone, Copy)]
pub struct DhcpObservation {
    /// BOOTP opcode: 1 = request (client), 2 = reply (server).
    pub message: u8,
    pub source_mac: [u8; 6],
    pub client_mac: [u8; 6],
    pub assigned_ip: Ipv4Addr,
}

/// What [`extract`] could honestly say about one frame's L2 identity.
#[derive(Debug, Clone, Copy)]
pub enum L2Observation {
    Arp(ArpObservation),
    Dhcp(DhcpObservation),
}

/// Extracts the L2 identity observation from one Ethernet frame, or `None`
/// when the frame is not ARP/DHCP or cannot be parsed without guessing.
///
/// Mirrors `capture::parse_frame`'s VLAN unwrapping (single tag and Q-in-Q,
/// up to depth 2). ARP is accepted only as Ethernet/IPv4; DHCP only with
/// the BOOTP fixed header present, Ethernet `chaddr`, and the magic cookie
/// — a random UDP datagram on port 67/68 is never mistaken for DHCP.
#[must_use]
pub fn extract(frame: &[u8]) -> Option<L2Observation> {
    if frame.len() < Ethernet2Header::LEN {
        return None;
    }
    let (header, mut payload) = Ethernet2Header::from_slice(frame).ok()?;

    // Unwrap VLAN levels, exactly as parse_frame does.
    let mut ether_type = header.ether_type.0;
    for _ in 0..2 {
        if ether_type != 0x8100 && ether_type != 0x88a8 {
            break;
        }
        if payload.len() < 6 {
            return None;
        }
        ether_type = u16::from_be_bytes([payload[2], payload[3]]);
        payload = &payload[4..];
    }

    match ether_type {
        0x0806 => {
            let arp = ArpPacket::from_slice(payload).ok()?;
            // Ethernet/IPv4 ARP only — anything else has no MAC/IPv4
            // binding to speak of, and is rejected rather than coerced.
            if arp.hw_addr_type != ArpHardwareId::ETHERNET
                || arp.hw_addr_size() != 6
                || arp.protocol_addr_size() != 4
            {
                return None;
            }
            let mut sender_mac = [0u8; 6];
            sender_mac.copy_from_slice(arp.sender_hw_addr());
            Some(L2Observation::Arp(ArpObservation {
                operation: arp.operation.0,
                sender_mac,
                sender_ip: Ipv4Addr::from(<[u8; 4]>::try_from(arp.sender_protocol_addr()).ok()?),
            }))
        }
        0x0800 => {
            let (ip, rest) = Ipv4Header::from_slice(payload).ok()?;
            if ip.protocol != IpNumber::UDP {
                return None;
            }
            let (udp, body) = UdpHeader::from_slice(rest).ok()?;
            let dhcp_ports = [udp.source_port, udp.destination_port]
                .iter()
                .all(|port| *port == BOOTP_PORT || *port == DHCP_CLIENT_PORT);
            if !dhcp_ports {
                return None;
            }
            if body.len() < DHCP_MIN_LEN {
                return None;
            }
            let message = body[0];
            if message != 1 && message != 2 {
                return None;
            }
            // Ethernet hardware type with a 6-octet chaddr, else there is
            // no MAC to extract.
            if body[1] != 1 || body[2] != 6 {
                return None;
            }
            // The magic cookie separates DHCP from everything else that
            // might sit on these ports. Options beyond it are never read.
            if body[236..240] != [99, 130, 83, 99] {
                return None;
            }
            let mut client_mac = [0u8; 6];
            client_mac.copy_from_slice(&body[28..34]);
            Some(L2Observation::Dhcp(DhcpObservation {
                message,
                source_mac: header.source,
                client_mac,
                assigned_ip: Ipv4Addr::from(<[u8; 4]>::try_from(&body[16..20]).ok()?),
            }))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// findings
// ---------------------------------------------------------------------------

/// One anomaly finding as served over `/v1/anomalies`. Timestamps are
/// RFC3339 UTC strings, the same dialect as the flows.
#[derive(Debug, Serialize)]
pub struct AnomalyOut {
    /// Stable dedup key (`ip_conflict:<ip>` / `rogue_dhcp:<ip>`) — the
    /// security loop uses it as the alert `dedup_key`.
    pub key: String,
    pub kind: &'static str,
    pub summary: String,
    pub detail: String,
    pub confidence: &'static str,
    pub first_at: String,
    pub last_at: String,
    /// How many times the finding re-fired since `first_at`.
    pub count: u64,
    pub evidence: Value,
}

/// Internal ring entry; timestamps in Unix milliseconds, converted to
/// RFC3339 only when served.
#[derive(Debug)]
struct AnomalyRecord {
    key: String,
    kind: &'static str,
    summary: String,
    detail: String,
    confidence: &'static str,
    first_ms: u64,
    last_ms: u64,
    count: u64,
    /// Reflects the latest observation that re-fired the finding.
    evidence: Value,
}

#[derive(Debug, Clone, Copy)]
struct ArpBinding {
    mac: [u8; 6],
    last_ms: u64,
}

#[derive(Debug, Clone, Copy)]
struct DhcpServer {
    mac: [u8; 6],
    last_ms: u64,
}

/// The detector state machine: bounded IP→MAC bindings, bounded DHCP
/// server tracking, and the bounded event ring. Fed by the capture
/// aggregator, read by the API, replaced wholesale on every capture start.
/// Never persisted.
#[derive(Debug, Default)]
pub struct AnomalyTracker {
    arp_bindings: HashMap<Ipv4Addr, ArpBinding>,
    dhcp_servers: HashMap<Ipv4Addr, DhcpServer>,
    events: VecDeque<AnomalyRecord>,
    /// Per-key time of the last raise/refresh — the cooldown state that
    /// survives a finding being evicted from the ring.
    raised_at: HashMap<String, u64>,
}

impl AnomalyTracker {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Folds one observation in. `now_ms` is the frame's capture timestamp;
    /// all windowing is done against it, never against wall-clock reads.
    pub fn record(&mut self, obs: &L2Observation, now_ms: u64) {
        match obs {
            L2Observation::Arp(arp) => self.record_arp(arp, now_ms),
            // Only server replies (opcode 2) carry a server claim; client
            // requests are ignored rather than misread as servers.
            L2Observation::Dhcp(dhcp) if dhcp.message == 2 => self.record_dhcp(dhcp, now_ms),
            L2Observation::Dhcp(_) => {}
        }
    }

    /// The ring as it stands, oldest finding first.
    #[must_use]
    pub fn snapshot(&self) -> Vec<AnomalyOut> {
        self.events
            .iter()
            .map(|record| AnomalyOut {
                key: record.key.clone(),
                kind: record.kind,
                summary: record.summary.clone(),
                detail: record.detail.clone(),
                confidence: record.confidence,
                first_at: unix_to_rfc3339((record.first_ms / 1000) as i64),
                last_at: unix_to_rfc3339((record.last_ms / 1000) as i64),
                count: record.count,
                evidence: record.evidence.clone(),
            })
            .collect()
    }

    fn record_arp(&mut self, obs: &ArpObservation, now_ms: u64) {
        let binding = self.arp_bindings.get(&obs.sender_ip).copied();
        let conflicting_mac = match binding {
            Some(binding) if binding.mac == obs.sender_mac => {
                // Stable claim: refresh the binding, nothing to report.
                if let Some(existing) = self.arp_bindings.get_mut(&obs.sender_ip) {
                    existing.last_ms = now_ms;
                }
                None
            }
            Some(binding) if now_ms.saturating_sub(binding.last_ms) <= CONFLICT_WINDOW_MS => {
                Some(binding.mac)
            }
            // No binding yet, or a gap beyond the window: a rebind (device
            // replaced, VM moved) is tracked quietly — not a conflict signal.
            Some(_) | None => None,
        };
        self.bind_arp(obs.sender_ip, obs.sender_mac, now_ms);
        if let Some(previous_mac) = conflicting_mac {
            self.raise_ip_conflict(obs.sender_ip, previous_mac, obs.sender_mac, now_ms);
        }
    }

    fn record_dhcp(&mut self, obs: &DhcpObservation, now_ms: u64) {
        let server = self.dhcp_servers.get(&obs.assigned_ip).copied();
        let conflicting_server = match server {
            Some(server) if server.mac == obs.source_mac => {
                if let Some(existing) = self.dhcp_servers.get_mut(&obs.assigned_ip) {
                    existing.last_ms = now_ms;
                }
                None
            }
            Some(server) if now_ms.saturating_sub(server.last_ms) <= CONFLICT_WINDOW_MS => {
                Some(server.mac)
            }
            Some(_) | None => None,
        };
        self.bind_dhcp_server(obs.assigned_ip, obs.source_mac, now_ms);
        if let Some(previous_mac) = conflicting_server {
            self.raise_rogue_dhcp(obs, previous_mac, now_ms);
        }
    }

    fn bind_arp(&mut self, ip: Ipv4Addr, mac: [u8; 6], now_ms: u64) {
        if !self.arp_bindings.contains_key(&ip) && self.arp_bindings.len() >= MAX_ARP_BINDINGS {
            if let Some((stale_ip, _)) = self.arp_bindings.iter().min_by_key(|(_, b)| b.last_ms) {
                let stale_ip = *stale_ip;
                self.arp_bindings.remove(&stale_ip);
            }
        }
        self.arp_bindings.insert(
            ip,
            ArpBinding {
                mac,
                last_ms: now_ms,
            },
        );
    }

    fn bind_dhcp_server(&mut self, ip: Ipv4Addr, mac: [u8; 6], now_ms: u64) {
        if !self.dhcp_servers.contains_key(&ip) && self.dhcp_servers.len() >= MAX_DHCP_SERVERS {
            if let Some((stale_ip, _)) = self.dhcp_servers.iter().min_by_key(|(_, s)| s.last_ms) {
                let stale_ip = *stale_ip;
                self.dhcp_servers.remove(&stale_ip);
            }
        }
        self.dhcp_servers.insert(
            ip,
            DhcpServer {
                mac,
                last_ms: now_ms,
            },
        );
    }

    fn raise_ip_conflict(&mut self, ip: Ipv4Addr, mac_a: [u8; 6], mac_b: [u8; 6], now_ms: u64) {
        let window_minutes = CONFLICT_WINDOW_MS / 60_000;
        let mac_a = format_mac(&mac_a);
        let mac_b = format_mac(&mac_b);
        let summary = format!("two MAC addresses claimed {ip} within {window_minutes} minutes");
        let detail = format!(
            "{ip} was seen at {mac_a} and at {mac_b} inside the {window_minutes}-minute conflict window — a suspicion, not a confirmed attack: a NIC swap, a VM/container migration, or proxy ARP can look exactly like this"
        );
        self.raise(
            format!("{KIND_IP_CONFLICT}:{ip}"),
            KIND_IP_CONFLICT,
            summary,
            detail,
            json!({
                "ip": ip.to_string(),
                "mac_a": mac_a,
                "mac_b": mac_b,
                "observed_via": OBSERVED_VIA,
            }),
            now_ms,
        );
    }

    fn raise_rogue_dhcp(&mut self, obs: &DhcpObservation, mac_a: [u8; 6], now_ms: u64) {
        let ip = obs.assigned_ip.to_string();
        let mac_a = format_mac(&mac_a);
        let mac_b = format_mac(&obs.source_mac);
        let summary = format!("two DHCP servers answered for {ip}");
        let detail = format!(
            "server {mac_a} and server {mac_b} both handed out {ip} — a suspicion, not a confirmed attack: two legitimate servers sharing a pool or a misconfigured relay can look exactly like this"
        );
        self.raise(
            format!("{KIND_ROGUE_DHCP}:{ip}"),
            KIND_ROGUE_DHCP,
            summary,
            detail,
            json!({
                "assigned_ip": ip,
                "server_mac_a": mac_a,
                "server_mac_b": mac_b,
                "client_mac": format_mac(&obs.client_mac),
                "observed_via": OBSERVED_VIA,
            }),
            now_ms,
        );
    }

    /// Raises (or refreshes) one finding. A key already in the ring is
    /// refreshed — count and last-seen move, no duplicate. A key that aged
    /// out of the ring is suppressed inside the cooldown. New keys evict the
    /// oldest finding past `MAX_ANOMALIES`.
    fn raise(
        &mut self,
        key: String,
        kind: &'static str,
        summary: String,
        detail: String,
        evidence: Value,
        now_ms: u64,
    ) {
        if let Some(record) = self.events.iter_mut().find(|record| record.key == key) {
            record.last_ms = now_ms;
            record.count += 1;
            record.evidence = evidence;
            self.raised_at.insert(key, now_ms);
            return;
        }
        if let Some(last) = self.raised_at.get(&key) {
            if now_ms.saturating_sub(*last) < RAISE_COOLDOWN_MS {
                return;
            }
        }

        if self.raised_at.len() >= MAX_RAISED_KEYS {
            if let Some((oldest_key, _)) = self.raised_at.iter().min_by_key(|(_, ms)| **ms) {
                let oldest_key = oldest_key.clone();
                self.raised_at.remove(&oldest_key);
            }
        }
        while self.events.len() >= MAX_ANOMALIES {
            self.events.pop_front();
        }

        self.events.push_back(AnomalyRecord {
            key: key.clone(),
            kind,
            summary,
            detail,
            confidence: CONFIDENCE,
            first_ms: now_ms,
            last_ms: now_ms,
            count: 1,
            evidence,
        });
        self.raised_at.insert(key, now_ms);
    }
}

/// Lowercase colon-separated MAC, the dialect the discovery API uses.
fn format_mac(mac: &[u8; 6]) -> String {
    mac.iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<Vec<_>>()
        .join(":")
}

// ---------------------------------------------------------------------------
// tests — crafted fixture streams only; no CAP_NET_RAW, no network
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    const MAC_A: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    const MAC_B: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];
    const MAC_C: [u8; 6] = [0x12, 0x34, 0x56, 0x78, 0x9a, 0xbc];

    const IP_50: [u8; 4] = [192, 168, 1, 50];
    const IP_80: [u8; 4] = [192, 168, 1, 80];
    const IP_81: [u8; 4] = [192, 168, 1, 81];

    fn eth_frame(dst: [u8; 6], src: [u8; 6], ether_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(Ethernet2Header::LEN + payload.len());
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&ether_type.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn arp_frame(op: u16, sha: [u8; 6], spa: [u8; 4], tha: [u8; 6], tpa: [u8; 4]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u16.to_be_bytes()); // hardware type: Ethernet
        payload.extend_from_slice(&0x0800u16.to_be_bytes()); // protocol type: IPv4
        payload.push(6); // hardware size
        payload.push(4); // protocol size
        payload.extend_from_slice(&op.to_be_bytes());
        payload.extend_from_slice(&sha);
        payload.extend_from_slice(&spa);
        payload.extend_from_slice(&tha);
        payload.extend_from_slice(&tpa);
        eth_frame([0xff; 6], MAC_A, 0x0806, &payload)
    }

    /// One DHCP/BOOTP message on the wire: fixed header + magic cookie + a
    /// filler option. The detectors read only the fixed header, so the
    /// filler keeps the frame shape honest without encoding semantics.
    fn dhcp_frame(op: u8, yiaddr: [u8; 4], chaddr: [u8; 6], src_mac: [u8; 6]) -> Vec<u8> {
        let mut body = vec![0u8; 236];
        body[0] = op;
        body[1] = 1; // hardware type: Ethernet
        body[2] = 6; // hardware length: 6-octet MAC
        body[16..20].copy_from_slice(&yiaddr);
        body[28..34].copy_from_slice(&chaddr);
        body.extend_from_slice(&[99, 130, 83, 99]); // DHCP magic cookie
        body.extend_from_slice(&[53, 1, 1]); // option filler: message type DISCOVER

        // Direction is not inspected by extract; 67→68 keeps the helper
        // valid for both requests and replies.
        let udp =
            UdpHeader::without_ipv4_checksum(BOOTP_PORT, DHCP_CLIENT_PORT, 0).expect("valid udp");
        let ip = Ipv4Header::new(
            (8 + body.len()) as u16,
            64,
            IpNumber::UDP,
            [192, 168, 1, 1],
            [192, 168, 1, 255],
        )
        .expect("valid ipv4 header");
        let mut payload = ip.to_bytes().to_vec();
        payload.extend_from_slice(&udp.to_bytes());
        payload.extend_from_slice(&body);
        eth_frame([0xff; 6], src_mac, 0x0800, &payload)
    }

    fn tcp_frame() -> Vec<u8> {
        let ip = Ipv4Header::new(
            20,
            64,
            etherparse::IpNumber::TCP,
            [192, 168, 1, 10],
            [192, 168, 1, 1],
        )
        .expect("valid ipv4 header");
        let mut payload = ip.to_bytes().to_vec();
        payload.extend_from_slice(&[0u8; 20]); // TCP header filler
        eth_frame(MAC_B, MAC_A, 0x0800, &payload)
    }

    fn observation(frame: &[u8]) -> L2Observation {
        extract(frame).expect("crafted frame extracts")
    }

    // -- extract: honest parsing ------------------------------------------

    #[test]
    fn extracts_arp_sender_binding() {
        let frame = arp_frame(1, MAC_A, IP_50, [0; 6], IP_80);
        match observation(&frame) {
            L2Observation::Arp(arp) => {
                assert_eq!(arp.operation, 1);
                assert_eq!(arp.sender_mac, MAC_A);
                assert_eq!(arp.sender_ip.to_string(), "192.168.1.50");
            }
            other => panic!("expected ARP, got {other:?}"),
        }
    }

    #[test]
    fn extracts_dhcp_fixed_header_only() {
        let frame = dhcp_frame(2, IP_80, MAC_B, MAC_A);
        match observation(&frame) {
            L2Observation::Dhcp(dhcp) => {
                assert_eq!(dhcp.message, 2);
                assert_eq!(dhcp.source_mac, MAC_A);
                assert_eq!(dhcp.client_mac, MAC_B);
                assert_eq!(dhcp.assigned_ip.to_string(), "192.168.1.80");
            }
            other => panic!("expected DHCP, got {other:?}"),
        }
    }

    #[test]
    fn extracts_dhcp_request_too() {
        let frame = dhcp_frame(1, IP_80, MAC_B, MAC_B);
        match observation(&frame) {
            L2Observation::Dhcp(dhcp) => assert_eq!(dhcp.message, 1),
            other => panic!("expected DHCP, got {other:?}"),
        }
    }

    #[test]
    fn unwraps_vlan_tagged_arp() {
        let arp = arp_frame(2, MAC_A, IP_50, [0; 6], IP_80);
        // Re-frame with a single 802.1Q tag in front of the ARP payload.
        let mut tagged = arp[..12].to_vec(); // dst + src
        tagged.extend_from_slice(&0x8100u16.to_be_bytes());
        tagged.extend_from_slice(&[0x00, 0x00]); // TCI: VLAN 0
        tagged.extend_from_slice(&arp[12..]); // inner ethertype + ARP payload
        match observation(&tagged) {
            L2Observation::Arp(arp_obs) => {
                assert_eq!(arp_obs.sender_ip.to_string(), "192.168.1.50")
            }
            other => panic!("expected ARP through VLAN, got {other:?}"),
        }
    }

    #[test]
    fn rejects_frames_that_are_not_dhcp_or_arp() {
        // TCP traffic: no L2 identity observation.
        assert!(extract(&tcp_frame()).is_none());

        // UDP on mDNS ports: not DHCP, even though it is UDP.
        let udp = UdpHeader::without_ipv4_checksum(5353, 5353, 0).expect("valid udp");
        let ip = Ipv4Header::new(8, 64, IpNumber::UDP, [192, 168, 1, 10], [224, 0, 0, 251])
            .expect("valid ipv4 header");
        let mut payload = ip.to_bytes().to_vec();
        payload.extend_from_slice(&udp.to_bytes());
        payload.extend_from_slice(&[0u8; 4]);
        let frame = eth_frame([0xff; 6], MAC_A, 0x0800, &payload);
        assert!(extract(&frame).is_none());
    }

    #[test]
    fn rejects_dhcp_without_the_magic_cookie() {
        let mut frame = dhcp_frame(2, IP_80, MAC_B, MAC_A);
        // Cookie sits at eth(14) + ip(20) + udp(8) + 236 = offset 278.
        frame[278] ^= 0xff;
        assert!(extract(&frame).is_none());
    }

    #[test]
    fn rejects_truncated_and_malformed_frames() {
        // Truncated ARP: too short for the fixed ARP header.
        let arp = arp_frame(1, MAC_A, IP_50, [0; 6], IP_80);
        assert!(extract(&arp[..20]).is_none());

        // DHCP cut before the magic cookie: rejected, not guessed at.
        let dhcp = dhcp_frame(2, IP_80, MAC_B, MAC_A);
        assert!(extract(&dhcp[..DHCP_MIN_LEN + 14 + 20 + 8 - 1]).is_none());

        // ARP with a non-Ethernet hardware type: no MAC to bind.
        let mut payload = Vec::new();
        payload.extend_from_slice(&0u16.to_be_bytes()); // hardware type: unknown
        payload.extend_from_slice(&0x0800u16.to_be_bytes());
        payload.push(6);
        payload.push(4);
        payload.extend_from_slice(&1u16.to_be_bytes());
        payload.extend_from_slice(&MAC_A);
        payload.extend_from_slice(&IP_50);
        payload.extend_from_slice(&[0; 6]);
        payload.extend_from_slice(&IP_80);
        let frame = eth_frame([0xff; 6], MAC_A, 0x0806, &payload);
        assert!(extract(&frame).is_none());

        // Empty frame.
        assert!(extract(&[]).is_none());
    }

    // -- ip_conflict detector ----------------------------------------------

    #[test]
    fn stable_arp_binding_never_raises() {
        let mut tracker = AnomalyTracker::new();
        let frame = arp_frame(1, MAC_A, IP_50, [0; 6], IP_80);
        let obs = observation(&frame);
        for tick in 0..10 {
            tracker.record(&obs, tick * 1_000);
        }
        assert!(tracker.snapshot().is_empty());
    }

    #[test]
    fn request_then_reply_from_one_mac_is_one_binding() {
        let mut tracker = AnomalyTracker::new();
        tracker.record(&observation(&arp_frame(1, MAC_A, IP_50, [0; 6], IP_80)), 0);
        tracker.record(&observation(&arp_frame(2, MAC_A, IP_50, MAC_A, IP_80)), 500);
        assert!(tracker.snapshot().is_empty());
    }

    #[test]
    fn two_macs_one_ip_within_window_raises_ip_conflict() {
        let mut tracker = AnomalyTracker::new();
        tracker.record(&observation(&arp_frame(1, MAC_A, IP_50, [0; 6], IP_80)), 0);
        tracker.record(
            &observation(&arp_frame(2, MAC_B, IP_50, MAC_B, IP_80)),
            60_000,
        );

        let rows = tracker.snapshot();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.kind, KIND_IP_CONFLICT);
        assert_eq!(row.key, "ip_conflict:192.168.1.50");
        assert_eq!(row.confidence, CONFIDENCE);
        assert_eq!(row.count, 1);
        assert_eq!(row.evidence["ip"], "192.168.1.50");
        assert_eq!(row.evidence["mac_a"], "aa:bb:cc:dd:ee:ff");
        assert_eq!(row.evidence["mac_b"], "00:11:22:33:44:55");
        assert_eq!(row.evidence["observed_via"], OBSERVED_VIA);
        // Wording is a suspicion, never a confirmed attack (audit §14.8).
        assert!(row.detail.contains("suspicion, not a confirmed attack"));
    }

    #[test]
    fn mac_change_after_the_window_rebinds_quietly() {
        let mut tracker = AnomalyTracker::new();
        tracker.record(&observation(&arp_frame(1, MAC_A, IP_50, [0; 6], IP_80)), 0);
        // Beyond the conflict window: a rebind, not a conflict signal.
        tracker.record(
            &observation(&arp_frame(1, MAC_B, IP_50, [0; 6], IP_80)),
            CONFLICT_WINDOW_MS + 1,
        );
        assert!(tracker.snapshot().is_empty());

        // And now two claims close together do raise.
        tracker.record(
            &observation(&arp_frame(1, MAC_C, IP_50, [0; 6], IP_80)),
            CONFLICT_WINDOW_MS + 2,
        );
        let rows = tracker.snapshot();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].evidence["mac_a"], "00:11:22:33:44:55");
        assert_eq!(rows[0].evidence["mac_b"], "12:34:56:78:9a:bc");
    }

    #[test]
    fn oscillating_claim_refreshes_one_finding() {
        let mut tracker = AnomalyTracker::new();
        tracker.record(&observation(&arp_frame(1, MAC_A, IP_50, [0; 6], IP_80)), 0);
        tracker.record(
            &observation(&arp_frame(1, MAC_B, IP_50, [0; 6], IP_80)),
            1_000,
        );
        tracker.record(
            &observation(&arp_frame(1, MAC_A, IP_50, [0; 6], IP_80)),
            2_000,
        );
        tracker.record(
            &observation(&arp_frame(1, MAC_B, IP_50, [0; 6], IP_80)),
            3_000,
        );

        let rows = tracker.snapshot();
        assert_eq!(rows.len(), 1, "oscillation must not multiply findings");
        assert_eq!(rows[0].count, 3);
        // first_at is when the finding was raised — the second claim at
        // t=1s — not when the first binding was observed.
        assert_eq!(rows[0].first_at, unix_to_rfc3339(1));
        assert_eq!(rows[0].last_at, unix_to_rfc3339(3));
    }

    // -- rogue_dhcp detector ------------------------------------------------

    #[test]
    fn one_dhcp_server_never_raises() {
        let mut tracker = AnomalyTracker::new();
        tracker.record(&observation(&dhcp_frame(2, IP_80, MAC_B, MAC_A)), 0);
        tracker.record(&observation(&dhcp_frame(2, IP_80, MAC_C, MAC_A)), 1_000);
        assert!(tracker.snapshot().is_empty());
    }

    #[test]
    fn two_servers_one_ip_raises_rogue_dhcp() {
        let mut tracker = AnomalyTracker::new();
        tracker.record(&observation(&dhcp_frame(2, IP_80, MAC_B, MAC_A)), 0);
        tracker.record(&observation(&dhcp_frame(2, IP_80, MAC_C, MAC_B)), 30_000);

        let rows = tracker.snapshot();
        assert_eq!(rows.len(), 1);
        let row = &rows[0];
        assert_eq!(row.kind, KIND_ROGUE_DHCP);
        assert_eq!(row.key, "rogue_dhcp:192.168.1.80");
        assert_eq!(row.confidence, CONFIDENCE);
        assert_eq!(row.evidence["assigned_ip"], "192.168.1.80");
        assert_eq!(row.evidence["server_mac_a"], "aa:bb:cc:dd:ee:ff");
        assert_eq!(row.evidence["server_mac_b"], "00:11:22:33:44:55");
        assert_eq!(row.evidence["client_mac"], "12:34:56:78:9a:bc");
        assert!(row.detail.contains("suspicion, not a confirmed attack"));
    }

    #[test]
    fn dhcp_requests_are_not_servers() {
        let mut tracker = AnomalyTracker::new();
        // Two clients discovering: requests carry no server claim.
        tracker.record(&observation(&dhcp_frame(1, IP_80, MAC_B, MAC_B)), 0);
        tracker.record(&observation(&dhcp_frame(1, IP_80, MAC_C, MAC_C)), 1_000);
        assert!(tracker.snapshot().is_empty());

        // The first real server reply still raises nothing.
        tracker.record(&observation(&dhcp_frame(2, IP_80, MAC_B, MAC_A)), 2_000);
        assert!(tracker.snapshot().is_empty());
    }

    #[test]
    fn same_server_across_the_pool_is_normal() {
        let mut tracker = AnomalyTracker::new();
        tracker.record(&observation(&dhcp_frame(2, IP_80, MAC_B, MAC_A)), 0);
        tracker.record(&observation(&dhcp_frame(2, IP_81, MAC_C, MAC_A)), 1_000);
        // A second server for a *different* address: tracked per-IP, no raise.
        tracker.record(&observation(&dhcp_frame(2, IP_81, MAC_B, MAC_B)), 2_000);

        let rows = tracker.snapshot();
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].key, "rogue_dhcp:192.168.1.81");
    }

    // -- ring bounds ---------------------------------------------------------

    #[test]
    fn ring_is_bounded_and_cooldown_survives_eviction() {
        let mut tracker = AnomalyTracker::new();
        // MAX_ANOMALIES + 1 distinct conflicts: the ring stays at the cap.
        for index in 0..=(MAX_ANOMALIES as u32) {
            let ip = [10, (index >> 8) as u8, (index & 0xff) as u8, 1];
            let now = u64::from(index) * 2;
            tracker.record(
                &observation(&arp_frame(1, MAC_A, ip, [0; 6], [10, 0, 0, 1])),
                now,
            );
            tracker.record(
                &observation(&arp_frame(2, MAC_B, ip, [0; 6], [10, 0, 0, 1])),
                now + 1,
            );
        }
        assert_eq!(tracker.snapshot().len(), MAX_ANOMALIES);

        // The evicted first finding fires again, well inside its cooldown:
        // suppressed instead of re-entering the ring.
        let late = u64::from(MAX_ANOMALIES as u32) * 2 + 10;
        tracker.record(
            &observation(&arp_frame(1, MAC_A, [10, 0, 0, 1], [0; 6], [10, 0, 0, 1])),
            late,
        );
        tracker.record(
            &observation(&arp_frame(2, MAC_B, [10, 0, 0, 1], [0; 6], [10, 0, 0, 1])),
            late + 1,
        );
        let rows = tracker.snapshot();
        assert_eq!(rows.len(), MAX_ANOMALIES);
        assert!(
            !rows.iter().any(|row| row.key == "ip_conflict:10.0.0.1"),
            "cooldown must survive ring eviction"
        );
    }
}
