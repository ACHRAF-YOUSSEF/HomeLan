//! Passive packet capture — the Phase 4 foundation (audit §10/§18).
//!
//! A dedicated blocking thread reads frames through a [`FrameSource`] (the
//! trait seam that keeps the capture crate swappable, audit §21 risk 6),
//! parses them with `etherparse` into **metadata only** — addresses, ports,
//! protocol, byte/packet counts — and folds them into an in-memory flow
//! table. The engine never persists anything: the Bun backend polls
//! `/v1/flows` and stores what it needs in SQLite.
//!
//! Visibility honesty (audit §18), stated in the data itself: on a switched
//! LAN with one Ethernet interface the engine observes broadcast/multicast
//! traffic and its own host's unicast traffic only. Unicast between other
//! devices is not visible without SPAN/TAP, and every flows response carries
//! that note. No payload is ever inspected or retained; `service` is a
//! port-based guess and is labelled as such downstream.
//!
//! Capture requires `CAP_NET_RAW` (granted to the engine container in
//! compose, audit §10). Without it, `start` fails honestly with the reason —
//! it never pretends to capture.

use std::collections::HashMap;
use std::io;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use etherparse::{ArpPacket, Ethernet2Header, IpNumber, Ipv4Header, TcpHeader, UdpHeader};
use pnet_datalink::{Channel, Config, DataLinkReceiver};
use serde::Serialize;
use tokio::sync::mpsc;

use crate::anomaly::{self, AnomalyOut, AnomalyTracker};
use portwatch_core::time::unix_to_rfc3339;

/// Hard cap on aggregated flows. Past this, the flow with the oldest
/// `last_seen` is evicted — an honest bound, never silent growth.
pub const MAX_FLOWS: usize = 4_096;

/// Default and maximum rows served per `/v1/flows` request. The Bun backend
/// polls with an explicit limit; unbounded responses would be a DoS vector.
pub const DEFAULT_FLOW_LIMIT: usize = 500;
pub const MAX_FLOW_LIMIT: usize = 5_000;

/// Channel depth between the capture thread and the aggregator. When the
/// aggregator falls behind, frames are dropped and counted (`dropped_frames`
/// in the status) — backpressure is reported, never hidden.
const CHANNEL_DEPTH: usize = 4_096;

/// Read deadline for the blocking capture thread. Not a capture parameter:
/// it only bounds how long `stop` waits for the thread to notice.
const READ_POLL: Duration = Duration::from_millis(250);

/// The note every flows/status response carries (audit §18, verbatim intent).
pub const VISIBILITY_NOTE: &str = "engine capture on a switched LAN observes broadcast/multicast traffic and this host's own unicast traffic only — unicast between other devices is not visible without SPAN/TAP";

// ---------------------------------------------------------------------------
// the frame-source seam (audit §21 risk 6: the crate choice stays swappable)
// ---------------------------------------------------------------------------

/// Anything that can hand the capture thread one frame at a time. The pnet
/// datalink channel is the production implementation; tests feed fixtures.
pub trait FrameSource: Send {
    /// Blocks until one frame is read into `buf`; returns its length.
    /// `ErrorKind::TimedOut` means "no frame within the deadline" — the
    /// thread checks its stop flag and continues.
    fn read_frame(&mut self, buf: &mut [u8]) -> io::Result<usize>;

    /// Human-readable identity for status output.
    fn name(&self) -> String;
}

/// Production [`FrameSource`]: a Linux AF_PACKET datalink channel.
struct PnetFrameSource {
    receiver: Box<dyn DataLinkReceiver>,
}

impl PnetFrameSource {
    /// Opens a capture-only channel on `interface`. The sender half is
    /// dropped immediately — the engine captures, it never transmits.
    fn open(interface: &str) -> io::Result<Self> {
        let target = pnet_datalink::interfaces()
            .into_iter()
            .find(|candidate| candidate.name == interface)
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::NotFound,
                    format!("no interface named `{interface}`"),
                )
            })?;

        let config = Config {
            read_timeout: Some(READ_POLL),
            read_buffer_size: 65_536, // no truncation of jumbo frames
            ..Config::default()
        };
        // The sender half is dropped immediately — capture only, never transmit.
        // `Channel` is #[non_exhaustive], so the catch-all arm is required.
        let receiver = match pnet_datalink::channel(&target, config)? {
            Channel::Ethernet(_sender, receiver) => receiver,
            _ => {
                return Err(io::Error::new(
                    io::ErrorKind::Unsupported,
                    "unexpected datalink channel type",
                ));
            }
        };
        Ok(Self { receiver })
    }
}

impl FrameSource for PnetFrameSource {
    fn read_frame(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let frame = self.receiver.next()?;
        let len = frame.len().min(buf.len());
        buf[..len].copy_from_slice(&frame[..len]);
        Ok(len)
    }

    fn name(&self) -> String {
        "datalink(AF_PACKET)".to_string()
    }
}

// ---------------------------------------------------------------------------
// frame parsing — metadata only, never payload
// ---------------------------------------------------------------------------

/// One parsed frame, stripped of everything except flow-level metadata.
#[derive(Debug, Clone)]
pub struct FrameMeta {
    pub src_ip: Option<Ipv4Addr>,
    pub dst_ip: Option<Ipv4Addr>,
    /// IP protocol number (1/6/17/…), 0 for non-IPv4 frames (e.g. ARP).
    pub proto: u8,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    /// Frame length as seen on the wire, bytes.
    pub bytes: u64,
    /// True for L2 broadcast/multicast or L3 broadcast/multicast destinations.
    pub broadcast: bool,
}

/// Parses one Ethernet frame into flow metadata. `None` means "too short or
/// unparseable" — counted as a parse error, never guessed at.
///
/// Handles single VLAN tags (0x8100) and Q-in-Q (0x88a8) by unwrapping one
/// level. IPv6 frames are counted (bytes/frames) but carry no IPv4 flow key
/// in this phase — an honest gap, not a silent drop.
#[must_use]
pub fn parse_frame(frame: &[u8]) -> Option<FrameMeta> {
    if frame.len() < Ethernet2Header::LEN {
        return None;
    }
    let (header, mut payload) = Ethernet2Header::from_slice(frame).ok()?;
    let l2_broadcast = is_l2_broadcast(&header.destination);

    // Unwrap VLAN levels. The TPID (0x8100/0x88a8) was consumed by the
    // Ethernet header, so each tag leaves TCI(2) + inner EtherType(2) +
    // inner payload in `payload`. Up to Q-in-Q depth of 2.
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

    parse_payload(ether_type, payload, l2_broadcast, frame.len())
}

fn parse_payload(
    ether_type: u16,
    payload: &[u8],
    l2_broadcast: bool,
    bytes: usize,
) -> Option<FrameMeta> {
    match ether_type {
        0x0806 => {
            // ARP: the protocol addresses are the flow endpoints; ports stay
            // empty. Requests are broadcast, replies usually unicast.
            let arp = ArpPacket::from_slice(payload).ok()?;
            let src_ip = ipv4_of(arp.sender_protocol_addr());
            let dst_ip = ipv4_of(arp.target_protocol_addr());
            Some(FrameMeta {
                src_ip,
                dst_ip,
                proto: 0,
                src_port: None,
                dst_port: None,
                bytes: bytes as u64,
                broadcast: l2_broadcast || dst_ip == Some(Ipv4Addr::BROADCAST),
            })
        }
        0x0800 => {
            let (ip, rest) = Ipv4Header::from_slice(payload).ok()?;
            let src_ip = Ipv4Addr::from(ip.source);
            let dst_ip = Ipv4Addr::from(ip.destination);
            let broadcast =
                l2_broadcast || dst_ip == Ipv4Addr::BROADCAST || dst_ip.octets()[0] >= 224;

            // Each transport parser reads its own fixed header from the rest
            // of the IP payload — no payload is touched, only the header.
            let (proto, src_port, dst_port) = match ip.protocol {
                p if p == IpNumber::TCP => {
                    let (tcp, _) = TcpHeader::from_slice(rest).ok()?;
                    (6, Some(tcp.source_port), Some(tcp.destination_port))
                }
                p if p == IpNumber::UDP => {
                    let (udp, _) = UdpHeader::from_slice(rest).ok()?;
                    (17, Some(udp.source_port), Some(udp.destination_port))
                }
                p if p == IpNumber::ICMP => (1, None, None),
                p => (p.0, None, None),
            };
            Some(FrameMeta {
                src_ip: Some(src_ip),
                dst_ip: Some(dst_ip),
                proto,
                src_port,
                dst_port,
                bytes: bytes as u64,
                broadcast,
            })
        }
        _ => {
            // Everything else (IPv6, ARP-less L2, unknown ethertypes): counted
            // at the frame level, no flow key. Honest absence, not a drop.
            Some(FrameMeta {
                src_ip: None,
                dst_ip: None,
                proto: 0,
                src_port: None,
                dst_port: None,
                bytes: bytes as u64,
                broadcast: l2_broadcast,
            })
        }
    }
}

fn is_l2_broadcast(destination: &[u8; 6]) -> bool {
    destination == &[0xff; 6] || destination[0] & 0b0000_0001 == 1
}

fn ipv4_of(addr: &[u8]) -> Option<Ipv4Addr> {
    <[u8; 4]>::try_from(addr).ok().map(Ipv4Addr::from)
}

/// Port-based service guess — a label, never a claim. Only the protocols the
/// audit names (DNS/DHCP/mDNS/SSDP/NetBIOS) plus the office staples Phase 6
/// will need; everything else stays `None` rather than "other".
#[must_use]
pub fn service_for(src_port: Option<u16>, dst_port: Option<u16>) -> Option<&'static str> {
    for port in [src_port, dst_port].into_iter().flatten() {
        let service = match port {
            53 => "dns",
            67 | 68 => "dhcp",
            123 => "ntp",
            137..=139 => "netbios",
            1900 => "ssdp",
            5353 => "mdns",
            80 | 8080 => "http",
            443 => "https",
            22 => "ssh",
            25 | 465 | 587 => "smtp",
            110 | 995 => "pop3",
            143 | 993 => "imap",
            3389 => "rdp",
            5900 => "vnc",
            631 => "ipp",
            _ => continue,
        };
        return Some(service);
    }
    None
}
// ---------------------------------------------------------------------------
// flow aggregation — in memory only, bounded, never persisted
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Hash, Eq, PartialEq)]
struct FlowKey {
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    /// IP protocol number; 0 marks non-IPv4 frames (ARP).
    proto: u8,
    src_port: u16,
    dst_port: u16,
}

#[derive(Debug, Clone)]
struct FlowAgg {
    bytes: u64,
    packets: u64,
    /// Unix milliseconds of first/last observation in this capture session.
    first_ms: u64,
    last_ms: u64,
    /// Port-based service guess, sticky from the first frame that had ports.
    service: Option<&'static str>,
}

/// One aggregated flow as served over the API.
#[derive(Debug, Serialize)]
pub struct FlowOut {
    pub src_ip: String,
    pub dst_ip: String,
    pub proto: String,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub service: Option<&'static str>,
    pub bytes: u64,
    pub packets: u64,
    pub first_at: String,
    pub last_at: String,
    /// "out" when the host is the source, "in" when it is the destination,
    /// "segment" for broadcast/multicast or anything else observed.
    pub direction: String,
    pub capture_source: &'static str,
}

/// Bounded flow table. Over capacity, the flow with the oldest `last_seen`
/// is evicted — the bound is reported in status, never hidden.
pub struct FlowTable {
    flows: HashMap<FlowKey, FlowAgg>,
    max_flows: usize,
    evicted: u64,
}

impl Default for FlowTable {
    fn default() -> Self {
        Self::new()
    }
}

impl FlowTable {
    #[must_use]
    pub fn new() -> Self {
        Self::with_max(MAX_FLOWS)
    }

    #[must_use]
    pub fn with_max(max_flows: usize) -> Self {
        Self {
            flows: HashMap::new(),
            max_flows,
            evicted: 0,
        }
    }

    /// Folds one parsed frame in. Frames without IPv4 endpoints (unknown L2)
    /// are skipped — the frame/byte counters already saw them.
    pub fn record(&mut self, meta: &FrameMeta, now_ms: u64) {
        let (Some(src_ip), Some(dst_ip)) = (meta.src_ip, meta.dst_ip) else {
            return;
        };
        let key = FlowKey {
            src_ip,
            dst_ip,
            proto: meta.proto,
            src_port: meta.src_port.unwrap_or(0),
            dst_port: meta.dst_port.unwrap_or(0),
        };
        let service = if meta.src_port.is_some() || meta.dst_port.is_some() {
            service_for(meta.src_port, meta.dst_port)
        } else {
            None
        };

        let entry = self.flows.entry(key).or_insert_with(|| FlowAgg {
            bytes: 0,
            packets: 0,
            first_ms: now_ms,
            last_ms: now_ms,
            service,
        });
        entry.bytes = entry.bytes.saturating_add(meta.bytes);
        entry.packets = entry.packets.saturating_add(1);
        entry.last_ms = now_ms;
        if entry.service.is_none() {
            entry.service = service;
        }

        // Bound: evict the oldest last_seen until we are back at capacity.
        if self.flows.len() > self.max_flows {
            if let Some(oldest) = self
                .flows
                .iter()
                .min_by_key(|(_, agg)| agg.last_ms)
                .map(|(key, _)| key.clone())
            {
                self.flows.remove(&oldest);
                self.evicted = self.evicted.saturating_add(1);
            }
        }
    }

    /// Number of flows currently held (bounded by `max_flows`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// True when no flows are held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// Total evictions since the session started (capacity pressure signal).
    pub fn evicted(&self) -> u64 {
        self.evicted
    }

    /// Serves flows as JSON-ready rows, newest `last_seen` first.
    ///
    /// `since_ms` is a lower bound on `last_ms` (inclusive); `limit` caps the
    /// response. Direction is computed here against the host IP: "out" when
    /// the host is the source, "in" when it is the destination, "segment"
    /// otherwise (broadcast/multicast observed on the wire).
    pub fn snapshot(
        &self,
        host_ip: Option<Ipv4Addr>,
        since_ms: Option<u64>,
        limit: usize,
    ) -> Vec<FlowOut> {
        let mut rows: Vec<FlowOut> = self
            .flows
            .iter()
            .filter(|(_, agg)| since_ms.is_none_or(|since| agg.last_ms >= since))
            .map(|(key, agg)| {
                let direction = match host_ip {
                    Some(host) if key.src_ip == host => "out",
                    Some(host) if key.dst_ip == host => "in",
                    _ => "segment",
                };
                let proto = match key.proto {
                    6 => "tcp".to_string(),
                    17 => "udp".to_string(),
                    1 => "icmp".to_string(),
                    other => format!("ip/{other}"),
                };
                FlowOut {
                    src_ip: key.src_ip.to_string(),
                    dst_ip: key.dst_ip.to_string(),
                    proto,
                    src_port: if key.src_port == 0 {
                        None
                    } else {
                        Some(key.src_port)
                    },
                    dst_port: if key.dst_port == 0 {
                        None
                    } else {
                        Some(key.dst_port)
                    },
                    service: agg.service,
                    bytes: agg.bytes,
                    packets: agg.packets,
                    first_at: unix_to_rfc3339((agg.first_ms / 1000) as i64),
                    last_at: unix_to_rfc3339((agg.last_ms / 1000) as i64),
                    direction: direction.to_string(),
                    capture_source: "datalink",
                }
            })
            .collect();
        rows.sort_by(|a, b| b.last_at.cmp(&a.last_at));
        rows.truncate(limit);
        rows
    }
}

// ---------------------------------------------------------------------------
// strict RFC3339 parsing for the `since` query parameter (no chrono)
// ---------------------------------------------------------------------------

/// Parses an RFC3339 timestamp (`YYYY-MM-DDTHH:MM:SS`, optional fractional
/// seconds and `Z`/`±HH:MM` offset) into unix milliseconds. Deliberately
/// strict: the flows endpoint rejects malformed `since` with a 400 instead of
/// guessing. Leap seconds are accepted as `:60` and rolled into the next
/// minute, matching how every other consumer treats them.
#[must_use]
pub fn parse_rfc3339_ms(value: &str) -> Option<u64> {
    let bytes = value.as_bytes();
    // Fixed prefix: 10 characters of date, 'T', 8 of time — 19 minimum,
    // which also keeps every slice below in bounds.
    if bytes.len() < 19 || !bytes[..4].iter().all(u8::is_ascii_digit) {
        return None;
    }
    if bytes[4] != b'-' || bytes[7] != b'-' || bytes[10] != b'T' {
        return None;
    }
    if !bytes[..10]
        .iter()
        .enumerate()
        .all(|(i, b)| i == 4 || i == 7 || b.is_ascii_digit())
        || !bytes[11..19]
            .iter()
            .enumerate()
            .all(|(i, b)| i == 2 || i == 5 || b.is_ascii_digit())
    {
        return None;
    }

    let year: i64 = value[0..4].parse().ok()?;
    let month: u32 = value[5..7].parse().ok()?;
    let day: u32 = value[8..10].parse().ok()?;
    let hour: u32 = value[11..13].parse().ok()?;
    let minute: u32 = value[14..16].parse().ok()?;
    let second: u32 = value[17..19].parse().ok()?;
    if !(1..=12).contains(&month) || day == 0 || day > days_in_month(year, month) {
        return None;
    }
    if hour > 23 || minute > 59 || second > 60 {
        return None;
    }

    // Optional fractional seconds: '.' followed by 1+ digits.
    let mut rest = &value[19..];
    let mut frac_ms: u64 = 0;
    if let Some(stripped) = rest.strip_prefix('.') {
        let digits: String = stripped.chars().take_while(char::is_ascii_digit).collect();
        if digits.is_empty() {
            return None;
        }
        // Millisecond precision is all we store; extra digits are truncated.
        let mut pad = digits.clone();
        pad.truncate(3);
        while pad.len() < 3 {
            pad.push('0');
        }
        frac_ms = pad.parse().ok()?;
        rest = &stripped[digits.len()..];
    }

    // Suffix: 'Z' or '±HH:MM' offset; anything else is rejected.
    let offset_secs: i64 = match rest {
        "" | "Z" | "z" => 0,
        _ if rest.len() == 6 && (rest.starts_with('+') || rest.starts_with('-')) => {
            let sign = if rest.starts_with('-') { -1 } else { 1 };
            // Shape: sign HH ':' MM — the colon must sit at index 3.
            if rest.as_bytes()[3] != b':'
                || !rest[1..3].bytes().all(|b| b.is_ascii_digit())
                || !rest[4..6].bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            let oh: u32 = rest[1..3].parse().ok()?;
            let om: u32 = rest[4..6].parse().ok()?;
            if oh > 23 || om > 59 {
                return None;
            }
            sign * (oh as i64 * 3600 + om as i64 * 60)
        }
        _ => return None,
    };

    // Days from the civil epoch (Howard Hinnant's algorithm — exact for the
    // whole proleptic Gregorian calendar, no library needed).
    let mut y = year;
    let mut m = month as i64;
    if m <= 2 {
        y -= 1;
        m += 12;
    }
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let doy = (153 * (m - 3) + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;

    let epoch_secs =
        days * 86_400 + hour as i64 * 3600 + minute as i64 * 60 + second as i64 - offset_secs;
    if epoch_secs < 0 {
        return None;
    }
    Some(epoch_secs as u64 * 1000 + frac_ms)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0;
            if leap { 29 } else { 28 }
        }
        _ => 0,
    }
}

// ---------------------------------------------------------------------------
// capture service — lifecycle, threads, honest failure
// ---------------------------------------------------------------------------

/// Locks a mutex, recovering from poisoning: a panic in the aggregator must
/// not take the whole API down with it.
fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Snapshot of the capture state, served at `/v1/capture/status`.
#[derive(Debug, Serialize)]
pub struct CaptureStatus {
    pub running: bool,
    pub interface: Option<String>,
    /// RFC3339 UTC, set when the current session started.
    pub started_at: Option<String>,
    /// Frames read off the wire since the session started.
    pub frames_seen: u64,
    /// Frames the aggregator could not keep up with — reported, never hidden.
    pub frames_dropped: u64,
    /// Frames that could not be parsed into metadata (malformed/truncated).
    pub parse_errors: u64,
    pub flows: usize,
    pub flows_evicted: u64,
    pub max_flows: usize,
    pub visibility_note: &'static str,
}

/// Owns the capture session: a reader thread, an aggregator thread, and the
/// bounded flow table both feed and read from. Never persists anything.
pub struct CaptureService {
    flows: Arc<Mutex<FlowTable>>,
    /// L2 anomaly ring (Phase 5), fed by the same aggregator thread.
    /// Bounded and in-memory only — the engine never persists.
    anomalies: Arc<Mutex<AnomalyTracker>>,
    stop: Arc<AtomicBool>,
    running: AtomicBool,
    interface: Mutex<Option<String>>,
    started_at: Mutex<Option<String>>,
    /// Host IPv4, resolved at start — drives the out/in/segment direction.
    host_ip: Mutex<Option<Ipv4Addr>>,
    frames_seen: Arc<AtomicU64>,
    frames_dropped: Arc<AtomicU64>,
    parse_errors: Arc<AtomicU64>,
    reader: Mutex<Option<std::thread::JoinHandle<()>>>,
    aggregator: Mutex<Option<std::thread::JoinHandle<()>>>,
}

impl CaptureService {
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self {
            flows: Arc::new(Mutex::new(FlowTable::new())),
            anomalies: Arc::new(Mutex::new(AnomalyTracker::new())),
            stop: Arc::new(AtomicBool::new(false)),
            running: AtomicBool::new(false),
            interface: Mutex::new(None),
            started_at: Mutex::new(None),
            host_ip: Mutex::new(None),
            frames_seen: Arc::new(AtomicU64::new(0)),
            frames_dropped: Arc::new(AtomicU64::new(0)),
            parse_errors: Arc::new(AtomicU64::new(0)),
            reader: Mutex::new(None),
            aggregator: Mutex::new(None),
        })
    }

    /// Starts a capture session. `interface` defaults to the interface that
    /// owns the default route (Profile B: the one Ethernet interface).
    ///
    /// Fails honestly — unknown interface, missing `CAP_NET_RAW`, device
    /// errors — with the reason in the message. Never pretends to capture.
    ///
    /// # Errors
    ///
    /// When already running, the interface is unknown, or the datalink
    /// channel cannot be opened (e.g. no `CAP_NET_RAW`).
    pub fn start(&self, interface: Option<String>) -> Result<CaptureStatus, String> {
        if self.running.load(Ordering::Acquire) {
            let current = lock(&self.interface).clone().unwrap_or_default();
            return Err(format!(
                "capture is already running on `{current}`; stop it first"
            ));
        }

        let info = portwatch_core::netinfo::collect();
        let iface = interface
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .or_else(|| info.default_gateway.as_ref().map(|g| g.interface.clone()))
            .ok_or_else(|| {
                "no capture interface: none requested and no default-route interface known"
                    .to_string()
            })?;

        // Open the channel before flipping any state: without CAP_NET_RAW or
        // with an unknown interface this fails here, and nothing started.
        let source = PnetFrameSource::open(&iface)
            .map_err(|e| format!("cannot open capture channel on `{iface}`: {e}"))?;

        // Fresh session state: new flow table and anomaly ring, zeroed
        // counters. Nothing carries over from a previous session.
        *lock(&self.flows) = FlowTable::new();
        *lock(&self.anomalies) = AnomalyTracker::new();
        self.frames_seen.store(0, Ordering::Relaxed);
        self.frames_dropped.store(0, Ordering::Relaxed);
        self.parse_errors.store(0, Ordering::Relaxed);
        self.stop.store(false, Ordering::Release);
        *lock(&self.interface) = Some(iface.clone());
        *lock(&self.started_at) = Some(portwatch_core::time::now_rfc3339());
        *lock(&self.host_ip) = info.local_ip;

        let (tx, mut rx) = mpsc::channel(CHANNEL_DEPTH);
        let stop = Arc::clone(&self.stop);
        let seen = Arc::clone(&self.frames_seen);
        let dropped = Arc::clone(&self.frames_dropped);
        let parse_errors = Arc::clone(&self.parse_errors);
        let reader = std::thread::Builder::new()
            .name("homelan-capture-reader".to_string())
            .spawn(move || {
                let mut source = source;
                let mut buf = vec![0u8; 65_536];
                while !stop.load(Ordering::Relaxed) {
                    match source.read_frame(&mut buf) {
                        Ok(len) => {
                            seen.fetch_add(1, Ordering::Relaxed);
                            // L2 identity for the anomaly detectors — pulled
                            // here, on the reader, so the channel only ever
                            // carries small values. Under aggregator
                            // backpressure a frame is dropped as a whole,
                            // flows and observations together, and counted.
                            let observation = anomaly::extract(&buf[..len]);
                            match parse_frame(&buf[..len]) {
                                Some(meta) => {
                                    if tx.try_send((meta, observation, now_ms())).is_err() {
                                        // Aggregator behind: drop and count.
                                        dropped.fetch_add(1, Ordering::Relaxed);
                                    }
                                }
                                None => {
                                    parse_errors.fetch_add(1, Ordering::Relaxed);
                                }
                            }
                        }
                        // Read deadline passed with no frame: re-check stop.
                        Err(e) if e.kind() == io::ErrorKind::TimedOut => continue,
                        // Device/channel error: end the session honestly.
                        Err(_) => break,
                    }
                }
                // `tx` drops here; the aggregator's `blocking_recv` ends with it.
            })
            .map_err(|e| format!("cannot spawn capture reader: {e}"))?;

        let flows = Arc::clone(&self.flows);
        let anomalies = Arc::clone(&self.anomalies);
        let aggregator = std::thread::Builder::new()
            .name("homelan-capture-aggregator".to_string())
            .spawn(move || {
                // `blocking_recv` is for threads outside the tokio runtime;
                // it ends with `None` when the reader's sender drops.
                while let Some((meta, observation, ts)) = rx.blocking_recv() {
                    lock(&flows).record(&meta, ts);
                    if let Some(observation) = observation {
                        lock(&anomalies).record(&observation, ts);
                    }
                }
            });

        let aggregator = match aggregator {
            Ok(aggregator) => aggregator,
            Err(e) => {
                // No aggregator to feed: signal the reader, let it finish,
                // and fail honestly without leaving a thread behind.
                self.stop.store(true, Ordering::Release);
                let _ = reader.join();
                self.stop.store(false, Ordering::Release);
                return Err(format!("cannot spawn capture aggregator: {e}"));
            }
        };

        *lock(&self.reader) = Some(reader);
        *lock(&self.aggregator) = Some(aggregator);
        self.running.store(true, Ordering::Release);
        Ok(self.status())
    }

    /// Stops the current session. Blocks until both threads have finished —
    /// at most one read deadline (~250 ms) plus the drain of the pending
    /// frames. The final status is returned so the caller sees the totals.
    ///
    /// # Errors
    ///
    /// When no capture is running.
    pub fn stop(&self) -> Result<CaptureStatus, String> {
        if !self.running.load(Ordering::Acquire) {
            return Err("capture is not running".to_string());
        }
        self.stop.store(true, Ordering::Release);
        if let Some(reader) = lock(&self.reader).take() {
            let _ = reader.join();
        }
        if let Some(aggregator) = lock(&self.aggregator).take() {
            let _ = aggregator.join();
        }
        self.running.store(false, Ordering::Release);
        Ok(self.status())
    }

    /// Current status snapshot — safe to call at any time, running or not.
    #[must_use]
    pub fn status(&self) -> CaptureStatus {
        let table = lock(&self.flows);
        CaptureStatus {
            running: self.running.load(Ordering::Acquire),
            interface: lock(&self.interface).clone(),
            started_at: lock(&self.started_at).clone(),
            frames_seen: self.frames_seen.load(Ordering::Relaxed),
            frames_dropped: self.frames_dropped.load(Ordering::Relaxed),
            parse_errors: self.parse_errors.load(Ordering::Relaxed),
            flows: table.len(),
            flows_evicted: table.evicted(),
            max_flows: MAX_FLOWS,
            visibility_note: VISIBILITY_NOTE,
        }
    }

    /// Flow rows for `/v1/flows`, newest first, bounded by `limit`.
    #[must_use]
    pub fn flows(&self, since_ms: Option<u64>, limit: usize) -> Vec<FlowOut> {
        let host_ip = *lock(&self.host_ip);
        lock(&self.flows).snapshot(host_ip, since_ms, limit)
    }

    /// Anomaly findings for `/v1/anomalies`, oldest first, bounded by
    /// `anomaly::MAX_ANOMALIES`. Every row is a suspicion carrying a
    /// confidence label — never a confirmed-attack claim (audit §14.8).
    #[must_use]
    pub fn anomalies(&self) -> Vec<AnomalyOut> {
        lock(&self.anomalies).snapshot()
    }
}

// ---------------------------------------------------------------------------
// tests — synthetic frames only; nothing here needs CAP_NET_RAW or a network
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn eth_frame(dst: [u8; 6], src: [u8; 6], ether_type: u16, payload: &[u8]) -> Vec<u8> {
        let mut frame = Vec::with_capacity(Ethernet2Header::LEN + payload.len());
        frame.extend_from_slice(&dst);
        frame.extend_from_slice(&src);
        frame.extend_from_slice(&ether_type.to_be_bytes());
        frame.extend_from_slice(payload);
        frame
    }

    fn ipv4(protocol: IpNumber, src: [u8; 4], dst: [u8; 4], payload_len: u16) -> Ipv4Header {
        Ipv4Header::new(payload_len, 64, protocol, src, dst).expect("valid ipv4 header")
    }

    const MAC_A: [u8; 6] = [0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff];
    const MAC_B: [u8; 6] = [0x00, 0x11, 0x22, 0x33, 0x44, 0x55];

    fn tcp_frame() -> Vec<u8> {
        let ip = ipv4(IpNumber::TCP, [192, 168, 1, 10], [192, 168, 1, 1], 20);
        let tcp = TcpHeader::new(51_000, 443, 1, 64_240);
        let mut payload = ip.to_bytes().to_vec();
        payload.extend_from_slice(&tcp.to_bytes());
        eth_frame(MAC_B, MAC_A, 0x0800, &payload)
    }

    fn udp_frame(dst_ip: [u8; 4], src_port: u16, dst_port: u16) -> Vec<u8> {
        let udp = UdpHeader::without_ipv4_checksum(src_port, dst_port, 0).expect("valid udp");
        let ip = ipv4(IpNumber::UDP, [192, 168, 1, 10], dst_ip, 8);
        let mut payload = ip.to_bytes().to_vec();
        payload.extend_from_slice(&udp.to_bytes());
        eth_frame(MAC_B, MAC_A, 0x0800, &payload)
    }

    fn arp_frame(op: u16, sha: [u8; 6], spa: [u8; 4], tha: [u8; 6], tpa: [u8; 4]) -> Vec<u8> {
        let mut payload = Vec::new();
        payload.extend_from_slice(&1u16.to_be_bytes()); // hardware type: Ethernet
        payload.extend_from_slice(&0x0800u16.to_be_bytes()); // protocol type: IPv4
        payload.push(6); // hardware size: Ethernet MAC
        payload.push(4); // protocol size: IPv4
        payload.extend_from_slice(&op.to_be_bytes());
        payload.extend_from_slice(&sha);
        payload.extend_from_slice(&spa);
        payload.extend_from_slice(&tha);
        payload.extend_from_slice(&tpa);
        eth_frame([0xff; 6], MAC_A, 0x0806, &payload)
    }

    #[test]
    fn parses_tcp_frame_into_flow_metadata() {
        let meta = parse_frame(&tcp_frame()).expect("tcp frame parses");
        assert_eq!(meta.src_ip, Some(Ipv4Addr::new(192, 168, 1, 10)));
        assert_eq!(meta.dst_ip, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(meta.proto, 6);
        assert_eq!(meta.src_port, Some(51_000));
        assert_eq!(meta.dst_port, Some(443));
        assert!(!meta.broadcast);
        assert_eq!(meta.bytes, (14 + 20 + 20) as u64);
    }

    #[test]
    fn parses_udp_frame_and_flags_multicast() {
        // mDNS: 224.0.0.251 is multicast — flagged broadcast for honesty.
        let meta = parse_frame(&udp_frame([224, 0, 0, 251], 53_53, 53_53)).expect("udp parses");
        assert_eq!(meta.proto, 17);
        assert_eq!(meta.src_port, Some(53_53));
        assert_eq!(meta.dst_port, Some(53_53));
        assert!(meta.broadcast);
    }

    #[test]
    fn parses_arp_request_as_broadcast_with_addresses() {
        let frame = arp_frame(1, MAC_A, [192, 168, 1, 10], [0xff; 6], [192, 168, 1, 1]);
        let meta = parse_frame(&frame).expect("arp parses");
        assert_eq!(meta.src_ip, Some(Ipv4Addr::new(192, 168, 1, 10)));
        assert_eq!(meta.dst_ip, Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(meta.proto, 0);
        assert_eq!(meta.src_port, None);
        assert_eq!(meta.dst_port, None);
        assert!(meta.broadcast);
    }

    #[test]
    fn rejects_short_and_truncated_frames() {
        assert!(parse_frame(&[0u8; 13]).is_none()); // shorter than Ethernet header
        assert!(parse_frame(&eth_frame(MAC_B, MAC_A, 0x0800, &[0u8; 3])).is_none()); // no IPv4 header
        let mut truncated = tcp_frame();
        truncated.truncate(20); // mid-IPv4-header
        assert!(parse_frame(&truncated).is_none());
    }

    #[test]
    fn unwraps_single_vlan_tag() {
        let ip = ipv4(IpNumber::TCP, [10, 0, 30, 4], [10, 0, 30, 1], 20);
        let tcp = TcpHeader::new(40_000, 80, 7, 501);
        let mut inner = ip.to_bytes().to_vec();
        inner.extend_from_slice(&tcp.to_bytes());
        // TCI for VLAN 100, priority 0 — then the inner EtherType.
        let mut payload = vec![0x00, 0x64];
        payload.extend_from_slice(&0x0800u16.to_be_bytes());
        payload.extend_from_slice(&inner);
        let meta = parse_frame(&eth_frame(MAC_B, MAC_A, 0x8100, &payload)).expect("vlan parses");
        assert_eq!(meta.src_ip, Some(Ipv4Addr::new(10, 0, 30, 4)));
        assert_eq!(meta.dst_port, Some(80));
    }

    #[test]
    fn unwraps_q_in_q_tags() {
        let ip = ipv4(IpNumber::UDP, [172, 16, 0, 2], [172, 16, 0, 9], 8);
        let udp = UdpHeader::without_ipv4_checksum(67, 68, 0).expect("valid udp");
        let mut inner = ip.to_bytes().to_vec();
        inner.extend_from_slice(&udp.to_bytes());

        let mut mid = vec![0x00, 0x0a]; // TCI, VLAN 10
        mid.extend_from_slice(&0x0800u16.to_be_bytes());
        mid.extend_from_slice(&inner);

        let mut outer = vec![0x00, 0x01]; // TCI, VLAN 1 (service tag)
        outer.extend_from_slice(&0x8100u16.to_be_bytes());
        outer.extend_from_slice(&mid);

        let meta = parse_frame(&eth_frame(MAC_B, MAC_A, 0x88a8, &outer)).expect("qinq parses");
        assert_eq!(meta.proto, 17);
        assert_eq!(meta.src_port, Some(67)); // DHCP server -> client
        assert_eq!(meta.dst_port, Some(68));
    }

    #[test]
    fn counts_non_ipv4_frames_without_a_flow_key() {
        // IPv6 ethertype: counted at frame level, no IPv4 endpoints.
        let frame = eth_frame(MAC_B, MAC_A, 0x86dd, &[0x60; 40]);
        let meta = parse_frame(&frame).expect("frame parses at L2");
        assert_eq!(meta.src_ip, None);
        assert_eq!(meta.dst_ip, None);
        assert_eq!(meta.bytes, (14 + 40) as u64);
    }

    fn meta(src_port: u16) -> FrameMeta {
        FrameMeta {
            src_ip: Some(Ipv4Addr::new(192, 168, 1, 10)),
            dst_ip: Some(Ipv4Addr::new(142, 250, 1, 1)),
            proto: 6,
            src_port: Some(src_port),
            dst_port: Some(443),
            bytes: 54,
            broadcast: false,
        }
    }

    #[test]
    fn aggregates_repeated_flows() {
        let mut table = FlowTable::with_max(16);
        let frame = tcp_frame();
        for _ in 0..3 {
            let m = parse_frame(&frame).expect("tcp frame parses");
            table.record(&m, 1_000);
        }
        let rows = table.snapshot(None, None, 10);
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].packets, 3);
        assert_eq!(rows[0].bytes, 3 * 54);
        assert_eq!(rows[0].service, Some("https"));
        // Host IP unknown until start() resolves it: everything is "segment".
        assert_eq!(rows[0].direction, "segment");
        assert_eq!(rows[0].first_at, rows[0].last_at);
    }

    #[test]
    fn computes_direction_against_host_ip() {
        let mut table = FlowTable::with_max(16);
        let m = parse_frame(&tcp_frame()).expect("tcp frame parses");
        table.record(&m, 5_000);

        let out = table.snapshot(Some(Ipv4Addr::new(192, 168, 1, 10)), None, 10);
        assert_eq!(out[0].direction, "out");
        let inbound = table.snapshot(Some(Ipv4Addr::new(192, 168, 1, 1)), None, 10);
        assert_eq!(inbound[0].direction, "in");
        let other = table.snapshot(Some(Ipv4Addr::new(192, 168, 9, 9)), None, 10);
        assert_eq!(other[0].direction, "segment");
    }

    #[test]
    fn evicts_oldest_flow_past_capacity() {
        let mut table = FlowTable::with_max(2);
        for (port, ts) in [(1_001u16, 100u64), (1_002, 200), (1_003, 300), (1_004, 400)] {
            table.record(&meta(port), ts);
        }
        assert_eq!(table.len(), 2);
        assert_eq!(table.evicted(), 2);
        let rows = table.snapshot(None, None, 10);
        let ports: Vec<u16> = rows.iter().filter_map(|r| r.src_port).collect();
        assert!(ports.contains(&1_003) && ports.contains(&1_004));
    }

    #[test]
    fn since_filter_and_limit() {
        let mut table = FlowTable::with_max(16);
        table.record(&meta(2_001), 1_000); // older
        table.record(&meta(2_002), 9_000); // newer
        table.record(&meta(2_003), 11_000); // newest (whole seconds apart)

        let rows = table.snapshot(None, Some(5_000), 10);
        assert_eq!(rows.len(), 2);
        // Newest last_seen first (RFC3339 strings sort chronologically).
        assert_eq!(rows[0].src_port, Some(2_003));
        assert_eq!(rows[1].src_port, Some(2_002));

        let capped = table.snapshot(None, None, 1);
        assert_eq!(capped.len(), 1);
        assert_eq!(capped[0].src_port, Some(2_003));
    }

    #[test]
    fn frames_without_ipv4_endpoints_are_skipped() {
        let mut table = FlowTable::with_max(16);
        let l2_only = FrameMeta {
            src_ip: None,
            dst_ip: None,
            proto: 0,
            src_port: None,
            dst_port: None,
            bytes: 64,
            broadcast: true,
        };
        table.record(&l2_only, 1);
        assert_eq!(table.len(), 0);
    }

    #[test]
    fn service_guess_covers_known_ports_only() {
        assert_eq!(service_for(None, Some(53)), Some("dns"));
        assert_eq!(service_for(Some(67), None), Some("dhcp"));
        assert_eq!(service_for(Some(53_53), None), Some("mdns"));
        assert_eq!(service_for(None, Some(1900)), Some("ssdp"));
        assert_eq!(service_for(Some(443), Some(8080)), Some("https"));
        // Unknown ports stay unlabelled rather than becoming "other".
        assert_eq!(service_for(Some(12_345), Some(54_321)), None);
        assert_eq!(service_for(None, None), None);
    }

    #[test]
    fn parses_rfc3339_with_offsets_and_fractions() {
        // 2024-02-29T12:00:00Z — leap day, known epoch value.
        let base = 1_709_208_000_000u64;
        assert_eq!(parse_rfc3339_ms("2024-02-29T12:00:00Z"), Some(base));
        assert_eq!(parse_rfc3339_ms("2024-02-29T12:00:00z"), Some(base));
        assert_eq!(parse_rfc3339_ms("2024-02-29T12:00:00"), Some(base)); // bare: treated as UTC
        assert_eq!(parse_rfc3339_ms("2024-02-29T14:00:00+02:00"), Some(base));
        assert_eq!(parse_rfc3339_ms("2024-02-29T09:00:00-03:00"), Some(base));
        assert_eq!(
            parse_rfc3339_ms("2024-02-29T12:00:00.250Z"),
            Some(base + 250)
        );
        // Extra precision is truncated to milliseconds, not rejected.
        assert_eq!(
            parse_rfc3339_ms("2024-02-29T12:00:00.123456Z"),
            Some(base + 123)
        );
    }

    #[test]
    fn rejects_malformed_rfc3339() {
        assert_eq!(parse_rfc3339_ms("not-a-timestamp"), None);
        assert_eq!(parse_rfc3339_ms("2023-02-29T00:00:00Z"), None); // not a leap year
        assert_eq!(parse_rfc3339_ms("2024-02-30T00:00:00Z"), None); // day past end of month
        assert_eq!(parse_rfc3339_ms("2024-13-01T00:00:00Z"), None); // month 13
        assert_eq!(parse_rfc3339_ms("2024-02-29T24:00:00Z"), None); // hour 24
        assert_eq!(parse_rfc3339_ms("2024-02-29 12:00:00Z"), None); // space, not T
        assert_eq!(parse_rfc3339_ms("2024-02-29T12:00Z"), None); // truncated
        assert_eq!(parse_rfc3339_ms("2024-02-29T12:00:00+02:75"), None); // bad offset minutes
        assert_eq!(parse_rfc3339_ms("2024-02-29T12:00:00Z junk"), None); // trailing junk
        assert_eq!(parse_rfc3339_ms("2024-02-29T12:00:00.Z"), None); // fraction without digits
    }

    #[test]
    fn accepts_leap_second() {
        // 11:59:60 rolls into the next minute: equals 12:00:00 exactly.
        let base = 1_709_208_000_000u64; // 2024-02-29T12:00:00Z
        assert_eq!(parse_rfc3339_ms("2024-02-29T11:59:60Z"), Some(base));
    }

    #[test]
    fn start_with_unknown_interface_fails_honestly() {
        let service = CaptureService::new();
        let err = service
            .start(Some("definitely-not-an-interface".to_string()))
            .expect_err("bogus interface must fail, never pretend to capture");
        assert!(err.contains("definitely-not-an-interface"), "got: {err}");
        assert!(!service.status().running);
    }

    #[test]
    fn stop_without_start_fails() {
        let service = CaptureService::new();
        let err = service
            .stop()
            .expect_err("stop without a session must fail");
        assert!(err.contains("not running"), "got: {err}");
    }

    #[test]
    fn idle_status_is_honest() {
        let service = CaptureService::new();
        let status = service.status();
        assert!(!status.running);
        assert_eq!(status.interface, None);
        assert_eq!(status.started_at, None);
        assert_eq!(status.frames_seen, 0);
        assert_eq!(status.frames_dropped, 0);
        assert_eq!(status.parse_errors, 0);
        assert_eq!(status.flows, 0);
        assert_eq!(status.flows_evicted, 0);
        assert_eq!(status.max_flows, MAX_FLOWS);
        assert!(!status.visibility_note.is_empty());
        assert!(service.flows(None, 100).is_empty());
    }
}
