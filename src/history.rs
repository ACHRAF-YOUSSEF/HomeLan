//! Persistent scan history: data model, JSON storage, and change detection
//! between consecutive scans.

use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

/// How many scans to keep in the history file (oldest are dropped).
pub const MAX_STORED_SCANS: usize = 100;

/// One discovered device. `hostname` and `mac` stay optional because hosts on
/// a network do not always advertise both.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceEntry {
    pub ip: Ipv4Addr,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hostname: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mac: Option<String>,
}

impl DeviceEntry {
    /// Creates a bare entry; enrichment fills the optional fields later.
    #[must_use]
    pub fn new(ip: Ipv4Addr) -> Self {
        Self {
            ip,
            hostname: None,
            mac: None,
        }
    }
}

/// A single scan result stored in the history file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanRecord {
    /// RFC 3339 UTC timestamp of when the scan ran.
    pub timestamp: String,
    /// Subnet string this scan targeted, e.g. `192.168.1.0/24`.
    pub subnet: String,
    pub devices: Vec<DeviceEntry>,
}

/// The whole on-disk history document.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct History {
    pub scans: Vec<ScanRecord>,
}

impl History {
    /// Appends a scan record, trimming the oldest entries once the cap is
    /// exceeded.
    pub fn push_scan(&mut self, record: ScanRecord) {
        if self.scans.len() >= MAX_STORED_SCANS {
            let excess = self.scans.len().saturating_sub(MAX_STORED_SCANS - 1);
            self.scans.drain(0..excess);
        }
        self.scans.push(record);
    }

    /// Most recent scan, if any.
    #[must_use]
    pub fn latest(&self) -> Option<&ScanRecord> {
        self.scans.last()
    }
}

/// Path of the history file: `$HOME/.local/share/portwatch/history.json`,
/// falling back to `./portwatch_history.json` when `$HOME` is unavailable.
#[must_use]
pub fn default_history_path() -> PathBuf {
    match std::env::var_os("HOME") {
        Some(home) => Path::new(&home).join(".local/share/portwatch/history.json"),
        None => PathBuf::from("portwatch_history.json"),
    }
}

/// Reads the history file. A missing file yields an empty history; a file
/// that exists but cannot be parsed is reported as [`Error::ParseHistory`] so
/// corruption is never silently overwritten.
pub fn load_history(path: &Path) -> Result<History> {
    match std::fs::read_to_string(path) {
        Ok(text) => serde_json::from_str(&text).map_err(|source| Error::ParseHistory {
            path: path.to_path_buf(),
            source,
        }),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(History::default()),
        Err(source) => Err(Error::ReadHistory {
            path: path.to_path_buf(),
            source,
        }),
    }
}

/// Writes the history file as pretty-printed JSON with a trailing newline,
/// creating parent directories when needed.
pub fn save_history(path: &Path, history: &History) -> Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|source| Error::WriteHistory {
            path: path.to_path_buf(),
            source,
        })?;
    }

    let text = serde_json::to_string_pretty(history).map_err(|source| Error::WriteHistory {
        path: path.to_path_buf(),
        // Serialization cannot fail for this model; surface any codec error as
        // an invalid-data IO failure rather than widening the error enum.
        source: std::io::Error::new(std::io::ErrorKind::InvalidData, source),
    })?;
    std::fs::write(path, format!("{text}\n")).map_err(|source| Error::WriteHistory {
        path: path.to_path_buf(),
        source,
    })
}

/// Change detection between two device lists, compared by IP address.
#[derive(Debug, Default)]
pub struct ScanDiff {
    /// Present now, absent before.
    pub added: Vec<DeviceEntry>,
    /// Present before, absent now.
    pub removed: Vec<DeviceEntry>,
}

/// Computes the diff between an older and a newer device list. Entries are
/// returned sorted by IP for stable output; duplicate IPs within one side
/// keep their first occurrence.
#[must_use]
pub fn diff(old: &[DeviceEntry], new: &[DeviceEntry]) -> ScanDiff {
    let old_by_ip = index_by_ip(old);
    let new_by_ip = index_by_ip(new);

    let added: Vec<DeviceEntry> = new_by_ip
        .iter()
        .filter(|(ip, _)| !old_by_ip.contains_key(ip))
        .map(|(_, device)| device.clone())
        .collect();

    let removed: Vec<DeviceEntry> = old_by_ip
        .iter()
        .filter(|(ip, _)| !new_by_ip.contains_key(ip))
        .map(|(_, device)| device.clone())
        .collect();

    ScanDiff { added, removed }
}

fn index_by_ip(devices: &[DeviceEntry]) -> std::collections::BTreeMap<Ipv4Addr, DeviceEntry> {
    let mut map = std::collections::BTreeMap::new();
    for device in devices {
        // First occurrence wins on duplicates.
        map.entry(device.ip).or_insert_with(|| device.clone());
    }
    map
}

/// Current wall-clock time as an RFC 3339 UTC string.
#[must_use]
pub fn now_rfc3339() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        // Clock skew before the epoch: degrade to t=0 rather than panic.
        .unwrap_or(0);
    unix_to_rfc3339(seconds)
}

/// Converts a Unix timestamp (seconds since the epoch, possibly negative)
/// into an RFC 3339 UTC string such as `2033-05-18T03:33:20Z`.
///
/// Hand-rolled on purpose: no `chrono` dependency is needed for a single
/// conversion per scan. The calendar maths uses floor division so negative
/// timestamps (pre-epoch) behave sanely too; leap seconds are ignored, as RFC
/// 3339 requires them to be.
#[must_use]
pub fn unix_to_rfc3339(seconds: i64) -> String {
    let days = seconds.div_euclid(86_400);
    let rem = seconds.rem_euclid(86_400);
    let (year, month, day) = year_month_day(days);

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year,
        month,
        day,
        rem / 3_600,
        (rem % 3_600) / 60,
        rem % 60
    )
}

/// Days from 1970-01-01 to January 1st of year `y` (proleptic Gregorian).
fn start_of_year(y: i64) -> i64 {
    let leap_upto = |n: i64| n.div_euclid(4) - n.div_euclid(100) + n.div_euclid(400);
    (y - 1970) * 365 + leap_upto(y - 1) - leap_upto(1969)
}

fn is_leap(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
}

/// Converts a day offset since the Unix epoch into `(year, month, day)`.
fn year_month_day(days: i64) -> (i64, u32, u32) {
    // Rough guess that can be off by at most one year; correct it below.
    let mut year = 1970 + days.div_euclid(365);
    while start_of_year(year + 1) <= days {
        year += 1;
    }
    while start_of_year(year) > days {
        year -= 1;
    }

    let day_of_year = days - start_of_year(year); // zero-based
    let month_lengths: [i64; 12] = if is_leap(year) {
        [31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    } else {
        [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    };

    // Cumulative month starts; find the last month whose start <= day.
    let mut month = 0usize;
    let mut cumulative = 0i64;
    for (index, length) in month_lengths.iter().enumerate() {
        if day_of_year >= cumulative + *length && index < 11 {
            cumulative += *length;
            month = index + 1;
        } else {
            break;
        }
    }

    let mut month_start = 0i64;
    for length in &month_lengths[..month] {
        month_start += length;
    }

    (
        year,
        u32::try_from(month + 1).unwrap_or(1),
        (day_of_year - month_start) as u32 + 1,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn device(ip: Ipv4Addr) -> DeviceEntry {
        DeviceEntry::new(ip)
    }

    #[test]
    fn diff_detects_added_and_removed() {
        let old = vec![
            device(Ipv4Addr::new(1, 1, 1, 1)),
            device(Ipv4Addr::new(2, 2, 2, 2)),
        ];
        let new = vec![
            device(Ipv4Addr::new(2, 2, 2, 2)),
            device(Ipv4Addr::new(3, 3, 3, 3)),
        ];

        let diff = diff(&old, &new);
        assert_eq!(diff.added, vec![device(Ipv4Addr::new(3, 3, 3, 3))]);
        assert_eq!(diff.removed, vec![device(Ipv4Addr::new(1, 1, 1, 1))]);
    }

    #[test]
    fn diff_empty_when_identical() {
        let devices = vec![
            device(Ipv4Addr::new(10, 0, 0, 5)),
            device(Ipv4Addr::new(10, 0, 0, 9)),
        ];
        let diff = diff(&devices, &devices);
        assert!(diff.added.is_empty() && diff.removed.is_empty());
    }

    #[test]
    fn history_round_trips_through_json() {
        let mut history = History::default();
        history.push_scan(ScanRecord {
            timestamp: "2033-05-18T03:33:20Z".to_string(),
            subnet: "192.168.1.0/24".to_string(),
            devices: vec![DeviceEntry {
                ip: Ipv4Addr::new(192, 168, 1, 7),
                hostname: Some("printer.local".to_string()),
                mac: None,
            }],
        });

        let dir = std::env::temp_dir().join(format!(
            "portwatch-history-roundtrip-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&dir).unwrap_or_default();
        let path = dir.join("history.json");
        save_history(&path, &history).unwrap_or_else(|e| panic!("save failed: {e}"));

        let loaded = load_history(&path).unwrap_or_else(|e| panic!("load failed: {e}"));
        assert_eq!(loaded, history);
        // Pretty-printed with a trailing newline.
        let text = std::fs::read_to_string(&path).unwrap_or_default();
        assert!(text.ends_with('\n'));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn missing_history_file_is_empty_not_error() {
        let path =
            std::env::temp_dir().join(format!("portwatch-missing-{}.json", std::process::id()));
        std::fs::remove_file(&path).ok();
        assert_eq!(load_history(&path).unwrap(), History::default());
    }

    #[test]
    fn corrupt_history_file_errors_loudly() {
        let path =
            std::env::temp_dir().join(format!("portwatch-corrupt-{}.json", std::process::id()));
        std::fs::write(&path, "{ not json").unwrap_or_else(|e| panic!("fixture write failed: {e}"));

        let err = load_history(&path).expect_err("corrupt file must error");
        assert!(matches!(&err, Error::ParseHistory { .. }));

        std::fs::remove_file(&path).ok();
    }

    #[test]
    fn push_scan_trims_oldest_entries() {
        let mut history = History::default();
        for i in 0..(MAX_STORED_SCANS + 5) {
            history.push_scan(ScanRecord {
                timestamp: format!("t{i}"),
                subnet: "192.168.0.0/24".to_string(),
                devices: vec![],
            });
        }

        assert_eq!(history.scans.len(), MAX_STORED_SCANS);
        assert_eq!(
            history.scans.first().map(|s| s.timestamp.as_str()),
            Some("t5")
        );
    }

    #[test]
    fn timestamp_conversion_matches_known_values() {
        // Fixtures verified against GNU coreutils `date -u -d @<secs>`.
        assert_eq!(unix_to_rfc3339(0), "1970-01-01T00:00:00Z");
        assert_eq!(unix_to_rfc3339(1_000_000), "1970-01-12T13:46:40Z");
        assert_eq!(unix_to_rfc3339(2_000_000_000), "2033-05-18T03:33:20Z");
    }

    #[test]
    fn timestamp_handles_leap_day_and_pre_epoch() {
        // 2024-01-07T00:00:00Z was verified with GNU date.
        assert_eq!(unix_to_rfc3339(86_400 * 19_729), "2024-01-07T00:00:00Z");

        // One second before the epoch.
        assert_eq!(unix_to_rfc3339(-1), "1969-12-31T23:59:59Z");

        // 2024-02-29 exists (leap year); 1900-02-29 does not. Anchor verified
        // with GNU date: `date -u -d @1709251199` -> 2024-02-29T23:59:59Z.
        assert_eq!(unix_to_rfc3339(1_709_251_199), "2024-02-29T23:59:59Z");
    }
}
