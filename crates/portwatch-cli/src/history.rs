//! Persistent scan history for the CLI: JSON storage on disk and change
//! detection between consecutive scans. The data type (`DeviceEntry`) lives
//! in the core library; the storage format is a CLI concern (the resident
//! engine and dashboard use SQLite instead).

use portwatch_core::discovery::DeviceEntry;
use portwatch_core::error::{Error, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

/// How many scans to keep in the history file (oldest are dropped).
pub const MAX_STORED_SCANS: usize = 100;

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

fn index_by_ip(devices: &[DeviceEntry]) -> BTreeMap<Ipv4Addr, DeviceEntry> {
    let mut map = BTreeMap::new();
    for device in devices {
        // First occurrence wins on duplicates.
        map.entry(device.ip).or_insert_with(|| device.clone());
    }
    map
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
                vendor: None,
                mac_local: None,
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
}
