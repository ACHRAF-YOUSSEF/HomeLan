//! Offline IEEE OUI vendor lookup and locally-administered MAC detection.
//!
//! The vendor table is the IEEE MA-L registration (24-bit Organizationally
//! Unique Identifiers), vendored as a trimmed, sorted, deduplicated CSV at
//! `data/ieee-oui.csv`. Refresh it with `bun scripts/refresh-oui.ts`
//! (or `--check` to test for registry drift without writing).
//!
//! Scope decisions, stated honestly:
//!
//! - **MA-L only.** MA-M/MA-S assignments span more than 24 bits and cannot
//!   be matched by exact prefix without block arithmetic; the refresh script
//!   drops them.
//! - **First registration wins.** A handful of historic OUIs were reused
//!   (e.g. `08:00:30`); the registry lists them more than once and the
//!   refresh script keeps the earliest entry.
//! - A vendor hit identifies the MAC's *assigned registrant*, not necessarily
//!   the device's actual maker — OUI blocks are traded and vendors ship other
//!   companies' chips. The UI labels this field as a heuristic.
//! - The locally-administered bit (first octet & `0x02`) marks randomized or
//!   privately-assigned MACs — and also VMs and some enterprise gear. It is a
//!   strong signal, never a certainty.

use std::collections::BTreeMap;
use std::sync::LazyLock;

const OUI_CSV: &str = include_str!("../data/ieee-oui.csv");

/// Parsed 24-bit OUI → registrant name. Built once, on first lookup.
static VENDORS: LazyLock<BTreeMap<[u8; 3], String>> = LazyLock::new(build_vendor_table);

/// Parses one two-digit hex group into a byte.
fn hex_pair(part: &str) -> Option<u8> {
    let bytes = part.as_bytes();
    if bytes.len() != 2 {
        return None;
    }
    let nibble = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    };
    Some(nibble(bytes[0])? * 16 + nibble(bytes[1])?)
}

/// Parses `AABBCC` (six hex digits) into three bytes.
fn parse_hex24(hex: &str) -> Option<[u8; 3]> {
    Some([
        hex_pair(hex.get(0..2)?)?,
        hex_pair(hex.get(2..4)?)?,
        hex_pair(hex.get(4..6)?)?,
    ])
}

/// Parses a MAC of six hex octets separated by `:` or `-` (either case).
/// Returns the raw octet bytes; anything else is `None`.
fn parse_mac(mac: &str) -> Option<[u8; 6]> {
    let mut parts = mac.trim().split([':', '-']);
    let mut octets = [0u8; 6];
    for slot in octets.iter_mut() {
        *slot = hex_pair(parts.next()?)?;
    }
    // Exactly six octets and nothing trailing.
    if parts.next().is_some() {
        return None;
    }
    Some(octets)
}

/// Splits one `Assignment,"Organization Name"` CSV row into its two fields,
/// unquoting and unescaping (`""` → `"`) the name when it was quoted.
fn split_csv_line(line: &str) -> Option<(String, String)> {
    let comma = line.find(',')?;
    let oui = line[..comma].trim().to_string();
    let rest = line[comma + 1..].trim();
    if let Some(quoted) = rest.strip_prefix('"') {
        let mut name = String::with_capacity(quoted.len());
        let bytes = quoted.as_bytes();
        let mut index = 0;
        while index < bytes.len() {
            match bytes[index] {
                b'"' if bytes.get(index + 1) == Some(&b'"') => {
                    name.push('"');
                    index += 2;
                }
                b'"' => break, // closing quote; anything after it is ignored
                byte => {
                    name.push(byte as char); // UTF-8 passes through byte-wise
                    index += 1;
                }
            }
        }
        return Some((oui, name));
    }
    Some((oui, rest.to_string()))
}

fn build_vendor_table() -> BTreeMap<[u8; 3], String> {
    let mut table = BTreeMap::new();
    for line in OUI_CSV.lines().skip(1) {
        let Some((oui_hex, name)) = split_csv_line(line) else {
            continue;
        };
        // The refresh script validates every row; this is belt-and-braces.
        let Some(oui) = parse_hex24(&oui_hex) else {
            continue;
        };
        table.entry(oui).or_insert_with(|| name.to_string());
    }
    table
}

/// Returns the IEEE registrant for a MAC's first three octets, if known.
///
/// Accepts `:`- or `-`-separated MACs in either case. The result is a
/// heuristic (see module docs) — callers must label it as such.
#[must_use]
pub fn vendor_for(mac: &str) -> Option<&'static str> {
    let octets = parse_mac(mac)?;
    VENDORS
        .get(&[octets[0], octets[1], octets[2]])
        .map(String::as_str)
}

/// True when the MAC's locally-administered bit (first octet, `0x02`) is set.
///
/// This is the hallmark of randomized/private MACs (phones, laptops) and is
/// also set on VM interfaces and some enterprise hardware — a strong signal,
/// never proof. Invalid MACs return `false` (no claim either way).
#[must_use]
pub fn is_locally_administered(mac: &str) -> bool {
    parse_mac(mac).is_some_and(|octets| octets[0] & 0b0000_0010 != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Names verified against the IEEE registry when the database was vendored
    // (bun scripts/refresh-oui.ts --check re-verifies the file, not these).

    #[test]
    fn known_vendors_resolve() {
        assert_eq!(
            vendor_for("58:04:4F:12:34:56"),
            Some("TP-Link Systems Inc.")
        );
        assert_eq!(
            vendor_for("B8:27:EB:00:00:00"),
            Some("Raspberry Pi Foundation")
        );
        assert_eq!(vendor_for("00:16:CB:00:00:00"), Some("Apple, Inc."));
    }

    #[test]
    fn quoted_and_escaped_names_survive_parsing() {
        // The registry stores: UAB ""Teltonika Telematics""
        assert_eq!(
            vendor_for("38:8A:21:00:00:00"),
            Some("UAB \"Teltonika Telematics\"")
        );
    }

    #[test]
    fn separator_and_case_are_normalized() {
        assert_eq!(
            vendor_for("b8-27-eb-00-00-00"),
            vendor_for("B8:27:EB:00:00:00")
        );
        assert_eq!(
            vendor_for(" 58:04:4f:12:34:56 "),
            Some("TP-Link Systems Inc.")
        );
    }

    #[test]
    fn unknown_and_invalid_macs_return_none() {
        assert_eq!(vendor_for("FF:FF:FF:00:00:00"), None); // broadcast, never assigned
        assert_eq!(vendor_for(""), None);
        assert_eq!(vendor_for("not-a-mac"), None);
        assert_eq!(vendor_for("00:11:22:33:44"), None); // five octets
        assert_eq!(vendor_for("00:11:22:33:44:55:66"), None); // seven octets
        assert_eq!(vendor_for("00:112:22:33:44:55"), None); // bad octet width
        assert_eq!(vendor_for("GG:11:22:33:44:55"), None); // non-hex
    }

    #[test]
    fn locally_administered_bit_detection() {
        // Randomized-MAC style: second-least-significant bit of octet 0 set.
        assert!(is_locally_administered("02:00:00:00:00:00"));
        assert!(is_locally_administered("0A:BC:DE:F0:12:34"));
        assert!(is_locally_administered("8A:BC:DE:F0:12:34"));
        // Universally-administered examples stay false.
        assert!(!is_locally_administered("00:16:CB:00:00:00"));
        assert!(!is_locally_administered("B8:27:EB:00:00:00"));
        assert!(!is_locally_administered("58:04:4F:12:34:56"));
        // Invalid MACs make no claim.
        assert!(!is_locally_administered("garbage"));
    }

    #[test]
    fn table_covers_the_full_registry() {
        // Guards against accidentally vendoring a truncated file: the IEEE
        // MA-L registry has been above 30k entries for years.
        assert!(
            VENDORS.len() > 30_000,
            "OUI table suspiciously small: {}",
            VENDORS.len()
        );
    }

    #[test]
    fn parse_mac_accepts_exactly_six_octets() {
        assert_eq!(
            parse_mac("01:23:45:67:89:ab"),
            Some([0x01, 0x23, 0x45, 0x67, 0x89, 0xAB])
        );
        assert_eq!(
            parse_mac("01-23-45-67-89-AB"),
            Some([0x01, 0x23, 0x45, 0x67, 0x89, 0xAB])
        );
        assert_eq!(parse_mac("01:23:45:67:89:ab:"), None);
    }
}
