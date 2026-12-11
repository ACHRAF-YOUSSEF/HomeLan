//! IPv4 CIDR handling: parsing, membership tests and host enumeration.

use crate::error::{Error, Result};
use std::fmt;
use std::net::Ipv4Addr;
use std::str::FromStr;

/// A parsed IPv4 CIDR block such as `192.168.1.0/24`.
///
/// Host bits in the input are normalised away, so `192.168.1.57/24` is
/// accepted and reported with network `192.168.1.0`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cidr {
    network: u32,
    prefix_len: u8,
}

impl Cidr {
    /// Parses a CIDR block of the form `a.b.c.d/prefix`.
    ///
    /// # Errors
    ///
    /// Returns [`Error::InvalidSubnet`] when the input is not an IPv4
    /// address followed by `/` and a prefix in `0..=32`.
    pub fn parse(input: &str) -> Result<Self> {
        let (addr, prefix_part) = input.split_once('/').ok_or_else(|| {
            Error::InvalidSubnet(
                input.to_string(),
                "missing /prefix; expected CIDR notation like 192.168.1.0/24".to_string(),
            )
        })?;

        let ip = Ipv4Addr::from_str(addr.trim()).map_err(|_| {
            Error::InvalidSubnet(
                input.to_string(),
                format!("`{addr}` is not a valid IPv4 address"),
            )
        })?;

        // Empty or non-numeric prefixes fail the parse; prefix > 32 is checked below.
        let prefix: u8 = prefix_part.trim().parse().map_err(|_| {
            Error::InvalidSubnet(
                input.to_string(),
                "prefix must be an integer between 0 and 32".to_string(),
            )
        })?;
        if prefix > 32 {
            return Err(Error::InvalidSubnet(
                input.to_string(),
                "prefix out of range (expected 0..=32)".to_string(),
            ));
        }

        let mask = Self::mask(prefix);
        Ok(Self {
            network: u32::from(ip) & mask,
            prefix_len: prefix,
        })
    }

    /// Number of leading ones in the subnet mask for this prefix length.
    fn mask(prefix_len: u8) -> u32 {
        // `prefix_len` is guaranteed to be 0..=32 by `parse`.
        if prefix_len == 0 {
            0
        } else {
            // Shift amount is 0..=31 here, never >= 32.
            u32::MAX << (32 - prefix_len)
        }
    }

    /// Network address of the block (lowest usable form).
    #[must_use]
    pub fn network(&self) -> Ipv4Addr {
        Ipv4Addr::from(self.network)
    }

    /// Broadcast address of the block. For /32 blocks this equals the network
    /// address; for /31 point-to-point links both addresses are in play (RFC
    /// 3021), so the broadcast is one above the network.
    #[must_use]
    pub fn broadcast(&self) -> Ipv4Addr {
        let broadcast = self.network | Self::host_mask(self.prefix_len);
        Ipv4Addr::from(broadcast)
    }

    fn host_mask(prefix_len: u8) -> u32 {
        if prefix_len == 0 {
            u32::MAX
        } else if prefix_len >= 32 {
            0
        } else {
            (1u32 << (32 - prefix_len)) - 1
        }
    }

    /// Returns `true` if `ip` lies inside this block.
    #[must_use]
    pub fn contains(&self, ip: Ipv4Addr) -> bool {
        let mask = Self::mask(self.prefix_len);
        u32::from(ip) & mask == self.network & mask
    }

    /// Number of addresses in the block (always a power of two, 1..=2^32).
    #[must_use]
    pub fn size(&self) -> u64 {
        // A /N block has 2^(32-N) addresses; `prefix_len` is 0..=32 here so the
        // shift amount is always within `u64` width.
        1u64 << (32 - self.prefix_len)
    }

    /// Number of addresses that can realistically host a device: for blocks
    /// smaller than /32 both the network and broadcast address are excluded,
    /// except for /31 point-to-point links which use both addresses.
    #[must_use]
    pub fn usable_size(&self) -> u64 {
        match self.prefix_len {
            0..=1 => self.size(), // degenerate edge cases; never scanned anyway
            31 => 2,              // point-to-point links use both addresses
            32 => 1,
            _ => self.size() - 2,
        }
    }

    /// Enumerates the addresses that may host a device.
    ///
    /// For /30 and larger prefixes the network and broadcast address are
    /// omitted; /31 blocks yield both of their addresses and /32 yields the
    /// single address itself.
    ///
    /// # Panics
    ///
    /// Only small blocks (up to [`MAX_SCAN_ADDRESSES`]) should be enumerated
    /// this way — [`Cidr::check_scan_size`] enforces that before scanning.
    #[must_use]
    pub fn hosts(&self) -> Vec<Ipv4Addr> {
        let start = self.network;
        let end = u32::from(self.broadcast());
        match self.prefix_len {
            32 => vec![Ipv4Addr::from(start)],
            31 => (start..=end).map(Ipv4Addr::from).collect(),
            _ => {
                // `check_scan_size` guarantees blocks <= 65_536 addresses,
                // so this allocation stays bounded.
                let mut out = Vec::with_capacity((end - start) as usize);
                for value in (start + 1)..end {
                    out.push(Ipv4Addr::from(value));
                }
                out
            }
        }
    }

    /// Refuses blocks larger than [`MAX_SCAN_ADDRESSES`]. Used before any scanning.
    pub fn check_scan_size(&self, input: &str) -> Result<()> {
        if self.usable_size() > MAX_SCAN_ADDRESSES {
            return Err(Error::InvalidSubnet(
                input.to_string(),
                format!(
                    "block covers {} addresses which exceeds the safety limit of {MAX_SCAN_ADDRESSES}; narrow the prefix",
                    self.usable_size(),
                ),
            ));
        }
        Ok(())
    }
}

/// Safety guard: never scan blocks with more usable addresses than this.
pub const MAX_SCAN_ADDRESSES: u64 = 65_536;

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.network(), self.prefix_len)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_normalises_host_bits() {
        let cidr = Cidr::parse("192.168.1.57/24").unwrap();
        assert_eq!(cidr.network(), Ipv4Addr::new(192, 168, 1, 0));
        assert_eq!(cidr.broadcast(), Ipv4Addr::new(192, 168, 1, 255));
        assert_eq!(cidr.prefix_len, 24);
    }

    #[test]
    fn contains_boundaries() {
        let cidr = Cidr::parse("10.0.0.0/8").unwrap();
        assert!(cidr.contains(Ipv4Addr::new(10, 255, 255, 254)));
        assert!(cidr.contains(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(!cidr.contains(Ipv4Addr::new(11, 0, 0, 1)));
    }

    #[test]
    fn host_enumeration_excludes_network_and_broadcast() {
        // A /29 spans .0..=.7 (8 addresses); usable hosts are the six in
        // between, with network and broadcast omitted.
        let hosts = Cidr::parse("192.168.1.0/29").unwrap().hosts();
        assert_eq!(hosts.len(), 6);
        assert_eq!(hosts.first().copied(), Some(Ipv4Addr::new(192, 168, 1, 1)));
        assert_eq!(hosts.last().copied(), Some(Ipv4Addr::new(192, 168, 1, 6)));
    }

    #[test]
    fn single_host_block() {
        let hosts = Cidr::parse("192.168.1.7/32").unwrap().hosts();
        assert_eq!(hosts, vec![Ipv4Addr::new(192, 168, 1, 7)]);
    }

    #[test]
    fn point_to_point_block_keeps_both_addresses() {
        let hosts = Cidr::parse("10.0.0.0/31").unwrap().hosts();
        assert_eq!(hosts.len(), 2);
    }

    #[test]
    fn rejects_malformed_input() {
        for bad in [
            "192.168.1",        // no prefix
            "not-an-ip/24",     // bad address
            "192.168.1.300/24", // octet overflow
            "192.168.1.0/",     // empty prefix
            "192.168.1.0/33",   // prefix too large
            "192.168.1.0/-1",   // negative prefix
            "",                 // empty input
        ] {
            assert!(Cidr::parse(bad).is_err(), "expected rejection of {bad:?}");
        }
    }

    #[test]
    fn scan_size_guard_blocks_oversized_blocks() {
        let small = Cidr::parse("192.168.0.0/24").unwrap();
        assert!(small.check_scan_size("192.168.0.0/24").is_ok());

        let huge = Cidr::parse("10.0.0.0/8").unwrap();
        let err = huge.check_scan_size("10.0.0.0/8").unwrap_err();
        assert!(matches!(&err, Error::InvalidSubnet(input, _) if input == "10.0.0.0/8"));
    }
}
