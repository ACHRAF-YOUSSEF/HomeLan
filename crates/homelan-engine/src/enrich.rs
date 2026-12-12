//! OUI enrichment for discovery results.
//!
//! Core discovery stays enrichment-agnostic (the CLI shares it and its
//! `--json` contract must not change); the engine adds IEEE OUI facts here,
//! on both the on-demand scan endpoint and every watch cycle.

use portwatch_core::{discovery::DeviceEntry, oui};

/// Adds `vendor` (heuristic registrant) and `mac_local` (locally-administered
/// bit — often a randomized MAC) to every device that has a MAC. Devices
/// without a MAC keep both fields absent rather than getting a false claim.
#[must_use]
pub fn enrich_oui(devices: Vec<DeviceEntry>) -> Vec<DeviceEntry> {
    devices
        .into_iter()
        .map(|mut device| {
            if let Some(mac) = device.mac.as_deref() {
                device.vendor = oui::vendor_for(mac).map(str::to_owned);
                device.mac_local = Some(oui::is_locally_administered(mac));
            }
            device
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn device(mac: Option<&str>) -> DeviceEntry {
        DeviceEntry {
            mac: mac.map(str::to_owned),
            ..DeviceEntry::new(Ipv4Addr::new(192, 168, 1, 42))
        }
    }

    #[test]
    fn mac_bearers_get_oui_facts() {
        let [enriched] = enrich_oui(vec![device(Some("58:04:4F:12:34:56"))])
            .try_into()
            .unwrap();
        assert_eq!(enriched.vendor.as_deref(), Some("TP-Link Systems Inc."));
        assert_eq!(enriched.mac_local, Some(false));
    }

    #[test]
    fn randomized_mac_is_flagged_not_invented() {
        // A locally-administered MAC has no meaningful OUI registrant.
        let [enriched] = enrich_oui(vec![device(Some("0A:BC:DE:F0:12:34"))])
            .try_into()
            .unwrap();
        assert_eq!(enriched.vendor, None);
        assert_eq!(enriched.mac_local, Some(true));
    }

    #[test]
    fn devices_without_mac_make_no_claims() {
        let [enriched] = enrich_oui(vec![device(None)]).try_into().unwrap();
        assert_eq!(enriched.vendor, None);
        assert_eq!(enriched.mac_local, None);
    }
}
