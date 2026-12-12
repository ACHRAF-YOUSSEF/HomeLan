//! Terminal rendering for the CLI. Presentation only — the core library
//! returns data; formatting lives here.

use portwatch_core::discovery::DeviceEntry;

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
    use std::net::Ipv4Addr;

    #[test]
    fn describe_device_formats_optional_parts() {
        let full = DeviceEntry {
            ip: Ipv4Addr::new(192, 168, 1, 7),
            hostname: Some("router.lan".to_string()),
            mac: Some("aa:bb:cc:dd:ee:ff".to_string()),
            vendor: None,
            mac_local: None,
        };
        assert_eq!(
            describe_device(&full),
            "192.168.1.7 (router.lan, aa:bb:cc:dd:ee:ff)"
        );

        let bare = DeviceEntry::new(Ipv4Addr::new(10, 0, 0, 1));
        assert_eq!(describe_device(&bare), "10.0.0.1");
    }
}
