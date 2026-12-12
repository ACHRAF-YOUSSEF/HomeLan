//! PortWatch command-line entry point.
//!
//! Thin glue between Clap, the library modules in `lib.rs`, and stdout.
//! Every fallible path funnels through [`run`], whose error is printed once
//! with a non-zero exit code — no panics on user input or I/O failure.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::{Args, Parser, Subcommand};
use serde::Serialize;

use portwatch_core::discovery;
use portwatch_core::error::{Error, Result};
use portwatch_core::history::{
    DeviceEntry, ScanDiff, ScanRecord, default_history_path, diff, load_history, now_rfc3339,
    save_history,
};
use portwatch_core::ip::Cidr;
use portwatch_core::netinfo;
use portwatch_core::probing;

#[derive(Parser)]
#[command(
    name = "portwatch",
    version,
    about = "Lightweight local network discovery and monitoring tool"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show local IP address, default gateway and interfaces.
    Info(InfoArgs),
    /// Discover devices on a user-specified IPv4 subnet.
    Discover(DiscoverArgs),
    /// Check whether a list of TCP ports is open on a host.
    Ports(PortsArgs),
    /// Show recorded scans and the device changes between the last two.
    History(HistoryArgs),
    /// Repeatedly scan a subnet and report device changes every cycle.
    Watch(WatchArgs),
}

/// Arguments for the `info` command.
#[derive(Args)]
struct InfoArgs {
    /// Emit a machine-readable JSON document on stdout instead of the text block.
    #[arg(long = "json")]
    json: bool,
}

#[derive(Args)]
struct DiscoverArgs {
    /// Subnet in CIDR notation, e.g. 192.168.1.0/24.
    #[arg(short = 's', long = "subnet", required = true, value_name = "SUBNET")]
    subnet: String,

    /// TCP connect timeout per probe, in seconds.
    #[arg(long = "timeout", default_value = "1.0", value_parser = parse_timeout_seconds, value_name = "SECONDS")]
    timeout: Duration,

    /// Where to store the scan history (default: ~/.local/share/portwatch/history.json).
    #[arg(long = "history", value_name = "PATH")]
    history: Option<PathBuf>,

    /// Emit a machine-readable JSON document on stdout instead of the table.
    /// Scan data is identical; only the output rendering changes.
    #[arg(long = "json")]
    json: bool,
}

#[derive(Args)]
struct PortsArgs {
    /// Target host (IP address or hostname).
    #[arg(short = 'H', long = "host", required = true, value_name = "HOST")]
    host: String,

    /// Comma-separated port list, e.g. 22,80,443.
    #[arg(
        short = 'p',
        long = "ports",
        required = true,
        value_delimiter = ',',
        value_parser = clap::value_parser!(u16).range(1..=65535),
        value_name = "PORTS"
    )]
    ports: Vec<u16>,

    /// Per-port connect timeout in seconds.
    #[arg(long = "timeout", default_value = "1.0", value_parser = parse_timeout_seconds, value_name = "SECONDS")]
    timeout: Duration,

    /// Emit a machine-readable JSON document on stdout instead of the list.
    #[arg(long = "json")]
    json: bool,
}

#[derive(Args)]
struct HistoryArgs {
    /// Path to the history file (default: ~/.local/share/portwatch/history.json).
    #[arg(long = "history", value_name = "PATH")]
    history: Option<PathBuf>,
}

#[derive(Args)]
struct WatchArgs {
    /// Subnet in CIDR notation. Omit to reuse the most recent recorded scan's subnet.
    #[arg(short = 's', long = "subnet", value_name = "SUBNET")]
    subnet: Option<String>,

    /// Seconds between scans.
    #[arg(long = "interval", default_value = "30.0", value_parser = parse_interval_seconds, value_name = "SECONDS")]
    interval: Duration,

    /// Per-probe TCP connect timeout in seconds.
    #[arg(long = "timeout", default_value = "1.0", value_parser = parse_timeout_seconds, value_name = "SECONDS")]
    timeout: Duration,

    /// Where to store the scan history (default: ~/.local/share/portwatch/history.json).
    #[arg(long = "history", value_name = "PATH")]
    history: Option<PathBuf>,
}

fn parse_timeout_seconds(value: &str) -> std::result::Result<Duration, String> {
    let seconds: f64 = value
        .parse()
        .map_err(|_| format!("`{value}` is not a number"))?;
    if !(0.05..=60.0).contains(&seconds) {
        return Err("timeout must be between 0.05 and 60 seconds".to_string());
    }
    Ok(Duration::from_secs_f64(seconds))
}

fn parse_interval_seconds(value: &str) -> std::result::Result<Duration, String> {
    let seconds: f64 = value
        .parse()
        .map_err(|_| format!("`{value}` is not a number"))?;
    if !(0.5..=3_600.0).contains(&seconds) {
        return Err("interval must be between 0.5 and 3600 seconds".to_string());
    }
    Ok(Duration::from_secs_f64(seconds))
}

// ---------------------------------------------------------------------------
// machine-readable output (`--json` on info / discover / ports)
// ---------------------------------------------------------------------------

/// One discovered device, in the same shape the history file already uses.
#[derive(Serialize)]
struct DeviceJson {
    ip: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    hostname: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    mac: Option<String>,
}

fn device_json(entry: &DeviceEntry) -> DeviceJson {
    DeviceJson {
        ip: entry.ip.to_string(),
        hostname: entry.hostname.clone(),
        mac: entry.mac.clone(),
    }
}

#[derive(Serialize)]
struct GatewayJson {
    address: String,
    interface: String,
}

#[derive(Serialize)]
struct InterfaceJson {
    name: String,
    address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    netmask: Option<String>,
}

#[derive(Serialize)]
struct InfoJson {
    local_ip: Option<String>,
    gateway: Option<GatewayJson>,
    interfaces: Vec<InterfaceJson>,
}

#[derive(Serialize)]
struct ScanChangesJson {
    added: Vec<String>,
    removed: Vec<String>,
}

#[derive(Serialize)]
struct DiscoverJson {
    subnet: String,
    scanned_at: String,
    device_count: usize,
    devices: Vec<DeviceJson>,
    /// Diff against the previous scan of the same subnet; null when this was
    /// the first such scan or none is stored.
    changes_since_previous_scan: Option<ScanChangesJson>,
}

#[derive(Serialize)]
struct PortResultJson {
    port: u16,
    open: bool,
}

#[derive(Serialize)]
struct PortsJson {
    host: String,
    timeout_seconds: f64,
    duration_ms: u64,
    open_count: usize,
    results: Vec<PortResultJson>,
}

/// Prints one compact JSON line. Encoding failures are impossible for the
/// fixed shapes above but still funnelled into the standard error path.
fn write_json<T: Serialize>(value: &T) -> Result<()> {
    let text = serde_json::to_string(value)
        .map_err(|e| Error::Other(format!("JSON encoding failed: {e}")))?;
    println!("{text}");
    Ok(())
}

async fn discover_json(cidr: Cidr, args: &DiscoverArgs) -> Result<()> {
    let devices = discovery::discover(&cidr, args.timeout).await?;
    let subnet = cidr.to_string();
    // Serialize before `devices` is moved into the history record.
    let device_list: Vec<DeviceJson> = devices.iter().map(device_json).collect();

    // Persist silently so the JSON contract never depends on history state.
    let path = resolve_history_path(args.history.clone());
    let mut history = load_history(&path)?;

    let changes = history
        .latest()
        .filter(|scan| scan.subnet == subnet)
        .map(|previous| {
            let diff = diff(&previous.devices, &devices);
            ScanChangesJson {
                added: diff.added.iter().map(discovery::describe_device).collect(),
                removed: diff
                    .removed
                    .iter()
                    .map(discovery::describe_device)
                    .collect(),
            }
        });

    history.push_scan(ScanRecord {
        timestamp: now_rfc3339(),
        subnet: subnet.clone(),
        devices,
    });
    save_history(&path, &history)?;

    write_json(&DiscoverJson {
        subnet,
        scanned_at: now_rfc3339(),
        device_count: device_list.len(),
        devices: device_list,
        changes_since_previous_scan: changes,
    })?;

    Ok(())
}

fn resolve_history_path(arg: Option<PathBuf>) -> PathBuf {
    arg.unwrap_or_else(default_history_path)
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli.command).await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("portwatch: error: {error}");
            ExitCode::FAILURE
        }
    }
}

async fn run(command: Command) -> Result<()> {
    match command {
        Command::Info(args) => cmd_info(args.json),
        Command::Discover(args) => cmd_discover(args).await,
        Command::Ports(args) => cmd_ports(args).await,
        Command::History(args) => cmd_history(args.history),
        Command::Watch(args) => cmd_watch(args).await,
    }
}

// ---------------------------------------------------------------------------
// info
// ---------------------------------------------------------------------------

fn cmd_info(json: bool) -> Result<()> {
    let info = netinfo::collect();

    if json {
        write_json(&InfoJson {
            local_ip: info.local_ip.map(|ip| ip.to_string()),
            gateway: info.default_gateway.map(|g| GatewayJson {
                address: g.address.to_string(),
                interface: g.interface,
            }),
            interfaces: info
                .interfaces
                .iter()
                .map(|i| InterfaceJson {
                    name: i.name.clone(),
                    address: i.address.to_string(),
                    netmask: i.netmask.map(|m| m.to_string()),
                })
                .collect(),
        })?;
        return Ok(());
    }

    println!("Network information");
    println!();

    match &info.local_ip {
        Some(ip) => println!("  Local IP        : {ip}"),
        None => println!("  Local IP        : unavailable (no routable interface found)"),
    }

    match &info.default_gateway {
        Some(gw) => println!("  Default gateway : {} ({})", gw.address, gw.interface),
        None => println!("  Default gateway : unavailable (needs a Linux route source)"),
    }

    if info.interfaces.is_empty() {
        println!();
        println!("  Interfaces      : not enumerable on this platform");
    } else {
        println!();
        println!("  Interfaces:");
        for iface in &info.interfaces {
            let mask = iface.netmask.map_or_else(String::new, |m| format!("/{m}"));
            println!("    {:<10} {}{}", iface.name, iface.address, mask);
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// discover
// ---------------------------------------------------------------------------

async fn cmd_discover(args: DiscoverArgs) -> Result<()> {
    let cidr = Cidr::parse(&args.subnet)?;

    if args.json {
        return discover_json(cidr, &args).await;
    }

    println!("Scanning {} ...", cidr);

    let devices = discovery::discover(&cidr, args.timeout).await?;
    discovery::print_device_table(&devices);

    persist_and_compare(args.history.as_ref(), &cidr.to_string(), devices)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// ports
// ---------------------------------------------------------------------------

async fn cmd_ports(args: PortsArgs) -> Result<()> {
    let started = Instant::now();

    // `value_delimiter` may still yield duplicates (`--ports 80,80`).
    let mut ports: Vec<u16> = Vec::with_capacity(args.ports.len());
    for &port in &args.ports {
        if !ports.contains(&port) {
            ports.push(port);
        }
    }

    // Politeness toward the target matters more here than raw throughput,
    // so cap concurrency well below the discovery sweep's default.
    let max_concurrency = ports.len().clamp(1, 64);

    if args.json {
        let results = probing::scan_ports(&args.host, &ports, args.timeout, max_concurrency).await;
        write_json(&PortsJson {
            host: args.host.clone(),
            timeout_seconds: args.timeout.as_secs_f64(),
            duration_ms: started.elapsed().as_millis() as u64,
            open_count: results.iter().filter(|(_, open)| *open).count(),
            results: results
                .iter()
                .map(|(port, open)| PortResultJson {
                    port: *port,
                    open: *open,
                })
                .collect(),
        })?;
        return Ok(());
    }

    println!(
        "Checking host {} for port(s) {} (timeout {}s)...",
        args.host,
        ports
            .iter()
            .map(u16::to_string)
            .collect::<Vec<_>>()
            .join(","),
        args.timeout.as_secs_f64(),
    );

    // Cap concurrency well below the discovery sweep: a user-supplied port
    // list is short, and politeness toward the target host matters more here.
    let max_concurrency = ports.len().clamp(1, 64);
    let results = probing::scan_ports(&args.host, &ports, args.timeout, max_concurrency).await;

    println!();
    let mut open_count = 0;
    for (port, open) in &results {
        if *open {
            open_count += 1;
        }
        let state = if *open { "open" } else { "closed/unreachable" };
        println!("  port {:<6} {}", port, state);
    }

    println!();
    println!("{open_count}/{} port(s) open", ports.len());
    Ok(())
}

// ---------------------------------------------------------------------------
// history
// ---------------------------------------------------------------------------

fn cmd_history(history_arg: Option<PathBuf>) -> Result<()> {
    let path = resolve_history_path(history_arg);
    let history = load_history(&path)?;

    if history.scans.is_empty() {
        println!("No scans recorded yet in {}.", path.display());
        println!("Run `portwatch discover --subnet <SUBNET>` first.");
        return Ok(());
    }

    println!(
        "{} scan(s) recorded in {}:",
        history.scans.len(),
        path.display()
    );

    // Show at most the last 20 summaries to keep output readable.
    const MAX_SUMMARIES: usize = 20;
    let start = history.scans.len().saturating_sub(MAX_SUMMARIES);
    for (index, scan) in history.scans[start..].iter().enumerate() {
        println!(
            "  [{}] {}  subnet {}  devices: {}",
            start + index + 1,
            scan.timestamp,
            scan.subnet,
            scan.devices.len(),
        );
    }

    if history.scans.len() >= 2 {
        let previous = &history.scans[history.scans.len() - 2];
        let latest = history
            .latest()
            .expect("scans were checked to hold at least two entries");
        println!();
        print_diff(&diff(&previous.devices, &latest.devices));
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// watch
// ---------------------------------------------------------------------------

async fn cmd_watch(args: WatchArgs) -> Result<()> {
    let path = resolve_history_path(args.history);

    // Resolve the subnet from the flag, falling back to the newest scan's.
    let subnet_string = match args.subnet {
        Some(subnet) => subnet,
        None => match load_history(&path)?.latest() {
            Some(scan) => scan.subnet.clone(),
            None => {
                return Err(Error::Other(
                    "no --subnet given and no previous scan recorded; provide one".to_string(),
                ));
            }
        },
    };

    let cidr = Cidr::parse(&subnet_string)?;
    println!(
        "Watching {} every {}s (Ctrl-C to stop)...",
        cidr,
        args.interval.as_secs()
    );

    // In-memory baseline so the first cycle prints a full table and later
    // cycles only print changes.
    let mut previous: Option<Vec<DeviceEntry>> = None;

    loop {
        let devices = discovery::discover(&cidr, args.timeout).await?;

        match &previous {
            None => {
                println!();
                discovery::print_device_table(&devices);
                println!("Baseline recorded ({} device(s)).", devices.len());
            }
            Some(before) => print_diff(&diff(before, &devices)),
        }

        // Persist every cycle; save_history trims the oldest entries itself.
        let mut history = load_history(&path)?;
        history.push_scan(ScanRecord {
            timestamp: now_rfc3339(),
            subnet: cidr.to_string(),
            devices,
        });
        save_history(&path, &history)?;

        previous = Some(
            history
                .latest()
                .map(|scan| scan.devices.clone())
                .unwrap_or_default(),
        );

        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = tokio::time::sleep(args.interval) => {}
        }
    }

    println!("Stopped watching.");
    Ok(())
}

// ---------------------------------------------------------------------------
// shared helpers
// ---------------------------------------------------------------------------

/// Persists a scan to the history file and reports the diff against the most
/// recent scan of the same subnet, if one exists.
fn persist_and_compare(
    history_arg: Option<&PathBuf>,
    subnet: &str,
    devices: Vec<DeviceEntry>,
) -> Result<()> {
    let path = resolve_history_path(history_arg.cloned());
    let mut history = load_history(&path)?;

    if let Some(previous) = history.latest() {
        if previous.subnet == subnet {
            print_diff(&diff(&previous.devices, &devices));
        }
    }

    history.push_scan(ScanRecord {
        timestamp: now_rfc3339(),
        subnet: subnet.to_string(),
        devices,
    });
    save_history(&path, &history)?;

    println!();
    println!(
        "Scan saved to {} ({} scan(s) stored)",
        path.display(),
        history.scans.len()
    );
    Ok(())
}

fn print_diff(scan_diff: &ScanDiff) {
    if scan_diff.added.is_empty() && scan_diff.removed.is_empty() {
        println!("No device changes since the previous scan.");
        return;
    }

    println!("Device changes since previous scan:");
    for added in &scan_diff.added {
        println!("  + {}", discovery::describe_device(added));
    }
    for removed in &scan_diff.removed {
        println!("  - {}", discovery::describe_device(removed));
    }
}
