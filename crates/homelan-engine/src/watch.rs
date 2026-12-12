//! Continuous-discovery watch state machine.
//!
//! Ported from the dashboard's `WatchManager` (web/src/services/
//! watch-manager.ts) with the same semantics: overlapping cycles never run
//! concurrently, a generation counter makes start/pause/stop/resume race-safe
//! against in-flight scans, and transient scan failures surface through
//! `last_error` instead of killing monitoring.
//!
//! Difference from the TypeScript original: the engine keeps the newest scan
//! result in memory (`last_scan`) so the API can poll and merge it into
//! SQLite — the engine itself never persists anything.

use std::sync::Arc;
use std::time::Duration;

use portwatch_core::discovery::{self, DeviceEntry};
use portwatch_core::ip::Cidr;
use portwatch_core::time::now_rfc3339;
use serde::Serialize;
use tokio::sync::{Mutex, watch};
use tokio::task::JoinHandle;

/// Watch parameter bounds — identical to the dashboard's constants.
pub const MIN_INTERVAL_S: f64 = 0.5;
pub const MAX_INTERVAL_S: f64 = 3_600.0;
pub const MIN_TIMEOUT_S: f64 = 0.05;
pub const MAX_TIMEOUT_S: f64 = 60.0;

const DEFAULT_INTERVAL_S: f64 = 30.0;
const DEFAULT_TIMEOUT_S: f64 = 1.0;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Stopped,
    Running,
    Paused,
}

/// The most recent successful scan, kept in memory for API consumers.
#[derive(Debug, Clone, Serialize)]
pub struct LastScan {
    pub scanned_at: String,
    pub devices: Vec<DeviceEntry>,
}

/// Snapshot of everything a client needs to render watch state.
#[derive(Debug, Serialize)]
pub struct WatchStatus {
    pub phase: Phase,
    pub subnet: Option<String>,
    pub interval_seconds: f64,
    pub timeout_seconds: f64,
    pub last_scan_at: Option<String>,
    pub last_error: Option<String>,
    pub last_scan: Option<LastScan>,
}

#[derive(Debug)]
struct WatchState {
    phase: Phase,
    subnet: Option<String>,
    interval_seconds: f64,
    timeout_seconds: f64,
    last_scan_at: Option<String>,
    last_error: Option<String>,
    last_scan: Option<LastScan>,
    /// Incremented on every start/pause/resume/stop. Cycle tasks capture the
    /// generation they belong to and abandon themselves when it moves on.
    generation: u64,
}

/// Resident watch scheduler. Cheap to clone via [`Arc`]; all mutation goes
/// through its mutex-protected state plus a `watch` channel that lets the
/// running task notice generation changes while a scan or sleep is in flight.
pub struct WatchService {
    state: Mutex<WatchState>,
    gen_tx: watch::Sender<u64>,
    task: Mutex<Option<JoinHandle<()>>>,
}

impl WatchService {
    #[must_use]
    pub fn new() -> Arc<Self> {
        let (gen_tx, _) = watch::channel(0u64);
        Arc::new(Self {
            state: Mutex::new(WatchState {
                phase: Phase::Stopped,
                subnet: None,
                interval_seconds: DEFAULT_INTERVAL_S,
                timeout_seconds: DEFAULT_TIMEOUT_S,
                last_scan_at: None,
                last_error: None,
                last_scan: None,
                generation: 0,
            }),
            gen_tx,
            task: Mutex::new(None),
        })
    }

    /// Current status snapshot (cheap: one lock, devices cloned only when a
    /// scan actually happened).
    pub async fn status(&self) -> WatchStatus {
        let state = self.state.lock().await;
        WatchStatus {
            phase: state.phase,
            subnet: state.subnet.clone(),
            interval_seconds: state.interval_seconds,
            timeout_seconds: state.timeout_seconds,
            last_scan_at: state.last_scan_at.clone(),
            last_error: state.last_error.clone(),
            last_scan: state.last_scan.clone(),
        }
    }

    /// Starts (or restarts) watching. Mirrors `WatchManager.start`: the
    /// subnet defaults to the previously configured one, parameters are
    /// validated before anything is spawned, and any running cycle is
    /// superseded by generation bump.
    ///
    /// # Errors
    ///
    /// Returns a human-readable message when the subnet is missing/invalid,
    /// the block exceeds the scan-size safety cap, or a parameter is out of
    /// range.
    pub async fn start(
        this: Arc<Self>,
        subnet: Option<String>,
        interval_seconds: Option<f64>,
        timeout_seconds: Option<f64>,
    ) -> Result<(), String> {
        let target = {
            let state = this.state.lock().await;
            subnet.clone().or_else(|| state.subnet.clone())
        };
        let Some(target) = target else {
            return Err("watch requires a subnet".to_string());
        };

        // Validate before mutating anything: a rejected start must leave the
        // previous configuration untouched.
        let cidr = Cidr::parse(&target).map_err(|err| err.to_string())?;
        cidr.check_scan_size(&target)
            .map_err(|err| err.to_string())?;
        let interval = validate_interval(interval_seconds)?;
        let timeout = validate_timeout(timeout_seconds)?;

        let generation = {
            let mut state = this.state.lock().await;
            state.subnet = Some(target);
            state.interval_seconds = interval;
            state.timeout_seconds = timeout;
            state.phase = Phase::Running;
            state.last_error = None;
            state.generation += 1;
            state.generation
        };
        this.notify_generation(generation);
        this.spawn_cycle().await;
        Ok(())
    }

    /// Pauses watching. Mirrors `WatchManager.pause`: only acts when running;
    /// an in-flight scan is abandoned via the generation bump.
    pub async fn pause(this: Arc<Self>) {
        let generation = {
            let mut state = this.state.lock().await;
            if state.phase != Phase::Running {
                return;
            }
            state.phase = Phase::Paused;
            state.generation += 1;
            state.generation
        };
        this.notify_generation(generation);
    }

    /// Resumes a paused watch with the stored parameters.
    pub async fn resume(this: Arc<Self>) {
        let generation = {
            let mut state = this.state.lock().await;
            if state.phase != Phase::Paused {
                return;
            }
            state.phase = Phase::Running;
            state.generation += 1;
            state.generation
        };
        this.notify_generation(generation);
        this.spawn_cycle().await;
    }

    /// Stops watching. Keeps `last_scan`/`last_scan_at`/`last_error` visible
    /// (same as the dashboard: history of the last run survives a stop).
    pub async fn stop(this: Arc<Self>) {
        let generation = {
            let mut state = this.state.lock().await;
            state.phase = Phase::Stopped;
            state.generation += 1;
            state.generation
        };
        this.notify_generation(generation);
    }

    fn notify_generation(&self, generation: u64) {
        // A send fails only when no receiver exists, which cannot happen:
        // every spawned task holds a cloned receiver for its lifetime.
        let _ = self.gen_tx.send(generation);
    }

    async fn spawn_cycle(self: &Arc<Self>) {
        // Supersede any previous task; the generation guard would also stop
        // it, aborting just makes the handover immediate.
        if let Some(previous) = self.task.lock().await.take() {
            previous.abort();
        }
        let this = Arc::clone(self);
        let gen_rx = self.gen_tx.subscribe();
        let handle = tokio::spawn(async move { run_cycle(this, gen_rx).await });
        *self.task.lock().await = Some(handle);
    }
}

fn validate_interval(value: Option<f64>) -> Result<f64, String> {
    match value {
        None => Ok(DEFAULT_INTERVAL_S),
        Some(seconds) if (MIN_INTERVAL_S..=MAX_INTERVAL_S).contains(&seconds) => Ok(seconds),
        Some(_) => Err(format!(
            "interval must be between {MIN_INTERVAL_S} and {MAX_INTERVAL_S} seconds"
        )),
    }
}

fn validate_timeout(value: Option<f64>) -> Result<f64, String> {
    match value {
        None => Ok(DEFAULT_TIMEOUT_S),
        Some(seconds) if (MIN_TIMEOUT_S..=MAX_TIMEOUT_S).contains(&seconds) => Ok(seconds),
        Some(_) => Err(format!(
            "timeout must be between {MIN_TIMEOUT_S} and {MAX_TIMEOUT_S} seconds"
        )),
    }
}

/// The watch loop for one generation. Exits as soon as the phase is not
/// `Running` or the generation has moved on — the replacement task (if any)
/// owns the loop from then on.
async fn run_cycle(this: Arc<WatchService>, mut gen_rx: watch::Receiver<u64>) {
    loop {
        // Snapshot this cycle's parameters.
        let (generation, cidr, timeout, interval) = {
            let state = this.state.lock().await;
            if state.phase != Phase::Running {
                return;
            }
            let Some(subnet) = state.subnet.clone() else {
                return;
            };
            let Ok(cidr) = Cidr::parse(&subnet) else {
                // Validated at start(); unreachable without a bug.
                return;
            };
            (
                state.generation,
                cidr,
                state.timeout_seconds,
                state.interval_seconds,
            )
        };

        // Scan, but abandon the result if a stop/pause/restart happens
        // mid-flight (the generation channel wakes this select immediately).
        let result = {
            let scan = discovery::discover(&cidr, Duration::from_secs_f64(timeout));
            tokio::pin!(scan);
            tokio::select! {
                result = &mut scan => result,
                _ = wait_for_generation_change(&mut gen_rx, generation) => return,
            }
        };

        {
            let mut state = this.state.lock().await;
            if state.phase != Phase::Running || state.generation != generation {
                return;
            }
            match result {
                Ok(devices) => {
                    let scanned_at = now_rfc3339();
                    state.last_scan_at = Some(scanned_at.clone());
                    state.last_error = None;
                    state.last_scan = Some(LastScan {
                        scanned_at,
                        devices: crate::enrich::enrich_oui(devices),
                    });
                }
                Err(err) => {
                    // Transient failures must not kill monitoring; they
                    // surface through last_error and the next cycle retries.
                    state.last_error = Some(err.to_string());
                }
            }
        }

        // Wait for the next cycle, interruptible by any state change.
        tokio::select! {
            _ = tokio::time::sleep(Duration::from_secs_f64(interval)) => {}
            _ = wait_for_generation_change(&mut gen_rx, generation) => return,
        }
    }
}

/// Resolves when the watched generation differs from `current`.
async fn wait_for_generation_change(rx: &mut watch::Receiver<u64>, current: u64) {
    while rx.changed().await.is_ok() {
        if *rx.borrow() != current {
            return;
        }
    }
}
