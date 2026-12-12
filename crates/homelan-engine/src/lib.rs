//! Homelan engine — the resident LAN service.
//!
//! Phase 1 scope: a token-authenticated HTTP command API exposing host
//! networking facts and on-demand discovery/port scans, plus the continuous
//! watch state machine. Everything it can do is built on `portwatch-core`,
//! the same library the CLI uses — no duplicated scanning logic.
//!
//! Later phases add packet capture, flow export, and anomaly detection;
//! those capabilities will arrive as new endpoints behind the same auth.

pub mod api;
pub mod config;
pub mod enrich;
pub mod server;
pub mod watch;

pub use api::ApiState;
