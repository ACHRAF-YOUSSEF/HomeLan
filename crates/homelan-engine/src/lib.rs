//! Homelan engine — the resident LAN service.
//!
//! Phase 1 scope: a token-authenticated HTTP command API exposing host
//! networking facts and on-demand discovery/port scans, plus the continuous
//! watch state machine. Everything it can do is built on `portwatch-core`,
//! the same library the CLI uses — no duplicated scanning logic.
//!
//! Phase 4 adds passive packet capture (`capture`): metadata-only flow
//! aggregation behind `/v1/capture/*` and `/v1/flows`, behind the same auth.
//! Later phases add anomaly detection on top; nothing is ever persisted here.

pub mod api;
pub mod capture;
pub mod config;
pub mod enrich;
pub mod server;
pub mod watch;

pub use api::ApiState;
