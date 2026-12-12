//! PortWatch — lightweight local network discovery and monitoring tool.
//!
//! The crate is split so the binary stays thin: everything reusable lives
//! here behind small modules, each with unit tests of its own.

pub mod discovery;
pub mod error;
pub mod ip;
pub mod netinfo;
pub mod oui;
pub mod probing;
pub mod service_discovery;
pub mod time;
