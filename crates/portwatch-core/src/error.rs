//! Error types for PortWatch.

use std::path::PathBuf;
use thiserror::Error;

/// Convenience alias used across the crate.
pub type Result<T> = std::result::Result<T, Error>;

/// All fallible operations in PortWatch fail through this enum.
#[derive(Debug, Error)]
pub enum Error {
    #[error("invalid subnet `{0}`: {1}")]
    InvalidSubnet(String, String),

    #[error("invalid port list `{0}`: {1}")]
    InvalidPortList(String, String),

    #[error("could not read history file `{path}`: {source}")]
    ReadHistory {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("could not parse history file `{path}` as JSON: {source}")]
    ParseHistory {
        path: PathBuf,
        source: serde_json::Error,
    },

    #[error("could not write history file `{path}`: {source}")]
    WriteHistory {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("{0}")]
    Other(String),
}
