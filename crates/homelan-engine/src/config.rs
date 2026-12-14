//! Engine configuration from the environment. Everything security-relevant
//! is fail-closed: the process refuses to start with a missing or weak
//! configuration rather than degrading into an open listener.

use std::net::Ipv4Addr;
use std::str::FromStr;

use thiserror::Error;

/// Default TCP port for the command API (overridable via `HOMELAN_ENGINE_PORT`).
pub const DEFAULT_PORT: u16 = 8787;

/// Minimum accepted bearer-token length. The API can be bound to a LAN
/// address, so the token is a real secret; short tokens are refused at
/// startup instead of being silently accepted.
pub const MIN_TOKEN_LEN: usize = 16;

/// Runtime configuration, parsed once at startup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// Local IPv4 address the command API binds to. Must be set explicitly —
    /// Docker deployments state the host IP in the compose/env file, and no
    /// auto-discovery is performed.
    pub bind: Ipv4Addr,
    /// TCP port to listen on.
    pub port: u16,
    /// Bearer token required on every request (compared in constant time).
    pub token: String,
}

#[derive(Debug, Error)]
pub enum ConfigError {
    #[error(
        "`HOMELAN_ENGINE_BIND` is not set — pass the IPv4 address the command API should bind to (the host address other Homelan components use to reach the engine)"
    )]
    BindMissing,
    #[error("`HOMELAN_ENGINE_BIND` is not a valid IPv4 address: `{0}`")]
    BindInvalid(String),
    #[error("`HOMELAN_ENGINE_PORT` is not a valid port: `{0}`")]
    PortInvalid(String),
    #[error(
        "`HOMELAN_ENGINE_TOKEN` is not set — the command API requires a bearer token and refuses to start without one"
    )]
    TokenMissing,
    #[error(
        "`HOMELAN_ENGINE_TOKEN` is too short ({0} chars); use at least {MIN_TOKEN_LEN} characters"
    )]
    TokenTooShort(usize),
}

impl Config {
    /// Reads configuration from environment variables.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] when a required variable is missing, a numeric
    /// variable is malformed, or the token is shorter than [`MIN_TOKEN_LEN`].
    pub fn from_env() -> Result<Self, ConfigError> {
        let bind = std::env::var("HOMELAN_ENGINE_BIND")
            .map_err(|_| ConfigError::BindMissing)
            .and_then(|raw| {
                Ipv4Addr::from_str(raw.trim())
                    .map_err(|_| ConfigError::BindInvalid(raw.trim().to_string()))
            })?;
        if bind.is_unspecified() {
            return Err(ConfigError::BindInvalid(bind.to_string()));
        }

        let port = match std::env::var("HOMELAN_ENGINE_PORT") {
            Ok(raw) => raw
                .trim()
                .parse::<u16>()
                .map_err(|_| ConfigError::PortInvalid(raw.trim().to_string()))?,
            Err(_) => DEFAULT_PORT,
        };

        let token = std::env::var("HOMELAN_ENGINE_TOKEN")
            .map_err(|_| ConfigError::TokenMissing)
            .and_then(|raw| {
                let trimmed = raw.trim();
                if trimmed.len() < MIN_TOKEN_LEN {
                    return Err(ConfigError::TokenTooShort(trimmed.len()));
                }
                Ok(trimmed.to_string())
            })?;

        Ok(Config { bind, port, token })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Environment variables are process-global and edition 2024 marks
    // set/remove as unsafe; one sequential test covers every case so no two
    // tests race on the same keys.
    #[test]
    fn env_parsing_is_fail_closed() {
        let clear = || {
            for key in [
                "HOMELAN_ENGINE_BIND",
                "HOMELAN_ENGINE_PORT",
                "HOMELAN_ENGINE_TOKEN",
            ] {
                // SAFETY: single-threaded test, no other code reads env here.
                unsafe { std::env::remove_var(key) };
            }
        };
        let set = |key: &str, value: &str| {
            // SAFETY: single-threaded test, no other code reads env here.
            unsafe { std::env::set_var(key, value) };
        };

        clear();
        assert!(matches!(Config::from_env(), Err(ConfigError::BindMissing)));

        set("HOMELAN_ENGINE_BIND", "not-an-ip");
        assert!(matches!(
            Config::from_env(),
            Err(ConfigError::BindInvalid(_))
        ));

        set("HOMELAN_ENGINE_BIND", "0.0.0.0");
        assert!(matches!(
            Config::from_env(),
            Err(ConfigError::BindInvalid(_))
        ));

        set("HOMELAN_ENGINE_BIND", "127.0.0.1");
        assert!(matches!(Config::from_env(), Err(ConfigError::TokenMissing)));

        set("HOMELAN_ENGINE_TOKEN", "short");
        assert!(matches!(
            Config::from_env(),
            Err(ConfigError::TokenTooShort(5))
        ));

        set("HOMELAN_ENGINE_TOKEN", "0123456789abcdef");
        set("HOMELAN_ENGINE_PORT", "70000");
        assert!(matches!(
            Config::from_env(),
            Err(ConfigError::PortInvalid(_))
        ));

        clear();
        set("HOMELAN_ENGINE_BIND", "192.168.1.50");
        set("HOMELAN_ENGINE_PORT", "9000");
        set("HOMELAN_ENGINE_TOKEN", "correct-horse-battery-staple");
        let config = Config::from_env().expect("valid config");
        assert_eq!(config.bind, Ipv4Addr::new(192, 168, 1, 50));
        assert_eq!(config.port, 9000);
        assert_eq!(config.token, "correct-horse-battery-staple");

        clear();
        set("HOMELAN_ENGINE_BIND", "127.0.0.1");
        set("HOMELAN_ENGINE_TOKEN", "0123456789abcdef");
        let config = Config::from_env().expect("valid config");
        assert_eq!(config.port, DEFAULT_PORT);

        clear();
    }
}
