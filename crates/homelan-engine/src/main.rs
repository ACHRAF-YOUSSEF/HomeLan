//! `homelan-engine` binary entry point: parse configuration, bind the
//! command API, serve until interrupted. All logic lives in the library so
//! integration tests can exercise the exact same code paths in-process.

use std::process::ExitCode;
use std::sync::Arc;

use homelan_engine::{ApiState, config::Config, server};
use tokio::net::TcpListener;

#[tokio::main]
async fn main() -> ExitCode {
    let config = match Config::from_env() {
        Ok(config) => config,
        Err(err) => {
            // Never start half-configured: a missing bind address or token is
            // a deployment error, not something to paper over with defaults.
            eprintln!("homelan-engine: configuration error: {err}");
            return ExitCode::FAILURE;
        }
    };

    let listener = match TcpListener::bind((config.bind, config.port)).await {
        Ok(listener) => listener,
        Err(err) => {
            eprintln!(
                "homelan-engine: cannot bind {}:{}: {err}",
                config.bind, config.port
            );
            return ExitCode::FAILURE;
        }
    };

    let state = Arc::new(ApiState::new(config.token));
    println!(
        "homelan-engine {} listening on {}:{}",
        env!("CARGO_PKG_VERSION"),
        config.bind,
        config.port
    );

    // `serve` takes ownership; the shutdown arm needs its own handle.
    let shutdown_state = Arc::clone(&state);
    tokio::select! {
        result = server::serve(listener, state) => {
            if let Err(err) = result {
                eprintln!("homelan-engine: accept loop failed: {err}");
                return ExitCode::FAILURE;
            }
            ExitCode::SUCCESS
        }
        _ = tokio::signal::ctrl_c() => {
            println!("homelan-engine: shutdown signal received, stopping");
            // End any capture session cleanly: threads join, counters stay
            // in memory only — there is nothing to flush.
            if let Err(err) = shutdown_state.capture.stop() {
                println!("homelan-engine: capture was not running ({err})");
            }
            ExitCode::SUCCESS
        }
    }
}
