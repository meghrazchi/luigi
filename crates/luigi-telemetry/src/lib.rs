//! Tracing setup, run → attempt → step spans and engine metrics (ADR-0021, ADR-0055).
//!
//! Logs are structured `tracing` events, written as JSON by default with UTC timestamps
//! (ADR-0043). Metrics use `prometheus-client` with a registry the caller owns, so parallel
//! tests never share state (ADR-0047). Every metric label value comes from a closed set, never
//! from target content (ADR-0029).
#![forbid(unsafe_code)]

#[cfg(test)]
mod captured_logs;
pub mod error;
pub mod logs;
pub mod metrics;
pub mod spans;
