//! The parallel run executor (ADR-0047, ADR-0055 e).
//!
//! `luigi-engine` drives a run: it records the run start, schedules every attempt in the fair
//! order, admits attempts through [`luigi_core::execution::scheduling::admission::SchedulerState`],
//! runs them on a bounded tokio worker pool, judges and redacts what they observed, and writes every
//! fact as a run event through the batched [`writer::EventWriter`]. It also owns cancellation,
//! graceful shutdown, startup reconciliation and resume ([`recovery`]).
//!
//! The crate depends inward on `luigi-core` and `luigi-telemetry` only. Adapters (the run
//! repository, the execution target, the judge and the audit log) are passed in as generics.
//!
//! A run executes only on a target that serves its execution mode: the live adapter for live
//! runs, a sandbox or fixture target for sandbox runs (ADR-0061 d). Live evidence is sealed before
//! it is stored (ADR-0061 j), live budgets stop admission (ADR-0061 g), and a target's safety
//! block ends the run's remaining attempts. Content from targets is untrusted data (ADR-0029): it
//! is redacted before it becomes an event, it is never used as a metric label, and it is never
//! placed in a prompt or an instruction.
#![forbid(unsafe_code)]

mod audit;
pub mod backoff;
pub mod clock;
pub mod control;
pub mod error;
pub mod executor;
pub mod plan;
pub mod recovery;
pub mod writer;

/// Returns the Cargo package name of this crate.
///
/// # Examples
///
/// ```
/// assert_eq!(luigi_engine::crate_name(), "luigi-engine");
/// ```
#[must_use]
pub const fn crate_name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    use super::crate_name;

    #[test]
    fn crate_name_when_called_returns_package_name() {
        // Arrange
        let expected = "luigi-engine";

        // Act
        let actual = crate_name();

        // Assert
        assert_eq!(actual, expected);
    }
}
