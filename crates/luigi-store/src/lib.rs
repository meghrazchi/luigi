//! `RepositoryPort`, `PostgreSQL` adapter, migrations and the per-attempt event log.
//!
//! This crate holds the database foundation from ADR-0012: the forward-only migrations in
//! `migrations/` (roles, the append-only event log, projections, the audit log and monthly
//! partitions), the connection settings ([`config::StoreConfig`]), the pool
//! ([`pool::connect`]), schema upkeep ([`schema::migrate`], [`schema::ensure_partitions`]) and
//! the database part of `luigi doctor` ([`doctor::doctor_check`]).
//!
//! The adapters of the asynchronous ports (ADR-0055 d) are [`repository::PgRunRepository`]
//! (`RunRepositoryPort`), [`stats::PgStatsRepository`] (`StatsRepositoryPort`, which reads the
//! stats projections, ADR-0057) and [`audit::PgAuditLog`] (`AuditLogPort`). Their queries are checked at
//! compile time against the migrations; the offline query data lives in `.sqlx/` at the
//! workspace root, so builds need no database (`SQLX_OFFLINE=true`).
//! [`abort::PgAbortRequests`] carries `luigi abort` requests from one process to the run, and
//! [`run_lock::PgRunLocks`] (`RunLockPort`) keeps one driver per run with a session advisory lock
//! (ADR-0059). [`triage::PgFindingTriage`] (`FindingTriagePort`) keeps the append-only triage
//! records of findings (ADR-0066 b).
#![forbid(unsafe_code)]

pub mod abort;
pub mod audit;
pub mod config;
pub mod doctor;
pub mod error;
pub mod pool;
pub mod repository;
pub mod run_lock;
pub mod schema;
pub mod stats;
#[cfg(test)]
#[doc(hidden)]
pub mod test_doubles;
pub mod triage;

/// Returns the Cargo package name of this crate.
///
/// # Examples
///
/// ```
/// assert_eq!(luigi_store::crate_name(), "luigi-store");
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
        let expected = "luigi-store";

        // Act
        let actual = crate_name();

        // Assert
        assert_eq!(actual, expected);
    }
}
