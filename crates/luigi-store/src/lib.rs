//! `RepositoryPort`, `PostgreSQL` adapter, migrations and the per-attempt event log.
//!
//! This crate holds the database foundation from ADR-0012: the forward-only migrations in
//! `migrations/` (roles, the append-only event log, projections, the audit log and monthly
//! partitions), the connection settings ([`config::StoreConfig`]), the pool
//! ([`pool::connect`]), schema upkeep ([`schema::migrate`], [`schema::ensure_partitions`]) and
//! the database part of `luigi doctor` ([`doctor::doctor_check`]).
#![forbid(unsafe_code)]

pub mod config;
pub mod doctor;
pub mod error;
pub mod pool;
pub mod schema;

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
