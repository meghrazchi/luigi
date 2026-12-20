//! Shared contract suites that every adapter of a port must pass.

pub mod audit_log;
pub mod evidence_cipher;
pub mod execution_target;
pub mod finding_triage;
pub mod fixture_defenses;
pub mod judge;
pub mod run_lock;
pub mod run_repository;
pub mod stats_repository;
