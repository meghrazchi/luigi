//! Ports (traits) that adapters implement.

pub mod audit_log;
pub mod evidence_sealer;
pub mod execution_target;
pub mod finding_triage;
pub mod host_command;
pub mod judge;
pub mod key;
pub mod os_family;
pub mod run_lock;
pub mod run_repository;
pub mod stats_repository;
pub mod target_lifecycle;
