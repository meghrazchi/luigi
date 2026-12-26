//! In-memory fake adapters.

pub mod audit_log;
pub mod evidence_cipher;
pub mod execution_target;
pub mod fake_guest_facts;
pub mod finding_triage;
#[cfg(unix)]
pub mod firecracker_api;
pub mod host_command;
#[cfg(unix)]
pub mod hybrid_vsock_agent;
pub mod judge;
pub mod keychain;
pub mod run_lock;
pub mod run_repository;
pub mod stats_repository;
