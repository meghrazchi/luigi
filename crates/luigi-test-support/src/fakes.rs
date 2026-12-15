//! In-memory fake adapters.

pub mod evidence_cipher;
pub mod execution_target;
pub mod fake_guest_facts;
#[cfg(unix)]
pub mod firecracker_api;
#[cfg(unix)]
pub mod hybrid_vsock_agent;
pub mod judge;
