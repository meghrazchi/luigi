//! Firecracker sandbox adapter (Linux only, ADR-0054).

pub mod adapter;
pub mod agent_link;
pub mod api_client;
pub mod cleanup;
pub mod evidence;
pub mod fixture_snapshots;
pub mod instance;
pub mod jailer;
pub mod launcher;
pub mod limits;
pub mod local_model;
pub mod machine;
pub mod snapshot_store;
pub mod vm_config;

#[cfg(test)]
pub(crate) mod testing;
