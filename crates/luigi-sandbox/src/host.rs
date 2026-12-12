//! Host-side sandbox configuration and instance identifiers (ADR-0054 (i)).
//!
//! These modules are not platform-gated: they compile and are tested on macOS and Linux.

pub mod instance_ids;
pub mod sandbox_config;
