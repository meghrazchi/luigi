//! Sandbox suites for Luigi: the KVM-only suite (ADR-0054), run in the `sandbox-kvm` CI job, and
//! the gVisor suite (ADR-0079), run in the `sandbox-gvisor` CI job. Both need Linux.
#![forbid(unsafe_code)]

pub mod boot_benchmark;
pub mod canaries;
pub mod fixture_contract;
pub mod gvisor_canaries;
pub mod kvm_contract;
pub mod percentiles;
pub mod suite_config;
