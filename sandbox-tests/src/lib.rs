//! KVM-only sandbox suite for Luigi (ADR-0054). Runs in the `sandbox-kvm` CI job on Linux.
#![forbid(unsafe_code)]

pub mod boot_benchmark;
pub mod canaries;
pub mod fixture_contract;
pub mod kvm_contract;
pub mod percentiles;
pub mod suite_config;
