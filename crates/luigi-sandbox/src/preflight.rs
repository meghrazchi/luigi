//! Host preflight checks used by `luigi doctor`: what this host supports, what Luigi needs,
//! and what to do when something is missing (ADR-0053).

pub mod capabilities;
pub mod egress;
pub mod host_probe;
pub mod kvm;
pub mod platform;
pub mod privileges;
pub mod report;
pub mod resources;
