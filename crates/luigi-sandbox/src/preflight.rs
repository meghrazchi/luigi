//! Host preflight checks used by `luigi doctor`: what this host supports, what Luigi needs,
//! and what to do when something is missing (ADR-0053).

pub mod capabilities;
pub mod egress;
pub mod firecracker_tools;
pub mod guest_image;
pub mod gvisor_checks;
pub mod host_probe;
pub mod kvm;
pub mod optional_images;
pub mod platform;
pub mod privileges;
pub mod report;
pub mod resources;
pub mod sudo_support;
#[cfg(target_os = "linux")]
pub mod vm_egress;
