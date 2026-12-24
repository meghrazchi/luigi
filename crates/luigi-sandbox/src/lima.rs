//! The Lima VM that runs Luigi's sandboxes on macOS (ADR-0080).
//!
//! One Lima instance, `luigi-sandbox`, is created from the bundled [`template`] in Luigi's own
//! Lima home. On a Mac with nested virtualization (Apple M3 or later, macOS 15 or later) the
//! Firecracker backend runs inside it; on other Macs, gVisor ([`backend_choice`]).
//!
//! Every program (`limactl`, `sw_vers`, `sysctl`) runs through
//! [`luigi_core::ports::host_command::HostCommandPort`]: [`system_command`] on a real host, the
//! scripted fake in `luigi-test-support` in tests. Luigi never installs Lima: when `limactl` is
//! missing it says to run `brew install lima` ([`host_facts`]).

pub mod backend_choice;
pub mod host_facts;
pub mod instance;
pub mod settings;
pub mod status;
pub mod system_command;
pub mod template;

/// The name of Luigi's Lima instance.
pub const INSTANCE_NAME: &str = "luigi-sandbox";
