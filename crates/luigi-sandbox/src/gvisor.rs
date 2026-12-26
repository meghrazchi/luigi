//! The rootless gVisor backend: the fallback where KVM is missing (ADR-0070, ADR-0079).
//!
//! [`adapter::GvisorTarget`] is the shared [`crate::guest_session::guest_target::GuestTarget`]
//! over the [`machine::GvisorBackend`]. Each instance is one `runsc` sandbox started by the Luigi
//! user (never through sudo) with no network, the `systrap` platform and an OCI bundle Luigi
//! writes ([`bundle`]): the image's own agent as an unprivileged process with no capabilities,
//! a read-only root, tmpfs scratch and no host mounts. The agent serves one session over its
//! standard input and output (`serve --stdio`), which is one end of a Unix socket pair, so the
//! session code, the watchdog and the seccomp-confined guest-I/O threads are those of
//! Firecracker.

pub mod adapter;
pub mod bundle;
pub mod launcher;
pub mod machine;
pub mod runsc_command;

#[cfg(test)]
mod testing;
