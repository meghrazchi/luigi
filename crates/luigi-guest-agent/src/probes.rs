//! Read-only isolation probes that run inside the guest (escape canaries, ADR-0054).
//!
//! The `probe_sandbox_isolation` action runs exactly one check from a closed set. Every check is
//! read-only: it never writes files, never spawns processes, never sends data (connect attempts
//! only) and never uses a shell. A check reports parsed tokens (interface names, filesystem type
//! names, counts), never raw file contents (ADR-0003, ADR-0006, ADR-0045).
//!
//! - [`isolation_check`] holds the closed set of checks, request parsing and the JSON report.
//! - [`guest_facts`] is the port through which the guest is observed.
//! - [`system_guest_facts`] is the real adapter on `/proc`, `/sys` and sockets.
//! - [`isolation_probe`] holds the pure evaluators and the action handler.

pub mod guest_facts;
pub mod isolation_check;
pub mod isolation_probe;
pub mod system_guest_facts;
