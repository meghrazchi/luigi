//! Entry point of the Luigi guest agent (ADR-0054).
//!
//! This binary is the real OS glue around the library `luigi_guest_agent::runtime`: it supplies
//! mount, process spawn, power off and `AF_VSOCK`. All decisions are made in the library, which is
//! tested with fakes. The crate sits outside the workspace so this glue is not part of the
//! coverage gate.
#![forbid(unsafe_code)]

#[cfg(target_os = "linux")]
mod os_init;
#[cfg(target_os = "linux")]
mod vsock_connector;
#[cfg(target_os = "linux")]
mod vsock_listener;

use std::process::ExitCode;

// Only the Linux build uses the library; the other builds just report that they are unsupported.
#[cfg(not(target_os = "linux"))]
use luigi_guest_agent as _;
#[cfg(target_os = "linux")]
use luigi_guest_agent::{
    probes::{guest_facts::GuestFacts, system_guest_facts::SystemGuestFacts},
    runtime::{
        entry::{GuestPlatform, run_entry},
        guest_init::InitOps,
    },
    transport::joined_stream::{AgentStream, JoinedStream},
};

/// The real Linux guest: `LinuxInitOps`, a vsock listener and system facts.
#[cfg(target_os = "linux")]
struct LinuxGuestPlatform {
    init_ops: os_init::LinuxInitOps,
}

#[cfg(target_os = "linux")]
impl GuestPlatform for LinuxGuestPlatform {
    type Listener = vsock_listener::VsockAgentListener;

    fn init_ops(&self) -> &dyn InitOps {
        &self.init_ops
    }

    fn bind(&self, port: u32) -> std::io::Result<Self::Listener> {
        vsock_listener::VsockAgentListener::bind(port)
    }

    fn guest_facts(&self) -> Box<dyn GuestFacts> {
        Box::new(SystemGuestFacts::new(Box::new(
            vsock_connector::VsockPeerConnector,
        )))
    }

    // This build serves only the probe role (the default `role_handlers`); the AI guest binary
    // adds the handlers of its roles.

    fn stdio(&self) -> std::io::Result<Box<dyn AgentStream>> {
        // `serve --stdio` (the gVisor backend, ADR-0070): frames on standard input and output.
        Ok(Box::new(JoinedStream::new(
            std::io::stdin(),
            std::io::stdout(),
        )))
    }
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let platform = LinuxGuestPlatform {
        init_ops: os_init::LinuxInitOps,
    };
    ExitCode::from(run_entry(
        std::env::args_os(),
        &platform,
        &mut std::io::stdout().lock(),
    ))
}

#[cfg(not(target_os = "linux"))]
fn main() -> ExitCode {
    use std::io::Write as _;

    // A failing stderr has no other place to report to.
    let _ignored = writeln!(
        std::io::stderr(),
        "luigi-guest-agent runs only inside a Linux guest"
    );
    ExitCode::from(2)
}
