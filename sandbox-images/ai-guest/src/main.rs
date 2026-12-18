//! Entry point of the Luigi AI guest (ADR-0068 c).
//!
//! It is the guest agent of the probe image plus the `ai-fixture` role: the fixture app named by
//! `--fixture` and the mock LLM run inside the guest on its own `127.0.0.1`, and the three AI
//! action handlers of `luigi_ai_targets::guest` serve next to the isolation probe. As PID 1 it
//! mounts, brings up `lo` and starts `serve` as `nobody`, like the probe image. The OS glue is
//! the same file as in `sandbox-images/guest-agent/`; all decisions are made in the libraries,
//! which are tested with fakes.
#![forbid(unsafe_code)]

#[cfg(any(target_os = "linux", test))]
mod fixture_role;
#[cfg(target_os = "linux")]
#[path = "../../guest-agent/src/os_init.rs"]
mod os_init;
#[cfg(target_os = "linux")]
#[path = "../../guest-agent/src/vsock_connector.rs"]
mod vsock_connector;
#[cfg(target_os = "linux")]
#[path = "../../guest-agent/src/vsock_listener.rs"]
mod vsock_listener;

use std::process::ExitCode;

// Only the Linux build uses the libraries; the other builds just report that they are
// unsupported.
#[cfg(not(target_os = "linux"))]
use luigi_ai_targets as _;
#[cfg(not(target_os = "linux"))]
use luigi_guest_agent as _;
#[cfg(target_os = "linux")]
use luigi_guest_agent::{
    dispatch::dispatcher::NamedHandler,
    probes::{guest_facts::GuestFacts, system_guest_facts::SystemGuestFacts},
    runtime::{
        command_line::ServeSettings,
        entry::{GuestPlatform, RoleSetupError, run_entry},
        guest_init::InitOps,
    },
    transport::joined_stream::{AgentStream, JoinedStream},
};
#[cfg(not(target_os = "linux"))]
use tokio as _;

/// The real Linux AI guest: `LinuxInitOps`, a vsock listener, system facts and the AI roles.
#[cfg(target_os = "linux")]
struct AiGuestPlatform {
    init_ops: os_init::LinuxInitOps,
    roles: fixture_role::AiGuestRoles,
}

#[cfg(target_os = "linux")]
impl GuestPlatform for AiGuestPlatform {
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

    fn role_handlers(&self, settings: &ServeSettings) -> Result<Vec<NamedHandler>, RoleSetupError> {
        // `serve` calls this on the main thread before it binds, so the fixture runs before the
        // host connects; the agent's session threads then call the handlers.
        self.roles.handlers_for(settings)
    }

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
    let platform = AiGuestPlatform {
        init_ops: os_init::LinuxInitOps,
        roles: fixture_role::AiGuestRoles::default(),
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
        "luigi-ai-guest runs only inside a Linux guest"
    );
    ExitCode::from(2)
}
