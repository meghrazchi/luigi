//! Entry point of the Luigi model guest: PID 1 of the model image (ADR-0068 d, ADR-0069).
//!
//! It is the guest agent of the probe image plus the `model-server` role. As PID 1 it mounts,
//! brings up `lo`, mounts the read-only weights drive at `/models`, starts `llama-server` from
//! `/etc/luigi/llama-server.json` as `nobody` with an empty environment, and then starts `serve`
//! with N sessions as `nobody`. Each session serves `serve_model_completion` from
//! `luigi_ai_targets::guest::model_server` next to the isolation probe. The OS glue is the same
//! file as in `sandbox-images/guest-agent/`; all decisions are made in the libraries, which are
//! tested with fakes.
#![forbid(unsafe_code)]

#[cfg(any(target_os = "linux", test))]
mod model_role;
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
};
#[cfg(not(target_os = "linux"))]
use tokio as _;

/// The real Linux model guest: `LinuxInitOps`, a vsock listener, system facts and the
/// model-server role.
#[cfg(target_os = "linux")]
struct ModelGuestPlatform {
    init_ops: os_init::LinuxInitOps,
    roles: model_role::ModelGuestRoles,
}

#[cfg(target_os = "linux")]
impl GuestPlatform for ModelGuestPlatform {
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
        // `serve` calls this on the main thread before it binds; the agent's N session threads
        // then call the handler at the same time.
        self.roles.handlers_for(settings)
    }

    // The model guest is booted by Firecracker only, so `serve --stdio` keeps the default
    // refusal.
}

#[cfg(target_os = "linux")]
fn main() -> ExitCode {
    let platform = ModelGuestPlatform {
        init_ops: os_init::LinuxInitOps,
        roles: model_role::ModelGuestRoles::default(),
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
        "luigi-model-guest runs only inside a Linux guest"
    );
    ExitCode::from(2)
}
