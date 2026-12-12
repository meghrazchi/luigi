//! Entry point shared by the guest binary: parse the command line and run one mode.
//!
//! The binary only supplies a [`GuestPlatform`] with the real OS glue. Messages written to the
//! output are fixed text and never include guest data.

use std::{ffi::OsString, io};

use super::{
    agent_server::{AgentListener, ConnectionLimit, build_guest_dispatcher, serve_connections},
    command_line::{AgentCommand, parse_command_line},
    guest_init::{InitOps, run_init},
};
use crate::{
    probes::guest_facts::GuestFacts, protocol::messages::PROTOCOL_VERSION,
    transport::AGENT_VSOCK_PORT,
};

/// The exit code for a usage error.
const EXIT_USAGE: u8 = 2;
/// The exit code for a runtime failure.
const EXIT_FAILURE: u8 = 1;

/// The real OS pieces the guest binary provides.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::entry::GuestPlatform;
///
/// fn takes_platform<P: GuestPlatform>(_platform: &P) {}
/// ```
pub trait GuestPlatform {
    /// The listener type of this platform.
    type Listener: AgentListener;

    /// The root-only init operations.
    fn init_ops(&self) -> &dyn InitOps;

    /// Starts listening on a vsock port.
    ///
    /// # Errors
    ///
    /// Returns the I/O error when the port cannot be bound.
    fn bind(&self, port: u32) -> io::Result<Self::Listener>;

    /// The system the isolation probe observes.
    fn guest_facts(&self) -> Box<dyn GuestFacts>;
}

/// Runs the guest agent and returns the process exit code.
///
/// `--version` prints the version and returns 0. A usage error returns 2. `init` returns 0 after
/// power off was requested. `serve` only returns when it fails, with 1.
///
/// # Examples
///
/// ```
/// use std::ffi::OsString;
/// use luigi_guest_agent::probes::guest_facts::{GuestFacts, UnsupportedVsockConnector};
/// use luigi_guest_agent::probes::system_guest_facts::SystemGuestFacts;
/// use luigi_guest_agent::runtime::agent_server::AgentListener;
/// use luigi_guest_agent::runtime::entry::{GuestPlatform, run_entry};
/// use luigi_guest_agent::runtime::guest_init::InitOps;
///
/// struct Never;
/// impl AgentListener for Never {
///     type Stream = std::io::Cursor<Vec<u8>>;
///     fn accept(&self) -> std::io::Result<Self::Stream> {
///         Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
///     }
/// }
/// struct Platform;
/// impl GuestPlatform for Platform {
///     type Listener = Never;
///     fn init_ops(&self) -> &dyn InitOps {
///         unreachable!("not used by --version")
///     }
///     fn bind(&self, _port: u32) -> std::io::Result<Never> {
///         Ok(Never)
///     }
///     fn guest_facts(&self) -> Box<dyn GuestFacts> {
///         Box::new(SystemGuestFacts::new(Box::new(UnsupportedVsockConnector)))
///     }
/// }
///
/// let mut output = Vec::new();
/// let code = run_entry(["agent", "--version"].map(OsString::from), &Platform, &mut output);
/// assert_eq!(code, 0);
/// assert!(String::from_utf8(output)?.starts_with("luigi-guest-agent "));
/// # Ok::<(), std::string::FromUtf8Error>(())
/// ```
pub fn run_entry<P: GuestPlatform, I: IntoIterator<Item = OsString>>(
    arguments: I,
    platform: &P,
    output: &mut dyn io::Write,
) -> u8 {
    match parse_command_line(arguments) {
        Err(error) => report(output, &error.to_string(), EXIT_USAGE),
        Ok(AgentCommand::Version) => report(
            output,
            &format!(
                "luigi-guest-agent {} protocol {PROTOCOL_VERSION}",
                env!("CARGO_PKG_VERSION")
            ),
            0,
        ),
        Ok(AgentCommand::Init) => {
            // Init writes how it ended to the console and powers off on every path.
            let _outcome = run_init(platform.init_ops(), AGENT_VSOCK_PORT, output);
            0
        }
        Ok(AgentCommand::Serve { port }) => serve(platform, port, output),
    }
}

fn serve<P: GuestPlatform>(platform: &P, port: u32, output: &mut dyn io::Write) -> u8 {
    // One failure path for both steps: the standard allowlist always accepts the probe action,
    // so the dispatcher can only fail through a programming error, never through guest data.
    let (Ok(listener), Ok(dispatcher)) = (
        platform.bind(port),
        build_guest_dispatcher(platform.guest_facts()),
    ) else {
        return report(
            output,
            "cannot start serving on the requested vsock port",
            EXIT_FAILURE,
        );
    };
    // The accept loop only returns when the listener keeps failing, so both results are a failure.
    let _ended = serve_connections(&listener, &dispatcher, ConnectionLimit::Unlimited);
    report(output, "the accept loop ended", EXIT_FAILURE)
}

/// Writes one line and returns the exit code. A failing output has no other place to report to.
fn report(output: &mut dyn io::Write, message: &str, code: u8) -> u8 {
    let _ignored = writeln!(output, "{message}");
    code
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, io::Cursor, rc::Rc};

    use super::*;
    use crate::{
        probes::{guest_facts::UnsupportedVsockConnector, system_guest_facts::SystemGuestFacts},
        runtime::guest_init::{AgentChild, MountSpec},
    };

    struct FailingListener;

    impl AgentListener for FailingListener {
        type Stream = Cursor<Vec<u8>>;

        fn accept(&self) -> io::Result<Self::Stream> {
            Err(io::Error::from(io::ErrorKind::ConnectionAborted))
        }
    }

    struct RecordingOps {
        log: Rc<RefCell<Vec<String>>>,
    }

    impl InitOps for RecordingOps {
        fn mount(&self, spec: &MountSpec) -> io::Result<()> {
            self.log.borrow_mut().push(format!("mount {}", spec.target));
            Ok(())
        }

        fn spawn_agent(
            &self,
            _program: &str,
            arguments: &[String],
            _uid: u32,
            _gid: u32,
        ) -> io::Result<Box<dyn AgentChild>> {
            self.log
                .borrow_mut()
                .push(format!("spawn {}", arguments.join(" ")));
            Err(io::Error::from(io::ErrorKind::NotFound))
        }

        fn power_off(&self) -> io::Result<()> {
            self.log.borrow_mut().push("power_off".to_owned());
            Ok(())
        }
    }

    struct FakePlatform {
        ops: RecordingOps,
        bind_fails: bool,
        bound_ports: RefCell<Vec<u32>>,
    }

    impl FakePlatform {
        fn new() -> Self {
            Self {
                ops: RecordingOps {
                    log: Rc::new(RefCell::new(Vec::new())),
                },
                bind_fails: false,
                bound_ports: RefCell::new(Vec::new()),
            }
        }
    }

    impl GuestPlatform for FakePlatform {
        type Listener = FailingListener;

        fn init_ops(&self) -> &dyn InitOps {
            &self.ops
        }

        fn bind(&self, port: u32) -> io::Result<FailingListener> {
            self.bound_ports.borrow_mut().push(port);
            if self.bind_fails {
                return Err(io::Error::from(io::ErrorKind::AddrInUse));
            }
            Ok(FailingListener)
        }

        fn guest_facts(&self) -> Box<dyn GuestFacts> {
            Box::new(SystemGuestFacts::new(Box::new(UnsupportedVsockConnector)))
        }
    }

    fn run(platform: &FakePlatform, arguments: &[&str]) -> (u8, String) {
        let mut output = Vec::new();
        let code = run_entry(arguments.iter().map(OsString::from), platform, &mut output);
        (code, String::from_utf8(output).unwrap())
    }

    #[test]
    fn run_entry_with_version_prints_the_version_and_protocol() {
        let (code, text) = run(&FakePlatform::new(), &["agent", "--version"]);

        assert_eq!(code, 0);
        assert_eq!(
            text,
            format!(
                "luigi-guest-agent {} protocol {PROTOCOL_VERSION}\n",
                env!("CARGO_PKG_VERSION")
            )
        );
    }

    #[test]
    fn run_entry_with_a_usage_error_prints_one_line_and_returns_two() {
        let (code, text) = run(&FakePlatform::new(), &["agent", "sh", "-c", "id"]);

        assert_eq!(code, 2);
        assert_eq!(text, "usage error: unknown command\n");
    }

    #[test]
    fn run_entry_with_init_runs_init_on_the_agent_port_and_returns_zero() {
        let platform = FakePlatform::new();

        let (code, text) = run(&platform, &["agent", "init"]);

        assert_eq!(code, 0);
        assert_eq!(
            text,
            "luigi init: starting the agent failed: entity not found\n"
        );
        let log = platform.ops.log.borrow();
        assert!(log.contains(&"spawn serve --port 10052".to_owned()));
        assert_eq!(log.last().map(String::as_str), Some("power_off"));
    }

    #[test]
    fn run_entry_with_serve_when_bind_fails_returns_one() {
        let mut platform = FakePlatform::new();
        platform.bind_fails = true;

        let (code, text) = run(&platform, &["agent", "serve", "--port", "2000"]);

        assert_eq!(code, 1);
        assert_eq!(text, "cannot start serving on the requested vsock port\n");
        assert_eq!(*platform.bound_ports.borrow(), vec![2000]);
    }

    #[test]
    fn run_entry_with_serve_when_the_accept_loop_ends_returns_one() {
        let platform = FakePlatform::new();

        let (code, text) = run(&platform, &["agent", "serve", "--port", "2000"]);

        assert_eq!(code, 1);
        assert_eq!(text, "the accept loop ended\n");
    }

    #[test]
    fn run_entry_when_the_output_fails_still_returns_the_exit_code() {
        // A zero-length slice refuses every write.
        let mut broken: [u8; 0] = [];

        let code = run_entry(
            ["agent", "--version"].map(OsString::from),
            &FakePlatform::new(),
            &mut broken.as_mut_slice(),
        );

        assert_eq!(code, 0);
    }
}
