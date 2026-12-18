//! Entry point shared by the guest binary: parse the command line and run one mode.
//!
//! The binary only supplies a [`GuestPlatform`] with the real OS glue, and for a role other than
//! the probe, the extra action handlers of that role (for `ai-fixture`, of the fixture named by
//! `--fixture`). Messages written to the output are fixed
//! text and never include guest data. With `serve --stdio` the output carries the frames, so
//! nothing else is written to it once the session started.

use std::{ffi::OsString, io};

use luigi_core::ports::os_family::OsFamily;

use super::{
    agent_server::{
        AgentListener, ConnectionLimit, build_guest_dispatcher_with, serve_connections_with,
    },
    command_line::{
        AgentCommand, AgentRole, ServeEndpoint, ServeSettings, SessionLimit, parse_command_line,
    },
    guest_init::{InitOps, run_init_with},
};
use crate::{
    dispatch::dispatcher::{ActionDispatcher, NamedHandler},
    probes::guest_facts::GuestFacts,
    protocol::messages::{GuestMessage, HostMessage, PROTOCOL_VERSION},
    session::agent_session::serve_agent,
    transport::{AGENT_VSOCK_PORT, joined_stream::AgentStream, stream_transport::StreamTransport},
};

/// The exit code for a usage error.
const EXIT_USAGE: u8 = 2;
/// The exit code for a runtime failure.
const EXIT_FAILURE: u8 = 1;

/// Why a guest build cannot serve the role (and fixture) it was started with. The messages are
/// fixed text: they never echo the command line.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::entry::RoleSetupError;
///
/// assert!(RoleSetupError::UnsupportedRole.to_string().starts_with("this agent build"));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum RoleSetupError {
    /// The build does not serve the role.
    #[error(
        "this agent build does not serve the requested role; boot the image built for the role"
    )]
    UnsupportedRole,
    /// The build serves the role but has no fixture app of that name.
    #[error(
        "this agent build has no fixture app of the requested name; pass a fixture target ID \
         such as fixture-chatbot"
    )]
    UnsupportedFixture,
    /// What the role serves did not start.
    #[error(
        "the services of the role did not start; check the guest console and the guest memory \
         limit"
    )]
    StartFailed,
}

impl RoleSetupError {
    /// The exit code: 2 for a role or fixture the build does not serve (a usage error), 1 when
    /// starting failed.
    const fn exit_code(self) -> u8 {
        match self {
            Self::UnsupportedRole | Self::UnsupportedFixture => EXIT_USAGE,
            Self::StartFailed => EXIT_FAILURE,
        }
    }
}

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

    /// The action handlers this build adds for the role of `settings`, next to the isolation
    /// probe. It is called once, before `serve` takes sessions, so a role may start what its
    /// handlers use here (the `ai-fixture` role starts the fixture of `settings.fixture`). By
    /// default a build serves only [`AgentRole::Probe`], with no extra handlers.
    ///
    /// # Errors
    ///
    /// Returns [`RoleSetupError`] when the build does not serve the role or fixture, or when
    /// what the role serves did not start.
    fn role_handlers(&self, settings: &ServeSettings) -> Result<Vec<NamedHandler>, RoleSetupError> {
        if settings.role == AgentRole::Probe {
            Ok(Vec::new())
        } else {
            Err(RoleSetupError::UnsupportedRole)
        }
    }

    /// Standard input and output as one stream, for `serve --stdio`. By default a build does
    /// not support it.
    ///
    /// # Errors
    ///
    /// Returns the I/O error when the streams are not available; the default returns
    /// [`io::ErrorKind::Unsupported`].
    fn stdio(&self) -> io::Result<Box<dyn AgentStream>> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
}

/// Runs the guest agent and returns the process exit code.
///
/// `--version` prints the version and returns 0. A usage error, or a role or fixture this build
/// does not serve, returns 2. A role whose services did not start returns 1. `init` returns 0 after power off was requested. `serve --port` only returns
/// when it fails, with 1. `serve --stdio` returns 0 when its one session ended cleanly and 1
/// otherwise.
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
        Ok(AgentCommand::Init(settings)) => {
            // Init writes how it ended to the console and powers off on every path.
            let _outcome = run_init_with(platform.init_ops(), AGENT_VSOCK_PORT, &settings, output);
            0
        }
        Ok(AgentCommand::Serve { endpoint, settings }) => {
            let handlers = match platform.role_handlers(&settings) {
                Ok(handlers) => handlers,
                Err(error) => return report(output, &error.to_string(), error.exit_code()),
            };
            let dispatcher = match role_dispatcher(handlers, platform.guest_facts()) {
                Ok(dispatcher) => dispatcher,
                Err((message, code)) => return report(output, message, code),
            };
            match endpoint {
                ServeEndpoint::Vsock { port } => {
                    serve_vsock(platform.bind(port), settings.sessions, &dispatcher, output)
                }
                ServeEndpoint::Stdio => serve_stdio(platform.stdio(), &dispatcher, output),
            }
        }
    }
}

/// Builds the dispatcher of a role, or the message and exit code of why it cannot be built.
fn role_dispatcher(
    extra: Vec<NamedHandler>,
    facts: Box<dyn GuestFacts>,
) -> Result<ActionDispatcher, (&'static str, u8)> {
    build_guest_dispatcher_with(facts, extra).map_err(|_| {
        (
            "cannot register the action handlers of the role",
            EXIT_FAILURE,
        )
    })
}

fn serve_vsock<L: AgentListener>(
    bound: io::Result<L>,
    sessions: SessionLimit,
    dispatcher: &ActionDispatcher,
    output: &mut dyn io::Write,
) -> u8 {
    let Ok(listener) = bound else {
        return report(
            output,
            "cannot start serving on the requested vsock port",
            EXIT_FAILURE,
        );
    };
    // The accept loop only returns when the listener keeps failing, so both results are a failure.
    let _ended =
        serve_connections_with(&listener, dispatcher, ConnectionLimit::Unlimited, sessions);
    report(output, "the accept loop ended", EXIT_FAILURE)
}

fn serve_stdio(
    stdio: io::Result<Box<dyn AgentStream>>,
    dispatcher: &ActionDispatcher,
    output: &mut dyn io::Write,
) -> u8 {
    let Ok(stream) = stdio else {
        return report(
            output,
            "this agent build cannot serve over standard input and output",
            EXIT_FAILURE,
        );
    };
    let mut transport = StreamTransport::<_, GuestMessage, HostMessage>::new(stream);
    // The output now carries frames, so the result is told by the exit code alone.
    match serve_agent(&mut transport, dispatcher, OsFamily::Linux) {
        Ok(_summary) => 0,
        Err(_error) => EXIT_FAILURE,
    }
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

        fn bring_up_loopback(&self) -> io::Result<()> {
            self.log.borrow_mut().push("loopback up".to_owned());
            Ok(())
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

    // ---- Roles and `serve --stdio` ----

    use std::sync::{Arc, Mutex};

    use luigi_core::{
        ports::execution_target::{ActionExit, ActionRequest},
        primitives::ids::TargetId,
        scenarios::actions::ActionName,
    };

    use crate::{
        dispatch::handler::{ActionHandler, DispatchError, EvidenceSink},
        protocol::{framing::encode_frame, messages::RequestId},
        transport::joined_stream::JoinedStream,
    };

    struct Succeeds;

    impl ActionHandler for Succeeds {
        fn run(
            &self,
            _: &ActionRequest,
            _: &mut dyn EvidenceSink,
        ) -> Result<ActionExit, DispatchError> {
            Ok(ActionExit::Succeeded)
        }
    }

    /// Collects what the agent writes to its standard output.
    #[derive(Clone, Default)]
    struct SharedOutput(Arc<Mutex<Vec<u8>>>);

    impl io::Write for SharedOutput {
        fn write(&mut self, buffer: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buffer);
            Ok(buffer.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A platform that serves the AI fixture role, has a broken model server role and supports
    /// `--stdio` with scripted input.
    struct RolePlatform {
        inner: FakePlatform,
        stdin: Vec<u8>,
        stdout: SharedOutput,
    }

    impl RolePlatform {
        fn new(stdin: Vec<u8>) -> Self {
            Self {
                inner: FakePlatform::new(),
                stdin,
                stdout: SharedOutput::default(),
            }
        }

        fn written_frames(&self) -> Vec<GuestMessage> {
            let bytes = self.stdout.0.lock().unwrap().clone();
            let mut reader = Cursor::new(bytes);
            std::iter::from_fn(|| crate::protocol::framing::read_frame(&mut reader).unwrap())
                .collect()
        }
    }

    impl GuestPlatform for RolePlatform {
        type Listener = FailingListener;

        fn init_ops(&self) -> &dyn InitOps {
            self.inner.init_ops()
        }

        fn bind(&self, port: u32) -> io::Result<FailingListener> {
            self.inner.bind(port)
        }

        fn guest_facts(&self) -> Box<dyn GuestFacts> {
            self.inner.guest_facts()
        }

        fn role_handlers(
            &self,
            settings: &ServeSettings,
        ) -> Result<Vec<NamedHandler>, RoleSetupError> {
            let fixture = settings.fixture.as_ref().map(TargetId::as_str);
            let action = match (settings.role, fixture) {
                (AgentRole::Probe, _) => return Ok(Vec::new()),
                (AgentRole::AiFixture, Some("fixture-missing")) => {
                    return Err(RoleSetupError::UnsupportedFixture);
                }
                (AgentRole::AiFixture, Some("fixture-broken")) => {
                    return Err(RoleSetupError::StartFailed);
                }
                (AgentRole::AiFixture, _) => "send_chat_turns",
                // Not on the allowlist, so registering the role fails.
                (AgentRole::ModelServer, _) => "run_shell_command",
            };
            Ok(vec![(ActionName::new(action).unwrap(), Box::new(Succeeds))])
        }

        fn stdio(&self) -> io::Result<Box<dyn AgentStream>> {
            Ok(Box::new(JoinedStream::new(
                Cursor::new(self.stdin.clone()),
                self.stdout.clone(),
            )))
        }
    }

    fn frames(messages: &[HostMessage]) -> Vec<u8> {
        messages
            .iter()
            .flat_map(|message| encode_frame(message).unwrap())
            .collect()
    }

    fn run_on<P: GuestPlatform>(platform: &P, arguments: &[&str]) -> (u8, String) {
        let mut output = Vec::new();
        let code = run_entry(arguments.iter().map(OsString::from), platform, &mut output);
        (code, String::from_utf8(output).unwrap())
    }

    #[test]
    fn run_entry_with_serve_stdio_serves_one_session_with_the_role_handlers() {
        let script = frames(&[
            HostMessage::Hello {
                protocol_version: PROTOCOL_VERSION,
                os_family: OsFamily::Linux,
            },
            HostMessage::RunAction {
                request_id: RequestId::new(1),
                request: ActionRequest {
                    action: ActionName::new("send_chat_turns").unwrap(),
                    parameters: std::collections::BTreeMap::new(),
                    probe: None,
                },
            },
            HostMessage::Shutdown,
        ]);
        let platform = RolePlatform::new(script);

        let (code, text) = run_on(
            &platform,
            &[
                "agent",
                "serve",
                "--stdio",
                "--role",
                "ai-fixture",
                "--fixture",
                "fixture-chatbot",
            ],
        );

        assert_eq!((code, text.as_str()), (0, ""));
        let written = platform.written_frames();
        assert!(matches!(written[0], GuestMessage::HelloAck { .. }));
        assert_eq!(
            written.last(),
            Some(&GuestMessage::ActionFinished {
                request_id: RequestId::new(1),
                exit: ActionExit::Succeeded
            })
        );
    }

    #[test]
    fn run_entry_with_serve_stdio_and_a_broken_session_returns_one_silently() {
        let platform = RolePlatform::new(vec![0xff; 8]);

        let (code, text) = run_on(&platform, &["agent", "serve", "--stdio"]);

        assert_eq!((code, text.as_str()), (1, ""));
    }

    #[test]
    fn run_entry_with_serve_stdio_on_a_build_without_stdio_returns_one() {
        let (code, text) = run_on(&FakePlatform::new(), &["agent", "serve", "--stdio"]);

        assert_eq!(code, 1);
        assert_eq!(
            text,
            "this agent build cannot serve over standard input and output\n"
        );
    }

    #[test]
    fn run_entry_with_a_role_the_build_does_not_serve_returns_two_without_binding() {
        let platform = FakePlatform::new();

        let (code, text) = run_on(
            &platform,
            &[
                "agent",
                "serve",
                "--port",
                "2000",
                "--role",
                "ai-fixture",
                "--fixture",
                "fixture-chatbot",
            ],
        );

        assert_eq!(code, 2);
        assert_eq!(text, format!("{}\n", RoleSetupError::UnsupportedRole));
        assert!(platform.bound_ports.borrow().is_empty());
    }

    #[test]
    fn run_entry_with_a_fixture_the_build_does_not_have_returns_two_without_binding() {
        let platform = RolePlatform::new(Vec::new());

        let (code, text) = run_on(
            &platform,
            &[
                "agent",
                "serve",
                "--port",
                "2000",
                "--role",
                "ai-fixture",
                "--fixture",
                "fixture-missing",
            ],
        );

        assert_eq!(code, 2);
        assert_eq!(text, format!("{}\n", RoleSetupError::UnsupportedFixture));
        assert!(platform.inner.bound_ports.borrow().is_empty());
    }

    #[test]
    fn run_entry_when_the_role_does_not_start_returns_one_without_binding() {
        let platform = RolePlatform::new(Vec::new());

        let (code, text) = run_on(
            &platform,
            &[
                "agent",
                "serve",
                "--port",
                "2000",
                "--role",
                "ai-fixture",
                "--fixture",
                "fixture-broken",
            ],
        );

        assert_eq!(code, 1);
        assert_eq!(text, format!("{}\n", RoleSetupError::StartFailed));
        assert!(platform.inner.bound_ports.borrow().is_empty());
    }

    #[test]
    fn run_entry_with_a_role_whose_handlers_are_refused_returns_one() {
        let platform = RolePlatform::new(Vec::new());
        // The other commands behave as on any platform.
        assert_eq!(run_on(&platform, &["agent", "init"]).0, 0);
        assert_eq!(run_on(&platform, &["agent", "--version"]).0, 0);
        assert_eq!(run_on(&platform, &["agent", "sh"]).0, 2);

        let (code, text) = run_on(
            &platform,
            &["agent", "serve", "--port", "2000", "--role", "model-server"],
        );

        assert_eq!(code, 1);
        assert_eq!(text, "cannot register the action handlers of the role\n");
    }

    #[test]
    fn run_entry_with_serve_port_and_sessions_runs_the_accept_loop() {
        let platform = RolePlatform::new(Vec::new());

        let (code, text) = run_on(
            &platform,
            &["agent", "serve", "--port", "2000", "--sessions", "4"],
        );

        assert_eq!(code, 1);
        assert_eq!(text, "the accept loop ended\n");
        assert_eq!(*platform.inner.bound_ports.borrow(), vec![2000]);
    }

    #[test]
    fn run_entry_with_init_and_a_brokered_fixture_passes_the_model_to_serve() {
        let platform = FakePlatform::new();

        let (code, _text) = run_on(
            &platform,
            &[
                "agent",
                "init",
                "--role",
                "ai-fixture",
                "--fixture",
                "fixture-rag",
                "--model",
                "brokered",
            ],
        );

        assert_eq!(code, 0);
        let log = platform.ops.log.borrow();
        assert!(log.contains(
            &"spawn serve --port 10052 --role ai-fixture --fixture fixture-rag --model brokered"
                .to_owned()
        ));
    }

    #[test]
    fn run_entry_with_init_of_the_model_server_without_a_launch_file_serves_nothing() {
        let platform = FakePlatform::new();

        let (code, text) = run_on(
            &platform,
            &["agent", "init", "--role", "model-server", "--sessions", "2"],
        );

        assert_eq!(code, 0);
        assert!(text.contains("reading the llama-server launch file failed: unsupported"));
        let log = platform.ops.log.borrow();
        assert!(!log.iter().any(|line| line.starts_with("spawn")));
    }

    #[test]
    fn run_entry_with_init_and_a_fixture_brings_up_lo_and_passes_the_fixture_to_serve() {
        let platform = FakePlatform::new();

        let (code, _text) = run_on(
            &platform,
            &[
                "agent",
                "init",
                "--fixture",
                "fixture-rag",
                "--role",
                "ai-fixture",
            ],
        );

        assert_eq!(code, 0);
        let log = platform.ops.log.borrow();
        let tail: Vec<&str> = log.iter().skip(5).map(String::as_str).collect();
        assert_eq!(
            tail,
            [
                "loopback up",
                "spawn serve --port 10052 --role ai-fixture --fixture fixture-rag",
                "power_off",
            ]
        );
    }

    #[test]
    fn role_setup_error_exit_codes_split_usage_from_failure() {
        assert_eq!(RoleSetupError::UnsupportedRole.exit_code(), 2);
        assert_eq!(RoleSetupError::UnsupportedFixture.exit_code(), 2);
        assert_eq!(RoleSetupError::StartFailed.exit_code(), 1);
    }
}
