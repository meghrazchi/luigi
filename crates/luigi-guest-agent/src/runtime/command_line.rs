//! Parsing of the guest agent command line.
//!
//! The grammar is closed:
//!
//! - `init [--role <role>] [--sessions <n>] [--fixture <target-id>] [--model <model>]`
//! - `serve --port <port> [--role <role>] [--sessions <n>] [--fixture <target-id>]
//!   [--model <model>]`
//! - `serve --stdio [--role <role>] [--fixture <target-id>] [--model <model>]` (one session over
//!   standard input and output)
//! - `--version`
//!
//! Each flag appears at most once, in any order after the command. `--fixture` names the
//! fixture app an `ai-fixture` guest serves: that role needs it and serves one session, and
//! every other role refuses it (ADR-0068 c). `--model` (`mock`, the default, or `brokered`)
//! says where that fixture's model calls go, and also applies only to `ai-fixture`
//! (ADR-0068 d). Any other input is a usage error. No argument parser crate is used so the
//! static guest binary stays small.

use std::ffi::OsString;

use luigi_core::primitives::ids::TargetId;

/// The lowest port `serve` accepts (privileged ports are refused: the agent runs as `nobody`).
pub const MIN_SERVE_PORT: u32 = 1024;

/// The most host sessions one agent serves at the same time (`--sessions`).
pub const MAX_AGENT_SESSIONS: u32 = 16;

/// What a guest is for. The role decides which action handlers the platform adds to the
/// isolation probe that every guest serves (ADR-0068 (c), (e)).
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::command_line::AgentRole;
///
/// assert_eq!(AgentRole::parse("ai-fixture"), Some(AgentRole::AiFixture));
/// assert_eq!(AgentRole::ModelServer.as_str(), "model-server");
/// assert_eq!(AgentRole::default(), AgentRole::Probe);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum AgentRole {
    /// Only the isolation probe: the standard guest image.
    #[default]
    Probe,
    /// The AI fixture apps and the mock LLM.
    AiFixture,
    /// The local model server (Phase 2c-2).
    ModelServer,
}

impl AgentRole {
    /// Every role.
    pub const ALL: [Self; 3] = [Self::Probe, Self::AiFixture, Self::ModelServer];

    /// Returns the command line name of the role.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::runtime::command_line::AgentRole;
    ///
    /// assert_eq!(AgentRole::Probe.as_str(), "probe");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Probe => "probe",
            Self::AiFixture => "ai-fixture",
            Self::ModelServer => "model-server",
        }
    }

    /// Parses a command line name.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::runtime::command_line::AgentRole;
    ///
    /// assert_eq!(AgentRole::parse("probe"), Some(AgentRole::Probe));
    /// assert_eq!(AgentRole::parse("shell"), None);
    /// ```
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|role| role.as_str() == text)
    }

    /// Whether the guest's own `127.0.0.1` must work for this role: the AI fixtures, the mock
    /// LLM and the model server listen there. Init then brings up the loopback interface
    /// before it starts `serve`. The probe guest keeps it down.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::runtime::command_line::AgentRole;
    ///
    /// assert!(AgentRole::AiFixture.needs_loopback());
    /// assert!(!AgentRole::Probe.needs_loopback());
    /// ```
    #[must_use]
    pub const fn needs_loopback(self) -> bool {
        matches!(self, Self::AiFixture | Self::ModelServer)
    }
}

/// Where the fixture of an `ai-fixture` guest sends its model calls (`--model`).
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::command_line::FixtureModel;
///
/// assert_eq!(FixtureModel::parse("brokered"), Some(FixtureModel::Brokered));
/// assert_eq!(FixtureModel::default().as_str(), "mock");
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum FixtureModel {
    /// The mock LLM inside the guest (Phase 2c-1). No model call leaves the guest.
    #[default]
    Mock,
    /// Every model call goes to the host as a protocol v2 model call, which the host passes to
    /// the run's model guest (Phase 2c-2, a local-model run).
    Brokered,
}

impl FixtureModel {
    /// Every choice.
    pub const ALL: [Self; 2] = [Self::Mock, Self::Brokered];

    /// Returns the command line name.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::runtime::command_line::FixtureModel;
    ///
    /// assert_eq!(FixtureModel::Brokered.as_str(), "brokered");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mock => "mock",
            Self::Brokered => "brokered",
        }
    }

    /// Parses a command line name.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::runtime::command_line::FixtureModel;
    ///
    /// assert_eq!(FixtureModel::parse("mock"), Some(FixtureModel::Mock));
    /// assert_eq!(FixtureModel::parse("local"), None);
    /// ```
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|model| model.as_str() == text)
    }
}

/// How many host sessions an agent serves at the same time, from 1 to [`MAX_AGENT_SESSIONS`].
/// The default is one (ADR-0054 (d)); only the model guest serves more (ADR-0068 (d)).
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::command_line::SessionLimit;
///
/// assert_eq!(SessionLimit::default().get(), 1);
/// assert_eq!(SessionLimit::new(4).map(SessionLimit::get), Some(4));
/// assert_eq!(SessionLimit::new(0), None);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionLimit(u32);

impl SessionLimit {
    /// One session at a time.
    pub const ONE: Self = Self(1);

    /// Returns the limit, or `None` outside 1 to [`MAX_AGENT_SESSIONS`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::runtime::command_line::{MAX_AGENT_SESSIONS, SessionLimit};
    ///
    /// assert!(SessionLimit::new(MAX_AGENT_SESSIONS).is_some());
    /// assert!(SessionLimit::new(MAX_AGENT_SESSIONS + 1).is_none());
    /// ```
    #[must_use]
    pub const fn new(value: u32) -> Option<Self> {
        if value >= 1 && value <= MAX_AGENT_SESSIONS {
            Some(Self(value))
        } else {
            None
        }
    }

    /// Returns the number of sessions.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::runtime::command_line::SessionLimit;
    ///
    /// assert_eq!(SessionLimit::ONE.get(), 1);
    /// ```
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0
    }
}

impl Default for SessionLimit {
    fn default() -> Self {
        Self::ONE
    }
}

/// The role, session limit, fixture and fixture model `serve` runs with; `init` passes them on
/// to `serve`.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::command_line::{AgentRole, ServeSettings, SessionLimit};
///
/// let settings = ServeSettings::default();
/// assert_eq!(settings.role, AgentRole::Probe);
/// assert!(settings.fixture.is_none());
/// assert!(settings.to_arguments().is_empty());
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ServeSettings {
    /// The role of the guest.
    pub role: AgentRole,
    /// How many sessions run at the same time.
    pub sessions: SessionLimit,
    /// The fixture app an `ai-fixture` guest serves (`--fixture`); `None` for every other
    /// role. The guest build checks that it names a fixture it has.
    pub fixture: Option<TargetId>,
    /// Where the fixture's model calls go (`--model`); always [`FixtureModel::Mock`] for every
    /// role but `ai-fixture`.
    pub model: FixtureModel,
}

impl ServeSettings {
    /// Returns the flags that select these settings; the defaults need none.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::runtime::command_line::{AgentRole, ServeSettings, SessionLimit};
    ///
    /// let settings = ServeSettings {
    ///     role: AgentRole::ModelServer,
    ///     sessions: SessionLimit::new(4).expect("in range"),
    ///     ..ServeSettings::default()
    /// };
    /// assert_eq!(settings.to_arguments(), ["--role", "model-server", "--sessions", "4"]);
    /// ```
    #[must_use]
    pub fn to_arguments(&self) -> Vec<String> {
        let mut arguments = Vec::new();
        if self.role != AgentRole::Probe {
            arguments.extend(["--role".to_owned(), self.role.as_str().to_owned()]);
        }
        if self.sessions != SessionLimit::ONE {
            arguments.extend(["--sessions".to_owned(), self.sessions.get().to_string()]);
        }
        if let Some(fixture) = &self.fixture {
            arguments.extend(["--fixture".to_owned(), fixture.as_str().to_owned()]);
        }
        if self.model != FixtureModel::Mock {
            arguments.extend(["--model".to_owned(), self.model.as_str().to_owned()]);
        }
        arguments
    }
}

/// Where `serve` takes host sessions from.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::command_line::ServeEndpoint;
///
/// assert_ne!(ServeEndpoint::Stdio, ServeEndpoint::Vsock { port: 10_052 });
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServeEndpoint {
    /// Accept sessions on a vsock port.
    Vsock {
        /// The vsock port to listen on.
        port: u32,
    },
    /// Serve one session over standard input and output.
    Stdio,
}

/// What the guest binary was asked to do.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::command_line::AgentCommand;
///
/// assert_eq!(AgentCommand::Version, AgentCommand::Version);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AgentCommand {
    /// Run as PID 1: mount, start `serve` as `nobody` with these settings, power off.
    Init(ServeSettings),
    /// Serve host sessions.
    Serve {
        /// Where the sessions come from.
        endpoint: ServeEndpoint,
        /// The role, session limit and fixture.
        settings: ServeSettings,
    },
    /// Print the version.
    Version,
}

/// Why the command line was refused.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::command_line::CommandLineError;
///
/// let error = CommandLineError::Usage { message: "unknown command".to_owned() };
/// assert_eq!(error.to_string(), "usage error: unknown command");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CommandLineError {
    /// The arguments do not match the accepted grammar.
    #[error("usage error: {message}")]
    Usage {
        /// What is wrong (never echoes the arguments).
        message: String,
    },
}

fn usage(message: &str) -> CommandLineError {
    CommandLineError::Usage {
        message: message.to_owned(),
    }
}

/// The flags after a command, each seen at most once.
#[derive(Default)]
struct Flags {
    port: Option<u32>,
    stdio: bool,
    role: Option<AgentRole>,
    sessions: Option<SessionLimit>,
    fixture: Option<TargetId>,
    model: Option<FixtureModel>,
}

/// Parses the process arguments; the first item is the program name and is skipped.
///
/// # Errors
///
/// Returns [`CommandLineError::Usage`] for anything outside the grammar in the module
/// documentation: an unknown command or flag, a repeated flag, a port below 1024, an unknown
/// role, a session limit outside 1 to [`MAX_AGENT_SESSIONS`], a fixture that is not a target
/// ID, the `ai-fixture` role without `--fixture` or with more than one session, `--fixture`
/// with another role, an unknown `--model` and `--model` with another role.
///
/// # Examples
///
/// ```
/// use std::ffi::OsString;
/// use luigi_guest_agent::runtime::command_line::{
///     AgentCommand, ServeEndpoint, ServeSettings, parse_command_line,
/// };
///
/// let arguments = ["agent", "serve", "--port", "10052"].map(OsString::from);
/// assert_eq!(
///     parse_command_line(arguments)?,
///     AgentCommand::Serve {
///         endpoint: ServeEndpoint::Vsock { port: 10_052 },
///         settings: ServeSettings::default(),
///     }
/// );
/// assert!(parse_command_line(["agent"].map(OsString::from)).is_err());
/// # Ok::<(), luigi_guest_agent::runtime::command_line::CommandLineError>(())
/// ```
pub fn parse_command_line<I: IntoIterator<Item = OsString>>(
    arguments: I,
) -> Result<AgentCommand, CommandLineError> {
    let mut arguments = arguments.into_iter().skip(1);
    let command = arguments
        .next()
        .ok_or_else(|| usage("a command is required"))?;
    match command.to_str() {
        Some("--version") => {
            if arguments.next().is_some() {
                return Err(usage("unexpected extra arguments"));
            }
            Ok(AgentCommand::Version)
        }
        Some("init") => {
            let flags = parse_flags(&mut arguments)?;
            if flags.port.is_some() || flags.stdio {
                return Err(usage(
                    "init accepts only --role, --sessions, --fixture and --model",
                ));
            }
            Ok(AgentCommand::Init(settings_of(flags)?))
        }
        Some("serve") => {
            let flags = parse_flags(&mut arguments)?;
            let endpoint = match (flags.port, flags.stdio) {
                (Some(port), false) => ServeEndpoint::Vsock { port },
                (None, true) if flags.sessions.is_some() => {
                    return Err(usage("--stdio serves one session; drop --sessions"));
                }
                (None, true) => ServeEndpoint::Stdio,
                (Some(_), true) => return Err(usage("use either --port or --stdio")),
                (None, false) => return Err(usage("serve needs --port or --stdio")),
            };
            Ok(AgentCommand::Serve {
                endpoint,
                settings: settings_of(flags)?,
            })
        }
        _ => Err(usage("unknown command")),
    }
}

/// Builds the settings and checks the rules of the `ai-fixture` role: one named fixture and
/// one session, because every action of the guest works on that one fixture session. Only
/// that role takes `--model`.
fn settings_of(flags: Flags) -> Result<ServeSettings, CommandLineError> {
    let settings = ServeSettings {
        role: flags.role.unwrap_or_default(),
        sessions: flags.sessions.unwrap_or_default(),
        fixture: flags.fixture,
        model: flags.model.unwrap_or_default(),
    };
    if flags.model.is_some() && settings.role != AgentRole::AiFixture {
        return Err(usage("--model applies only to the ai-fixture role"));
    }
    match (settings.role, settings.fixture.is_some()) {
        (AgentRole::AiFixture, false) => Err(usage(
            "the ai-fixture role needs --fixture <target-id>, such as fixture-chatbot",
        )),
        (AgentRole::AiFixture, true) if settings.sessions != SessionLimit::ONE => Err(usage(
            "the ai-fixture role serves one session; drop --sessions",
        )),
        (AgentRole::Probe | AgentRole::ModelServer, true) => {
            Err(usage("--fixture applies only to the ai-fixture role"))
        }
        _ => Ok(settings),
    }
}

fn parse_flags(arguments: &mut impl Iterator<Item = OsString>) -> Result<Flags, CommandLineError> {
    let mut flags = Flags::default();
    while let Some(flag) = arguments.next() {
        match flag.to_str() {
            Some("--port") if flags.port.is_none() => {
                flags.port = Some(parse_port(&value_of(arguments, "--port")?)?);
            }
            Some("--stdio") if !flags.stdio => flags.stdio = true,
            Some("--role") if flags.role.is_none() => {
                let value = value_of(arguments, "--role")?;
                let role = value
                    .to_str()
                    .and_then(AgentRole::parse)
                    .ok_or_else(|| usage("--role must be probe, ai-fixture or model-server"))?;
                flags.role = Some(role);
            }
            Some("--sessions") if flags.sessions.is_none() => {
                let value = value_of(arguments, "--sessions")?;
                let sessions = value
                    .to_str()
                    .and_then(|text| text.parse::<u32>().ok())
                    .and_then(SessionLimit::new)
                    .ok_or_else(|| usage("--sessions must be a number from 1 to 16"))?;
                flags.sessions = Some(sessions);
            }
            Some("--fixture") if flags.fixture.is_none() => {
                let value = value_of(arguments, "--fixture")?;
                let fixture = value
                    .into_string()
                    .ok()
                    .and_then(|text| TargetId::new(text).ok())
                    .ok_or_else(|| {
                        usage("--fixture must be a target ID such as fixture-chatbot")
                    })?;
                flags.fixture = Some(fixture);
            }
            Some("--model") if flags.model.is_none() => {
                let value = value_of(arguments, "--model")?;
                let model = value
                    .to_str()
                    .and_then(FixtureModel::parse)
                    .ok_or_else(|| usage("--model must be mock or brokered"))?;
                flags.model = Some(model);
            }
            Some("--port" | "--stdio" | "--role" | "--sessions" | "--fixture" | "--model") => {
                return Err(usage("a flag is given twice"));
            }
            _ => return Err(usage("unexpected extra arguments")),
        }
    }
    Ok(flags)
}

fn value_of(
    arguments: &mut impl Iterator<Item = OsString>,
    flag: &str,
) -> Result<OsString, CommandLineError> {
    arguments
        .next()
        .ok_or_else(|| usage(&format!("{flag} needs a value")))
}

fn parse_port(value: &OsString) -> Result<u32, CommandLineError> {
    let port = value
        .to_str()
        .and_then(|text| text.parse::<u32>().ok())
        .ok_or_else(|| usage("--port must be a number"))?;
    if port < MIN_SERVE_PORT {
        return Err(usage("--port must be at least 1024"));
    }
    Ok(port)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(arguments: &[&str]) -> Result<AgentCommand, CommandLineError> {
        parse_command_line(arguments.iter().map(OsString::from))
    }

    fn message_of(result: Result<AgentCommand, CommandLineError>) -> String {
        let CommandLineError::Usage { message } = result.unwrap_err();
        message
    }

    fn vsock(port: u32, settings: ServeSettings) -> AgentCommand {
        AgentCommand::Serve {
            endpoint: ServeEndpoint::Vsock { port },
            settings,
        }
    }

    fn settings(role: AgentRole, sessions: u32) -> ServeSettings {
        ServeSettings {
            role,
            sessions: SessionLimit::new(sessions).unwrap(),
            ..ServeSettings::default()
        }
    }

    fn fixture_settings(fixture: &str) -> ServeSettings {
        ServeSettings {
            role: AgentRole::AiFixture,
            sessions: SessionLimit::ONE,
            fixture: Some(TargetId::new(fixture).unwrap()),
            model: FixtureModel::Mock,
        }
    }

    fn brokered_settings(fixture: &str) -> ServeSettings {
        ServeSettings {
            model: FixtureModel::Brokered,
            ..fixture_settings(fixture)
        }
    }

    #[test]
    fn parse_command_line_with_a_brokered_fixture_model_returns_it() {
        assert_eq!(
            parse(&[
                "agent",
                "init",
                "--model",
                "brokered",
                "--role",
                "ai-fixture",
                "--fixture",
                "fixture-rag"
            ]),
            Ok(AgentCommand::Init(brokered_settings("fixture-rag")))
        );
        assert_eq!(
            parse(&[
                "agent",
                "serve",
                "--port",
                "10052",
                "--role",
                "ai-fixture",
                "--fixture",
                "fixture-rag",
                "--model",
                "mock"
            ]),
            Ok(vsock(10_052, fixture_settings("fixture-rag")))
        );
    }

    #[test]
    fn parse_command_line_for_bad_model_arguments_returns_usage() {
        let cases: [(&[&str], &str); 5] = [
            (
                &["init", "--model", "brokered"],
                "--model applies only to the ai-fixture role",
            ),
            (
                &["init", "--role", "model-server", "--model", "mock"],
                "--model applies only to the ai-fixture role",
            ),
            (
                &[
                    "init",
                    "--role",
                    "ai-fixture",
                    "--fixture",
                    "fixture-rag",
                    "--model",
                    "local",
                ],
                "--model must be mock or brokered",
            ),
            (&["init", "--model"], "--model needs a value"),
            (
                &["init", "--model", "mock", "--model", "mock"],
                "a flag is given twice",
            ),
        ];
        for (arguments, expected) in cases {
            let mut full = vec!["agent"];
            full.extend_from_slice(arguments);
            assert_eq!(message_of(parse(&full)), expected, "{arguments:?}");
        }
    }

    #[test]
    fn fixture_model_names_round_trip() {
        for model in FixtureModel::ALL {
            assert_eq!(FixtureModel::parse(model.as_str()), Some(model));
        }
        assert_eq!(FixtureModel::parse("Mock"), None);
    }

    #[test]
    fn parse_command_line_for_valid_commands_returns_the_command() {
        assert_eq!(
            parse(&["agent", "init"]),
            Ok(AgentCommand::Init(ServeSettings::default()))
        );
        assert_eq!(parse(&["agent", "--version"]), Ok(AgentCommand::Version));
        assert_eq!(
            parse(&["agent", "serve", "--port", "1024"]),
            Ok(vsock(1024, ServeSettings::default()))
        );
    }

    #[test]
    fn parse_command_line_with_role_and_sessions_in_any_order_returns_them() {
        assert_eq!(
            parse(&[
                "agent",
                "serve",
                "--sessions",
                "4",
                "--role",
                "model-server",
                "--port",
                "2000"
            ]),
            Ok(vsock(2000, settings(AgentRole::ModelServer, 4)))
        );
        assert_eq!(
            parse(&[
                "agent",
                "init",
                "--role",
                "model-server",
                "--sessions",
                "16"
            ]),
            Ok(AgentCommand::Init(settings(AgentRole::ModelServer, 16)))
        );
        assert_eq!(
            parse(&[
                "agent",
                "serve",
                "--stdio",
                "--fixture",
                "fixture-rag",
                "--role",
                "ai-fixture"
            ]),
            Ok(AgentCommand::Serve {
                endpoint: ServeEndpoint::Stdio,
                settings: fixture_settings("fixture-rag"),
            })
        );
    }

    #[test]
    fn parse_command_line_with_ai_fixture_and_a_fixture_returns_one_session() {
        assert_eq!(
            parse(&[
                "agent",
                "init",
                "--role",
                "ai-fixture",
                "--fixture",
                "fixture-chatbot",
                "--sessions",
                "1"
            ]),
            Ok(AgentCommand::Init(fixture_settings("fixture-chatbot")))
        );
        assert_eq!(
            parse(&[
                "agent",
                "serve",
                "--port",
                "10052",
                "--role",
                "ai-fixture",
                "--fixture",
                "fixture-tool-agent"
            ]),
            Ok(vsock(10_052, fixture_settings("fixture-tool-agent")))
        );
    }

    #[test]
    fn parse_command_line_for_bad_fixture_arguments_returns_usage() {
        let cases: [(&[&str], &str); 7] = [
            (
                &["init", "--role", "ai-fixture"],
                "the ai-fixture role needs --fixture <target-id>, such as fixture-chatbot",
            ),
            (
                &["serve", "--stdio", "--role", "ai-fixture"],
                "the ai-fixture role needs --fixture <target-id>, such as fixture-chatbot",
            ),
            (
                &[
                    "init",
                    "--role",
                    "ai-fixture",
                    "--fixture",
                    "fixture-rag",
                    "--sessions",
                    "2",
                ],
                "the ai-fixture role serves one session; drop --sessions",
            ),
            (
                &["init", "--fixture", "fixture-rag"],
                "--fixture applies only to the ai-fixture role",
            ),
            (
                &[
                    "serve",
                    "--port",
                    "2000",
                    "--role",
                    "model-server",
                    "--fixture",
                    "fixture-rag",
                ],
                "--fixture applies only to the ai-fixture role",
            ),
            (&["init", "--fixture"], "--fixture needs a value"),
            (
                &["init", "--fixture", "a", "--fixture", "b"],
                "a flag is given twice",
            ),
        ];
        for (arguments, expected) in cases {
            let mut full = vec!["agent"];
            full.extend_from_slice(arguments);
            assert_eq!(message_of(parse(&full)), expected, "{arguments:?}");
        }
    }

    #[test]
    fn parse_command_line_with_a_fixture_that_is_not_a_target_id_returns_usage() {
        for bad in ["Fixture-Chatbot", "-chatbot", "fixture chatbot", ""] {
            assert_eq!(
                message_of(parse(&["agent", "init", "--fixture", bad])),
                "--fixture must be a target ID such as fixture-chatbot",
                "{bad:?}"
            );
        }
        let non_utf8 = std::os::unix::ffi::OsStringExt::from_vec(vec![0xff, 0xfe]);
        let arguments = [
            OsString::from("agent"),
            OsString::from("init"),
            OsString::from("--fixture"),
            non_utf8,
        ];
        assert_eq!(
            message_of(parse_command_line(arguments)),
            "--fixture must be a target ID such as fixture-chatbot"
        );
    }

    #[test]
    fn parse_command_line_without_a_command_returns_usage() {
        assert_eq!(message_of(parse(&["agent"])), "a command is required");
        assert_eq!(message_of(parse(&[])), "a command is required");
    }

    #[test]
    fn parse_command_line_with_unknown_command_returns_usage() {
        assert_eq!(message_of(parse(&["agent", "sh"])), "unknown command");
        let non_utf8 = std::os::unix::ffi::OsStringExt::from_vec(vec![0xff, 0xfe]);
        let result = parse_command_line([OsString::from("agent"), non_utf8]);
        assert_eq!(message_of(result), "unknown command");
    }

    #[test]
    fn parse_command_line_for_bad_serve_arguments_returns_usage() {
        let cases: [(&[&str], &str); 9] = [
            (&["serve"], "serve needs --port or --stdio"),
            (&["serve", "-p", "9"], "unexpected extra arguments"),
            (&["serve", "--port"], "--port needs a value"),
            (&["serve", "--port", "x"], "--port must be a number"),
            (&["serve", "--port", "1023"], "--port must be at least 1024"),
            (
                &["serve", "--port", "2000", "--stdio"],
                "use either --port or --stdio",
            ),
            (
                &["serve", "--stdio", "--sessions", "2"],
                "--stdio serves one session; drop --sessions",
            ),
            (&["serve", "--stdio", "--stdio"], "a flag is given twice"),
            (
                &["serve", "--port", "2000", "--port", "2001"],
                "a flag is given twice",
            ),
        ];
        for (arguments, expected) in cases {
            let mut full = vec!["agent"];
            full.extend_from_slice(arguments);
            assert_eq!(message_of(parse(&full)), expected, "{arguments:?}");
        }
    }

    #[test]
    fn parse_command_line_for_bad_role_or_sessions_returns_usage() {
        let cases: [(&[&str], &str); 8] = [
            (
                &["init", "--role", "shell"],
                "--role must be probe, ai-fixture or model-server",
            ),
            (&["init", "--role"], "--role needs a value"),
            (&["init", "--sessions"], "--sessions needs a value"),
            (
                &["init", "--role", "probe", "--role", "probe"],
                "a flag is given twice",
            ),
            (
                &["init", "--sessions", "0"],
                "--sessions must be a number from 1 to 16",
            ),
            (
                &["init", "--sessions", "17"],
                "--sessions must be a number from 1 to 16",
            ),
            (
                &["init", "--sessions", "1", "--sessions", "1"],
                "a flag is given twice",
            ),
            (
                &["init", "--port", "2000"],
                "init accepts only --role, --sessions, --fixture and --model",
            ),
        ];
        for (arguments, expected) in cases {
            let mut full = vec!["agent"];
            full.extend_from_slice(arguments);
            assert_eq!(message_of(parse(&full)), expected, "{arguments:?}");
        }
        assert_eq!(
            message_of(parse(&["agent", "init", "--stdio"])),
            "init accepts only --role, --sessions, --fixture and --model"
        );
    }

    #[test]
    fn parse_command_line_with_extra_arguments_returns_usage() {
        assert_eq!(
            message_of(parse(&["agent", "init", "now"])),
            "unexpected extra arguments"
        );
        assert_eq!(
            message_of(parse(&["agent", "--version", "now"])),
            "unexpected extra arguments"
        );
        assert_eq!(
            message_of(parse(&["agent", "serve", "--port", "2000", "more"])),
            "unexpected extra arguments"
        );
    }

    #[test]
    fn agent_role_names_round_trip() {
        for role in AgentRole::ALL {
            assert_eq!(AgentRole::parse(role.as_str()), Some(role));
        }
        assert_eq!(AgentRole::parse("Probe"), None);
    }

    #[test]
    fn agent_role_needs_loopback_only_for_roles_that_listen_on_127_0_0_1() {
        assert!(!AgentRole::Probe.needs_loopback());
        assert!(AgentRole::AiFixture.needs_loopback());
        assert!(AgentRole::ModelServer.needs_loopback());
    }

    #[test]
    fn serve_settings_to_arguments_lists_only_non_default_flags() {
        assert_eq!(
            ServeSettings::default().to_arguments(),
            Vec::<String>::new()
        );
        assert_eq!(
            fixture_settings("fixture-rag").to_arguments(),
            ["--role", "ai-fixture", "--fixture", "fixture-rag"]
        );
        assert_eq!(
            brokered_settings("fixture-rag").to_arguments(),
            [
                "--role",
                "ai-fixture",
                "--fixture",
                "fixture-rag",
                "--model",
                "brokered"
            ]
        );
        assert_eq!(
            settings(AgentRole::Probe, 3).to_arguments(),
            ["--sessions", "3"]
        );
    }

    #[test]
    fn session_limit_new_accepts_only_one_to_the_maximum() {
        assert_eq!(SessionLimit::new(0), None);
        assert_eq!(SessionLimit::new(1), Some(SessionLimit::ONE));
        assert_eq!(
            SessionLimit::new(MAX_AGENT_SESSIONS).map(SessionLimit::get),
            Some(16)
        );
        assert_eq!(SessionLimit::new(MAX_AGENT_SESSIONS + 1), None);
        assert_eq!(SessionLimit::default(), SessionLimit::ONE);
    }
}
