//! Parsing of the guest agent command line: `init`, `serve --port <n>` and `--version`.
//!
//! No argument parser crate is used so the static guest binary stays small. The accepted
//! grammar is closed: any other input is a usage error.

use std::ffi::OsString;

/// The lowest port `serve` accepts (privileged ports are refused: the agent runs as `nobody`).
pub const MIN_SERVE_PORT: u32 = 1024;

/// What the guest binary was asked to do.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::command_line::AgentCommand;
///
/// assert_eq!(AgentCommand::Version, AgentCommand::Version);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgentCommand {
    /// Run as PID 1: mount, start `serve` as `nobody`, power off.
    Init,
    /// Accept host sessions on a vsock port.
    Serve {
        /// The vsock port to listen on.
        port: u32,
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

/// Parses the process arguments; the first item is the program name and is skipped.
///
/// # Errors
///
/// Returns [`CommandLineError::Usage`] for anything but `init`, `serve --port <port>` (port at
/// least 1024) and `--version`.
///
/// # Examples
///
/// ```
/// use std::ffi::OsString;
/// use luigi_guest_agent::runtime::command_line::{AgentCommand, parse_command_line};
///
/// let arguments = ["agent", "serve", "--port", "10052"].map(OsString::from);
/// assert_eq!(parse_command_line(arguments)?, AgentCommand::Serve { port: 10_052 });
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
    let parsed = match command.to_str() {
        Some("init") => AgentCommand::Init,
        Some("--version") => AgentCommand::Version,
        Some("serve") => parse_serve(&mut arguments)?,
        _ => return Err(usage("unknown command")),
    };
    if arguments.next().is_some() {
        return Err(usage("unexpected extra arguments"));
    }
    Ok(parsed)
}

fn parse_serve(
    arguments: &mut impl Iterator<Item = OsString>,
) -> Result<AgentCommand, CommandLineError> {
    let flag = arguments
        .next()
        .ok_or_else(|| usage("serve needs --port"))?;
    if flag.to_str() != Some("--port") {
        return Err(usage("serve accepts only --port"));
    }
    let value = arguments
        .next()
        .ok_or_else(|| usage("--port needs a value"))?;
    let port = value
        .to_str()
        .and_then(|text| text.parse::<u32>().ok())
        .ok_or_else(|| usage("--port must be a number"))?;
    if port < MIN_SERVE_PORT {
        return Err(usage("--port must be at least 1024"));
    }
    Ok(AgentCommand::Serve { port })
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

    #[test]
    fn parse_command_line_for_valid_commands_returns_the_command() {
        assert_eq!(parse(&["agent", "init"]), Ok(AgentCommand::Init));
        assert_eq!(parse(&["agent", "--version"]), Ok(AgentCommand::Version));
        assert_eq!(
            parse(&["agent", "serve", "--port", "1024"]),
            Ok(AgentCommand::Serve { port: 1024 })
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
        assert_eq!(message_of(parse(&["agent", "serve"])), "serve needs --port");
        assert_eq!(
            message_of(parse(&["agent", "serve", "-p", "9"])),
            "serve accepts only --port"
        );
        assert_eq!(
            message_of(parse(&["agent", "serve", "--port"])),
            "--port needs a value"
        );
        assert_eq!(
            message_of(parse(&["agent", "serve", "--port", "x"])),
            "--port must be a number"
        );
        assert_eq!(
            message_of(parse(&["agent", "serve", "--port", "1023"])),
            "--port must be at least 1024"
        );
    }

    #[test]
    fn parse_command_line_with_extra_arguments_returns_usage() {
        assert_eq!(
            message_of(parse(&["agent", "init", "now"])),
            "unexpected extra arguments"
        );
        assert_eq!(
            message_of(parse(&["agent", "serve", "--port", "2000", "more"])),
            "unexpected extra arguments"
        );
    }
}
