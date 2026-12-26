//! Running a fixed host program with a time limit (ADR-0080 f).
//!
//! The Lima path runs `limactl`, `sw_vers` and `sysctl` on the Mac. It does so only through
//! [`HostCommandPort`], so unit tests use a scripted fake and never need Lima. A command is
//! always a fixed program with validated arguments: never a shell string, and never built from
//! scenario or target data. Every call is bounded by [`HostCommand::timeout`].

use std::time::Duration;

/// A host program to run, its arguments, extra environment variables and its time limit.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
///
/// use luigi_core::ports::host_command::HostCommand;
///
/// let command = HostCommand::new("limactl", ["list", "--json"], Duration::from_secs(30))
///     .with_environment("LIMA_HOME", "/Users/someone/.luigi/lima");
/// assert_eq!(command.program, "limactl");
/// assert_eq!(command.arguments, ["list", "--json"]);
/// assert_eq!(command.display_line(), "limactl list --json");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCommand {
    /// The program: a path, or a name looked up in the `PATH`.
    pub program: String,
    /// The arguments, passed as they are (no shell).
    pub arguments: Vec<String>,
    /// Extra environment variables for the program, added to the inherited ones.
    pub environment: Vec<(String, String)>,
    /// How long the program may run before it is killed.
    pub timeout: Duration,
}

impl HostCommand {
    /// A command with no extra environment variables.
    ///
    /// # Examples
    ///
    /// See [`HostCommand`].
    #[must_use]
    pub fn new<I, S>(program: impl Into<String>, arguments: I, timeout: Duration) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self {
            program: program.into(),
            arguments: arguments.into_iter().map(Into::into).collect(),
            environment: Vec::new(),
            timeout,
        }
    }

    /// Adds the environment variable `name` with `value`.
    ///
    /// # Examples
    ///
    /// See [`HostCommand`].
    #[must_use]
    pub fn with_environment(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.environment.push((name.into(), value.into()));
        self
    }

    /// The program and its arguments on one line, for messages.
    ///
    /// # Examples
    ///
    /// See [`HostCommand`].
    #[must_use]
    pub fn display_line(&self) -> String {
        std::iter::once(self.program.as_str())
            .chain(self.arguments.iter().map(String::as_str))
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// What a finished program printed and how it exited.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::host_command::HostCommandOutput;
///
/// let output = HostCommandOutput::success("limactl version 2.3.1\n");
/// assert!(output.is_success());
/// assert_eq!(output.stdout_line(), "limactl version 2.3.1");
/// assert!(!HostCommandOutput::failure(1, "no such instance").is_success());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostCommandOutput {
    /// The exit code, or `None` when a signal ended the program.
    pub exit_code: Option<i32>,
    /// Standard output, lossily decoded and bounded.
    pub stdout: String,
    /// Standard error, lossily decoded and bounded.
    pub stderr: String,
}

impl HostCommandOutput {
    /// A run that exited `0` and printed `stdout`.
    ///
    /// # Examples
    ///
    /// See [`HostCommandOutput`].
    #[must_use]
    pub fn success(stdout: impl Into<String>) -> Self {
        Self {
            exit_code: Some(0),
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    /// A run that exited with `exit_code` and printed `stderr`.
    ///
    /// # Examples
    ///
    /// See [`HostCommandOutput`].
    #[must_use]
    pub fn failure(exit_code: i32, stderr: impl Into<String>) -> Self {
        Self {
            exit_code: Some(exit_code),
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    /// True when the program exited `0`.
    ///
    /// # Examples
    ///
    /// See [`HostCommandOutput`].
    #[must_use]
    pub fn is_success(&self) -> bool {
        self.exit_code == Some(0)
    }

    /// Standard output without surrounding whitespace.
    ///
    /// # Examples
    ///
    /// See [`HostCommandOutput`].
    #[must_use]
    pub fn stdout_line(&self) -> &str {
        self.stdout.trim()
    }

    /// The last non-empty line of standard error, or of standard output when standard error is
    /// empty, for messages. Empty when the program printed nothing.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::host_command::HostCommandOutput;
    ///
    /// let output = HostCommandOutput::failure(1, "level=info\nlevel=fatal msg=\"no disk\"\n");
    /// assert_eq!(output.last_message(), "level=fatal msg=\"no disk\"");
    /// assert_eq!(HostCommandOutput::success("").last_message(), "");
    /// ```
    #[must_use]
    pub fn last_message(&self) -> &str {
        fn last_line(text: &str) -> Option<&str> {
            text.lines().map(str::trim).rfind(|line| !line.is_empty())
        }
        last_line(&self.stderr)
            .or_else(|| last_line(&self.stdout))
            .unwrap_or_default()
    }
}

/// Why a program could not be run to its end.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::host_command::HostCommandError;
///
/// let error = HostCommandError::NotFound { program: "limactl".to_owned() };
/// assert!(error.to_string().contains("limactl"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HostCommandError {
    /// The program does not exist or is not executable.
    #[error("`{program}` was not found or cannot be run; check that it is installed")]
    NotFound {
        /// The program.
        program: String,
    },
    /// The program ran longer than its time limit and was killed.
    #[error(
        "`{command}` did not finish within {} seconds and was stopped; try again, and check \
         the machine is not overloaded",
        timeout.as_secs()
    )]
    TimedOut {
        /// The command line.
        command: String,
        /// The time limit it ran over.
        timeout: Duration,
    },
    /// The program could not be started or waited for.
    #[error("`{command}` could not be run ({reason}); try again")]
    Failed {
        /// The command line.
        command: String,
        /// What went wrong.
        reason: String,
    },
}

/// Runs a fixed host program and waits for it, within its time limit.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
///
/// use luigi_core::ports::host_command::{
///     HostCommand, HostCommandError, HostCommandOutput, HostCommandPort,
/// };
///
/// struct Echo;
///
/// impl HostCommandPort for Echo {
///     fn run(&self, command: &HostCommand) -> Result<HostCommandOutput, HostCommandError> {
///         Ok(HostCommandOutput::success(command.arguments.join(" ")))
///     }
/// }
///
/// let command = HostCommand::new("echo", ["ready"], Duration::from_secs(1));
/// assert_eq!(Echo.run(&command)?.stdout, "ready");
/// # Ok::<(), HostCommandError>(())
/// ```
pub trait HostCommandPort: Send + Sync {
    /// Runs `command` to its end, or kills it at its time limit.
    ///
    /// A program that exits with a non-zero code is not an error: the code is in the output.
    ///
    /// # Errors
    ///
    /// [`HostCommandError::NotFound`] when the program is missing,
    /// [`HostCommandError::TimedOut`] when it ran over its limit, and
    /// [`HostCommandError::Failed`] when it could not be started or waited for.
    fn run(&self, command: &HostCommand) -> Result<HostCommandOutput, HostCommandError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_line_without_arguments_is_the_program() {
        let command = HostCommand::new("sw_vers", Vec::<String>::new(), Duration::from_secs(1));

        assert_eq!(command.display_line(), "sw_vers");
        assert_eq!(command.environment, Vec::<(String, String)>::new());
    }

    #[test]
    fn last_message_without_stderr_falls_back_to_stdout() {
        let output = HostCommandOutput {
            exit_code: None,
            stdout: "first\nsecond\n\n".to_owned(),
            stderr: "  \n".to_owned(),
        };

        assert_eq!(output.last_message(), "second");
        assert!(!output.is_success());
    }

    #[test]
    fn errors_name_the_command_and_the_limit() {
        let timed_out = HostCommandError::TimedOut {
            command: "limactl start".to_owned(),
            timeout: Duration::from_mins(15),
        };
        let failed = HostCommandError::Failed {
            command: "limactl list".to_owned(),
            reason: "broken pipe".to_owned(),
        };

        assert!(timed_out.to_string().contains("within 900 seconds"));
        assert!(failed.to_string().contains("broken pipe"));
    }
}
