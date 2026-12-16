//! What live commands use from the outside world (ADR-0004, ADR-0061, ADR-0062).
//!
//! That is the OS keychain, the DNS resolver of the egress client, the terminal that reads a
//! typed confirmation, and the whole process environment that `luigi mcp` keeps for the
//! credentials of live targets. Tests pass fakes for every part.

use std::{
    io::{BufRead, IsTerminal},
    sync::{Arc, Mutex, PoisonError},
};

use luigi_live::{
    egress::resolver::{EgressResolver, SystemResolver},
    secret::{KeychainStore, OsKeychain},
};
use luigi_mcp::stores::SharedEnvironment;

/// Where a person types the confirmation code of a live run.
pub trait ConfirmationTerminal: Send + Sync {
    /// Whether a person is at the terminal: standard input and standard error are terminals.
    fn is_interactive(&self) -> bool;

    /// Reads one line; `None` when nothing can be read.
    fn read_line(&self) -> Option<String>;
}

/// The process's standard input.
///
/// # Examples
///
/// ```
/// use luigi_cli::live::{ConfirmationTerminal, StdinTerminal};
///
/// let _interactive = StdinTerminal.is_interactive();
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct StdinTerminal;

impl ConfirmationTerminal for StdinTerminal {
    fn is_interactive(&self) -> bool {
        // Both are asked every time, so no branch depends on the test runner's terminal.
        [
            std::io::stdin().is_terminal(),
            std::io::stderr().is_terminal(),
        ]
        .into_iter()
        .all(std::convert::identity)
    }

    fn read_line(&self) -> Option<String> {
        let mut line = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .ok()
            .map(|_| line)
    }
}

/// A terminal that answers with the lines it was given, for tests and scripted use.
///
/// # Examples
///
/// ```
/// use luigi_cli::live::{ConfirmationTerminal, ScriptedTerminal};
///
/// let terminal = ScriptedTerminal::new(true, ["abc"]);
/// assert!(terminal.is_interactive());
/// assert_eq!(terminal.read_line().as_deref(), Some("abc"));
/// assert_eq!(terminal.read_line(), None);
/// ```
#[derive(Debug, Default)]
pub struct ScriptedTerminal {
    interactive: bool,
    lines: Mutex<Vec<String>>,
}

impl ScriptedTerminal {
    /// A terminal that is `interactive` or not and answers with `lines` in order.
    #[must_use]
    pub fn new<const COUNT: usize>(interactive: bool, lines: [&str; COUNT]) -> Self {
        let mut lines: Vec<String> = lines.iter().map(ToString::to_string).collect();
        lines.reverse();
        Self {
            interactive,
            lines: Mutex::new(lines),
        }
    }
}

impl ConfirmationTerminal for ScriptedTerminal {
    fn is_interactive(&self) -> bool {
        self.interactive
    }

    fn read_line(&self) -> Option<String> {
        self.lines
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop()
    }
}

/// The keychain, resolver and terminal of live commands.
///
/// # Examples
///
/// ```
/// let live = luigi_cli::live::LiveContext::system();
/// assert!(!format!("{:?}", live.terminal.is_interactive()).is_empty());
/// ```
#[derive(Clone)]
pub struct LiveContext {
    /// Where credentials and evidence keys are stored.
    pub keychain: Arc<dyn KeychainStore>,
    /// How the egress client resolves the target's host.
    pub resolver: Arc<dyn EgressResolver>,
    /// Where the confirmation code is typed.
    pub terminal: Arc<dyn ConfirmationTerminal>,
    /// The process environment, for `luigi mcp` with `[mcp] allow_live`: the credential
    /// references of a target can name any variable.
    pub environment: SharedEnvironment,
}

impl LiveContext {
    /// The operating system's keychain and resolver, and standard input.
    #[must_use]
    pub fn system() -> Self {
        Self {
            keychain: Arc::new(OsKeychain::new()),
            resolver: Arc::new(SystemResolver),
            terminal: Arc::new(StdinTerminal),
            environment: Arc::new(|name: &str| std::env::var(name).ok()),
        }
    }
}

impl std::fmt::Debug for LiveContext {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("LiveContext")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stdin_terminal_when_run_under_the_test_runner_is_not_interactive() {
        // Act
        let interactive = StdinTerminal.is_interactive();
        let line = StdinTerminal.read_line();

        // Assert
        assert!(!interactive);
        assert_eq!(line.unwrap_or_default(), "");
        assert_eq!(format!("{:?}", LiveContext::system()), "LiveContext");
        assert_eq!(
            (LiveContext::system().environment)("LUIGI_TEST_UNSET_VARIABLE"),
            None
        );
    }
}
