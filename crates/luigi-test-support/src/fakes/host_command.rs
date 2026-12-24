//! The scripted fake `HostCommandPort` (ADR-0080 f).
//!
//! Tests tell it what each command answers, by a pattern of the program's file name followed by
//! the first arguments. The longest matching pattern wins. A pattern with several answers gives
//! them in order and then keeps giving the last one, so a status can change after a `start`.
//! A command that matches no pattern is [`HostCommandError::NotFound`], as a missing program
//! is. Every command is recorded.

use std::{
    path::Path,
    sync::{Mutex, MutexGuard, PoisonError},
};

use luigi_core::ports::host_command::{
    HostCommand, HostCommandError, HostCommandOutput, HostCommandPort,
};

/// One scripted answer.
pub type ScriptedAnswer = Result<HostCommandOutput, HostCommandError>;

/// A pattern and the answers left for it.
#[derive(Debug)]
struct ScriptRule {
    pattern: Vec<String>,
    answers: Vec<ScriptedAnswer>,
}

impl ScriptRule {
    /// True when `command` starts with this pattern.
    fn matches(&self, command: &HostCommand) -> bool {
        let program = Path::new(&command.program)
            .file_name()
            .and_then(|name| name.to_str())
            .unwrap_or(command.program.as_str());
        let mut words =
            std::iter::once(program).chain(command.arguments.iter().map(String::as_str));
        self.pattern
            .iter()
            .all(|expected| words.next() == Some(expected.as_str()))
    }

    /// The next answer: the first one while more than one is left, then the last forever.
    fn next_answer(&mut self) -> Option<ScriptedAnswer> {
        if self.answers.len() > 1 {
            return Some(self.answers.remove(0));
        }
        self.answers.first().cloned()
    }
}

/// What the fake keeps.
#[derive(Debug, Default)]
struct ScriptState {
    rules: Vec<ScriptRule>,
    calls: Vec<HostCommand>,
}

/// A `HostCommandPort` that answers from a script and records every command.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
///
/// use luigi_core::ports::host_command::{
///     HostCommand, HostCommandError, HostCommandOutput, HostCommandPort,
/// };
/// use luigi_test_support::fakes::host_command::ScriptedHostCommand;
///
/// let fake = ScriptedHostCommand::new();
/// fake.answer(&["limactl", "--version"], Ok(HostCommandOutput::success("limactl version 2.3.1")));
///
/// let version = HostCommand::new("/opt/homebrew/bin/limactl", ["--version"], Duration::from_secs(5));
/// assert_eq!(fake.run(&version)?.stdout, "limactl version 2.3.1");
/// let other = HostCommand::new("sysctl", ["-n", "hw.model"], Duration::from_secs(5));
/// assert!(matches!(fake.run(&other), Err(HostCommandError::NotFound { .. })));
/// assert_eq!(fake.calls().len(), 2);
/// # Ok::<(), HostCommandError>(())
/// ```
#[derive(Debug, Default)]
pub struct ScriptedHostCommand {
    state: Mutex<ScriptState>,
}

impl ScriptedHostCommand {
    /// A fake with no answers: every command is "not found".
    ///
    /// # Examples
    ///
    /// See [`ScriptedHostCommand`].
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Adds `answer` for commands that start with `pattern` (the program's file name, then the
    /// first arguments). Answers for one pattern are given in the order they were added.
    ///
    /// # Examples
    ///
    /// See [`ScriptedHostCommand`].
    pub fn answer(&self, pattern: &[&str], answer: ScriptedAnswer) {
        let pattern: Vec<String> = pattern.iter().map(|word| (*word).to_owned()).collect();
        let mut state = self.lock();
        match state.rules.iter_mut().find(|rule| rule.pattern == pattern) {
            Some(rule) => rule.answers.push(answer),
            None => state.rules.push(ScriptRule {
                pattern,
                answers: vec![answer],
            }),
        }
    }

    /// Every command run so far, in order.
    ///
    /// # Examples
    ///
    /// See [`ScriptedHostCommand`].
    #[must_use]
    pub fn calls(&self) -> Vec<HostCommand> {
        self.lock().calls.clone()
    }

    /// The command lines run so far, without the program's folder, in order.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use luigi_core::ports::host_command::{HostCommand, HostCommandPort};
    /// use luigi_test_support::fakes::host_command::ScriptedHostCommand;
    ///
    /// let fake = ScriptedHostCommand::new();
    /// let _missing = fake.run(&HostCommand::new("/usr/bin/sw_vers", ["-productVersion"], Duration::from_secs(1)));
    /// assert_eq!(fake.call_lines(), ["sw_vers -productVersion"]);
    /// ```
    #[must_use]
    pub fn call_lines(&self) -> Vec<String> {
        self.calls()
            .into_iter()
            .map(|mut command| {
                command.program = Path::new(&command.program)
                    .file_name()
                    .and_then(|name| name.to_str())
                    .map_or_else(|| command.program.clone(), str::to_owned);
                command.display_line()
            })
            .collect()
    }

    fn lock(&self) -> MutexGuard<'_, ScriptState> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl HostCommandPort for ScriptedHostCommand {
    fn run(&self, command: &HostCommand) -> Result<HostCommandOutput, HostCommandError> {
        let mut state = self.lock();
        state.calls.push(command.clone());
        state
            .rules
            .iter_mut()
            .filter(|rule| rule.matches(command))
            .max_by_key(|rule| rule.pattern.len())
            .and_then(ScriptRule::next_answer)
            .unwrap_or_else(|| {
                Err(HostCommandError::NotFound {
                    program: command.program.clone(),
                })
            })
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;

    fn command(program: &str, arguments: &[&str]) -> HostCommand {
        HostCommand::new(program, arguments.iter().copied(), Duration::from_secs(1))
    }

    #[test]
    fn run_with_several_answers_gives_them_in_order_then_repeats_the_last() {
        let fake = ScriptedHostCommand::new();
        fake.answer(
            &["limactl", "list"],
            Ok(HostCommandOutput::success("first")),
        );
        fake.answer(
            &["limactl", "list"],
            Ok(HostCommandOutput::success("second")),
        );
        let list = command("limactl", &["list", "--json"]);

        let answers: Vec<String> = (0..3).map(|_| fake.run(&list).unwrap().stdout).collect();

        assert_eq!(answers, ["first", "second", "second"]);
    }

    #[test]
    fn run_with_overlapping_patterns_takes_the_longest() {
        let fake = ScriptedHostCommand::new();
        fake.answer(&["limactl"], Ok(HostCommandOutput::success("any")));
        fake.answer(
            &["limactl", "stop"],
            Ok(HostCommandOutput::failure(1, "stuck")),
        );

        let stop = fake
            .run(&command("limactl", &["stop", "luigi-sandbox"]))
            .unwrap();
        let other = fake.run(&command("limactl", &["delete"])).unwrap();

        assert_eq!(stop.exit_code, Some(1));
        assert_eq!(other.stdout, "any");
    }

    #[test]
    fn run_when_arguments_are_shorter_than_the_pattern_is_not_found() {
        let fake = ScriptedHostCommand::new();
        fake.answer(
            &["limactl", "list", "--json"],
            Ok(HostCommandOutput::success("")),
        );

        let answer = fake.run(&command("limactl", &["list"]));

        assert!(matches!(answer, Err(HostCommandError::NotFound { .. })));
    }

    #[test]
    fn run_with_a_program_without_a_file_name_matches_the_whole_program() {
        let fake = ScriptedHostCommand::new();
        fake.answer(&[".."], Ok(HostCommandOutput::success("dots")));

        let answer = fake.run(&command("..", &[])).unwrap();

        assert_eq!(answer.stdout, "dots");
        assert_eq!(fake.call_lines(), [".."]);
    }
}
