//! Suite configuration from the environment and command line arguments.

use std::{path::PathBuf, time::Duration};

use luigi_sandbox::host::sandbox_config::{SandboxConfig, SandboxConfigError};

/// Environment variable: number of measured restores.
pub const SAMPLES_ENV: &str = "LUIGI_KVM_SUITE_SAMPLES";
/// Environment variable: number of warm-up restores.
pub const WARMUP_ENV: &str = "LUIGI_KVM_SUITE_WARMUP";
/// Environment variable: p95 budget in milliseconds.
pub const BUDGET_ENV: &str = "LUIGI_KVM_SUITE_BUDGET_MS";
/// Environment variable: folder that keeps the console log of every instance that fails to
/// create, boot or start. Unset or empty keeps nothing.
pub const FAILED_CONSOLE_DIR_ENV: &str = "LUIGI_KVM_SUITE_FAILED_CONSOLE_DIR";

/// Default number of measured restores.
pub const DEFAULT_SAMPLES: usize = 50;
/// Default number of warm-up restores.
pub const DEFAULT_WARMUP: usize = 3;
/// Default p95 budget in milliseconds (ADR-0020). Changing it needs an ADR change.
pub const DEFAULT_BUDGET_MS: u64 = 300;

/// Errors from reading the suite configuration.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SuiteConfigError {
    /// The sandbox host configuration is invalid.
    #[error("sandbox configuration is invalid: {0}")]
    Sandbox(#[from] SandboxConfigError),
    /// A numeric setting is not a whole number.
    #[error("{name} must be a whole number, got '{value}'")]
    InvalidNumber {
        /// The variable name.
        name: &'static str,
        /// The rejected value.
        value: String,
    },
    /// A setting that must be above zero is zero.
    #[error("{name} must be at least 1")]
    Zero {
        /// The variable name.
        name: &'static str,
    },
}

/// Settings of one suite run.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::host::sandbox_config::SandboxConfig;
/// use luigi_sandbox_tests::suite_config::SuiteConfig;
///
/// let sandbox = SandboxConfig::from_lookup(&|_| None, 1000, 1000).unwrap();
/// let config = SuiteConfig::from_lookup(sandbox, &|_| None).unwrap();
/// assert_eq!(config.samples, 50);
/// assert_eq!(config.budget.as_millis(), 300);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SuiteConfig {
    /// The sandbox host configuration.
    pub sandbox: SandboxConfig,
    /// Measured restores.
    pub samples: usize,
    /// Warm-up restores (not measured).
    pub warmup: usize,
    /// The p95 budget; the benchmark fails when p95 reaches it.
    pub budget: Duration,
    /// Where the console logs of failed instances are kept, if anywhere.
    pub failed_console_dir: Option<PathBuf>,
}

impl SuiteConfig {
    /// Builds the configuration from an injected variable lookup.
    ///
    /// # Errors
    ///
    /// Returns [`SuiteConfigError`] for a non-numeric value or a zero sample count or budget.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::host::sandbox_config::SandboxConfig;
    /// use luigi_sandbox_tests::suite_config::SuiteConfig;
    ///
    /// let sandbox = SandboxConfig::from_lookup(&|_| None, 1000, 1000).unwrap();
    /// let lookup = |name: &str| (name == "LUIGI_KVM_SUITE_SAMPLES").then(|| "7".to_owned());
    /// assert_eq!(SuiteConfig::from_lookup(sandbox, &lookup).unwrap().samples, 7);
    /// ```
    pub fn from_lookup(
        sandbox: SandboxConfig,
        lookup: &dyn Fn(&str) -> Option<String>,
    ) -> Result<Self, SuiteConfigError> {
        let samples = number(lookup, SAMPLES_ENV, DEFAULT_SAMPLES)?;
        let warmup = number(lookup, WARMUP_ENV, DEFAULT_WARMUP)?;
        let budget_ms = number(lookup, BUDGET_ENV, DEFAULT_BUDGET_MS)?;
        if samples == 0 {
            return Err(SuiteConfigError::Zero { name: SAMPLES_ENV });
        }
        if budget_ms == 0 {
            return Err(SuiteConfigError::Zero { name: BUDGET_ENV });
        }
        let failed_console_dir = lookup(FAILED_CONSOLE_DIR_ENV)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from);
        Ok(Self {
            sandbox,
            samples,
            warmup,
            budget: Duration::from_millis(budget_ms),
            failed_console_dir,
        })
    }

    /// Builds the configuration from the process environment.
    ///
    /// # Errors
    ///
    /// Returns [`SuiteConfigError`] under the same conditions as [`Self::from_lookup`], or when
    /// the sandbox configuration is invalid.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox_tests::suite_config::SuiteConfig;
    ///
    /// let _result = SuiteConfig::from_environment();
    /// ```
    pub fn from_environment() -> Result<Self, SuiteConfigError> {
        Self::from_lookup(SandboxConfig::from_environment()?, &|name| {
            std::env::var(name).ok()
        })
    }
}

fn number<T: std::str::FromStr>(
    lookup: &dyn Fn(&str) -> Option<String>,
    name: &'static str,
    default: T,
) -> Result<T, SuiteConfigError> {
    lookup(name).map_or(Ok(default), |value| {
        value
            .trim()
            .parse()
            .map_err(|_| SuiteConfigError::InvalidNumber { name, value })
    })
}

/// A subcommand of `sandbox-kvm-suite`.
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::suite_config::{Command, parse_command};
///
/// let args = ["canaries".to_owned()];
/// assert_eq!(parse_command(&args), Ok(Command::Canaries));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Command {
    /// Run the escape canaries.
    Canaries,
    /// Run the shared contract suite against real Firecracker.
    Contract,
    /// Run the fixture-defense and execution-target contracts on the AI fixtures in guests.
    FixtureContract,
    /// Run the snapshot boot benchmark.
    BootBenchmark {
        /// Where to write the JSON report.
        report_json: Option<PathBuf>,
        /// Where to write the markdown table.
        report_markdown: Option<PathBuf>,
    },
}

/// A command line that cannot be parsed.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum UsageError {
    /// No subcommand was given.
    #[error("no command given; use canaries, contract, fixture-contract or boot-benchmark")]
    MissingCommand,
    /// The subcommand is not known.
    #[error(
        "unknown command '{value}'; use canaries, contract, fixture-contract or boot-benchmark"
    )]
    UnknownCommand {
        /// The rejected command.
        value: String,
    },
    /// An option the command does not take.
    #[error("unexpected argument '{value}'")]
    UnexpectedArgument {
        /// The rejected argument.
        value: String,
    },
    /// An option that needs a value has none.
    #[error("option {option} needs a path")]
    MissingValue {
        /// The option name.
        option: &'static str,
    },
}

/// Parses the arguments after the program name.
///
/// # Errors
///
/// Returns [`UsageError`] for a missing or unknown command or a bad option.
///
/// # Examples
///
/// ```
/// use luigi_sandbox_tests::suite_config::{Command, parse_command};
///
/// let args = ["boot-benchmark", "--report-json", "out.json"].map(str::to_owned);
/// assert!(matches!(
///     parse_command(&args),
///     Ok(Command::BootBenchmark { report_json: Some(_), report_markdown: None })
/// ));
/// ```
pub fn parse_command(args: &[String]) -> Result<Command, UsageError> {
    let Some((name, rest)) = args.split_first() else {
        return Err(UsageError::MissingCommand);
    };
    match name.as_str() {
        "canaries" => no_arguments(rest).map(|()| Command::Canaries),
        "contract" => no_arguments(rest).map(|()| Command::Contract),
        "fixture-contract" => no_arguments(rest).map(|()| Command::FixtureContract),
        "boot-benchmark" => parse_benchmark_options(rest),
        other => Err(UsageError::UnknownCommand {
            value: other.to_owned(),
        }),
    }
}

fn no_arguments(rest: &[String]) -> Result<(), UsageError> {
    rest.first().map_or(Ok(()), |value| {
        Err(UsageError::UnexpectedArgument {
            value: value.clone(),
        })
    })
}

fn parse_benchmark_options(rest: &[String]) -> Result<Command, UsageError> {
    let mut report_json = None;
    let mut report_markdown = None;
    let mut remaining = rest.iter();
    while let Some(argument) = remaining.next() {
        let (slot, option) = match argument.as_str() {
            "--report-json" => (&mut report_json, "--report-json"),
            "--report-markdown" => (&mut report_markdown, "--report-markdown"),
            other => {
                return Err(UsageError::UnexpectedArgument {
                    value: other.to_owned(),
                });
            }
        };
        let value = remaining
            .next()
            .ok_or(UsageError::MissingValue { option })?;
        *slot = Some(PathBuf::from(value));
    }
    Ok(Command::BootBenchmark {
        report_json,
        report_markdown,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sandbox() -> SandboxConfig {
        SandboxConfig::from_lookup(&|_| None, 1000, 1000).unwrap()
    }

    fn args(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| (*value).to_owned()).collect()
    }

    fn with(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
        move |name| {
            pairs
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| (*value).to_owned())
        }
    }

    #[test]
    fn from_lookup_without_variables_uses_the_adr_defaults() {
        let config = SuiteConfig::from_lookup(sandbox(), &|_| None).unwrap();
        assert_eq!(config.samples, 50);
        assert_eq!(config.warmup, 3);
        assert_eq!(config.budget, Duration::from_millis(300));
        assert_eq!(config.failed_console_dir, None);
    }

    #[test]
    fn from_lookup_when_the_failed_console_folder_is_set_keeps_it_and_ignores_empty() {
        let set = SuiteConfig::from_lookup(sandbox(), &|name| {
            (name == FAILED_CONSOLE_DIR_ENV).then(|| "/srv/luigi/reports/consoles".to_owned())
        })
        .unwrap();
        assert_eq!(
            set.failed_console_dir,
            Some(PathBuf::from("/srv/luigi/reports/consoles"))
        );
        let empty = SuiteConfig::from_lookup(sandbox(), &|name| {
            (name == FAILED_CONSOLE_DIR_ENV).then(String::new)
        })
        .unwrap();
        assert_eq!(empty.failed_console_dir, None);
    }

    #[test]
    fn from_lookup_with_variables_overrides_the_defaults() {
        let lookup = with(&[(SAMPLES_ENV, "9"), (WARMUP_ENV, " 0 "), (BUDGET_ENV, "250")]);
        let config = SuiteConfig::from_lookup(sandbox(), &lookup).unwrap();
        assert_eq!((config.samples, config.warmup), (9, 0));
        assert_eq!(config.budget, Duration::from_millis(250));
    }

    #[test]
    fn from_lookup_with_bad_numbers_names_the_variable() {
        let lookup = with(&[(WARMUP_ENV, "three")]);
        let error = SuiteConfig::from_lookup(sandbox(), &lookup).unwrap_err();
        assert_eq!(
            error,
            SuiteConfigError::InvalidNumber {
                name: WARMUP_ENV,
                value: "three".to_owned()
            }
        );
        assert!(error.to_string().contains(WARMUP_ENV));
    }

    #[test]
    fn from_lookup_with_zero_samples_or_budget_is_rejected() {
        for name in [SAMPLES_ENV, BUDGET_ENV] {
            let lookup = move |key: &str| (key == name).then(|| "0".to_owned());
            let error = SuiteConfig::from_lookup(sandbox(), &lookup).unwrap_err();
            assert_eq!(error, SuiteConfigError::Zero { name });
        }
    }

    #[test]
    fn from_environment_when_called_returns_a_result_without_panicking() {
        let _result = SuiteConfig::from_environment();
    }

    #[test]
    fn suite_config_error_from_sandbox_error_keeps_the_cause() {
        let error = SuiteConfigError::from(SandboxConfigError::RootIdentity);
        assert!(
            error
                .to_string()
                .starts_with("sandbox configuration is invalid")
        );
    }

    #[test]
    fn parse_command_for_simple_commands_returns_them() {
        assert_eq!(parse_command(&args(&["canaries"])), Ok(Command::Canaries));
        assert_eq!(parse_command(&args(&["contract"])), Ok(Command::Contract));
        assert_eq!(
            parse_command(&args(&["fixture-contract"])),
            Ok(Command::FixtureContract)
        );
    }

    #[test]
    fn parse_command_for_benchmark_reads_both_report_options() {
        let parsed = parse_command(&args(&[
            "boot-benchmark",
            "--report-markdown",
            "a.md",
            "--report-json",
            "b.json",
        ]));
        assert_eq!(
            parsed,
            Ok(Command::BootBenchmark {
                report_json: Some(PathBuf::from("b.json")),
                report_markdown: Some(PathBuf::from("a.md")),
            })
        );
        assert_eq!(
            parse_command(&args(&["boot-benchmark"])),
            Ok(Command::BootBenchmark {
                report_json: None,
                report_markdown: None
            })
        );
    }

    #[test]
    fn parse_command_for_bad_input_returns_usage_errors() {
        assert_eq!(parse_command(&[]), Err(UsageError::MissingCommand));
        assert_eq!(
            parse_command(&args(&["nope"])),
            Err(UsageError::UnknownCommand {
                value: "nope".to_owned()
            })
        );
        assert_eq!(
            parse_command(&args(&["canaries", "extra"])),
            Err(UsageError::UnexpectedArgument {
                value: "extra".to_owned()
            })
        );
        assert_eq!(
            parse_command(&args(&["boot-benchmark", "--bogus"])),
            Err(UsageError::UnexpectedArgument {
                value: "--bogus".to_owned()
            })
        );
        assert_eq!(
            parse_command(&args(&["boot-benchmark", "--report-json"])),
            Err(UsageError::MissingValue {
                option: "--report-json"
            })
        );
        assert!(UsageError::MissingCommand.to_string().contains("canaries"));
    }
}
