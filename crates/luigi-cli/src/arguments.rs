//! Command-line argument definitions.

use clap::{Parser, Subcommand, ValueEnum};

/// The luigi command line.
#[derive(Debug, Parser)]
#[command(
    name = "luigi",
    version,
    about = "Luigi verifies defensive controls with sandboxed scenarios"
)]
pub struct CliArguments {
    /// The command to run.
    #[command(subcommand)]
    pub command: Command,
}

/// Top-level commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Check this host is ready to run sandboxed tests.
    Doctor(DoctorArguments),
}

/// Arguments of `luigi doctor`.
#[derive(Debug, clap::Args)]
pub struct DoctorArguments {
    /// Output format.
    #[arg(long, value_enum, default_value = "table")]
    pub format: OutputFormat,
    /// Start one short-lived canary sandbox to check that sandboxes cannot reach the network (Linux with KVM only).
    #[arg(long)]
    pub boot_canary: bool,
}

/// How command output is rendered.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OutputFormat {
    /// Human-readable table.
    Table,
    /// Pretty-printed JSON.
    Json,
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    #[test]
    fn command_factory_when_built_passes_debug_assert() {
        CliArguments::command().debug_assert();
    }

    #[test]
    fn try_parse_from_when_boot_canary_is_given_sets_the_flag_and_default_is_off() {
        let flag = |args: &[&str]| match CliArguments::try_parse_from(args).unwrap().command {
            Command::Doctor(arguments) => arguments.boot_canary,
        };
        assert!(flag(&["luigi", "doctor", "--boot-canary"]));
        assert!(!flag(&["luigi", "doctor"]));
    }
}
