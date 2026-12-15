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

/// Top-level commands. Each command declares the role it needs in [`crate::roles`].
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Check this host and its database are ready to run sandboxed tests.
    Doctor(DoctorArguments),
    /// Manage the PostgreSQL database that stores runs and results.
    #[command(name = "db")]
    Database(DbArguments),
}

/// Arguments of `luigi db`.
#[derive(Debug, clap::Args)]
pub struct DbArguments {
    /// The database command to run.
    #[command(subcommand)]
    pub command: DbCommand,
}

/// Database commands.
#[derive(Debug, Subcommand)]
pub enum DbCommand {
    /// Apply the database migrations this Luigi version needs. Connects with `LUIGI_DATABASE_URL`
    /// (and `LUIGI_DATABASE_PASSWORD`, if set) as the database owner. Safe to run again.
    Migrate(MigrateArguments),
}

/// Arguments of `luigi db migrate`.
#[derive(Debug, clap::Args)]
pub struct MigrateArguments {
    /// Output format.
    #[arg(long, value_enum, default_value = "table")]
    pub format: OutputFormat,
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
        let flag = |args: &[&str]| {
            matches!(
                CliArguments::try_parse_from(args).unwrap().command,
                Command::Doctor(DoctorArguments {
                    boot_canary: true,
                    ..
                })
            )
        };
        assert!(flag(&["luigi", "doctor", "--boot-canary"]));
        assert!(!flag(&["luigi", "doctor"]));
    }

    #[test]
    fn try_parse_from_when_db_migrate_is_given_reads_the_format() {
        let parsed = CliArguments::try_parse_from(["luigi", "db", "migrate", "--format", "json"]);
        assert!(matches!(
            parsed.unwrap().command,
            Command::Database(DbArguments {
                command: DbCommand::Migrate(MigrateArguments {
                    format: OutputFormat::Json
                })
            })
        ));
    }
}
