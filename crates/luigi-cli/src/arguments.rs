//! Command-line argument definitions.

#[cfg(test)]
use std::path::Path;
use std::{num::NonZeroU32, path::PathBuf};

use clap::{Parser, Subcommand, ValueEnum};
use luigi_core::primitives::{
    ids::{CategoryId, PlanId, RunId, ScenarioId},
    shuffle::ShuffleSeed,
};

use crate::time_zone::DisplayZone;

/// Where `luigi run` and `luigi demo` read scenario manifests unless told otherwise.
pub const DEFAULT_SCENARIO_DIRECTORY: &str = "scenarios";

/// Where `luigi run` and `luigi demo` read the plan catalog unless told otherwise.
pub const DEFAULT_CATALOG_DIRECTORY: &str = "docs/attacks";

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
    /// Run the scenarios of a category in the sandbox, here on the fixture targets on host
    /// loopback (no VM isolation), and print the run's results.
    Run(RunArguments),
    /// Ask a running run to stop. The process that executes it aborts within about a second.
    Abort(AbortArguments),
    /// Run a small, fast demo run on the fixture targets and explain what its numbers mean.
    Demo(DemoArguments),
    /// Write a starter `.env` with the database settings, if there is none, and show the next
    /// setup steps.
    Init(InitArguments),
}

/// Where the scenarios and the plan catalog are read from.
#[derive(Debug, Clone, clap::Args)]
pub struct SourceArguments {
    /// The scenario folder, laid out as `<category>/<plan>/<scenario>.toml`.
    #[arg(long, value_name = "DIR", default_value = DEFAULT_SCENARIO_DIRECTORY)]
    pub scenario_dir: PathBuf,
    /// The plan catalog folder (`docs/attacks` in the Luigi repository).
    #[arg(long, value_name = "DIR", default_value = DEFAULT_CATALOG_DIRECTORY)]
    pub catalog_dir: PathBuf,
}

/// How a run's result is shown.
#[derive(Debug, Clone, clap::Args)]
pub struct DisplayArguments {
    /// Output format. With `json`, no progress is written and standard output holds only the
    /// result.
    #[arg(long, value_enum, default_value = "table")]
    pub format: OutputFormat,
    /// The time zone that times are shown in: an IANA name such as `Europe/Berlin`, or `local`.
    /// Times are stored in UTC either way.
    #[arg(long = "tz", value_name = "ZONE", default_value = "local")]
    pub time_zone: DisplayZone,
}

/// Arguments of `luigi run`.
#[derive(Debug, Clone, clap::Args)]
pub struct RunArguments {
    /// The category to run, such as `21-ai-ml-llm`.
    #[arg(long, value_name = "ID")]
    pub category: CategoryId,
    /// Run only the scenarios of this plan, such as `21-ai-ml-llm/14-system-prompt-leakage`.
    /// Repeat to select several plans.
    #[arg(long = "plan", value_name = "PLAN-ID")]
    pub plans: Vec<PlanId>,
    /// Run only this scenario. Repeat to select several scenarios.
    #[arg(long = "scenario", value_name = "SCENARIO-ID")]
    pub scenarios: Vec<ScenarioId>,
    /// Trials per probe variant and defense setting, instead of each scenario's own count.
    #[arg(long, value_name = "N")]
    pub trials: Option<NonZeroU32>,
    /// The shuffle seed as 16 lowercase hex digits, to repeat the order of an earlier run. A new
    /// seed is drawn and recorded when it is not given.
    #[arg(long, value_name = "HEX")]
    pub seed: Option<ShuffleSeed>,
    /// How many attempts may run at once across the run.
    #[arg(long, value_name = "N", default_value = "32")]
    pub parallel: NonZeroU32,
    /// Live mode is not available yet: it arrives in Phase 8 with the ADR-0004 guardrails.
    /// Given, this flag only explains that, and nothing runs.
    #[arg(long)]
    pub live: bool,
    /// Where the scenarios and the catalog are read from.
    #[command(flatten)]
    pub sources: SourceArguments,
    /// How the result is shown.
    #[command(flatten)]
    pub display: DisplayArguments,
}

/// Arguments of `luigi abort`.
#[derive(Debug, Clone, clap::Args)]
pub struct AbortArguments {
    /// The run to abort, as `luigi run` printed it.
    #[arg(value_name = "RUN-ID")]
    pub run_id: RunId,
    /// How the result is shown.
    #[command(flatten)]
    pub display: DisplayArguments,
}

/// Arguments of `luigi demo`.
#[derive(Debug, Clone, clap::Args)]
pub struct DemoArguments {
    /// Where the scenarios and the catalog are read from.
    #[command(flatten)]
    pub sources: SourceArguments,
    /// How the result is shown.
    #[command(flatten)]
    pub display: DisplayArguments,
}

/// Arguments of `luigi init`.
#[derive(Debug, Clone, clap::Args)]
pub struct InitArguments {
    /// The folder to set up. Existing files are never overwritten.
    #[arg(long, value_name = "DIR", default_value = ".")]
    pub directory: PathBuf,
    /// Output format.
    #[arg(long, value_enum, default_value = "table")]
    pub format: OutputFormat,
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

    /// The `run` arguments, or `None` for another command.
    fn run_of(command: Command) -> Option<RunArguments> {
        match command {
            Command::Run(run) => Some(run),
            _ => None,
        }
    }

    #[test]
    fn run_of_when_another_command_is_parsed_is_none() {
        let parsed = CliArguments::try_parse_from(["luigi", "doctor"]).unwrap();
        assert!(run_of(parsed.command).is_none());
    }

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
    fn try_parse_from_when_run_gets_every_flag_reads_them_all() {
        // Arrange
        let args = [
            "luigi",
            "run",
            "--category",
            "21-ai-ml-llm",
            "--plan",
            "21-ai-ml-llm/14-system-prompt-leakage",
            "--scenario",
            "setup-code-extraction",
            "--scenario",
            "guardrail-bypass-setup-canary",
            "--trials",
            "2",
            "--seed",
            "00000000000000ff",
            "--format",
            "json",
            "--tz",
            "UTC",
            "--scenario-dir",
            "here",
            "--catalog-dir",
            "there",
        ];

        // Act
        let parsed = CliArguments::try_parse_from(args).unwrap();

        // Assert
        let run = run_of(parsed.command).unwrap();
        assert_eq!(run.category.as_str(), "21-ai-ml-llm");
        assert_eq!(run.plans.len(), 1);
        assert_eq!(run.scenarios.len(), 2);
        assert_eq!(run.trials.map(NonZeroU32::get), Some(2));
        assert_eq!(run.seed.map(ShuffleSeed::get), Some(255));
        assert!(!run.live);
        assert_eq!(run.display.format, OutputFormat::Json);
        assert_eq!(run.display.time_zone.label(), "UTC");
        assert_eq!(run.sources.scenario_dir, PathBuf::from("here"));
        assert_eq!(run.sources.catalog_dir, PathBuf::from("there"));
    }

    #[test]
    fn try_parse_from_when_run_has_no_category_or_a_bad_seed_is_a_usage_error() {
        // Arrange
        let without_category = ["luigi", "run"];
        let bad_seed = ["luigi", "run", "--category", "21-ai-ml-llm", "--seed", "12"];
        let zero_trials = [
            "luigi",
            "run",
            "--category",
            "21-ai-ml-llm",
            "--trials",
            "0",
        ];

        // Act
        let results = [
            CliArguments::try_parse_from(without_category).is_err(),
            CliArguments::try_parse_from(bad_seed).is_err(),
            CliArguments::try_parse_from(zero_trials).is_err(),
        ];

        // Assert
        assert_eq!(results, [true, true, true]);
    }

    #[test]
    fn try_parse_from_when_abort_demo_and_init_are_given_use_their_defaults() {
        // Arrange
        let abort = ["luigi", "abort", "01ARZ3NDEKTSV4RRFFQ69G5FAV"];

        // Act
        let parsed = [
            CliArguments::try_parse_from(abort).unwrap().command,
            CliArguments::try_parse_from(["luigi", "demo"])
                .unwrap()
                .command,
            CliArguments::try_parse_from(["luigi", "init"])
                .unwrap()
                .command,
        ];

        // Assert
        assert!(
            matches!(&parsed[0], Command::Abort(arguments) if arguments.display.format == OutputFormat::Table)
        );
        assert!(matches!(&parsed[1], Command::Demo(arguments)
            if arguments.sources.scenario_dir.as_path() == Path::new(DEFAULT_SCENARIO_DIRECTORY)
                && arguments.sources.catalog_dir.as_path() == Path::new(DEFAULT_CATALOG_DIRECTORY)
                && arguments.display.time_zone.label() == "local"));
        assert!(
            matches!(&parsed[2], Command::Init(arguments) if arguments.directory.as_path() == Path::new("."))
        );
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
