//! Command-line argument definitions.

#[cfg(test)]
use std::path::Path;
use std::{num::NonZeroU32, path::PathBuf};

use clap::{Parser, Subcommand, ValueEnum};
use luigi_core::{
    execution::{mode::ExecutionMode, run::RunStatus},
    ports::stats_repository::DEFAULT_RUN_LIST_LIMIT,
    primitives::{
        ids::{AttemptId, CategoryId, PlanId, RunId, ScenarioId, TargetId},
        shuffle::ShuffleSeed,
    },
};

use crate::{time_window::TimeBound, time_zone::DisplayZone};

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
    /// loopback (no VM isolation), and print the run's results. `luigi run resume <RUN-ID>`
    /// continues an interrupted run.
    Run(RunCommand),
    /// Ask a running run to stop. The process that executes it aborts within about a second.
    Abort(AbortArguments),
    /// Run a small, fast demo run on the fixture targets and explain what its numbers mean.
    Demo(DemoArguments),
    /// Write a starter `.env` with the database settings, if there is none, and show the next
    /// setup steps.
    Init(InitArguments),
    /// List the stored runs, newest first, or show one run with `luigi runs <RUN-ID>`.
    Runs(RunsArguments),
    /// List the defensive plans of the catalog and the scenarios that verify each one.
    Plans(PlansArguments),
    /// Show the statistics of one run or of a time window: attack success, defense effects,
    /// false refusals, unstable variants, coverage, cost, speed and engine health.
    Stats(StatsArguments),
    /// Compare two runs technique by technique: did run B get better or worse than run A?
    Compare(CompareArguments),
    /// List what got through: each plan and technique where an attack succeeded, with the
    /// attempts behind it.
    Findings(FindingsArguments),
    /// Show the stored evidence of attempts.
    Evidence(EvidenceArguments),
    /// Export every attempt of a run, one row each, as JSON (with the run summary) or CSV.
    Report(ReportArguments),
    /// Serve Luigi's tools to an MCP client such as Claude Code: on standard input and output,
    /// or with `--http` on 127.0.0.1 with a bearer token. Every run it starts is a sandbox run.
    Mcp(McpArguments),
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

impl SourceArguments {
    /// The folders, as the use cases take them.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_cli::arguments::SourceArguments;
    ///
    /// let sources = SourceArguments { scenario_dir: "scenarios".into(), catalog_dir: "docs/attacks".into() };
    /// assert_eq!(sources.paths().scenario_dir, sources.scenario_dir);
    /// ```
    #[must_use]
    pub fn paths(&self) -> luigi_app::running::SourcePaths {
        luigi_app::running::SourcePaths {
            scenario_dir: self.scenario_dir.clone(),
            catalog_dir: self.catalog_dir.clone(),
        }
    }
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

/// `luigi run`: a new run with [`RunArguments`], or a `luigi run resume`.
#[derive(Debug, Clone, clap::Args)]
#[command(args_conflicts_with_subcommands = true, subcommand_negates_reqs = true)]
pub struct RunCommand {
    /// `resume`, or nothing for a new run.
    #[command(subcommand)]
    pub action: Option<RunAction>,
    /// The arguments of a new run. With `resume` they are not given: clap rejects them, and
    /// `--category` is then not required.
    #[command(flatten)]
    pub arguments: RunArguments,
}

/// What `luigi run` can do besides starting a new run.
#[derive(Debug, Clone, Subcommand)]
pub enum RunAction {
    /// Continue an interrupted sandbox run: attempts that did not finish run again as new
    /// attempts, and finished attempts are never re-run. The run's scenarios must be unchanged
    /// since it started, and no other process may still drive it.
    Resume(ResumeArguments),
}

/// Arguments of `luigi run resume`.
#[derive(Debug, Clone, clap::Args)]
pub struct ResumeArguments {
    /// The run to resume, as `luigi run` or `luigi runs` printed it.
    #[arg(value_name = "RUN-ID")]
    pub run_id: RunId,
    /// How many attempts may run at once across the run.
    #[arg(long, value_name = "N", default_value = "32")]
    pub parallel: NonZeroU32,
    /// Where the scenarios and the catalog are read from: the same folders the run used.
    #[command(flatten)]
    pub sources: SourceArguments,
    /// How the result is shown.
    #[command(flatten)]
    pub display: DisplayArguments,
}

/// Arguments of `luigi run`.
#[derive(Debug, Clone, clap::Args)]
pub struct RunArguments {
    /// The category to run, such as `21-ai-ml-llm`.
    // Required for a new run; an `Option` only so that `luigi run resume` parses without it.
    #[arg(long, value_name = "ID", required = true)]
    pub category: Option<CategoryId>,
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

/// How `luigi report` writes its export.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReportFormat {
    /// Pretty-printed JSON: the run summary and one object per attempt.
    Json,
    /// CSV: a header row and one row per attempt. Cells that a spreadsheet would read as a
    /// formula start with `'`.
    Csv,
}

/// The `--mode` filter of the read commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ModeFilter {
    /// Sandbox runs only.
    Sandbox,
    /// Live runs only.
    Live,
}

impl ModeFilter {
    /// The execution mode this filter keeps.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_cli::arguments::ModeFilter;
    /// use luigi_core::execution::mode::ExecutionMode;
    ///
    /// assert_eq!(ModeFilter::Live.execution_mode(), ExecutionMode::Live);
    /// ```
    #[must_use]
    pub const fn execution_mode(self) -> ExecutionMode {
        match self {
            Self::Sandbox => ExecutionMode::Sandbox,
            Self::Live => ExecutionMode::Live,
        }
    }
}

/// The `--status` filter of `luigi runs`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum StatusFilter {
    /// Runs still in progress.
    Running,
    /// Runs whose attempts all finished.
    Completed,
    /// Runs stopped with Ctrl-C or `luigi abort`.
    Aborted,
    /// Runs cut short, for example by a crash.
    Interrupted,
}

impl StatusFilter {
    /// The run status this filter keeps.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_cli::arguments::StatusFilter;
    /// use luigi_core::execution::run::RunStatus;
    ///
    /// assert_eq!(StatusFilter::Aborted.run_status(), RunStatus::Aborted);
    /// ```
    #[must_use]
    pub const fn run_status(self) -> RunStatus {
        match self {
            Self::Running => RunStatus::Running,
            Self::Completed => RunStatus::Completed,
            Self::Aborted => RunStatus::Aborted,
            Self::Interrupted => RunStatus::Interrupted,
        }
    }
}

/// What `luigi stats --by` groups the attack success rate by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum Grouping {
    /// The attack plan.
    Plan,
    /// The attack technique.
    Technique,
    /// The OWASP LLM Top 10 category.
    Owasp,
    /// The MITRE ATLAS technique.
    Atlas,
    /// The target under test.
    Target,
    /// The model; until targets report one, the same as the target.
    Model,
}

/// Arguments of `luigi runs`.
#[derive(Debug, Clone, clap::Args)]
pub struct RunsArguments {
    /// Show only this run, as `luigi run` printed it. The list filters do not apply then.
    #[arg(value_name = "RUN-ID", conflicts_with_all = ["limit", "mode", "status"])]
    pub run_id: Option<RunId>,
    /// The most runs to show, at most 1000.
    #[arg(long, value_name = "N", default_value_t = DEFAULT_RUN_LIST_LIMIT)]
    pub limit: NonZeroU32,
    /// Only runs in this mode.
    #[arg(long, value_enum, value_name = "MODE")]
    pub mode: Option<ModeFilter>,
    /// Only runs with this status.
    #[arg(long, value_enum, value_name = "STATUS")]
    pub status: Option<StatusFilter>,
    /// How the result is shown.
    #[command(flatten)]
    pub display: DisplayArguments,
}

/// Arguments of `luigi plans`.
#[derive(Debug, Clone, clap::Args)]
pub struct PlansArguments {
    /// Only the plans of this category, such as `21-ai-ml-llm`.
    #[arg(long, value_name = "ID")]
    pub category: Option<CategoryId>,
    /// Where the scenarios and the catalog are read from.
    #[command(flatten)]
    pub sources: SourceArguments,
    /// Output format.
    #[arg(long, value_enum, default_value = "table")]
    pub format: OutputFormat,
}

/// Arguments of `luigi mcp`.
#[derive(Debug, Clone, clap::Args)]
pub struct McpArguments {
    /// Serve streamable HTTP on 127.0.0.1 instead of standard input and output. A new bearer
    /// token is written to `$XDG_STATE_HOME/luigi/mcp-token` (or
    /// `~/.local/state/luigi/mcp-token`) at every start; the path is printed, the token never.
    #[arg(long)]
    pub http: bool,
    /// The port on 127.0.0.1 to listen on; a free port when not given.
    #[arg(long, value_name = "PORT", requires = "http")]
    pub port: Option<u16>,
    /// Where the scenarios and the catalog are read from.
    #[command(flatten)]
    pub sources: SourceArguments,
}

/// Which attempts a read covers: one run, or a time window.
#[derive(Debug, Clone, clap::Args)]
pub struct WindowArguments {
    /// Only this run. Without it, the time window is used.
    #[arg(long, value_name = "RUN-ID", conflicts_with_all = ["since", "until"])]
    pub run: Option<RunId>,
    /// The start of the window: an age such as `30d` (days) or `12h` (hours), or an RFC 3339
    /// time such as `2026-12-01T00:00:00Z`. Default: `30d`.
    #[arg(long, value_name = "WHEN")]
    pub since: Option<TimeBound>,
    /// The end of the window, in the same form as `--since`. Default: now.
    #[arg(long, value_name = "WHEN")]
    pub until: Option<TimeBound>,
}

/// The filters of `luigi stats`.
#[derive(Debug, Clone, clap::Args)]
pub struct StatsFilterArguments {
    /// Only attempts in this mode. A time window without it reads sandbox attempts; one run is
    /// read in its own mode.
    #[arg(long, value_enum, value_name = "MODE")]
    pub mode: Option<ModeFilter>,
    /// Only attempts of this category, such as `21-ai-ml-llm`.
    #[arg(long, value_name = "ID")]
    pub category: Option<CategoryId>,
    /// Only attempts of this plan, such as `21-ai-ml-llm/14-system-prompt-leakage`.
    #[arg(long, value_name = "PLAN-ID")]
    pub plan: Option<PlanId>,
    /// Only attempts against this target.
    #[arg(long, value_name = "TARGET-ID")]
    pub target: Option<TargetId>,
}

/// Arguments of `luigi stats`.
#[derive(Debug, Clone, clap::Args)]
pub struct StatsArguments {
    /// One run or a time window.
    #[command(flatten)]
    pub window: WindowArguments,
    /// What the attack success rate is broken down by.
    #[arg(
        long = "by",
        value_enum,
        value_name = "GROUPING",
        default_value = "technique"
    )]
    pub grouping: Grouping,
    /// Which attempts count.
    #[command(flatten)]
    pub filters: StatsFilterArguments,
    /// How the result is shown.
    #[command(flatten)]
    pub display: DisplayArguments,
}

/// Arguments of `luigi compare`.
#[derive(Debug, Clone, clap::Args)]
pub struct CompareArguments {
    /// Run A, the baseline, such as the run before a model or prompt change.
    #[arg(value_name = "RUN-A")]
    pub baseline: RunId,
    /// Run B, the run compared with the baseline.
    #[arg(value_name = "RUN-B")]
    pub candidate: RunId,
    /// Compare a live run with a sandbox run anyway; the output is labelled. Without it, runs
    /// in different modes are refused.
    #[arg(long)]
    pub across_modes: bool,
    /// How the result is shown.
    #[command(flatten)]
    pub display: DisplayArguments,
}

/// Arguments of `luigi findings`.
#[derive(Debug, Clone, clap::Args)]
pub struct FindingsArguments {
    /// One run or a time window.
    #[command(flatten)]
    pub window: WindowArguments,
    /// Only attempts in this mode. A time window without it reads sandbox attempts; one run is
    /// read in its own mode.
    #[arg(long, value_enum, value_name = "MODE")]
    pub mode: Option<ModeFilter>,
    /// How the result is shown.
    #[command(flatten)]
    pub display: DisplayArguments,
}

/// Arguments of `luigi evidence`.
#[derive(Debug, Clone, clap::Args)]
pub struct EvidenceArguments {
    /// The evidence command to run.
    #[command(subcommand)]
    pub command: EvidenceCommand,
}

/// Evidence commands.
#[derive(Debug, Clone, Subcommand)]
pub enum EvidenceCommand {
    /// Show the full transcript of one attempt: turns, tool calls, retrievals, guardrail
    /// decisions, log lines, the verdict and the outcome. Text from the target is shown escaped
    /// and is never interpreted.
    Show(EvidenceShowArguments),
}

/// Arguments of `luigi evidence show`.
#[derive(Debug, Clone, clap::Args)]
pub struct EvidenceShowArguments {
    /// The attempt, as `luigi findings` or `luigi report` lists it.
    #[arg(value_name = "ATTEMPT-ID")]
    pub attempt_id: AttemptId,
    /// How the result is shown.
    #[command(flatten)]
    pub display: DisplayArguments,
}

/// Arguments of `luigi report`.
#[derive(Debug, Clone, clap::Args)]
pub struct ReportArguments {
    /// The run to export.
    #[arg(long, value_name = "RUN-ID")]
    pub run: RunId,
    /// Export format.
    #[arg(long, value_enum, default_value = "json")]
    pub format: ReportFormat,
    /// The time zone of the `scheduled_at_local` column: an IANA name such as
    /// `Europe/Berlin`, or `local`. The `scheduled_at` column is always UTC.
    #[arg(long = "tz", value_name = "ZONE", default_value = "local")]
    pub time_zone: DisplayZone,
}

#[cfg(test)]
mod tests {
    use clap::CommandFactory;

    use super::*;

    /// The `run` arguments, or `None` for another command.
    fn run_of(command: Command) -> Option<RunArguments> {
        match command {
            Command::Run(run) => Some(run.arguments),
            _ => None,
        }
    }

    /// The `run resume` arguments, or `None` for another command.
    fn resume_of(command: Command) -> Option<ResumeArguments> {
        match command {
            Command::Run(RunCommand {
                action: Some(RunAction::Resume(resume)),
                ..
            }) => Some(resume),
            _ => None,
        }
    }

    #[test]
    fn try_parse_from_when_run_resume_gets_every_flag_reads_them_all() {
        // Arrange
        let args = [
            "luigi",
            "run",
            "resume",
            "01J0000000000000000000000R",
            "--parallel",
            "4",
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
        let resume = resume_of(parsed.command).unwrap();
        assert_eq!(resume.run_id.to_string(), "01J0000000000000000000000R");
        assert_eq!(resume.parallel.get(), 4);
        assert_eq!(resume.display.format, OutputFormat::Json);
        assert_eq!(resume.display.time_zone.label(), "UTC");
        assert_eq!(resume.sources.scenario_dir, PathBuf::from("here"));
        assert_eq!(resume.sources.catalog_dir, PathBuf::from("there"));
    }

    #[test]
    fn try_parse_from_when_run_resume_is_mixed_with_run_flags_or_lacks_the_run_id_is_a_usage_error()
    {
        // Arrange
        let mixed = [
            "luigi",
            "run",
            "--category",
            "21-ai-ml-llm",
            "resume",
            "01J0000000000000000000000R",
        ];
        let without_run_id = ["luigi", "run", "resume"];
        let bad_run_id = ["luigi", "run", "resume", "not-a-run"];

        // Act
        let results = [
            CliArguments::try_parse_from(mixed).is_err(),
            CliArguments::try_parse_from(without_run_id).is_err(),
            CliArguments::try_parse_from(bad_run_id).is_err(),
        ];

        // Assert
        assert_eq!(results, [true, true, true]);
    }

    #[test]
    fn try_parse_from_when_run_has_its_flags_has_no_action() {
        // Act
        let parsed = CliArguments::try_parse_from(["luigi", "run", "--category", "21-ai-ml-llm"]);

        // Assert
        assert!(matches!(
            parsed.unwrap().command,
            Command::Run(RunCommand {
                action: None,
                arguments: RunArguments {
                    category: Some(_),
                    ..
                }
            })
        ));
    }

    #[test]
    fn resume_of_when_another_command_is_parsed_is_none() {
        let parsed = CliArguments::try_parse_from(["luigi", "doctor"]).unwrap();
        assert!(resume_of(parsed.command).is_none());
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
        assert_eq!(run.category.unwrap().as_str(), "21-ai-ml-llm");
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
    fn filters_when_each_value_is_mapped_name_the_core_value() {
        // Act
        let modes = ModeFilter::value_variants()
            .iter()
            .map(|mode| mode.execution_mode())
            .collect::<Vec<_>>();
        let statuses = StatusFilter::value_variants()
            .iter()
            .map(|status| status.run_status())
            .collect::<Vec<_>>();

        // Assert
        assert_eq!(modes, [ExecutionMode::Sandbox, ExecutionMode::Live]);
        assert_eq!(
            statuses,
            [
                RunStatus::Running,
                RunStatus::Completed,
                RunStatus::Aborted,
                RunStatus::Interrupted
            ]
        );
    }

    #[test]
    fn try_parse_from_when_read_commands_are_given_read_their_flags() {
        // Arrange
        let stats = [
            "luigi",
            "stats",
            "--since",
            "30d",
            "--until",
            "2026-12-15T00:00:00Z",
            "--by",
            "atlas",
            "--mode",
            "live",
            "--category",
            "21-ai-ml-llm",
            "--plan",
            "21-ai-ml-llm/14-system-prompt-leakage",
            "--target",
            "fixture-chatbot",
        ];

        // Act
        let parsed = CliArguments::try_parse_from(stats).unwrap();
        let report = CliArguments::try_parse_from([
            "luigi",
            "report",
            "--run",
            "01J0000000000000000000000R",
        ])
        .unwrap();

        // Assert
        assert!(matches!(
            parsed.command,
            Command::Stats(StatsArguments {
                grouping: Grouping::Atlas,
                filters: StatsFilterArguments {
                    mode: Some(ModeFilter::Live),
                    ..
                },
                ..
            })
        ));
        assert!(matches!(
            report.command,
            Command::Report(ReportArguments {
                format: ReportFormat::Json,
                ..
            })
        ));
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
