//! `luigi run`: a sandbox run of a category on the loopback fixture targets (ADR-0057 f, h).
//!
//! Required role: `runner`, the ADR-0027 role that runs sandbox scenarios (ADR-0057 h calls it
//! "operator"). The steps:
//!
//! 1. Load the plan catalog and the scenario manifests of the category, and build the run plan
//!    ([`luigi_app::run_category`]). Nothing runs when a manifest is invalid.
//! 2. Start the loopback fixture target, the mock model and the fixture apps on `127.0.0.1`.
//! 3. Connect with `LUIGI_DATABASE_URL`, check that the schema is at this binary's migration
//!    (as `luigi doctor` does) and prepare this month's partitions.
//! 4. Execute with the rule judge, `PgRunRepository` and `PgAuditLog`, writing progress to
//!    standard error in table mode. Ctrl-C and `luigi abort <run-id>` abort the run.
//! 5. Stop the fixtures and print the result.
//!
//! The execution mode is always `sandbox`. Live mode does not exist here: `--live` only explains
//! that it arrives in Phase 8 with the ADR-0004 guardrails.
//!
//! The process holds the run's lock (ADR-0059 d) from before the run's start is stored until the
//! run ends, so `luigi run resume` can tell a run that is still driven from one a crash left
//! `Running`. `luigi run resume` lives in [`resume`].
//!
//! The use case is [`RunCategory`] in `luigi-app`; this module turns the arguments into its
//! input, gives it Ctrl-C and the progress printer, and renders its result.

pub mod resume;

use std::io::Write;

use luigi_app::{
    run_category::{RunCategory, RunCategoryInput},
    running::{RunHooks, RunResult, TargetStarter, session::RunObserver, start_loopback_target},
};
pub use luigi_app::{running::RunError as RunCommandError, setup::UNKNOWN_USER};
use luigi_core::{execution::run::RunStatus, primitives::shuffle::ShuffleSeed};

use self::resume::run_resume;
use crate::{
    arguments::{
        DisplayArguments, OutputFormat, RunAction, RunArguments, RunCommand, SourceArguments,
    },
    commands::{CHECK_FAILED, CliContext, ExitStatusCode, SUCCESS, USAGE_ERROR},
    output::{OutputError, run_report::render_run_result},
    planning::{LOOPBACK_PROFILE, PlanSelection},
    progress::ProgressPrinter,
};

/// What `luigi run --live` prints. Live mode never runs from this command.
pub const LIVE_MODE_REFUSAL: &str = "live mode is not available: it arrives in Phase 8 with the \
     ADR-0004 guardrails (scope file, live-safe scenarios, plan-hash confirmation, four-eyes \
     approval and rollback); run without --live to use the sandbox fixture targets";

/// What `luigi run` prints when it has no category. Parsing requires `--category` for a new run,
/// so only hand-built [`RunArguments`] can lack it.
pub const MISSING_RUN_ARGUMENTS: &str =
    "`luigi run` needs --category, or `resume <RUN-ID>`; see `luigi run --help`";

/// The exit code of a run error.
pub trait RunErrorExitCode {
    /// `2` (usage) for a live run, as `luigi run --live`; `1` for everything else, as for an
    /// unknown or finished run in `luigi abort`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_cli::commands::run::{RunCommandError, RunErrorExitCode};
    /// use luigi_core::primitives::ids::RunId;
    ///
    /// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, 1));
    /// assert_eq!(RunCommandError::LiveRun { run_id }.exit_code(), 2);
    /// assert_eq!(RunCommandError::UnknownRun { run_id }.exit_code(), 1);
    /// ```
    fn exit_code(&self) -> ExitStatusCode;
}

impl RunErrorExitCode for RunCommandError {
    fn exit_code(&self) -> ExitStatusCode {
        match self {
            Self::LiveRun { .. } => USAGE_ERROR,
            _ => CHECK_FAILED,
        }
    }
}

/// Everything `luigi run` and `luigi demo` need to plan and show a run.
#[derive(Clone, Debug)]
pub struct RunSettings<'settings> {
    /// Which scenarios, how often and how parallel.
    pub selection: PlanSelection,
    /// The seed to repeat, or `None` for a new one.
    pub seed: Option<ShuffleSeed>,
    /// Where scenarios and plans are read from.
    pub sources: &'settings SourceArguments,
    /// How the result is shown.
    pub display: &'settings DisplayArguments,
    /// The run profile that labels the run.
    pub profile: &'static str,
    /// Whether to add the demo explanation.
    pub is_demo: bool,
}
/// Runs `luigi run` or `luigi run resume`, whichever was parsed.
///
/// Required role: `runner` (ADR-0027, ADR-0059 a).
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
pub fn run_run_command(
    command: &RunCommand,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    match &command.action {
        Some(RunAction::Resume(arguments)) => run_resume(arguments, context, out, err),
        None => run_run(&command.arguments, context, out, err),
    }
}

/// Runs `luigi run`.
///
/// Required role: `runner` (ADR-0027; see [`crate::roles`]). The result goes to `out`; progress
/// (table format only) and errors go to `err`. Exit code `0` when the run completed, `1` when it
/// was aborted or could not run, `2` for `--live`.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
///
/// # Examples
///
/// ```
/// use clap::Parser;
/// use luigi_cli::arguments::{CliArguments, Command};
/// use luigi_cli::commands::{CliContext, ctrl_c, run::run_run};
/// use luigi_sandbox::preflight::host_probe::{HostProbe, SystemHostProbe};
///
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
/// let make_probe = |_boot_canary: bool| -> Box<dyn HostProbe> { Box::new(SystemHostProbe::new(".".into())) };
/// let context = CliContext {
///     make_probe: &make_probe,
///     environment: &|_| None,
///     runtime: &runtime,
///     interrupt: &ctrl_c,
///     progress_sink: &luigi_cli::progress::ProgressSink::stderr,
/// };
/// let Command::Run(command) = CliArguments::try_parse_from(["luigi", "run", "--category", "21-ai-ml-llm", "--live"])?.command else {
///     return Ok(());
/// };
/// let arguments = command.arguments;
/// let (mut out, mut err) = (Vec::new(), Vec::new());
/// assert_eq!(run_run(&arguments, &context, &mut out, &mut err)?, 2);
/// assert!(String::from_utf8(err)?.contains("arrives in Phase 8"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_run(
    arguments: &RunArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    if arguments.live {
        writeln!(err, "error: {LIVE_MODE_REFUSAL}")?;
        return Ok(USAGE_ERROR);
    }
    let Some(category) = arguments.category.clone() else {
        writeln!(err, "error: {MISSING_RUN_ARGUMENTS}")?;
        return Ok(USAGE_ERROR);
    };
    let settings = RunSettings {
        selection: PlanSelection {
            plans: arguments.plans.clone(),
            scenarios: arguments.scenarios.clone(),
            trials: arguments.trials,
            parallel_attempts: arguments.parallel,
            ..PlanSelection::category(category)
        },
        seed: arguments.seed,
        sources: &arguments.sources,
        display: &arguments.display,
        profile: LOOPBACK_PROFILE,
        is_demo: false,
    };
    execute_local_run(&settings, context, out, err)
}

/// Plans, executes and shows one local fixture run; shared by `luigi run` and `luigi demo`.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
pub(crate) fn execute_local_run(
    settings: &RunSettings<'_>,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let outcome = plan_and_run(settings, context, &start_loopback_target);
    report_outcome(outcome, settings.display, settings.is_demo, out, err)
}

/// Prints the result of a run session, or the error that stopped it, and returns the exit code.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
pub(crate) fn report_outcome(
    outcome: Result<RunResult, RunCommandError>,
    display: &DisplayArguments,
    is_demo: bool,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    match outcome {
        Ok(result) => {
            render_run_result(&result, &display.time_zone, display.format, is_demo, out)?;
            Ok(exit_code(result.status))
        }
        Err(error) => {
            writeln!(err, "error: {error}")?;
            Ok(error.exit_code())
        }
    }
}

/// `0` for a completed run, `1` otherwise.
pub(crate) const fn exit_code(status: RunStatus) -> ExitStatusCode {
    match status {
        RunStatus::Completed => SUCCESS,
        RunStatus::Running | RunStatus::Aborted | RunStatus::Interrupted => CHECK_FAILED,
    }
}

/// Plans the run, then starts the fixtures, runs on the database and stops the fixtures.
fn plan_and_run(
    settings: &RunSettings<'_>,
    context: &CliContext<'_>,
    start_target: &TargetStarter,
) -> Result<RunResult, RunCommandError> {
    let input = RunCategoryInput {
        selection: settings.selection.clone(),
        seed: settings.seed,
        sources: settings.sources.paths(),
        profile: settings.profile,
        trigger: luigi_core::execution::run::RunTrigger::Cli,
    };
    let prepared = RunCategory::prepare(&input, context.environment)?;
    context.runtime.block_on(async {
        let hooks = run_hooks(context, settings.display);
        prepared.execute(start_target, hooks).await
    })
}

/// Ctrl-C, and progress in table format only. Call it inside the runtime.
pub(crate) fn run_hooks(context: &CliContext<'_>, display: &DisplayArguments) -> RunHooks {
    RunHooks {
        interrupt: (context.interrupt)(),
        observer: (display.format == OutputFormat::Table).then(|| progress_printer(context)),
    }
}

/// The progress printer on the context's sink.
fn progress_printer(context: &CliContext<'_>) -> Box<dyn RunObserver> {
    Box::new(ProgressPrinter::new((context.progress_sink)()))
}

#[cfg(test)]
mod tests;
