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
//! The execution mode is `sandbox` unless `--mode live` is given; live runs are in [`live`].
//! `LUIGI_EXECUTION_MODE=live` and `execution_mode = "live"` in the config file are refused, and
//! `--live` only explains how to start a live run.
//!
//! The process holds the run's lock (ADR-0059 d) from before the run's start is stored until the
//! run ends, so `luigi run resume` can tell a run that is still driven from one a crash left
//! `Running`. `luigi run resume` lives in [`resume`].
//!
//! The use case is [`RunCategory`] in `luigi-app`; this module turns the arguments into its
//! input, gives it Ctrl-C and the progress printer, and renders its result.

pub mod live;
pub mod resume;
pub mod rollback;

use std::io::Write;

use luigi_app::{
    live::{
        config_file::{LuigiConfig, resolve_mode},
        error::LiveError,
    },
    run_category::{RunCategory, RunCategoryInput, RunPurpose},
    running::{RunHooks, RunResult, TargetStarter, session::RunObserver, start_run_target},
};
pub use luigi_app::{running::RunError as RunCommandError, setup::UNKNOWN_USER};
use luigi_core::{
    execution::{
        mode::ExecutionMode, run::RunStatus, run_model::RunModel, sandbox_backend::SandboxBackend,
    },
    primitives::shuffle::ShuffleSeed,
};

use self::{
    live::{refuse, run_live},
    resume::run_resume,
};
use crate::{
    arguments::{
        DisplayArguments, ModeFilter, ModelChoice, OutputFormat, RunAction, RunArguments,
        RunCommand, SourceArguments,
    },
    commands::{CHECK_FAILED, CliContext, ExitStatusCode, SUCCESS, USAGE_ERROR},
    output::{OutputError, run_report::render_run_result},
    planning::PlanSelection,
    progress::ProgressPrinter,
};

/// What `luigi run --live` prints. The flag never runs anything.
pub const LIVE_MODE_REFUSAL: &str = "--live is not a flag of luigi run: a live run uses --mode \
     live with --target <TARGET-ID>, a scope file entry, --authorization <REF> and a confirmed \
     plan hash (ADR-0004, ADR-0061); start with --mode live --dry-run, and see \
     docs/guides/testing-real-llm-apps.md; nothing ran";

/// What `luigi run` prints when live-only flags come without `--mode live`.
pub const LIVE_FLAGS_WITHOUT_LIVE_MODE: &str = "apply to --mode live only, and this run is a \
     sandbox run; add --mode live to plan a live run, or leave them out";

/// What `luigi run --mode live` prints when `--model local` is given.
pub const MODEL_WITH_LIVE_MODE: &str = "--model local applies to sandbox runs only: a live run \
     sends its probes to the model of its target; leave --model out";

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
    /// Whether this is `luigi demo`: it records the demo profile and adds the demo
    /// explanation.
    pub is_demo: bool,
    /// The model behind the fixtures (ADR-0069 e); `luigi demo` always uses the mock.
    pub model: RunModel,
}
/// Runs `luigi run`, `luigi run resume` or `luigi run rollback`, whichever was parsed.
///
/// Required role: `runner` (ADR-0027, ADR-0059 a); `live-approver` for `run rollback`.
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
        Some(RunAction::Rollback(arguments)) => {
            rollback::run_rollback(arguments, context, out, err)
        }
        None => run_run(&command.arguments, context, out, err),
    }
}

/// Runs `luigi run`.
///
/// Required role: `runner` (ADR-0027; see [`crate::roles`]). The result goes to `out`; progress
/// (table format only) and errors go to `err`. Exit code `0` when the run completed, `1` when it
/// was aborted or could not run, `2` for `--live` and for refused live settings.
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
///     live: &luigi_cli::live::LiveContext::system(),
/// };
/// let Command::Run(command) = CliArguments::try_parse_from(["luigi", "run", "--category", "21-ai-ml-llm", "--live"])?.command else {
///     return Ok(());
/// };
/// let arguments = command.arguments;
/// let (mut out, mut err) = (Vec::new(), Vec::new());
/// assert_eq!(run_run(&arguments, &context, &mut out, &mut err)?, 2);
/// assert!(String::from_utf8(err)?.contains("--mode live"));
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
    let flag = arguments.live_mode.mode.map(ModeFilter::execution_mode);
    let mode = LuigiConfig::load(context.environment)
        .map_err(LiveError::ConfigFile)
        .and_then(|config| {
            resolve_mode(flag, context.environment, &config).map_err(LiveError::Mode)
        });
    match mode {
        Ok(ExecutionMode::Live) if arguments.model != ModelChoice::Mock => {
            writeln!(err, "error: {MODEL_WITH_LIVE_MODE}")?;
            return Ok(USAGE_ERROR);
        }
        Ok(ExecutionMode::Live) => return run_live(arguments, category, context, out, err),
        Ok(ExecutionMode::Sandbox) => {}
        Err(error) => return refuse(&error, err),
    }
    let live_flags = arguments.live_mode.live_only_flags();
    if !live_flags.is_empty() {
        writeln!(
            err,
            "error: {} {LIVE_FLAGS_WITHOUT_LIVE_MODE}",
            live_flags.join(", ")
        )?;
        return Ok(USAGE_ERROR);
    }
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
        is_demo: false,
        model: arguments.model.run_model(),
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
    let outcome = plan_and_run(settings, context, &start_run_target);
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
        purpose: if settings.is_demo {
            RunPurpose::Demo
        } else {
            RunPurpose::Standard
        },
        model: settings.model,
        trigger: luigi_core::execution::run::RunTrigger::Cli,
    };
    let prepared = RunCategory::prepare(&input, context.environment)?;
    let backend = prepared.sandbox_backend();
    context.runtime.block_on(async {
        let hooks = run_hooks(context, settings.display, backend);
        prepared.execute(start_target, hooks).await
    })
}

/// Ctrl-C, and progress in table format only. Call it inside the runtime.
pub(crate) fn run_hooks(
    context: &CliContext<'_>,
    display: &DisplayArguments,
    backend: SandboxBackend,
) -> RunHooks {
    RunHooks {
        interrupt: (context.interrupt)(),
        observer: (display.format == OutputFormat::Table)
            .then(|| progress_printer(context, backend)),
    }
}

/// The progress printer on the context's sink, for a run on `backend`.
fn progress_printer(context: &CliContext<'_>, backend: SandboxBackend) -> Box<dyn RunObserver> {
    Box::new(ProgressPrinter::new((context.progress_sink)()).with_backend(backend))
}

#[cfg(test)]
mod tests;
