//! `luigi run resume <run-id>`: continues an interrupted sandbox run (ADR-0059, ADR-0034).
//!
//! Required role: `runner`, as for `luigi run` (ADR-0059 a). The steps:
//!
//! 1. Start the fixtures, connect with `LUIGI_DATABASE_URL` and check the schema, as
//!    `luigi run` does.
//! 2. Take the run's lock (ADR-0059 d). When another process holds it, the run is still being
//!    driven, and the resume is refused.
//! 3. Read the run's events and check it: it must exist, be a sandbox run (b), and not have
//!    ended `Completed` or `Aborted`.
//! 4. Rebuild its resources from its `ScenarioRecorded` facts and today's manifests and catalog
//!    of its category, with a fresh canary per scenario (c, e). A missing or changed scenario
//!    refuses the resume and is named.
//! 5. Only now write: a run a crash left `Running` is reconciled first (its unfinished attempts
//!    become `Interrupted`), then the engine resumes it. Attempts that did not finish run again
//!    as new attempts; finished attempts are never re-run.
//! 6. Drive with the same progress, Ctrl-C and `luigi abort` handling as `luigi run`, release
//!    the lock, stop the fixtures and print the same result.
//!
//! Every refusal of steps 2 to 4 happens before anything is written to the event log or the
//! audit log (f). The execution mode stays `sandbox`; live runs are refused.
//!
//! The use case is [`ResumeRun`] in `luigi-app`; this module turns the arguments into its input
//! and renders its result as `luigi run` does.

use std::io::Write;

use luigi_app::{
    resume_run::{ResumeRun, ResumeRunInput},
    running::{RunResult, TargetStarter, start_run_target},
};

use super::{RunCommandError, report_outcome, run_hooks};
use crate::{
    arguments::ResumeArguments,
    commands::{CliContext, ExitStatusCode},
    output::OutputError,
};

/// Runs `luigi run resume`.
///
/// Required role: `runner` (ADR-0027, ADR-0059 a). The result goes to `out`; progress (table
/// format only) and errors go to `err`. Exit code `0` when the run completed, `1` when it was
/// aborted, interrupted again or refused (unknown, finished, changed scenarios, still driven),
/// `2` for a live run.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
///
/// # Examples
///
/// ```
/// use clap::Parser;
/// use luigi_cli::arguments::{CliArguments, Command, RunAction};
/// use luigi_cli::commands::{CliContext, ctrl_c, run::resume::run_resume};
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
/// let parsed = CliArguments::try_parse_from(["luigi", "run", "resume", "01J0000000000000000000000R"])?;
/// let Command::Run(command) = parsed.command else {
///     return Ok(());
/// };
/// let Some(RunAction::Resume(arguments)) = command.action else {
///     return Ok(());
/// };
/// let (mut out, mut err) = (Vec::new(), Vec::new());
/// assert_eq!(run_resume(&arguments, &context, &mut out, &mut err)?, 1);
/// assert!(String::from_utf8(err)?.contains("LUIGI_DATABASE_URL"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_resume(
    arguments: &ResumeArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let outcome = resume_and_run(arguments, context, &start_run_target);
    report_outcome(outcome, &arguments.display, false, out, err)
}

/// Resumes the run: reads the settings, then starts the fixtures, resumes on the database and
/// stops the fixtures.
fn resume_and_run(
    arguments: &ResumeArguments,
    context: &CliContext<'_>,
    start_target: &TargetStarter,
) -> Result<RunResult, RunCommandError> {
    let input = ResumeRunInput {
        run_id: arguments.run_id,
        parallel: arguments.parallel,
        sources: arguments.sources.paths(),
    };
    let prepared = ResumeRun::prepare(input, context.environment)?;
    let backend = prepared.sandbox_backend();
    context.runtime.block_on(async {
        let hooks = run_hooks(context, &arguments.display, backend);
        prepared.execute(start_target, hooks).await
    })
}

#[cfg(test)]
mod tests;
