//! `luigi run --mode live`: a run against a real app of the team (ADR-0004, ADR-0061, ADR-0062).
//!
//! Required roles: `live-requester` for the dry run, `live-approver` to confirm and run. The
//! steps, each refused with exit code 2 (a guardrail or usage) or 1 (the database, the network or
//! the engine), and never falling back to the sandbox:
//!
//! 1. Connect to the database: every live action is audited before its result is shown.
//! 2. Plan: the scope file entry, the target configuration, the evidence key, the credentials
//!    and the scenarios give the live plan and its hash. The dry run is audited and printed.
//! 3. With `--dry-run`, stop. Otherwise confirm: `--confirm-live <PLAN-HASH>`, or the first 12
//!    characters of the hash typed in a terminal; `--authorization` is required either way. The
//!    approval is audited with the scope-file hash, the reference, the plan hash and the
//!    approver.
//! 4. Run through the same session code as sandbox runs: Ctrl-C, `luigi abort` and progress
//!    work the same way, with the LIVE banner on every line and in the result.
//!
//! A live run is never resumed (ADR-0062 m): start a new one and confirm it again.

use std::io::Write;

use luigi_app::{
    live::{
        audited::{AuditContext, approve_audited, audit_dry_run, refused},
        error::LiveError,
        files::LivePaths,
        run::{Confirmation, LiveDatabase, LivePorts, LiveRunRequest, PlanLiveRun},
    },
    reading::now,
    running::{RunHooks, session::RunObserver},
    setup::local_actor,
};
use luigi_core::{execution::run::RunTrigger, primitives::ids::CategoryId};
use luigi_sandbox::host::instance_ids::SystemIdSource;

use super::exit_code;
use crate::{
    arguments::{LiveRunArguments, OutputFormat, RunArguments},
    commands::{CHECK_FAILED, CliContext, ExitStatusCode, SUCCESS, USAGE_ERROR},
    live::ConfirmationTerminal,
    output::{
        OutputError,
        live_dry_run::{LiveDryRun, live_banner_for, render_dry_run},
        run_report::render_run_result,
    },
    planning::PlanSelection,
    progress::ProgressPrinter,
};

/// The exit code of a live refusal: `2` for a guardrail or usage, `1` otherwise.
const fn refusal_code(error: &LiveError) -> ExitStatusCode {
    if error.is_usage_refusal() {
        USAGE_ERROR
    } else {
        CHECK_FAILED
    }
}

/// Writes a refusal and returns its exit code.
///
/// # Errors
///
/// Returns [`OutputError`] when the message cannot be written.
pub(crate) fn refuse(
    error: &LiveError,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    writeln!(err, "error: {error}")?;
    Ok(refusal_code(error))
}

/// The live request of the arguments.
fn live_request(
    arguments: &RunArguments,
    category: CategoryId,
    target_id: luigi_core::primitives::ids::TargetId,
    context: &CliContext<'_>,
) -> LiveRunRequest {
    let live = &arguments.live_mode;
    LiveRunRequest {
        selection: PlanSelection {
            plans: arguments.plans.clone(),
            scenarios: arguments.scenarios.clone(),
            trials: arguments.trials,
            parallel_attempts: arguments.parallel,
            ..PlanSelection::category(category)
        },
        seed: arguments.seed,
        sources: arguments.sources.paths(),
        paths: LivePaths::resolve(
            live.scope.as_deref(),
            live.targets_dir.as_deref(),
            context.environment,
        ),
        target_id,
        authorization: live.authorization.clone(),
        trigger: RunTrigger::Cli,
    }
}

/// How the operator confirms: the full hash of `--confirm-live`, or the code typed in a
/// terminal; `None` without either.
///
/// # Errors
///
/// Returns [`OutputError`] when the prompt cannot be written.
fn confirmation(
    live: &LiveRunArguments,
    terminal: &dyn ConfirmationTerminal,
    dry_run: &LiveDryRun,
    err: &mut dyn Write,
) -> Result<Option<Confirmation>, OutputError> {
    if let Some(hash) = &live.confirm_live {
        return Ok(Some(Confirmation::FullHash(hash.clone())));
    }
    if !terminal.is_interactive() {
        return Ok(None);
    }
    write!(
        err,
        "Type {} to start this LIVE run against {}, or anything else to cancel: ",
        dry_run.confirmation_code, dry_run.target_id
    )?;
    err.flush()?;
    let typed = terminal.read_line().unwrap_or_default();
    Ok(Some(Confirmation::TypedCode(typed.trim().to_owned())))
}

/// The progress printer of a live run, with its banner on every line.
fn live_printer(context: &CliContext<'_>, banner: String) -> Box<dyn RunObserver> {
    Box::new(ProgressPrinter::new((context.progress_sink)()).with_banner(banner))
}

/// Runs `luigi run --mode live` for `category`.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or a message cannot be written.
pub fn run_live(
    arguments: &RunArguments,
    category: CategoryId,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let live = &arguments.live_mode;
    let Some(target_id) = live.target.clone() else {
        return refuse(&LiveError::MissingTarget, err);
    };
    let request = live_request(arguments, category, target_id, context);
    let database = match LiveDatabase::settings(context.environment) {
        Ok(settings) => context.runtime.block_on(LiveDatabase::connect(&settings)),
        Err(error) => Err(error),
    };
    let database = match database {
        Ok(database) => database,
        Err(error) => return refuse(&error, err),
    };
    let audit_log = database.audit_log();
    let actor = local_actor(context.environment);
    let planned_at = now();
    let ports = LivePorts {
        environment: context.environment,
        keychain: context.live.keychain.as_ref(),
        now: planned_at,
    };
    let planned = PlanLiveRun::prepare(&request, &ports, &SystemIdSource);
    let audit = AuditContext {
        actor: &actor,
        now: planned_at,
        ids: &SystemIdSource,
    };
    let prepared = match context
        .runtime
        .block_on(audit_dry_run(&audit_log, &request, planned, audit))
    {
        Ok(prepared) => prepared,
        Err(error) => return refuse(&error, err),
    };
    let display = &arguments.display;
    let dry_run = prepared.dry_run().clone();
    if live.dry_run {
        render_dry_run(&dry_run, &display.time_zone, display.format, out)?;
        return Ok(SUCCESS);
    }
    render_dry_run(&dry_run, &display.time_zone, OutputFormat::Table, err)?;
    let confirmed_at = now();
    let audit = AuditContext {
        now: confirmed_at,
        ..audit
    };
    let Some(confirmation) = confirmation(live, context.live.terminal.as_ref(), &dry_run, err)?
    else {
        let error = context.runtime.block_on(refused(
            &audit_log,
            &request,
            LiveError::ConfirmationMissing,
            audit,
        ));
        return refuse(&error, err);
    };
    let approved = context.runtime.block_on(approve_audited(
        &audit_log,
        &request,
        prepared,
        &confirmation,
        audit,
    ));
    let approved = match approved {
        Ok(approved) => approved,
        Err(error) => return refuse(&error, err),
    };
    let banner = live_banner_for(dry_run.target_id.as_str(), dry_run.environment);
    let outcome = context.runtime.block_on(async {
        let hooks = RunHooks {
            interrupt: (context.interrupt)(),
            observer: (display.format == OutputFormat::Table)
                .then(|| live_printer(context, banner)),
        };
        database
            .execute(approved, context.live.resolver.clone(), hooks)
            .await
    });
    match outcome {
        Ok(result) => {
            render_run_result(&result, &display.time_zone, display.format, false, out)?;
            Ok(exit_code(result.status))
        }
        Err(error) => refuse(&error, err),
    }
}

#[cfg(test)]
mod tests;
