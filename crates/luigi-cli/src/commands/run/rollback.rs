//! `luigi run rollback <run-id>`: the recovery path of a live run that stopped before every test
//! item it seeded was rolled back and verified (ADR-0061 h, ADR-0062 n).
//!
//! Required role: `live-approver`. It reads the run's `live.seeded` records in the audit log,
//! checks the scope entry again (the authorization window fails closed), holds the run's lock,
//! sends each rollback and verification request through the egress allowlist, and records each
//! outcome and one `live.rollback-run` entry. Exit code `0` when every item is rolled back and
//! verified (or there was none), `1` when one is not.

use std::io::Write;

use luigi_app::{
    live::{
        files::LivePaths,
        rollback::{
            EngineFinding, RollbackRecovery, RollbackRunInput, nothing_pending, prepare_recovery,
        },
        run::LiveDatabase,
    },
    reading::now,
    setup::local_actor,
};

use crate::{
    arguments::{OutputFormat, RollbackArguments},
    commands::{CHECK_FAILED, CliContext, ExitStatusCode, SUCCESS, run::live::refuse},
    output::OutputError,
};

/// Writes what the recovery did, as a table or as JSON.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_recovery(
    recovery: &RollbackRecovery,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    if format == OutputFormat::Json {
        // The view always serializes; the error is still passed on, not unwrapped.
        return serde_json::to_value(recovery)
            .map_err(OutputError::from)
            .and_then(|value| {
                serde_json::to_writer_pretty(&mut *out, &value)?;
                writeln!(out)?;
                Ok(())
            });
    }
    let target = recovery
        .target_id
        .as_ref()
        .map_or_else(|| "no target".to_owned(), ToString::to_string);
    let rollback = &recovery.rollback;
    let mut lines = vec![format!(
        "LIVE rollback of run {} on {target}: {} item(s) without a verified rollback, {} rolled \
         back and verified, {} failed",
        recovery.run_id, recovery.pending, rollback.verified, rollback.failed
    )];
    lines.extend(rollback.findings.iter().map(EngineFinding::message));
    lines.push(if recovery.is_clean() {
        "Result: nothing seeded by this run is left in the app.".to_owned()
    } else {
        "Result: some items may still be in the app; remove them by hand or run this command \
         again."
            .to_owned()
    });
    writeln!(out, "{}", lines.join("\n"))?;
    Ok(())
}

/// Runs `luigi run rollback`.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or a message cannot be written.
pub fn run_rollback(
    arguments: &RollbackArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let input = RollbackRunInput {
        paths: LivePaths::resolve(
            arguments.scope.as_deref(),
            arguments.folders.targets_dir.as_deref(),
            context.environment,
        ),
        run_id: arguments.run_id,
        authorization: arguments.authorization.clone(),
    };
    let actor = local_actor(context.environment);
    let recovery = context
        .runtime
        .block_on(async {
            let settings = LiveDatabase::settings(context.environment)?;
            let database = LiveDatabase::connect(&settings).await?;
            database
                .pending_rollbacks(input.run_id)
                .await
                .map(|pending| (database, pending))
        })
        .and_then(|(database, pending)| {
            let Some(target_id) = pending
                .target_id
                .clone()
                .filter(|_| !pending.items.is_empty())
            else {
                let recovery = nothing_pending(input.run_id, pending.target_id);
                return context
                    .runtime
                    .block_on(database.audit_recovery(&recovery, actor.clone()))
                    .map(|()| recovery);
            };
            let prepared = prepare_recovery(
                &input,
                &target_id,
                context.environment,
                context.live.keychain.as_ref(),
                context.live.resolver.clone(),
                now(),
            )?;
            context
                .runtime
                .block_on(database.roll_back(input.run_id, &prepared, actor.clone()))
        });
    match recovery {
        Ok(recovery) => render_recovery(&recovery, arguments.format, out).map(|()| {
            if recovery.is_clean() {
                SUCCESS
            } else {
                CHECK_FAILED
            }
        }),
        Err(error) => refuse(&error, err),
    }
}

#[cfg(test)]
mod tests;
