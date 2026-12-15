//! `luigi abort <run-id>`: asks a running `luigi run` to stop (ADR-0057 g).
//!
//! Required role: `runner`. The command stores an abort request in the append-only
//! `abort_requests` table; the run checks for one about every second and aborts through its run
//! control, exactly as Ctrl-C does. The request and every refusal are written to the audit log.
//! A run that was never started, or that already finished, is refused with a clear message. A
//! finished run that `luigi run resume` drives again holds its run lock (ADR-0059 d), so it counts
//! as running and can be aborted like any other.

use std::{future::Future, io::Write};

use luigi_core::{
    ports::{
        audit_log::{AuditLogError, AuditLogPort, AuditReceipt},
        run_lock::{RunLockError, RunLockPort},
    },
    primitives::{
        ids::{AuditId, IdSourcePort, RunId},
        time::UtcTimestamp,
    },
    results::audit_chain::{AuditActor, AuditEntry, AuditSafetyDecision},
};
use luigi_sandbox::host::instance_ids::SystemIdSource;
use luigi_store::{
    abort::{PgAbortRequests, RunPhase},
    audit::PgAuditLog,
    error::StoreError,
    run_lock::PgRunLocks,
};
use serde_json::json;

use crate::{
    arguments::{AbortArguments, OutputFormat},
    commands::{
        CHECK_FAILED, CliContext, ExitStatusCode, SUCCESS,
        database::store_config,
        run::{RunCommandError, cli_actor, ready_pool},
    },
    output::OutputError,
    time_zone::DisplayZone,
};

/// The audit action of every `luigi abort`.
pub const ABORT_AUDIT_ACTION: &str = "run.abort-request";

/// Why `luigi abort` did not store a request. Every message says what to do next.
#[derive(Debug, thiserror::Error)]
pub enum AbortCommandError {
    /// No run with this ID was started on this database.
    #[error(
        "run {run_id} is not known to this database; check the run ID that `luigi run` printed \
         and that LUIGI_DATABASE_URL points at the database the run writes to"
    )]
    UnknownRun {
        /// The run.
        run_id: RunId,
    },
    /// The run already finished, so there is nothing to abort.
    #[error("run {run_id} already finished, so there is nothing to abort")]
    AlreadyFinished {
        /// The run.
        run_id: RunId,
    },
    /// The database settings, connection or schema failed.
    #[error(transparent)]
    Setup(RunCommandError),
    /// Reading the run or storing the request failed.
    #[error(transparent)]
    Store(StoreError),
    /// Checking whether a finished run is being resumed failed.
    #[error(transparent)]
    Lock(RunLockError),
    /// The audit log refused the entry.
    #[error("{0}; the abort request may already be stored, so check the run before retrying")]
    Audit(#[source] AuditLogError),
}

/// What `luigi abort` reads and writes.
pub trait AbortStore: Sync {
    /// Whether the run is unknown, running or finished.
    fn run_phase(&self, run_id: RunId)
    -> impl Future<Output = Result<RunPhase, StoreError>> + Send;
    /// Whether a process holds the run's lock, so it drives the run (ADR-0059 d).
    fn is_run_driven(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<bool, RunLockError>> + Send;
    /// Stores one abort request.
    fn request_abort(
        &self,
        run_id: RunId,
        requested_at: UtcTimestamp,
        requested_by: &str,
    ) -> impl Future<Output = Result<(), StoreError>> + Send;
    /// Appends one audit entry.
    fn audit(
        &self,
        entry: AuditEntry,
    ) -> impl Future<Output = Result<AuditReceipt, AuditLogError>> + Send;
}

/// The PostgreSQL [`AbortStore`].
struct PgAbortStore {
    requests: PgAbortRequests,
    locks: PgRunLocks,
    audit_log: PgAuditLog,
}

impl AbortStore for PgAbortStore {
    fn run_phase(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<RunPhase, StoreError>> + Send {
        self.requests.run_phase(run_id)
    }

    fn is_run_driven(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<bool, RunLockError>> + Send {
        self.locks.is_run_locked(run_id)
    }

    fn request_abort(
        &self,
        run_id: RunId,
        requested_at: UtcTimestamp,
        requested_by: &str,
    ) -> impl Future<Output = Result<(), StoreError>> + Send {
        self.requests
            .request_abort(run_id, requested_at, requested_by)
    }

    fn audit(
        &self,
        entry: AuditEntry,
    ) -> impl Future<Output = Result<AuditReceipt, AuditLogError>> + Send {
        self.audit_log.append(entry)
    }
}

/// A stored abort request.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AbortReceipt {
    /// The run asked to stop.
    pub run_id: RunId,
    /// When the request was stored.
    pub requested_at: UtcTimestamp,
    /// Who asked, as the audit log records it.
    pub requested_by: String,
    /// The audit log record of the request.
    pub audit: AuditReceipt,
}

/// The user name of an actor, for the `requested_by` column.
fn actor_name(actor: &AuditActor) -> String {
    match actor {
        AuditActor::CliUser { user } | AuditActor::UiSession { user, .. } => user.clone(),
        AuditActor::McpClient { client } => format!("mcp:{client}"),
        AuditActor::System { component } => format!("system:{component}"),
    }
}

/// Checks the run, stores the request when it is running, and audits the outcome.
///
/// A run whose log ends finished, but whose lock a process holds, is being resumed: it counts as
/// running. A refusal is audited too, so the log shows every attempt to stop a run.
///
/// # Errors
///
/// [`AbortCommandError::UnknownRun`] and [`AbortCommandError::AlreadyFinished`] for a run that
/// cannot be aborted, [`AbortCommandError::Store`], [`AbortCommandError::Lock`] or
/// [`AbortCommandError::Audit`] when the database fails.
pub async fn request_run_abort<S: AbortStore>(
    store: &S,
    run_id: RunId,
    actor: AuditActor,
    now: UtcTimestamp,
    ids: &dyn IdSourcePort,
) -> Result<AbortReceipt, AbortCommandError> {
    let requested_by = actor_name(&actor);
    let stored_phase = store
        .run_phase(run_id)
        .await
        .map_err(AbortCommandError::Store)?;
    let is_resumed = stored_phase == RunPhase::Finished
        && store
            .is_run_driven(run_id)
            .await
            .map_err(AbortCommandError::Lock)?;
    let phase = if is_resumed {
        RunPhase::Running
    } else {
        stored_phase
    };
    let decision = match phase {
        RunPhase::Running => store
            .request_abort(run_id, now, &requested_by)
            .await
            .map_err(AbortCommandError::Store),
        RunPhase::NotFound => Err(AbortCommandError::UnknownRun { run_id }),
        RunPhase::Finished => Err(AbortCommandError::AlreadyFinished { run_id }),
    };
    let entry = AuditEntry {
        audit_id: AuditId::generate(ids),
        occurred_at: now,
        actor,
        action: ABORT_AUDIT_ACTION.to_owned(),
        target: format!("run:{run_id}"),
        safety_decision: AuditSafetyDecision::NotEvaluated,
        details: json!({
            "run_phase": phase.as_str(),
            "requested": decision.is_ok(),
        }),
    };
    let audit = store.audit(entry).await.map_err(AbortCommandError::Audit)?;
    decision.map(|()| AbortReceipt {
        run_id,
        requested_at: now,
        requested_by,
        audit,
    })
}

/// Runs `luigi abort`.
///
/// Required role: `runner` (ADR-0027). Exit code `0` when the request is stored, `1` when it is
/// refused or the database fails.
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
/// use luigi_cli::commands::{CliContext, abort::run_abort, ctrl_c};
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
/// let Command::Abort(arguments) = CliArguments::try_parse_from(["luigi", "abort", "01J0000000000000000000000R"])?.command else {
///     return Ok(());
/// };
/// let (mut out, mut err) = (Vec::new(), Vec::new());
/// assert_eq!(run_abort(&arguments, &context, &mut out, &mut err)?, 1);
/// assert!(String::from_utf8(err)?.contains("LUIGI_DATABASE_URL"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_abort(
    arguments: &AbortArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let outcome = store_config(context.environment)
        .map_err(|error| AbortCommandError::Setup(RunCommandError::Store(error)))
        .and_then(|config| {
            context.runtime.block_on(async {
                let pool = ready_pool(&config)
                    .await
                    .map_err(AbortCommandError::Setup)?;
                let store = PgAbortStore {
                    requests: PgAbortRequests::new(pool.clone()),
                    locks: PgRunLocks::new(pool.clone()),
                    audit_log: PgAuditLog::new(pool),
                };
                request_run_abort(
                    &store,
                    arguments.run_id,
                    cli_actor(context.environment),
                    UtcTimestamp::from_jiff(jiff::Timestamp::now()),
                    &SystemIdSource,
                )
                .await
            })
        });
    match outcome {
        Ok(receipt) => render_abort(
            &receipt,
            &arguments.display.time_zone,
            arguments.display.format,
            out,
        )
        .map(|()| SUCCESS),
        Err(error) => {
            writeln!(err, "error: {error}")?;
            Ok(CHECK_FAILED)
        }
    }
}

/// Writes a stored abort request as a table or as JSON.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_abort(
    receipt: &AbortReceipt,
    zone: &DisplayZone,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        OutputFormat::Table => {
            writeln!(out, "Abort requested for run {}.", receipt.run_id)?;
            writeln!(out, "Requested: {}", zone.format(receipt.requested_at))?;
            writeln!(out, "By:        {}", escape_text(&receipt.requested_by))?;
            writeln!(out, "Audit:     record {}", receipt.audit.sequence.get())?;
            writeln!(
                out,
                "The run checks for requests about every second. It starts no new attempt, \
                 cancels the attempts in flight, records them as interrupted and ends aborted."
            )?;
        }
        OutputFormat::Json => {
            let document = json!({
                "run_id": receipt.run_id.to_string(),
                "status": "abort-requested",
                "requested_at": receipt.requested_at.to_string(),
                "requested_at_local": zone.format(receipt.requested_at),
                "time_zone": zone.label(),
                "requested_by": receipt.requested_by,
                "audit_sequence": receipt.audit.sequence.get(),
            });
            serde_json::to_writer_pretty(&mut *out, &document)?;
            writeln!(out)?;
        }
    }
    Ok(())
}

/// Replaces control characters with their escape, so a user name cannot move the cursor.
fn escape_text(text: &str) -> String {
    text.chars()
        .map(|character| {
            if character.is_control() {
                character.escape_default().collect()
            } else {
                character.to_string()
            }
        })
        .collect()
}

#[cfg(test)]
mod tests;
