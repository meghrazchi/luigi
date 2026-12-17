//! `abort_run`: asks a running run to stop (ADR-0057 g, ADR-0059 d, ADR-0060 b).
//!
//! Required role: `runner`. The use case stores an abort request in the append-only
//! `abort_requests` table; the process that drives the run checks for one about every second and
//! aborts through its run control, as an interrupt does. The request and every refusal are
//! written to the audit log. A run that was never started, or that already finished, is refused.
//! A finished run that a resume drives again holds its run lock, so it counts as running.

use std::future::Future;

use luigi_core::{
    ports::{
        audit_log::{AuditLogError, AuditLogPort, AuditReceipt},
        run_lock::{RunLockError, RunLockPort},
    },
    primitives::{
        content_hash::ContentHash,
        ids::{AuditId, IdSourcePort, RunId},
        time::UtcTimestamp,
    },
    results::audit_chain::{AuditActor, AuditEntry, AuditSafetyDecision},
};
use luigi_store::{
    abort::{PgAbortRequests, RunPhase},
    audit::PgAuditLog,
    config::StoreConfig,
    error::StoreError,
    pool::StorePool,
    run_lock::PgRunLocks,
};
use schemars::JsonSchema;
use serde::{Serialize, Serializer};
use serde_json::json;

use crate::{
    roles::{RequiredRole, UseCase},
    running::RunError,
    setup::ready_pool,
};

/// The audit action of every `luigi abort`.
pub const ABORT_AUDIT_ACTION: &str = "run.abort-request";

/// Why an abort request was not stored. Every message says what to do next.
#[derive(Debug, thiserror::Error)]
pub enum AbortError {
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
    Setup(RunError),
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

/// What an abort request reads and writes.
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
pub struct PgAbortStore {
    requests: PgAbortRequests,
    locks: PgRunLocks,
    audit_log: PgAuditLog,
}

impl PgAbortStore {
    /// Connects and checks the schema as `luigi doctor` does.
    ///
    /// # Errors
    ///
    /// [`AbortError::Setup`] when the database cannot be reached or is not ready.
    pub async fn connect(config: &StoreConfig) -> Result<Self, AbortError> {
        let pool = ready_pool(config).await.map_err(AbortError::Setup)?;
        Ok(Self::from_pool(pool))
    }

    /// The store on a pool that is already connected and checked, such as the one the MCP
    /// server keeps.
    #[must_use]
    pub fn from_pool(pool: StorePool) -> Self {
        Self {
            requests: PgAbortRequests::new(pool.clone()),
            locks: PgRunLocks::new(pool.clone()),
            audit_log: PgAuditLog::new(pool),
        }
    }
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
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AbortReceipt {
    /// The run asked to stop.
    pub run_id: RunId,
    /// When the request was stored.
    pub requested_at: UtcTimestamp,
    /// Who asked, as the audit log records it.
    pub requested_by: String,
    /// The audit log record of the request.
    #[schemars(with = "AuditReceiptView")]
    #[serde(serialize_with = "serialize_audit_receipt")]
    pub audit: AuditReceipt,
}

/// The user name of an actor, for the `requested_by` column.
pub(crate) fn actor_name(actor: &AuditActor) -> String {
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
/// [`AbortError::UnknownRun`] and [`AbortError::AlreadyFinished`] for a run that
/// cannot be aborted, [`AbortError::Store`], [`AbortError::Lock`] or
/// [`AbortError::Audit`] when the database fails.
pub async fn request_run_abort<S: AbortStore>(
    store: &S,
    run_id: RunId,
    actor: AuditActor,
    now: UtcTimestamp,
    ids: &dyn IdSourcePort,
) -> Result<AbortReceipt, AbortError> {
    let requested_by = actor_name(&actor);
    let stored_phase = store.run_phase(run_id).await.map_err(AbortError::Store)?;
    let is_resumed = stored_phase == RunPhase::Finished
        && store
            .is_run_driven(run_id)
            .await
            .map_err(AbortError::Lock)?;
    let phase = if is_resumed {
        RunPhase::Running
    } else {
        stored_phase
    };
    let decision = match phase {
        RunPhase::Running => store
            .request_abort(run_id, now, &requested_by)
            .await
            .map_err(AbortError::Store),
        RunPhase::NotFound => Err(AbortError::UnknownRun { run_id }),
        RunPhase::Finished => Err(AbortError::AlreadyFinished { run_id }),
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
    let audit = store.audit(entry).await.map_err(AbortError::Audit)?;
    decision.map(|()| AbortReceipt {
        run_id,
        requested_at: now,
        requested_by,
        audit,
    })
}

/// How an audit receipt is serialized: its sequence and its chain hash.
#[derive(Serialize, JsonSchema)]
pub(crate) struct AuditReceiptView {
    /// The audit record's position in the chain.
    sequence: u64,
    /// The hash of the record, which chains it to the one before.
    entry_hash: ContentHash,
}

/// Writes an [`AuditReceipt`] as an [`AuditReceiptView`].
pub(crate) fn serialize_audit_receipt<S: Serializer>(
    receipt: &AuditReceipt,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    AuditReceiptView {
        sequence: receipt.sequence.get(),
        entry_hash: receipt.entry_hash,
    }
    .serialize(serializer)
}

/// Which run to stop.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AbortRunInput {
    /// The run.
    pub run_id: RunId,
}

/// The `abort_run` use case.
#[derive(Clone, Copy, Debug)]
pub struct AbortRun;

impl UseCase for AbortRun {
    const NAME: &'static str = "abort_run";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Runner;
    type Input = AbortRunInput;
    type Output = AbortReceipt;
}

impl AbortRun {
    /// Stores an abort request for the run, as `actor`, at `now`.
    ///
    /// # Errors
    ///
    /// The errors of [`request_run_abort`].
    pub async fn run<S: AbortStore>(
        store: &S,
        input: AbortRunInput,
        actor: AuditActor,
        now: UtcTimestamp,
        ids: &dyn IdSourcePort,
    ) -> Result<AbortReceipt, AbortError> {
        request_run_abort(store, input.run_id, actor, now, ids).await
    }
}

#[cfg(test)]
mod tests;
