//! Startup reconciliation and resume (ADR-0034).
//!
//! # State rules
//!
//! The run event log is the only state. A run's status is the status of its last `RunFinished`
//! event, or `Running` when it has none.
//!
//! | Situation | What is stored | Status | Resumable |
//! | --- | --- | --- | --- |
//! | Every scheduled attempt persisted as finished | `RunFinished { Completed }` | `Completed` | no |
//! | `luigi abort` | unfinished attempts `Interrupted`, `RunFinished { Aborted }` | `Aborted` | no |
//! | Graceful shutdown | unfinished attempts `Interrupted`, `RunFinished { Interrupted }` | `Interrupted` | yes |
//! | Crash, then [`reconcile_on_startup`] | unfinished attempts `Interrupted`, `RunFinished { Interrupted }` | `Interrupted` | yes |
//! | Crash, not yet reconciled | events up to the crash, no `RunFinished` | `Running` | yes |
//!
//! Every path that ends a run without completing it first records each unfinished attempt
//! (scheduled, running or waiting for a retry) as `Interrupted`, so the persisted attempt count
//! always equals the scheduled count (ADR-0055 i).
//!
//! **Resume** ([`crate::executor::RunExecutor::resume`]) loads the events, rebuilds the
//! [`luigi_core::execution::events::progress::RunProgress`], and continues the sequence numbers
//! after the last stored event. It first closes attempts that have no `AttemptFinished` (a crash
//! without reconciliation) as `Interrupted`. It then schedules a **new** attempt, with `retry_of`
//! set, for every attempt that ended `Interrupted` or never finished and has not been retried
//! yet. Attempts with any other outcome are finished and never run again; that includes
//! `Errored` and `TimedOut` attempts whose retry had not been scheduled before the run stopped.
//! The resumed run appends to the same log and ends with a new `RunFinished`, which supersedes
//! the earlier `Interrupted` one.
//!
//! A run is `Completed` only when the progress says every planned and scheduled attempt is
//! persisted as finished. All attempts are scheduled when a run starts, before any of them
//! runs; if a crash cut that scheduling short, the cells that were never scheduled are unknown,
//! so a resume of that run ends `Interrupted` and a new run is needed.
//!
//! Only one engine may own a run at a time. Reconciliation runs at startup, before this engine
//! starts or resumes any run; with several workers, leases decide ownership (ADR-0034).

mod stored_run;

use std::iter;

use luigi_core::{
    execution::{
        events::{
            payload::{Milliseconds, RunEventPayload},
            sequencer::RunEventSequencer,
        },
        outcome::Outcome,
        run::RunStatus,
    },
    ports::{
        audit_log::AuditLogPort,
        run_repository::{MAX_APPEND_BATCH_EVENTS, RunRepositoryError, RunRepositoryPort},
    },
    primitives::ids::{EventId, RunId},
};
pub(crate) use stored_run::StoredRun;

use crate::{
    audit::{AuditRecorder, RUN_INTERRUPT_ACTION, engine_actor},
    backoff::StorageBackoff,
    error::EngineError,
    writer::EventStamps,
};

/// The detail recorded in the audit log for runs that reconciliation interrupted.
const RECONCILE_REASON: &str = "startup-reconciliation";

/// The runs that startup reconciliation marked `Interrupted`.
///
/// # Examples
///
/// ```
/// use luigi_engine::recovery::ReconcileReport;
///
/// assert!(ReconcileReport::default().interrupted_runs.is_empty());
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ReconcileReport {
    /// The runs that were unfinished, in the order they were reconciled.
    pub interrupted_runs: Vec<RunId>,
}

/// The `AttemptFinished` payload of an attempt cut short by a crash, abort or shutdown.
pub(crate) const fn interrupted_attempt() -> RunEventPayload {
    RunEventPayload::AttemptFinished {
        outcome: Outcome::Interrupted,
        duration: Milliseconds::new(0),
    }
}

/// Marks every unfinished run `Interrupted`: its unfinished attempts get `AttemptFinished
/// { Interrupted }` and the run gets `RunFinished { Interrupted }`. Each run is audited.
///
/// Call it once at startup, before any run is executed or resumed. A failure part-way through
/// leaves the run unfinished, so calling it again continues where it stopped.
///
/// # Errors
///
/// Returns [`EngineError::Repository`] when the repository fails after retries,
/// [`EngineError::CorruptedRun`] or [`EngineError::RunNotFound`] when a run's events do not fit
/// together, [`EngineError::Event`] when a run has no sequence numbers left, and
/// [`EngineError::Audit`] when the audit log fails after retries.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
///
/// use luigi_core::primitives::time::UtcTimestamp;
/// use luigi_engine::backoff::StorageBackoff;
/// use luigi_engine::recovery::reconcile_on_startup;
/// use luigi_engine::writer::EventStamps;
/// use luigi_test_support::fakes::audit_log::InMemoryAuditLog;
/// use luigi_test_support::fakes::run_repository::InMemoryRunRepository;
/// use luigi_test_support::fixed_clock::FixedClock;
/// use luigi_test_support::sequential_id_source::SequentialIdSource;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
/// let stamps = EventStamps {
///     id_source: Arc::new(SequentialIdSource::new(1)),
///     clock: Arc::new(FixedClock::new(UtcTimestamp::from_unix_milliseconds(0)?)),
/// };
/// let report = runtime.block_on(reconcile_on_startup(
///     &InMemoryRunRepository::new(),
///     &InMemoryAuditLog::new(),
///     &stamps,
///     StorageBackoff::DEFAULT,
/// ))?;
/// assert!(report.interrupted_runs.is_empty());
/// # Ok(())
/// # }
/// ```
pub async fn reconcile_on_startup<R, A>(
    repository: &R,
    audit_log: &A,
    stamps: &EventStamps,
    backoff: StorageBackoff,
) -> Result<ReconcileReport, EngineError>
where
    R: RunRepositoryPort,
    A: AuditLogPort,
{
    let run_ids = backoff
        .retry(RunRepositoryError::is_retryable, || {
            repository.list_unfinished_runs()
        })
        .await?;
    let audit = AuditRecorder {
        audit_log,
        clock: &stamps.clock,
        id_source: &stamps.id_source,
        backoff,
    };
    let mut report = ReconcileReport::default();
    for run_id in run_ids {
        let stored = StoredRun::load(repository, run_id, backoff).await?;
        let mut sequencer =
            RunEventSequencer::resume_after(run_id, stored.progress.last_sequence());
        let now = stamps.clock.now();
        let envelopes = stored
            .unfinished()
            .into_iter()
            .map(|attempt_id| (Some(attempt_id), interrupted_attempt()))
            .chain(iter::once((
                None,
                RunEventPayload::RunFinished {
                    status: RunStatus::Interrupted,
                },
            )))
            .map(|(attempt_id, payload)| {
                sequencer.seal(
                    EventId::generate(stamps.id_source.as_ref()),
                    attempt_id,
                    now,
                    payload,
                )
            })
            .collect::<Result<Vec<_>, _>>()
            .map_err(|source| EngineError::Event { run_id, source })?;
        for chunk in envelopes.chunks(MAX_APPEND_BATCH_EVENTS) {
            backoff
                .retry(RunRepositoryError::is_retryable, || {
                    repository.append_events(chunk.to_vec())
                })
                .await?;
        }
        audit
            .record(
                &engine_actor(),
                RUN_INTERRUPT_ACTION,
                run_id,
                serde_json::json!({ "status": "interrupted", "reason": RECONCILE_REASON }),
            )
            .await?;
        report.interrupted_runs.push(run_id);
    }
    Ok(report)
}
