//! Audit entries for run start, resume and end (ADR-0021).
#![allow(clippy::redundant_pub_crate)] // crate-visible on purpose: `unreachable_pub` forbids `pub` in this private module

use std::sync::Arc;

use luigi_core::{
    ports::audit_log::{AuditLogError, AuditLogPort},
    primitives::{
        ids::{AuditId, IdSourcePort, RunId},
        time::ClockPort,
    },
    results::audit_chain::{AuditActor, AuditEntry, AuditSafetyDecision},
};
use serde_json::Value;

use crate::{backoff::StorageBackoff, error::EngineError};

/// The audit action of a run start.
pub(super) const RUN_START_ACTION: &str = "run.start";
/// The audit action of a run resume.
pub(super) const RUN_RESUME_ACTION: &str = "run.resume";
/// The audit action of a completed run.
pub(super) const RUN_COMPLETE_ACTION: &str = "run.complete";
/// The audit action of an aborted run.
pub(super) const RUN_ABORT_ACTION: &str = "run.abort";
/// The audit action of an interrupted run.
pub(super) const RUN_INTERRUPT_ACTION: &str = "run.interrupt";
/// The component name used when the engine itself acts.
pub(super) const ENGINE_COMPONENT: &str = "luigi-engine";

/// Writes audit entries about runs, retrying while the log is unavailable.
pub(super) struct AuditRecorder<'ports, A> {
    /// The audit log.
    pub(super) audit_log: &'ports A,
    /// The clock for `occurred_at`.
    pub(super) clock: &'ports Arc<dyn ClockPort>,
    /// The ID source for audit IDs.
    pub(super) id_source: &'ports Arc<dyn IdSourcePort>,
    /// The back-off for an unavailable log.
    pub(super) backoff: StorageBackoff,
}

impl<A: AuditLogPort> AuditRecorder<'_, A> {
    /// Appends one entry about `run_id`.
    pub(super) async fn record(
        &self,
        actor: &AuditActor,
        action: &str,
        run_id: RunId,
        details: Value,
    ) -> Result<(), EngineError> {
        let entry = AuditEntry {
            audit_id: AuditId::generate(self.id_source.as_ref()),
            occurred_at: self.clock.now(),
            actor: actor.clone(),
            action: action.to_owned(),
            target: format!("run:{run_id}"),
            safety_decision: AuditSafetyDecision::NotEvaluated,
            details,
        };
        self.backoff
            .retry(AuditLogError::is_retryable, || {
                self.audit_log.append(entry.clone())
            })
            .await
            .map(|_receipt| ())
            .map_err(EngineError::Audit)
    }
}

/// The actor used when the engine acts on its own, for example during reconciliation.
pub(super) fn engine_actor() -> AuditActor {
    AuditActor::System {
        component: ENGINE_COMPONENT.to_owned(),
    }
}
