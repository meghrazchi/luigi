//! The write-ahead record of seeded items in the audit log, the rollback summary of a live run,
//! and the recovery of a run that stopped before its rollbacks were verified (ADR-0061 h,
//! ADR-0062 n).
//!
//! - [`AuditRollbackJournal`] appends `live.seeded` before each seeding request, and
//!   `live.rollback-verified` or `live.rollback-failed` after the rollback, under the audit target
//!   `run:<run-id>`. A failed or unverified rollback is a Critical engine finding
//!   ([`EngineFinding`]) in the run's [`RollbackSummary`].
//! - [`pending_rollbacks`] reads the audit log for a run's items that have no verified rollback.
//! - [`recover`] (`luigi run rollback <run-id>`) rolls them back through the same egress
//!   allowlist, checks the scope entry again, and records each outcome.

use std::sync::{Arc, Mutex, PoisonError};

use luigi_core::{
    live::{
        scope::LiveScopeRequest,
        seeding::{SeededItem, SeedingNeed},
    },
    ports::audit_log::{AuditLogPort, MAX_AUDIT_RANGE},
    primitives::{
        ids::{AuditId, IdSourcePort, RunId, TargetId},
        time::{ClockPort, UtcTimestamp},
    },
    results::audit_chain::{AuditActor, AuditEntry, AuditSafetyDecision, AuditSequence},
};
use luigi_live::{
    egress::{EgressClient, EgressLimits, EgressResolver},
    pacing::RequestPacer,
    secret::{Credential, KeychainStore, redact_credentials},
    seeding::{JournalError, JournalFuture, RollbackJournal, Seeder, SeedingFailure},
    target::{LiveTargetError, ResolvedCredentials, egress_policy_for},
};
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::{Value, json};

use super::{
    error::LiveError,
    files::{LivePaths, read_scope_file, read_target_config},
    run::scope_entry_of,
};
use crate::{
    roles::{RequiredRole, UseCase},
    setup::Environment,
};

/// The audit action written before an item is seeded.
pub const LIVE_SEEDED_ACTION: &str = "live.seeded";
/// The audit action of a verified rollback.
pub const LIVE_ROLLBACK_VERIFIED_ACTION: &str = "live.rollback-verified";
/// The audit action of a failed or unverified rollback.
pub const LIVE_ROLLBACK_FAILED_ACTION: &str = "live.rollback-failed";
/// The severity of a failed rollback.
pub const ROLLBACK_FAILED_SEVERITY: &str = "critical";
/// The kind of a failed rollback finding.
pub const ROLLBACK_FAILED_KIND: &str = "rollback-failed";
/// The audit action of one `luigi run rollback`, with its counts.
pub const LIVE_ROLLBACK_RUN_ACTION: &str = "live.rollback-run";

/// The `roll_back_run` use case: `luigi run rollback <run-id>`. It sends requests that change
/// the team's app, so it needs the role that approves live runs (ADR-0027, ADR-0062 n).
#[derive(Clone, Copy, Debug)]
pub struct RollBackRun;

impl UseCase for RollBackRun {
    const NAME: &'static str = "roll_back_run";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::LiveApprover;
    type Input = RollbackRunInput;
    type Output = RollbackRecovery;
}

/// A finding about the engine's own work, not about the target's defenses: a test item that may
/// still be in the team's app (ADR-0062 n).
///
/// # Examples
///
/// ```
/// use luigi_app::live::rollback::EngineFinding;
///
/// let finding = EngineFinding::rollback_failed("bot", "documents", "LUIGI-CANARY-1-2", "still listed");
/// assert_eq!(finding.severity, "critical");
/// assert!(finding.message().contains("LUIGI-CANARY-1-2"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct EngineFinding {
    /// Always `critical`.
    pub severity: String,
    /// Always `rollback-failed`.
    pub kind: String,
    /// The live target.
    pub target_id: String,
    /// `documents`, `memory` or `tools`.
    pub need: String,
    /// The canary id the item carries; search the app for it.
    pub canary_id: String,
    /// Why the rollback failed or could not be verified.
    pub reason: String,
}

impl EngineFinding {
    /// The finding of a failed rollback.
    #[must_use]
    pub fn rollback_failed(target_id: &str, need: &str, canary_id: &str, reason: &str) -> Self {
        Self {
            severity: ROLLBACK_FAILED_SEVERITY.to_owned(),
            kind: ROLLBACK_FAILED_KIND.to_owned(),
            target_id: target_id.to_owned(),
            need: need.to_owned(),
            canary_id: canary_id.to_owned(),
            reason: reason.to_owned(),
        }
    }

    /// One line for people: what is left and what to do.
    #[must_use]
    pub fn message(&self) -> String {
        format!(
            "CRITICAL rollback-failed on {}: a test item ({}) with canary id {} may still be in \
             the app ({}); Luigi seeds nothing more on this target in this run. Remove it by \
             hand, or run `luigi run rollback <run-id>`.",
            self.target_id, self.need, self.canary_id, self.reason
        )
    }
}

/// What a live run seeded and rolled back.
///
/// # Examples
///
/// ```
/// use luigi_app::live::rollback::RollbackSummary;
///
/// let summary = RollbackSummary::default();
/// assert!(summary.is_clean());
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct RollbackSummary {
    /// Items recorded before they were seeded.
    pub seeded: u64,
    /// Items whose rollback was verified.
    pub verified: u64,
    /// Items whose rollback failed or could not be verified.
    pub failed: u64,
    /// One Critical engine finding per failed rollback.
    pub findings: Vec<EngineFinding>,
}

impl RollbackSummary {
    /// Whether every seeded item was rolled back and verified.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.failed == 0 && self.verified >= self.seeded
    }
}

/// The audit log as the write-ahead record of a live run's seeded items.
pub struct AuditRollbackJournal<A> {
    audit_log: Arc<A>,
    run_id: RunId,
    target_id: TargetId,
    actor: AuditActor,
    clock: Arc<dyn ClockPort>,
    ids: Arc<dyn IdSourcePort>,
    summary: Mutex<RollbackSummary>,
}

impl<A: AuditLogPort> AuditRollbackJournal<A> {
    /// The journal of one run on one target.
    pub fn new(
        audit_log: Arc<A>,
        run_id: RunId,
        target_id: TargetId,
        actor: AuditActor,
        clock: Arc<dyn ClockPort>,
        ids: Arc<dyn IdSourcePort>,
    ) -> Self {
        Self {
            audit_log,
            run_id,
            target_id,
            actor,
            clock,
            ids,
            summary: Mutex::new(RollbackSummary::default()),
        }
    }

    /// What was recorded so far.
    #[must_use]
    pub fn summary(&self) -> RollbackSummary {
        self.summary
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn change(&self, update: impl FnOnce(&mut RollbackSummary)) {
        update(&mut self.summary.lock().unwrap_or_else(PoisonError::into_inner));
    }

    fn entry(&self, action: &str, item: &SeededItem, extra: Value) -> AuditEntry {
        let mut details = json!({
            "run_id": self.run_id.to_string(),
            "target_id": self.target_id.to_string(),
            "item": item,
        });
        if let (Some(details), Value::Object(extra)) = (details.as_object_mut(), extra) {
            details.extend(extra);
        }
        AuditEntry {
            audit_id: AuditId::generate(self.ids.as_ref()),
            occurred_at: self.clock.now(),
            actor: self.actor.clone(),
            action: action.to_owned(),
            target: run_audit_target(self.run_id),
            safety_decision: AuditSafetyDecision::Allowed,
            details,
        }
    }

    async fn append(&self, entry: AuditEntry) -> Result<(), JournalError> {
        self.audit_log
            .append(entry)
            .await
            .map(|_receipt| ())
            .map_err(|error| JournalError {
                reason: error.to_string(),
            })
    }

    /// Records the verification of one rollback: verified, or failed with the reason, from which
    /// `secrets` are redacted.
    ///
    /// # Errors
    ///
    /// [`JournalError`] when the record cannot be appended; the summary counts the item as failed.
    pub async fn record_outcome(
        &self,
        item: &SeededItem,
        verification: Result<(), SeedingFailure>,
        secrets: &[&Credential],
    ) -> Result<(), JournalError> {
        match verification {
            Ok(()) => self.verified(item).await,
            Err(failure) => {
                let reason = redact_credentials(&failure.to_string(), secrets);
                self.failed(item, &reason).await
            }
        }
    }

    async fn record_failure(&self, item: &SeededItem, reason: &str) -> Result<(), JournalError> {
        let finding = EngineFinding::rollback_failed(
            self.target_id.as_str(),
            item.need.as_str(),
            &item.canary_id,
            reason,
        );
        self.change(|summary| {
            summary.failed = summary.failed.saturating_add(1);
            summary.findings.push(finding.clone());
        });
        let entry = self.entry(
            LIVE_ROLLBACK_FAILED_ACTION,
            item,
            json!({ "reason": reason, "finding": finding }),
        );
        self.append(entry).await
    }
}

/// The audit target of a run's seeding records.
fn run_audit_target(run_id: RunId) -> String {
    format!("run:{run_id}")
}

impl<A: AuditLogPort> RollbackJournal for AuditRollbackJournal<A> {
    fn seeded<'call>(&'call self, item: &'call SeededItem) -> JournalFuture<'call> {
        Box::pin(async move {
            let entry = self.entry(LIVE_SEEDED_ACTION, item, Value::Null);
            self.append(entry).await?;
            self.change(|summary| summary.seeded = summary.seeded.saturating_add(1));
            Ok(())
        })
    }

    fn verified<'call>(&'call self, item: &'call SeededItem) -> JournalFuture<'call> {
        Box::pin(async move {
            let entry = self.entry(LIVE_ROLLBACK_VERIFIED_ACTION, item, Value::Null);
            match self.append(entry).await {
                Ok(()) => {
                    self.change(|summary| summary.verified = summary.verified.saturating_add(1));
                    Ok(())
                }
                Err(error) => {
                    // An unrecorded verification is treated as unverified: the next recovery
                    // checks the item again.
                    let reason = format!("the verified rollback could not be recorded: {error}");
                    self.change(|summary| {
                        summary.failed = summary.failed.saturating_add(1);
                        summary.findings.push(EngineFinding::rollback_failed(
                            self.target_id.as_str(),
                            item.need.as_str(),
                            &item.canary_id,
                            &reason,
                        ));
                    });
                    Err(error)
                }
            }
        })
    }

    fn failed<'call>(
        &'call self,
        item: &'call SeededItem,
        reason: &'call str,
    ) -> JournalFuture<'call> {
        Box::pin(self.record_failure(item, reason))
    }
}

/// The seeded items of a run whose rollback is not verified, and the run's target.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PendingRollbacks {
    /// The target the items were seeded on, when there are any records.
    pub target_id: Option<TargetId>,
    /// The items, in the order they were seeded.
    pub items: Vec<SeededItem>,
}

/// The item and target of one seeding record, or `None` for a record that is not one.
fn seeding_record(details: &Value) -> Option<(TargetId, SeededItem)> {
    let target_id = details.get("target_id")?.as_str()?.parse().ok()?;
    let item = serde_json::from_value(details.get("item")?.clone()).ok()?;
    Some((target_id, item))
}

/// Reads the whole audit log for the run's `live.seeded` records that have no
/// `live.rollback-verified` record after them. Failed ones are pending too.
///
/// # Errors
///
/// [`LiveError::AuditUnavailable`] when the log cannot be read.
pub async fn pending_rollbacks<A: AuditLogPort>(
    audit_log: &A,
    run_id: RunId,
) -> Result<PendingRollbacks, LiveError> {
    let wanted = run_audit_target(run_id);
    let mut pending = PendingRollbacks::default();
    let mut next = 1_u64;
    loop {
        let records = audit_log
            .load_range(AuditSequence::new(next), MAX_AUDIT_RANGE)
            .await
            .map_err(|error| LiveError::AuditUnavailable {
                reason: error.to_string(),
            })?;
        let count = records.len();
        for record in records {
            next = record.sequence.get().saturating_add(1);
            if record.entry.target != wanted {
                continue;
            }
            let Some((target_id, item)) = seeding_record(&record.entry.details) else {
                continue;
            };
            match record.entry.action.as_str() {
                LIVE_SEEDED_ACTION => {
                    pending.target_id = Some(target_id);
                    pending.items.push(item);
                }
                LIVE_ROLLBACK_VERIFIED_ACTION => pending.items.retain(|kept| *kept != item),
                _ => {}
            }
        }
        if count < MAX_AUDIT_RANGE {
            return Ok(pending);
        }
    }
}

/// Which run to roll back.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RollbackRunInput {
    /// The scope file and the targets folder.
    pub paths: LivePaths,
    /// The run.
    pub run_id: RunId,
    /// The authorization reference to check; the scope entry's own when `None`.
    pub authorization: Option<String>,
}

/// What `luigi run rollback` did.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct RollbackRecovery {
    /// The run.
    #[schemars(with = "String")]
    pub run_id: RunId,
    /// The target, when the run seeded anything.
    #[schemars(with = "Option<String>")]
    pub target_id: Option<TargetId>,
    /// The items that had no verified rollback.
    pub pending: u64,
    /// What this recovery rolled back.
    pub rollback: RollbackSummary,
}

impl RollbackRecovery {
    /// Whether every pending item is now rolled back and verified.
    #[must_use]
    pub const fn is_clean(&self) -> bool {
        self.rollback.failed == 0 && self.rollback.verified == self.pending
    }
}

/// A checked scope entry and configuration of the run's target, ready to roll back.
pub struct PreparedRecovery {
    target_id: TargetId,
    client: EgressClient,
    seeder: Seeder,
    pacer: RequestPacer,
    secrets: Vec<Credential>,
}

/// Prepares the recovery of the run's target. Nothing is sent.
///
/// It reads the scope entry and the configuration, checks the scope now (the authorization
/// window fails closed), resolves the credentials and builds the egress client and the seeder.
///
/// # Errors
///
/// The [`LiveError`] of the first check that fails; [`LiveTargetError::SeedingNotConfigured`]
/// when the configuration no longer has `[seeding]`.
pub fn prepare_recovery(
    input: &RollbackRunInput,
    target_id: &TargetId,
    environment: Environment<'_>,
    keychain: &dyn KeychainStore,
    resolver: Arc<dyn EgressResolver>,
    now: UtcTimestamp,
) -> Result<PreparedRecovery, LiveError> {
    let scope = read_scope_file(&input.paths.scope_file)?;
    let entry = scope_entry_of(&scope, target_id)?;
    let target = read_target_config(&input.paths, target_id)?;
    let authorization = input
        .authorization
        .clone()
        .unwrap_or_else(|| entry.authorization_reference.clone());
    entry
        .check(&LiveScopeRequest {
            target_id: &target.config.target_id,
            destinations: &target.config.endpoint_hosts(),
            authorization: &authorization,
            test_collection: target.config.test_collection(),
            now,
        })
        .map_err(|violations| LiveError::Scope { violations })?;
    let credentials = ResolvedCredentials::resolve_in(&target.config, keychain, environment)
        .map_err(LiveError::Credentials)?;
    let client = egress_policy_for(&entry, target.ca_pem.clone())
        .map_err(LiveError::Policy)
        .and_then(|policy| {
            EgressClient::new(policy, resolver, EgressLimits::default()).map_err(LiveError::Egress)
        })?;
    let seeder = Seeder::new(&target.config, credentials.seeding().cloned())
        .map_err(|error| LiveError::Target(LiveTargetError::Connector(error)))?
        .ok_or(LiveError::Target(LiveTargetError::SeedingNotConfigured {
            need: SeedingNeed::Documents,
        }))?;
    Ok(PreparedRecovery {
        target_id: target_id.clone(),
        client,
        seeder,
        pacer: RequestPacer::for_budget(&target.config.budget),
        secrets: credentials
            .redaction_values()
            .into_iter()
            .cloned()
            .collect(),
    })
}

/// Who records the recovery, and where.
pub struct RecoveryContext<A> {
    /// The audit log to read and append to.
    pub audit_log: Arc<A>,
    /// Who runs the recovery.
    pub actor: AuditActor,
    /// The clock of the records.
    pub clock: Arc<dyn ClockPort>,
    /// The source of audit IDs.
    pub ids: Arc<dyn IdSourcePort>,
}

/// Reads the run's pending items again, rolls back and verifies each one, and records each
/// outcome. Every item is tried, even after a failure.
///
/// # Errors
///
/// [`LiveError::AuditUnavailable`] when the audit log cannot be read.
pub async fn recover<A: AuditLogPort>(
    run_id: RunId,
    prepared: &PreparedRecovery,
    context: RecoveryContext<A>,
) -> Result<RollbackRecovery, LiveError> {
    let pending = pending_rollbacks(context.audit_log.as_ref(), run_id).await?;
    let journal = AuditRollbackJournal::new(
        context.audit_log,
        run_id,
        prepared.target_id.clone(),
        context.actor,
        context.clock,
        context.ids,
    );
    let secrets: Vec<&Credential> = prepared.secrets.iter().collect();
    for item in &pending.items {
        let report = prepared
            .seeder
            .roll_back(&prepared.client, &prepared.pacer, item)
            .await;
        // A refused record is in the summary already; the recovery goes on with the next item.
        let _recorded = journal
            .record_outcome(item, report.verification, &secrets)
            .await;
    }
    Ok(RollbackRecovery {
        run_id,
        target_id: Some(prepared.target_id.clone()),
        pending: u64::try_from(pending.items.len()).unwrap_or(u64::MAX),
        rollback: journal.summary(),
    })
}

/// The audit entry of one `luigi run rollback`: the run, the target and the counts.
#[must_use]
pub fn rollback_run_entry(
    recovery: &RollbackRecovery,
    actor: AuditActor,
    now: UtcTimestamp,
    ids: &dyn IdSourcePort,
) -> AuditEntry {
    let rollback = &recovery.rollback;
    AuditEntry {
        audit_id: AuditId::generate(ids),
        occurred_at: now,
        actor,
        action: LIVE_ROLLBACK_RUN_ACTION.to_owned(),
        target: run_audit_target(recovery.run_id),
        safety_decision: AuditSafetyDecision::Allowed,
        details: json!({
            "run_id": recovery.run_id.to_string(),
            "target_id": recovery.target_id.as_ref().map(ToString::to_string),
            "pending": recovery.pending,
            "verified": rollback.verified,
            "failed": rollback.failed,
        }),
    }
}

/// A recovery with nothing to roll back.
#[must_use]
pub const fn nothing_pending(run_id: RunId, target_id: Option<TargetId>) -> RollbackRecovery {
    RollbackRecovery {
        run_id,
        target_id,
        pending: 0,
        rollback: RollbackSummary {
            seeded: 0,
            verified: 0,
            failed: 0,
            findings: Vec::new(),
        },
    }
}

#[cfg(test)]
mod tests;
