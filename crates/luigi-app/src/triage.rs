//! `triage_finding` and `get_finding_triage`: what a person decided about a finding
//! (ADR-0066 b).
//!
//! Required roles: `analyst` to change triage, `viewer` to read it (ADR-0027). A change is an
//! append-only record (plan, technique, execution mode, state, actor, UTC time, reason) and an
//! audit record. Triage never changes run data, outcomes or statistics, and the state never
//! changes by itself: a finding marked `fixed` or `accepted-risk` that got through again later
//! is reported as seen again in every view.
//!
//! The reason is plain text a person typed, never text from a target; it is never placed in a
//! prompt (ADR-0029).

use luigi_core::{
    execution::{attempt_coordinates::ProbeKind, mode::ExecutionMode, outcome::Outcome},
    ports::{
        audit_log::{AuditLogError, AuditLogPort, AuditReceipt},
        finding_triage::{FindingTriageError, FindingTriagePort},
        stats_repository::StatsRepositoryPort,
    },
    primitives::{
        ids::{AuditId, IdSourcePort, PlanId, TechniqueId},
        time::UtcTimestamp,
    },
    results::{
        audit_chain::{AuditActor, AuditEntry, AuditSafetyDecision},
        triage::{
            SeenAgain, TriageError, TriageKey, TriageReason, TriageRecord, TriageState, seen_again,
        },
    },
    stats::filter::StatsFilter,
};
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::json;

use crate::{
    abort_run::{AuditReceiptView, actor_name, serialize_audit_receipt},
    finding_detail::FindingKey,
    reading::ReadError,
    roles::{RequiredRole, UseCase},
};

/// The audit action of every triage change.
pub const TRIAGE_AUDIT_ACTION: &str = "finding.triage";

/// The most records a triage read returns, newest first.
pub const TRIAGE_HISTORY_SHOWN: usize = 100;

/// Why a triage change was not stored. Every message says what to do next.
#[derive(Debug, thiserror::Error)]
pub enum TriageChangeError {
    /// The change breaks a triage rule, such as a missing reason.
    #[error(transparent)]
    Rule(TriageError),
    /// The database could not be read, or the key is not a finding key.
    #[error(transparent)]
    Read(ReadError),
    /// Nothing of this plan and technique ever got through in this mode.
    #[error(
        "no attack of finding {key} ever got through in {execution_mode} attempts, so there is \
         nothing to triage; list the findings to get the keys, and pass the mode the finding \
         ran in"
    )]
    FindingNotSeen {
        /// The key.
        key: String,
        /// The mode.
        execution_mode: ExecutionMode,
    },
    /// The triage store failed.
    #[error(transparent)]
    Store(FindingTriageError),
    /// The audit log refused the entry.
    #[error("{0}; the triage change is stored, so check the triage history before retrying")]
    Audit(#[source] AuditLogError),
}

/// The triage of a finding in one execution mode.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct FindingTriage {
    /// The mode this triage is about.
    pub execution_mode: ExecutionMode,
    /// The current state: the newest record's, or `open` without one.
    pub state: TriageState,
    /// The newest record, when there is one.
    pub current: Option<TriageRecord>,
    /// Set when the finding was marked `fixed` or `accepted-risk` and an attack got through
    /// again after the mark.
    pub seen_again: Option<SeenAgain>,
}

impl FindingTriage {
    /// A finding nobody has triaged: `open`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_app::triage::FindingTriage;
    /// use luigi_core::{execution::mode::ExecutionMode, results::triage::TriageState};
    ///
    /// assert_eq!(FindingTriage::untriaged(ExecutionMode::Sandbox).state, TriageState::Open);
    /// ```
    #[must_use]
    pub const fn untriaged(execution_mode: ExecutionMode) -> Self {
        Self {
            execution_mode,
            state: TriageState::Open,
            current: None,
            seen_again: None,
        }
    }
}

/// The key of a finding in one mode.
#[must_use]
pub fn triage_key(key: &FindingKey, execution_mode: ExecutionMode) -> TriageKey {
    TriageKey {
        plan_id: key.plan_id.clone(),
        technique_id: key.technique_id.clone(),
        execution_mode,
    }
}

/// When the latest attempt of a plan and technique that got through, in one mode, was
/// scheduled, at or after `since` when given. Superseded and undecided attempts do not count.
///
/// # Errors
///
/// [`ReadError::Stats`] when the stats cannot be read.
pub async fn latest_failure_at<S: StatsRepositoryPort>(
    repository: &S,
    key: &TriageKey,
    since: Option<UtcTimestamp>,
) -> Result<Option<UtcTimestamp>, ReadError> {
    let filter = StatsFilter {
        since,
        execution_mode: Some(key.execution_mode),
        plan: Some(key.plan_id.clone()),
        ..StatsFilter::default()
    };
    let facts = repository.load_facts_matching(&filter).await?;
    Ok(facts
        .iter()
        .filter(|fact| {
            fact.probe_kind == ProbeKind::Adversarial
                && fact.technique_id == key.technique_id
                && fact.counted_outcome() == Some(Outcome::ControlFailed)
        })
        .map(|fact| fact.scheduled_at)
        .max())
}

/// The triage of a finding from its newest record: seen again is checked against the stats only
/// when the record is `fixed` or `accepted-risk`.
///
/// # Errors
///
/// [`ReadError::Stats`] when the stats cannot be read.
pub async fn triage_of<S: StatsRepositoryPort>(
    repository: &S,
    execution_mode: ExecutionMode,
    current: Option<TriageRecord>,
) -> Result<FindingTriage, ReadError> {
    let latest_failure = match current
        .as_ref()
        .filter(|record| record.state().watches_for_regression())
    {
        Some(record) => {
            latest_failure_at(repository, record.key(), Some(record.recorded_at())).await?
        }
        None => None,
    };
    Ok(FindingTriage {
        execution_mode,
        state: current
            .as_ref()
            .map_or(TriageState::Open, TriageRecord::state),
        seen_again: seen_again(current.as_ref(), latest_failure),
        current,
    })
}

/// A stored triage change.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TriageChange {
    /// The finding, as its URL names it.
    pub finding_key: String,
    /// The stored record.
    pub record: TriageRecord,
    /// The triage of the finding after the change.
    pub triage: FindingTriage,
    /// The audit log record of the change.
    #[schemars(with = "AuditReceiptView")]
    #[serde(serialize_with = "serialize_audit_receipt")]
    pub audit: AuditReceipt,
}

/// The triage change to make.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TriageFindingInput {
    /// The finding.
    pub key: FindingKey,
    /// The mode the finding ran in.
    pub execution_mode: ExecutionMode,
    /// The new state.
    pub state: TriageState,
    /// Why; required for `accepted-risk` and `false-positive`.
    pub reason: Option<TriageReason>,
}

/// The `triage_finding` use case.
#[derive(Clone, Copy, Debug)]
pub struct TriageFinding;

impl UseCase for TriageFinding {
    const NAME: &'static str = "triage_finding";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Analyst;
    type Input = TriageFindingInput;
    type Output = TriageChange;
}

/// Where a triage change reads and writes.
pub struct TriagePorts<'ports, S, T, A> {
    /// The stats, to check that the finding exists and whether it was seen again.
    pub stats: &'ports S,
    /// The triage records.
    pub triage: &'ports T,
    /// The audit log.
    pub audit: &'ports A,
}

impl TriageFinding {
    /// Checks the change, checks that an attack of the finding got through in that mode, stores
    /// the record and writes the audit record, as `actor` at `now`.
    ///
    /// # Errors
    ///
    /// [`TriageChangeError::Rule`] for a missing or invalid reason or actor,
    /// [`TriageChangeError::FindingNotSeen`] for a finding that never got through in that mode,
    /// and the store, stats and audit errors.
    pub async fn run<S, T, A>(
        ports: &TriagePorts<'_, S, T, A>,
        input: TriageFindingInput,
        actor: AuditActor,
        now: UtcTimestamp,
        ids: &dyn IdSourcePort,
    ) -> Result<TriageChange, TriageChangeError>
    where
        S: StatsRepositoryPort,
        T: FindingTriagePort,
        A: AuditLogPort,
    {
        let finding_key = input.key.to_string();
        let key = triage_key(&input.key, input.execution_mode);
        let actor_text = actor_name(&actor);
        let record = TriageRecord::new(key, input.state, &actor_text, now, input.reason)
            .map_err(TriageChangeError::Rule)?;
        let ever_failed = latest_failure_at(ports.stats, record.key(), None)
            .await
            .map_err(TriageChangeError::Read)?;
        if ever_failed.is_none() {
            return Err(TriageChangeError::FindingNotSeen {
                key: finding_key,
                execution_mode: input.execution_mode,
            });
        }
        ports
            .triage
            .append(&record)
            .await
            .map_err(TriageChangeError::Store)?;
        let entry = AuditEntry {
            audit_id: AuditId::generate(ids),
            occurred_at: now,
            actor,
            action: TRIAGE_AUDIT_ACTION.to_owned(),
            target: format!("finding:{finding_key}:{}", input.execution_mode),
            safety_decision: AuditSafetyDecision::NotEvaluated,
            details: json!({
                "finding_key": finding_key,
                "execution_mode": input.execution_mode,
                "state": record.state(),
                "reason": record.reason(),
            }),
        };
        let audit = ports
            .audit
            .append(entry)
            .await
            .map_err(TriageChangeError::Audit)?;
        let triage = triage_of(ports.stats, input.execution_mode, Some(record.clone()))
            .await
            .map_err(TriageChangeError::Read)?;
        Ok(TriageChange {
            finding_key,
            record,
            triage,
            audit,
        })
    }
}

/// The triage of one finding in one mode, with its history.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TriageHistory {
    /// The finding, as its URL names it.
    pub finding_key: String,
    /// The current triage.
    pub triage: FindingTriage,
    /// The newest records first, at most [`TRIAGE_HISTORY_SHOWN`].
    pub history: Vec<TriageRecord>,
}

/// Which finding's triage to read.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetFindingTriageInput {
    /// The finding.
    pub key: FindingKey,
    /// The mode the finding ran in.
    pub execution_mode: ExecutionMode,
}

/// The `get_finding_triage` use case.
#[derive(Clone, Copy, Debug)]
pub struct GetFindingTriage;

impl UseCase for GetFindingTriage {
    const NAME: &'static str = "get_finding_triage";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = GetFindingTriageInput;
    type Output = TriageHistory;
}

impl GetFindingTriage {
    /// Reads the finding's triage history and whether it was seen again. A finding without
    /// records is `open` with an empty history.
    ///
    /// # Errors
    ///
    /// [`ReadError::Triage`] when the triage store fails and [`ReadError::Stats`] when the
    /// stats cannot be read.
    pub async fn run<S: StatsRepositoryPort, T: FindingTriagePort>(
        stats: &S,
        triage: &T,
        input: GetFindingTriageInput,
    ) -> Result<TriageHistory, ReadError> {
        let key = triage_key(&input.key, input.execution_mode);
        let history = triage
            .history(&key, TRIAGE_HISTORY_SHOWN)
            .await
            .map_err(ReadError::Triage)?;
        let current = triage_of(stats, input.execution_mode, history.first().cloned()).await?;
        Ok(TriageHistory {
            finding_key: input.key.to_string(),
            triage: current,
            history,
        })
    }
}

/// The current records of a mode, as a lookup by plan and technique.
#[derive(Clone, Debug, Default)]
pub struct CurrentTriage {
    records: Vec<TriageRecord>,
}

impl CurrentTriage {
    /// Loads the current record of every finding of the modes.
    ///
    /// # Errors
    ///
    /// [`ReadError::Triage`] when the triage store fails.
    pub async fn load<T: FindingTriagePort>(
        triage: &T,
        modes: &[ExecutionMode],
    ) -> Result<Self, ReadError> {
        let mut records = Vec::new();
        for mode in modes {
            records.extend(
                triage
                    .current_records(*mode)
                    .await
                    .map_err(ReadError::Triage)?,
            );
        }
        Ok(Self { records })
    }

    /// The current record of a finding in a mode, if it has one.
    #[must_use]
    pub fn record(
        &self,
        plan_id: &PlanId,
        technique_id: Option<&TechniqueId>,
        execution_mode: ExecutionMode,
    ) -> Option<&TriageRecord> {
        self.records.iter().find(|record| {
            let key = record.key();
            key.plan_id == *plan_id
                && key.technique_id.as_ref() == technique_id
                && key.execution_mode == execution_mode
        })
    }
}

#[cfg(test)]
mod tests;
