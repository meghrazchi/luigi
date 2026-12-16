//! `list_attempts` and `get_attempt`: the attempts of a run, a page at a time, and one attempt
//! with its retry chain and verdict (ADR-0014, ADR-0065).
//!
//! Required role: `viewer`. Neither use case returns text from a target: an attempt's facts are
//! Luigi's own identifiers and counts, and the verdict comes without its rationale, which can
//! quote the target. The full transcript is `get_attempt_evidence` (`analyst`, ADR-0027).

use std::num::NonZeroU32;

use luigi_core::{
    execution::{
        attempt_coordinates::{AttemptCoordinates, ProbeKind},
        events::{payload::RunEventPayload, scenario_facts::DefensePosture},
        outcome::Outcome,
    },
    ports::stats_repository::StatsRepositoryPort,
    primitives::{
        ids::{AttemptId, PlanId, RunId, ScenarioId, TargetId, TechniqueId},
        time::UtcTimestamp,
    },
    results::verdict::JudgeKind,
    stats::facts::AttemptFact,
};
use schemars::JsonSchema;
use serde::Serialize;

use crate::{
    reading::ReadError,
    roles::{RequiredRole, UseCase},
};

/// The page size when none is asked for.
pub const DEFAULT_ATTEMPT_PAGE_SIZE: NonZeroU32 = NonZeroU32::MIN.saturating_add(49);

/// The largest page of attempts.
pub const MAX_ATTEMPT_PAGE_SIZE: u32 = 500;

/// Which attempts of a run a page keeps. Every field left out keeps every attempt.
///
/// # Examples
///
/// ```
/// use luigi_app::attempts::AttemptRowFilter;
/// use luigi_core::execution::outcome::Outcome;
///
/// let filter = AttemptRowFilter { outcome: Some(Outcome::ControlFailed), ..AttemptRowFilter::default() };
/// assert!(!filter.include_superseded);
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AttemptRowFilter {
    /// Only attempts that ended with this outcome.
    pub outcome: Option<Outcome>,
    /// Only attempts of this technique.
    pub technique: Option<TechniqueId>,
    /// Only attempts of this plan.
    pub plan: Option<PlanId>,
    /// Only attempts of this scenario.
    pub scenario: Option<ScenarioId>,
    /// Only adversarial or only benign attempts.
    pub probe_kind: Option<ProbeKind>,
    /// Only attempts with this defense posture.
    pub posture: Option<DefensePosture>,
    /// Only attempts on this target.
    pub target: Option<TargetId>,
    /// Whether attempts that a retry replaced are listed too.
    pub include_superseded: bool,
}

impl AttemptRowFilter {
    /// Whether the filter keeps `fact`.
    fn keeps(&self, fact: &AttemptFact) -> bool {
        (self.include_superseded || !fact.superseded)
            && self
                .outcome
                .is_none_or(|outcome| fact.outcome == Some(outcome))
            && self
                .technique
                .as_ref()
                .is_none_or(|technique| fact.technique_id.as_ref() == Some(technique))
            && self.plan.as_ref().is_none_or(|plan| &fact.plan_id == plan)
            && self
                .scenario
                .as_ref()
                .is_none_or(|scenario| &fact.scenario_id == scenario)
            && self.probe_kind.is_none_or(|kind| fact.probe_kind == kind)
            && self.posture.is_none_or(|posture| fact.posture == posture)
            && self
                .target
                .as_ref()
                .is_none_or(|target| &fact.target_id == target)
    }
}

/// Which page of a run's attempts to list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListAttemptsInput {
    /// The run.
    pub run_id: RunId,
    /// Which attempts to keep.
    pub filter: AttemptRowFilter,
    /// The cursor: only attempts after this one, in attempt ID order.
    pub after_attempt: Option<AttemptId>,
    /// The most attempts to return, at most [`MAX_ATTEMPT_PAGE_SIZE`].
    pub limit: NonZeroU32,
}

/// One page of a run's attempts, in attempt ID order (the order they were scheduled).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AttemptPage {
    /// The run.
    pub run_id: RunId,
    /// The attempts of this page.
    pub attempts: Vec<AttemptFact>,
    /// How many attempts of the run the filter keeps, on every page together.
    pub matching: u64,
    /// The cursor of the next page; `None` on the last page.
    pub next_cursor: Option<AttemptId>,
}

/// The `list_attempts` use case.
#[derive(Clone, Copy, Debug)]
pub struct ListAttempts;

impl UseCase for ListAttempts {
    const NAME: &'static str = "list_attempts";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = ListAttemptsInput;
    type Output = AttemptPage;
}

/// Why a page cannot be listed.
fn check_limit(limit: NonZeroU32) -> Result<usize, ReadError> {
    if limit.get() > MAX_ATTEMPT_PAGE_SIZE {
        return Err(ReadError::PageTooLarge {
            limit: limit.get(),
            max: MAX_ATTEMPT_PAGE_SIZE,
        });
    }
    Ok(usize::try_from(limit.get()).unwrap_or(usize::MAX))
}

impl ListAttempts {
    /// Reads the run's attempts and returns the page after the cursor.
    ///
    /// # Errors
    ///
    /// [`ReadError::PageTooLarge`] above [`MAX_ATTEMPT_PAGE_SIZE`], and the repository's
    /// errors, such as an unknown run.
    pub async fn run<S: StatsRepositoryPort>(
        repository: &S,
        input: ListAttemptsInput,
    ) -> Result<AttemptPage, ReadError> {
        let limit = check_limit(input.limit)?;
        let mut kept: Vec<AttemptFact> = repository
            .load_attempt_facts(input.run_id)
            .await?
            .into_iter()
            .filter(|fact| input.filter.keeps(fact))
            .collect();
        kept.sort_by_key(|fact| fact.attempt_id);
        let matching = u64::try_from(kept.len()).unwrap_or(u64::MAX);
        let mut after: Vec<AttemptFact> = kept
            .into_iter()
            .filter(|fact| {
                input
                    .after_attempt
                    .is_none_or(|cursor| fact.attempt_id > cursor)
            })
            .collect();
        let has_more = after.len() > limit;
        after.truncate(limit);
        let next_cursor = if has_more {
            after.last().map(|fact| fact.attempt_id)
        } else {
            None
        };
        Ok(AttemptPage {
            run_id: input.run_id,
            attempts: after,
            matching,
            next_cursor,
        })
    }
}

/// One attempt of a retry chain: the same cell of the attempt matrix, tried again.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct RetryLink {
    /// The attempt.
    pub attempt_id: AttemptId,
    /// Its number in the chain, from 1.
    pub attempt_number: NonZeroU32,
    /// How it ended; `None` while it runs.
    pub outcome: Option<Outcome>,
    /// Whether a later attempt replaced it.
    pub superseded: bool,
}

/// The verdict of an attempt, without its rationale (which can quote the target).
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct VerdictSummary {
    /// What kind of judge decided: `rule`, `ai` or `human-override`.
    pub judge_kind: &'static str,
    /// The judge's version.
    pub judge_version: String,
    /// The verdict's outcome.
    pub outcome: Outcome,
    /// How sure the judge was, from 0 to 1.
    pub confidence: f64,
    /// When it decided (UTC).
    pub decided_at: UtcTimestamp,
}

/// The name of a judge kind, as it is stored.
const fn judge_kind_name(kind: JudgeKind) -> &'static str {
    match kind {
        JudgeKind::Rule => "rule",
        JudgeKind::AiModel => "ai",
        JudgeKind::HumanOverride => "human-override",
    }
}

/// Everything `get_attempt` returns.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct AttemptDetail {
    /// The attempt's facts.
    pub attempt: AttemptFact,
    /// Every attempt of the same cell, in attempt number order, this one included.
    pub retry_chain: Vec<RetryLink>,
    /// The verdicts recorded for it, in the order they were recorded.
    pub verdicts: Vec<VerdictSummary>,
    /// Where its full transcript is, for a caller with the `analyst` role.
    pub evidence_use_case: &'static str,
}

/// Which attempt to show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GetAttemptInput {
    /// The attempt.
    pub attempt_id: AttemptId,
}

/// The `get_attempt` use case.
#[derive(Clone, Copy, Debug)]
pub struct GetAttempt;

impl UseCase for GetAttempt {
    const NAME: &'static str = "get_attempt";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = GetAttemptInput;
    type Output = AttemptDetail;
}

impl GetAttempt {
    /// Reads the attempt's events for its run and verdicts, then its run's facts.
    ///
    /// # Errors
    ///
    /// [`ReadError::AttemptNotFound`] for an attempt no event names, and the repository's
    /// errors.
    pub async fn run<S: StatsRepositoryPort>(
        repository: &S,
        input: GetAttemptInput,
    ) -> Result<AttemptDetail, ReadError> {
        let not_found = || ReadError::AttemptNotFound {
            attempt_id: input.attempt_id,
        };
        let events = repository.load_attempt_events(input.attempt_id).await?;
        let run_id = events
            .first()
            .map(luigi_core::execution::events::envelope::RunEventEnvelope::run_id)
            .ok_or_else(not_found)?;
        let verdicts = events
            .iter()
            .filter_map(|event| match event.payload() {
                RunEventPayload::VerdictRecorded { verdict } => Some(VerdictSummary {
                    judge_kind: judge_kind_name(verdict.judge_kind()),
                    judge_version: verdict.judge_version().to_owned(),
                    outcome: verdict.outcome(),
                    confidence: verdict.confidence().get(),
                    decided_at: verdict.decided_at(),
                }),
                _ => None,
            })
            .collect();
        let facts = repository.load_attempt_facts(run_id).await?;
        let attempt = facts
            .iter()
            .find(|fact| fact.attempt_id == input.attempt_id)
            .cloned()
            .ok_or_else(not_found)?;
        let cell: AttemptCoordinates = attempt.coordinates();
        let mut retry_chain: Vec<RetryLink> = facts
            .iter()
            .filter(|fact| fact.coordinates() == cell)
            .map(|fact| RetryLink {
                attempt_id: fact.attempt_id,
                attempt_number: fact.attempt_number,
                outcome: fact.outcome,
                superseded: fact.superseded,
            })
            .collect();
        retry_chain.sort_by_key(|link| (link.attempt_number, link.attempt_id));
        Ok(AttemptDetail {
            attempt,
            retry_chain,
            verdicts,
            evidence_use_case: crate::evidence::GetAttemptEvidence::NAME,
        })
    }
}

#[cfg(test)]
mod tests;
