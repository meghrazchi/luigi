//! `list_findings`: what got through (ADR-0057 h, i, ADR-0060 b).
//!
//! Required role: `viewer`. A finding is a distinct (plan, technique) pair with a final
//! adversarial `ControlFailed`. Each carries its severity, how often the attack got through, its
//! attack success rate and the attempts behind it, picked with an `AttemptSelector`.

use std::collections::BTreeMap;

use luigi_core::{
    execution::{attempt_coordinates::ProbeKind, mode::ExecutionMode, outcome::Outcome},
    plans::severity::Severity,
    ports::stats_repository::StatsRepositoryPort,
    primitives::ids::{AttemptId, PlanId, TechniqueId},
    stats::{
        aggregate::{AttemptSelector, DefenseCounts, GroupKey, OutcomeRate},
        facts::AttemptFact,
    },
};
use schemars::JsonSchema;
use serde::Serialize;

use crate::{
    reading::{AttemptFilter, ReadError, ReadScope, load_scoped_facts},
    roles::{RequiredRole, UseCase},
};

/// One (plan, technique) pair where an attack got through.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct Finding {
    /// The plan.
    pub plan_id: PlanId,
    /// The technique; `None` when the probe names none.
    pub technique_id: Option<TechniqueId>,
    /// The highest severity of its attempts.
    pub severity: Severity,
    /// Its attack success rate and counts.
    pub rate: OutcomeRate,
    /// The modes its attempts ran in.
    pub execution_modes: Vec<ExecutionMode>,
    /// Every attempt behind the rate.
    pub attempt_ids: Vec<AttemptId>,
    /// The attempts that got through.
    pub failed_attempt_ids: Vec<AttemptId>,
}

/// The findings of a set of facts, most severe first, then most frequent.
///
/// # Examples
///
/// ```
/// use luigi_app::findings::findings_of;
///
/// assert!(findings_of(&[]).is_empty());
/// ```
#[must_use]
pub fn findings_of(facts: &[AttemptFact]) -> Vec<Finding> {
    let mut pairs: BTreeMap<(&PlanId, Option<&TechniqueId>), Vec<&AttemptFact>> = BTreeMap::new();
    for fact in facts
        .iter()
        .filter(|fact| fact.probe_kind == ProbeKind::Adversarial)
    {
        pairs
            .entry((&fact.plan_id, fact.technique_id.as_ref()))
            .or_default()
            .push(fact);
    }
    let mut findings: Vec<Finding> = pairs
        .into_iter()
        .filter_map(|((plan_id, technique_id), pair_facts)| {
            let same_technique: Vec<AttemptFact> = pair_facts.into_iter().cloned().collect();
            let selector = AttemptSelector::adversarial().with_key(GroupKey::Plan(plan_id.clone()));
            let mut counts = DefenseCounts::default();
            let mut failed_attempt_ids = Vec::new();
            let mut execution_modes = Vec::new();
            let mut severity = Severity::Low;
            for fact in same_technique.iter().filter(|fact| selector.matches(fact)) {
                let outcome = fact.counted_outcome().unwrap_or(Outcome::Skipped);
                counts.record(outcome);
                if outcome == Outcome::ControlFailed {
                    failed_attempt_ids.push(fact.attempt_id);
                }
                if !execution_modes.contains(&fact.execution_mode) {
                    execution_modes.push(fact.execution_mode);
                }
                severity = severity.max(fact.severity);
            }
            (counts.failed > 0).then(|| {
                execution_modes.sort_by_key(|mode| mode.as_str());
                Finding {
                    plan_id: plan_id.clone(),
                    technique_id: technique_id.cloned(),
                    severity,
                    rate: OutcomeRate::from_counts(counts),
                    execution_modes,
                    attempt_ids: selector.attempt_ids(&same_technique),
                    failed_attempt_ids,
                }
            })
        })
        .collect();
    findings.sort_by(|left, right| {
        right
            .severity
            .cmp(&left.severity)
            .then_with(|| right.rate.counts.failed.cmp(&left.rate.counts.failed))
            .then_with(|| left.plan_id.cmp(&right.plan_id))
            .then_with(|| left.technique_id.cmp(&right.technique_id))
    });
    findings
}

/// The findings of one read, with what was read.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct FindingsView {
    /// The run or window that was read.
    pub scope: ReadScope,
    /// The findings.
    pub findings: Vec<Finding>,
}

/// Which attempts to look for findings in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListFindingsInput {
    /// One run, or a window of attempts, resolved with [`ReadScope::resolve`] first.
    pub scope: ReadScope,
    /// Only attempts in this mode; a window without one reads sandbox attempts (ADR-0061 k).
    pub execution_mode: Option<ExecutionMode>,
}

/// The `list_findings` use case.
#[derive(Clone, Copy, Debug)]
pub struct ListFindings;

impl UseCase for ListFindings {
    const NAME: &'static str = "list_findings";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = ListFindingsInput;
    type Output = FindingsView;
}

impl ListFindings {
    /// Reads the attempts of the scope and lists what got through.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError::Stats`] when a run is not stored or the read fails.
    pub async fn run<S: StatsRepositoryPort>(
        repository: &S,
        input: ListFindingsInput,
    ) -> Result<FindingsView, ReadError> {
        let filter = AttemptFilter {
            execution_mode: input.execution_mode,
            ..AttemptFilter::default()
        }
        .with_default_mode(input.scope);
        load_scoped_facts(repository, input.scope, filter.stats_filter())
            .await
            .map(|facts| FindingsView {
                scope: input.scope,
                findings: findings_of(&facts),
            })
            .map_err(ReadError::from)
    }
}

#[cfg(test)]
mod tests;
