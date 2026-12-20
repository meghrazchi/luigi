//! `list_findings`: what got through (ADR-0057 h, i, ADR-0060 b).
//!
//! Required role: `viewer`. A finding is a distinct (plan, technique) pair with a final
//! adversarial `ControlFailed`. Each carries its severity, how often the attack got through, its
//! attack success rate and the attempts behind it, picked with an `AttemptSelector`, and its
//! triage state in each mode it ran in, with the "seen again" flag (ADR-0066 b). Open findings
//! are those in `open` or `acknowledged`.

use std::collections::BTreeMap;

use luigi_core::{
    execution::{attempt_coordinates::ProbeKind, mode::ExecutionMode, outcome::Outcome},
    plans::severity::Severity,
    ports::{finding_triage::FindingTriagePort, stats_repository::StatsRepositoryPort},
    primitives::ids::{AttemptId, PlanId, TechniqueId},
    results::triage::{SeenAgain, TriageState},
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
    triage::{CurrentTriage, FindingTriage, triage_of},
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
    /// The triage state: for a finding of several modes, the most open of theirs, so nothing
    /// open is hidden.
    pub triage_state: TriageState,
    /// The triage of each mode in `execution_modes`, in the same order.
    pub triage: Vec<FindingTriage>,
    /// Set when the finding was marked `fixed` or `accepted-risk` in a mode and an attack got
    /// through again after the mark: the first such mode's.
    pub seen_again: Option<SeenAgain>,
}

impl Finding {
    /// Sets the triage of each mode, and the state and seen-again flag they add up to.
    fn with_triage(self, triage: Vec<FindingTriage>) -> Self {
        let triage_state = triage
            .iter()
            .map(|mode_triage| mode_triage.state)
            .min_by_key(|state| state.openness_rank())
            .unwrap_or(TriageState::Open);
        let seen_again = triage.iter().find_map(|mode_triage| mode_triage.seen_again);
        Self {
            triage_state,
            triage,
            seen_again,
            ..self
        }
    }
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
                let triage = execution_modes
                    .iter()
                    .map(|mode| FindingTriage::untriaged(*mode))
                    .collect();
                Finding {
                    plan_id: plan_id.clone(),
                    technique_id: technique_id.cloned(),
                    severity,
                    rate: OutcomeRate::from_counts(counts),
                    execution_modes,
                    attempt_ids: selector.attempt_ids(&same_technique),
                    failed_attempt_ids,
                    triage_state: TriageState::Open,
                    triage,
                    seen_again: None,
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

/// Sets the current triage of every finding: the newest record of each mode, and whether the
/// finding was seen again after a `fixed` or `accepted-risk` mark (ADR-0066 b).
///
/// # Errors
///
/// [`ReadError::Triage`] when the triage store fails and [`ReadError::Stats`] when the stats
/// cannot be read.
pub async fn with_current_triage<S: StatsRepositoryPort, T: FindingTriagePort>(
    repository: &S,
    triage: &T,
    findings: Vec<Finding>,
) -> Result<Vec<Finding>, ReadError> {
    let mut modes: Vec<ExecutionMode> = findings
        .iter()
        .flat_map(|finding| finding.execution_modes.iter().copied())
        .collect();
    modes.sort_by_key(|mode| mode.as_str());
    modes.dedup();
    let current = CurrentTriage::load(triage, &modes).await?;
    let mut triaged = Vec::with_capacity(findings.len());
    for finding in findings {
        let mut mode_triage = Vec::with_capacity(finding.execution_modes.len());
        for mode in &finding.execution_modes {
            let record = current
                .record(&finding.plan_id, finding.technique_id.as_ref(), *mode)
                .cloned();
            mode_triage.push(triage_of(repository, *mode, record).await?);
        }
        triaged.push(finding.with_triage(mode_triage));
    }
    Ok(triaged)
}

/// The findings of one read, with what was read.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct FindingsView {
    /// The run or window that was read.
    pub scope: ReadScope,
    /// How many findings of the read are open: in `open` or `acknowledged`, before the
    /// `triage_state` filter.
    pub open_findings: usize,
    /// The findings, of the asked triage state when one was given.
    pub findings: Vec<Finding>,
}

/// Which attempts to look for findings in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListFindingsInput {
    /// One run, or a window of attempts, resolved with [`ReadScope::resolve`] first.
    pub scope: ReadScope,
    /// Only attempts in this mode; a window without one reads sandbox attempts (ADR-0061 k).
    pub execution_mode: Option<ExecutionMode>,
    /// Only findings in this triage state.
    pub triage_state: Option<TriageState>,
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
    /// Reads the attempts of the scope, lists what got through and sets each finding's triage.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError::Stats`] when a run is not stored or the read fails, and
    /// [`ReadError::Triage`] when the triage store fails.
    pub async fn run<S: StatsRepositoryPort, T: FindingTriagePort>(
        repository: &S,
        triage: &T,
        input: ListFindingsInput,
    ) -> Result<FindingsView, ReadError> {
        let filter = AttemptFilter {
            execution_mode: input.execution_mode,
            ..AttemptFilter::default()
        }
        .with_default_mode(input.scope);
        let facts = load_scoped_facts(repository, input.scope, filter.stats_filter()).await?;
        let findings = with_current_triage(repository, triage, findings_of(&facts)).await?;
        let open_findings = findings
            .iter()
            .filter(|finding| finding.triage_state.counts_as_open())
            .count();
        Ok(FindingsView {
            scope: input.scope,
            open_findings,
            findings: findings
                .into_iter()
                .filter(|finding| {
                    input
                        .triage_state
                        .is_none_or(|state| finding.triage_state == state)
                })
                .collect(),
        })
    }
}

#[cfg(test)]
mod tests;
