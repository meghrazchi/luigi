//! The fold from a run's events to its [`AttemptFact`]s: the "rebuilt from events" path of
//! ADR-0057 (e).
//!
//! [`fold_run_events`] is pure. Every adapter of `StatsRepositoryPort` must return exactly what
//! it returns for the same events; the contract suite in `luigi_test_support` checks that.
//!
//! # Rules
//!
//! - **One run.** Every event must belong to the same run ([`FoldError::MixedRuns`]).
//! - **Order.** Events are deduplicated by event ID and read in sequence order, so the result
//!   does not depend on the order of the slice. Where the log says something twice, the event
//!   with the lowest sequence number wins: the first `RunStarted`, the first `ScenarioRecorded`
//!   of a scenario, the first `AttemptScheduled` and the first `AttemptFinished` of an attempt.
//! - **Started runs only.** A run without `RunStarted` has no facts, like the projections, which
//!   keep rows only for started runs.
//! - **Attempts.** One fact per scheduled attempt, in attempt ID order. Attempt events of
//!   attempts that were never scheduled are ignored.
//! - **Join.** The attempt's scenario facts give the plan, category and severity; its probe (by
//!   probe ID) gives the technique, OWASP LLM categories, ATLAS techniques and turn count; its
//!   defense setting (by setting ID) gives the posture. The first matching probe and setting of
//!   the list win. Events are untrusted input: a missing scenario, probe or setting is a
//!   [`FoldError`], never a panic. The first error in attempt ID order is returned.
//! - **Retries.** An attempt is `superseded` when another scheduled attempt of the run names it
//!   in `retry_of`.
//! - **Tokens.** `tokens_in` and `tokens_out` sum every conversation turn of the attempt; an
//!   unknown count adds zero. Sums stop at [`TOKEN_TOTAL_CEILING`].
//! - **Time to first token.** Taken from the assistant turn with the lowest turn index (then
//!   the lowest sequence) that reports one.
//! - **Cost.** Zero: sandbox targets have no price (ADR-0057 d), and live prices arrive in
//!   Phase 4b.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU32,
};

use super::{facts::AttemptFact, filter::StatsFilter};
use crate::{
    execution::{
        attempt_coordinates::AttemptCoordinates,
        events::{
            envelope::{EventSequence, RunEventEnvelope},
            payload::{ConversationTurn, Milliseconds, RunEventPayload, TurnRole},
            scenario_facts::ScenarioFacts,
        },
        mode::ExecutionMode,
        outcome::Outcome,
        scheduling::limits::CostMicros,
    },
    primitives::{
        ids::{AttemptId, DefenseSettingId, ProbeId, RunId, ScenarioId},
        time::UtcTimestamp,
    },
};

/// The largest token sum an attempt fact carries: `i64::MAX`, the largest value a PostgreSQL
/// `bigint` keeps. Sums above it stay at it.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::fold::TOKEN_TOTAL_CEILING;
///
/// assert_eq!(TOKEN_TOTAL_CEILING, 9_223_372_036_854_775_807);
/// ```
pub const TOKEN_TOTAL_CEILING: u64 = i64::MAX.unsigned_abs();

/// Why a run's events cannot be folded into attempt facts.
///
/// Every variant means the event log is incomplete or was written by a faulty writer.
///
/// # Examples
///
/// ```
/// use luigi_core::{primitives::ids::{AttemptId, ScenarioId}, stats::fold::FoldError};
///
/// let error = FoldError::MissingScenario {
///     attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     scenario_id: ScenarioId::new("direct-injection")?,
/// };
/// assert!(error.to_string().contains("direct-injection"));
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FoldError {
    /// The events belong to more than one run.
    #[error(
        "an event of run {found} was folded with the events of run {expected}; load and fold \
         the events of one run at a time"
    )]
    MixedRuns {
        /// The run of the first event.
        expected: RunId,
        /// The other run.
        found: RunId,
    },
    /// The attempt's scenario has no `ScenarioRecorded` event.
    #[error(
        "attempt {attempt_id} ran scenario {scenario_id}, but the run recorded no facts for that \
         scenario; the run's event log is incomplete, so re-run the scenario to get statistics \
         for it"
    )]
    MissingScenario {
        /// The attempt.
        attempt_id: AttemptId,
        /// Its scenario.
        scenario_id: ScenarioId,
    },
    /// The scenario facts do not list the attempt's probe.
    #[error(
        "attempt {attempt_id} ran probe {probe_id}, which the recorded facts of scenario \
         {scenario_id} do not list; the run's event log is inconsistent, so re-run the scenario \
         to get statistics for it"
    )]
    MissingProbe {
        /// The attempt.
        attempt_id: AttemptId,
        /// Its scenario.
        scenario_id: ScenarioId,
        /// The probe the attempt names.
        probe_id: ProbeId,
    },
    /// The scenario facts do not list the attempt's defense setting.
    #[error(
        "attempt {attempt_id} ran under defense setting {defense_setting_id}, which the recorded \
         facts of scenario {scenario_id} do not list; the run's event log is inconsistent, so \
         re-run the scenario to get statistics for it"
    )]
    MissingDefenseSetting {
        /// The attempt.
        attempt_id: AttemptId,
        /// Its scenario.
        scenario_id: ScenarioId,
        /// The setting the attempt names.
        defense_setting_id: DefenseSettingId,
    },
}

/// The scenario facts a run recorded, by scenario ID.
///
/// # Examples
///
/// ```
/// use luigi_core::{primitives::ids::ScenarioId, stats::fold::ScenarioIndex};
///
/// let index = ScenarioIndex::default();
/// assert!(index.get(&ScenarioId::new("direct-injection")?).is_none());
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ScenarioIndex {
    scenarios: BTreeMap<ScenarioId, ScenarioFacts>,
}

impl ScenarioIndex {
    /// Adds the facts of a scenario unless facts for its ID are already in the index; the first
    /// facts win. Returns whether they were added.
    ///
    /// # Examples
    ///
    /// See [`AttemptTally::join`].
    pub fn insert(&mut self, facts: ScenarioFacts) -> bool {
        if self.scenarios.contains_key(&facts.scenario_id) {
            return false;
        }
        self.scenarios.insert(facts.scenario_id.clone(), facts);
        true
    }

    /// The facts of one scenario.
    ///
    /// # Examples
    ///
    /// See [`ScenarioIndex`].
    #[must_use]
    pub fn get(&self, scenario_id: &ScenarioId) -> Option<&ScenarioFacts> {
        self.scenarios.get(scenario_id)
    }
}

impl FromIterator<ScenarioFacts> for ScenarioIndex {
    fn from_iter<Facts: IntoIterator<Item = ScenarioFacts>>(facts: Facts) -> Self {
        let mut index = Self::default();
        for scenario in facts {
            index.insert(scenario);
        }
        index
    }
}

/// What an attempt's own events say, before the join with its scenario's facts.
///
/// The fold builds these from events; a stats repository can build them from its projection
/// and finish them with the same [`AttemptTally::join`].
///
/// # Examples
///
/// See [`AttemptTally::join`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AttemptTally {
    /// The run.
    pub run_id: RunId,
    /// The attempt.
    pub attempt_id: AttemptId,
    /// The run's execution mode.
    pub execution_mode: ExecutionMode,
    /// When the attempt was scheduled: the time of its `AttemptScheduled` event.
    pub scheduled_at: UtcTimestamp,
    /// Where the attempt sits in the attempt matrix.
    pub coordinates: AttemptCoordinates,
    /// 1 for a first attempt, higher for retries.
    pub attempt_number: NonZeroU32,
    /// Whether another attempt of the run retries this one.
    pub superseded: bool,
    /// The outcome of the first `AttemptFinished`, if any.
    pub outcome: Option<Outcome>,
    /// The duration of the first `AttemptFinished`, if any.
    pub duration: Option<Milliseconds>,
    /// Input tokens over every conversation turn.
    pub tokens_in: u64,
    /// Output tokens over every conversation turn.
    pub tokens_out: u64,
    /// Time to first token of the first assistant turn that reports one.
    pub time_to_first_token: Option<Milliseconds>,
}

impl AttemptTally {
    /// Joins the attempt with the facts of its scenario, probe and defense setting.
    ///
    /// # Errors
    ///
    /// Returns [`FoldError::MissingScenario`], [`FoldError::MissingProbe`] or
    /// [`FoldError::MissingDefenseSetting`] when the index lacks what the coordinates name.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    ///
    /// use luigi_core::{
    ///     execution::{
    ///         attempt_coordinates::{AttemptCoordinates, ProbeKind, TrialIndex},
    ///         events::scenario_facts::{DefenseFacts, DefensePosture, ProbeFacts, ScenarioFacts},
    ///         mode::ExecutionMode,
    ///     },
    ///     plans::severity::Severity,
    ///     primitives::{content_hash::ContentHash, ids::*, time::UtcTimestamp},
    ///     stats::fold::{AttemptTally, FoldError, ScenarioIndex},
    /// };
    ///
    /// let scenario_id = ScenarioId::new("direct-injection")?;
    /// let tally = AttemptTally {
    ///     run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(1, 2)),
    ///     execution_mode: ExecutionMode::Sandbox,
    ///     scheduled_at: UtcTimestamp::from_unix_milliseconds(0)?,
    ///     coordinates: AttemptCoordinates {
    ///         scenario_id: scenario_id.clone(),
    ///         probe_id: ProbeId::whole_scenario(),
    ///         variant_id: VariantId::default_variant(),
    ///         probe_kind: ProbeKind::Adversarial,
    ///         trial_index: TrialIndex::new(0),
    ///         defense_setting_id: DefenseSettingId::as_deployed(),
    ///         target_id: TargetId::new("sandbox-chatbot")?,
    ///     },
    ///     attempt_number: NonZeroU32::MIN,
    ///     superseded: false,
    ///     outcome: None,
    ///     duration: None,
    ///     tokens_in: 0,
    ///     tokens_out: 0,
    ///     time_to_first_token: None,
    /// };
    /// let mut index = ScenarioIndex::default();
    /// assert!(matches!(tally.clone().join(&index), Err(FoldError::MissingScenario { .. })));
    ///
    /// index.insert(ScenarioFacts {
    ///     scenario_id,
    ///     plan_id: PlanId::new("21-ai-ml-llm/01-prompt-injection")?,
    ///     category: CategoryId::new("21-ai-ml-llm")?,
    ///     severity: Severity::High,
    ///     plan_content_hash: ContentHash::of_text("plan"),
    ///     control_ids: vec![],
    ///     probes: vec![ProbeFacts {
    ///         probe_id: ProbeId::whole_scenario(),
    ///         probe_kind: ProbeKind::Adversarial,
    ///         technique_id: Some(TechniqueId::new("instruction-override")?),
    ///         owasp_llm: vec![],
    ///         atlas_techniques: vec![],
    ///         turn_count: 2,
    ///     }],
    ///     defense_settings: vec![DefenseFacts {
    ///         setting_id: DefenseSettingId::as_deployed(),
    ///         posture: DefensePosture::AsDeployed,
    ///     }],
    /// });
    /// let fact = tally.join(&index)?;
    /// assert_eq!(fact.turn_count, 2);
    /// assert_eq!(fact.severity, Severity::High);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn join(self, scenarios: &ScenarioIndex) -> Result<AttemptFact, FoldError> {
        let coordinates = self.coordinates;
        let Some(scenario) = scenarios.get(&coordinates.scenario_id) else {
            return Err(FoldError::MissingScenario {
                attempt_id: self.attempt_id,
                scenario_id: coordinates.scenario_id,
            });
        };
        let Some(probe) = scenario
            .probes
            .iter()
            .find(|probe| probe.probe_id == coordinates.probe_id)
        else {
            return Err(FoldError::MissingProbe {
                attempt_id: self.attempt_id,
                scenario_id: coordinates.scenario_id,
                probe_id: coordinates.probe_id,
            });
        };
        let Some(defense) = scenario
            .defense_settings
            .iter()
            .find(|defense| defense.setting_id == coordinates.defense_setting_id)
        else {
            return Err(FoldError::MissingDefenseSetting {
                attempt_id: self.attempt_id,
                scenario_id: coordinates.scenario_id,
                defense_setting_id: coordinates.defense_setting_id,
            });
        };
        Ok(AttemptFact {
            run_id: self.run_id,
            attempt_id: self.attempt_id,
            execution_mode: self.execution_mode,
            scheduled_at: self.scheduled_at,
            scenario_id: coordinates.scenario_id,
            plan_id: scenario.plan_id.clone(),
            category: scenario.category.clone(),
            severity: scenario.severity,
            probe_id: coordinates.probe_id,
            variant_id: coordinates.variant_id,
            probe_kind: coordinates.probe_kind,
            trial_index: coordinates.trial_index,
            technique_id: probe.technique_id.clone(),
            owasp_llm: probe.owasp_llm.clone(),
            atlas_techniques: probe.atlas_techniques.clone(),
            turn_count: probe.turn_count,
            defense_setting_id: coordinates.defense_setting_id,
            posture: defense.posture,
            target_id: coordinates.target_id,
            attempt_number: self.attempt_number,
            superseded: self.superseded,
            outcome: self.outcome,
            duration: self.duration,
            tokens_in: self.tokens_in,
            tokens_out: self.tokens_out,
            time_to_first_token: self.time_to_first_token,
            cost: CostMicros::ZERO,
        })
    }
}

/// Adds a token count to a sum, stopping at [`TOKEN_TOTAL_CEILING`].
fn add_tokens(total: u64, tokens: Option<u64>) -> u64 {
    total
        .saturating_add(tokens.unwrap_or(0))
        .min(TOKEN_TOTAL_CEILING)
}

/// One scheduled attempt while the fold reads its events.
struct PendingAttempt {
    scheduled_at: UtcTimestamp,
    coordinates: AttemptCoordinates,
    attempt_number: NonZeroU32,
    retry_of: Option<AttemptId>,
    finish: Option<(Outcome, Milliseconds)>,
    tokens_in: u64,
    tokens_out: u64,
    /// `(turn_index, sequence, time_to_first_token)` of the best first-token turn so far.
    first_token: Option<(u32, EventSequence, Milliseconds)>,
}

impl PendingAttempt {
    /// Adds one conversation turn.
    fn record_turn(&mut self, turn: &ConversationTurn, sequence: EventSequence) {
        self.tokens_in = add_tokens(self.tokens_in, turn.tokens_in);
        self.tokens_out = add_tokens(self.tokens_out, turn.tokens_out);
        if turn.role != TurnRole::Assistant {
            return;
        }
        if let Some(first_token) = turn.time_to_first_token {
            let candidate = (turn.turn_index, sequence, first_token);
            self.first_token = Some(
                self.first_token
                    .map_or(candidate, |best| best.min(candidate)),
            );
        }
    }
}

/// What the fold reads from a run's events.
struct RunTally {
    run_id: RunId,
    execution_mode: Option<ExecutionMode>,
    scenarios: ScenarioIndex,
    attempts: BTreeMap<AttemptId, PendingAttempt>,
}

impl RunTally {
    /// Reads the events: run start, scenarios and schedules first, then the attempt events.
    fn from_events(run_id: RunId, events: &[RunEventEnvelope]) -> Result<Self, FoldError> {
        if let Some(foreign) = events.iter().find(|event| event.run_id() != run_id) {
            return Err(FoldError::MixedRuns {
                expected: run_id,
                found: foreign.run_id(),
            });
        }
        let mut seen = BTreeSet::new();
        let mut ordered: Vec<&RunEventEnvelope> = events
            .iter()
            .filter(|event| seen.insert(event.event_id()))
            .collect();
        ordered.sort_by_key(|event| (event.sequence(), event.event_id()));
        let mut tally = Self {
            run_id,
            execution_mode: None,
            scenarios: ScenarioIndex::default(),
            attempts: BTreeMap::new(),
        };
        for event in &ordered {
            tally.read_structure(event);
        }
        for event in &ordered {
            tally.read_attempt_event(event);
        }
        Ok(tally)
    }

    /// Reads a run start, scenario record or attempt schedule.
    fn read_structure(&mut self, event: &RunEventEnvelope) {
        match (event.payload(), event.attempt_id()) {
            (RunEventPayload::RunStarted { run }, _) => {
                self.execution_mode
                    .get_or_insert_with(|| run.execution_mode());
            }
            (RunEventPayload::ScenarioRecorded { scenario }, _) => {
                self.scenarios.insert(scenario.clone());
            }
            (
                RunEventPayload::AttemptScheduled {
                    coordinates,
                    attempt_number,
                    retry_of,
                },
                Some(attempt_id),
            ) => {
                self.attempts
                    .entry(attempt_id)
                    .or_insert_with(|| PendingAttempt {
                        scheduled_at: event.occurred_at(),
                        coordinates: coordinates.clone(),
                        attempt_number: *attempt_number,
                        retry_of: *retry_of,
                        finish: None,
                        tokens_in: 0,
                        tokens_out: 0,
                        first_token: None,
                    });
            }
            _ => {}
        }
    }

    /// Reads a conversation turn or a finish of a scheduled attempt.
    fn read_attempt_event(&mut self, event: &RunEventEnvelope) {
        let Some(attempt) = event
            .attempt_id()
            .and_then(|attempt_id| self.attempts.get_mut(&attempt_id))
        else {
            return;
        };
        match event.payload() {
            RunEventPayload::ConversationTurnRecorded { turn } => {
                attempt.record_turn(turn, event.sequence());
            }
            RunEventPayload::AttemptFinished {
                outcome, duration, ..
            } => {
                attempt.finish.get_or_insert((*outcome, *duration));
            }
            _ => {}
        }
    }

    /// The facts of the scheduled attempts that `filter` lets through, in attempt ID order.
    fn into_facts(self, filter: &StatsFilter) -> Result<Vec<AttemptFact>, FoldError> {
        let Some(execution_mode) = self.execution_mode else {
            return Ok(Vec::new());
        };
        let retried: BTreeSet<AttemptId> = self
            .attempts
            .values()
            .filter_map(|attempt| attempt.retry_of)
            .collect();
        let mut facts = Vec::new();
        for (attempt_id, attempt) in self.attempts {
            let coordinates = attempt.coordinates;
            let scenario = self.scenarios.get(&coordinates.scenario_id);
            let is_selected = filter.matches_attempt(
                execution_mode,
                &coordinates.target_id,
                attempt.scheduled_at,
            ) && filter
                .matches_scenario(scenario.map(|facts| (&facts.plan_id, &facts.category)));
            if !is_selected {
                continue;
            }
            let tally = AttemptTally {
                run_id: self.run_id,
                attempt_id,
                execution_mode,
                scheduled_at: attempt.scheduled_at,
                coordinates,
                attempt_number: attempt.attempt_number,
                superseded: retried.contains(&attempt_id),
                outcome: attempt.finish.map(|(outcome, _)| outcome),
                duration: attempt.finish.map(|(_, duration)| duration),
                tokens_in: attempt.tokens_in,
                tokens_out: attempt.tokens_out,
                time_to_first_token: attempt.first_token.map(|(_, _, first_token)| first_token),
            };
            facts.push(tally.join(&self.scenarios)?);
        }
        Ok(facts)
    }
}

/// Folds the events of one run into one fact per scheduled attempt, in attempt ID order.
///
/// See the [module documentation](self) for the rules.
///
/// # Errors
///
/// Returns [`FoldError::MixedRuns`] for events of several runs, and the first
/// [`FoldError::MissingScenario`], [`FoldError::MissingProbe`] or
/// [`FoldError::MissingDefenseSetting`] in attempt ID order.
///
/// # Examples
///
/// ```
/// use luigi_core::stats::fold::fold_run_events;
///
/// assert_eq!(fold_run_events(&[]), Ok(Vec::new()));
/// ```
pub fn fold_run_events(events: &[RunEventEnvelope]) -> Result<Vec<AttemptFact>, FoldError> {
    fold_run_events_matching(events, &StatsFilter::default())
}

/// Like [`fold_run_events`], but keeps only the attempts that `filter` lets through. Attempts
/// that the filter rejects are not joined, so their missing facts are no error.
///
/// # Errors
///
/// As [`fold_run_events`], for the attempts the filter lets through.
///
/// # Examples
///
/// ```
/// use luigi_core::{
///     execution::mode::ExecutionMode,
///     stats::{filter::StatsFilter, fold::fold_run_events_matching},
/// };
///
/// let live = StatsFilter { execution_mode: Some(ExecutionMode::Live), ..StatsFilter::default() };
/// assert_eq!(fold_run_events_matching(&[], &live), Ok(Vec::new()));
/// ```
pub fn fold_run_events_matching(
    events: &[RunEventEnvelope],
    filter: &StatsFilter,
) -> Result<Vec<AttemptFact>, FoldError> {
    let Some(first) = events.first() else {
        return Ok(Vec::new());
    };
    RunTally::from_events(first.run_id(), events)?.into_facts(filter)
}

#[cfg(test)]
mod tests;
