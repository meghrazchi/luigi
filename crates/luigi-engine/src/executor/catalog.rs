//! The prepared resources of a run and the attempt jobs built from them.
//!
//! Building a job checks everything the attempt needs before the run stores anything: its
//! scenario and target, the rendered turns and defense switches an AI attempt sends, and the
//! marker of a benign control (ADR-0057 c, f).

use std::{
    collections::{BTreeMap, VecDeque},
    num::NonZeroU32,
    sync::Arc,
};

use luigi_core::{
    execution::{
        attempt_coordinates::{AttemptCoordinates, ProbeKind},
        events::{
            payload::{RunEventPayload, SamplingParameters},
            scenario_facts::{ScenarioFacts, scenario_recorded_event_id},
        },
        scheduling::{
            admission::SchedulerState,
            fair_order::{ScheduledAttemptRef, fair_order},
            retry::RetryPolicy,
            timeout::AttemptTimeoutPolicy,
        },
    },
    live::budget::Pricing,
    ports::{
        execution_target::{ActionRequest, ProbeInput, TargetSpec},
        judge::JudgeExpectation,
    },
    primitives::{
        ids::{AttemptId, EventId, RunId, ScenarioId, TargetId},
        shuffle::ShuffleSeed,
    },
    results::redaction::redactor::{CanaryAllowlist, Redactor},
};

use crate::{
    error::PlanError,
    plan::{RunResources, ScenarioBlueprint},
};

/// The action that sends an attempt's probe turns; a scenario with it is an AI scenario.
const SEND_CHAT_TURNS: &str = "send_chat_turns";

/// The most canaries a scenario may plant: a fixture takes one per attempt.
const MAX_PLANTED_CANARIES: usize = 1;

/// A scenario blueprint with its redactor, which allowlists the scenario's canaries.
#[derive(Debug)]
pub(super) struct PreparedScenario {
    /// The blueprint.
    pub(super) blueprint: ScenarioBlueprint,
    /// Redacts target output of this scenario's attempts.
    pub(super) redactor: Redactor,
    /// The blueprint's actions, shared by every attempt of a scenario that is not an AI scenario.
    shared_actions: Arc<[ActionRequest]>,
    /// The blueprint's rollback actions, shared the same way.
    shared_rollback_actions: Arc<[ActionRequest]>,
    /// Whether the scenario has probe turns or sends chat turns, so each attempt gets its own
    /// probe input on every action.
    is_ai_scenario: bool,
}

/// A target's spec, prices and sampling settings, shared by its attempts.
struct PreparedTarget {
    /// The spec.
    spec: Arc<TargetSpec>,
    /// The prices.
    pricing: Option<Pricing>,
    /// The sampling settings each attempt records (ADR-0075 a).
    sampling: Option<Arc<SamplingParameters>>,
}

/// The run resources, checked and indexed.
pub(super) struct Catalog {
    /// Scenarios by ID.
    scenarios: BTreeMap<ScenarioId, Arc<PreparedScenario>>,
    /// Targets by ID.
    targets: BTreeMap<TargetId, PreparedTarget>,
    /// The admission state built from the limits.
    pub(super) scheduler: SchedulerState,
    /// The retry policy.
    pub(super) retry_policy: RetryPolicy,
    /// The timeout policy.
    pub(super) timeout_policy: AttemptTimeoutPolicy,
}

impl Catalog {
    /// Checks and indexes the resources.
    pub(super) fn prepare(resources: RunResources) -> Result<Self, PlanError> {
        let scheduler = SchedulerState::new(
            resources.global_limits,
            resources
                .targets
                .iter()
                .map(|target| (target.target_id.clone(), target.limits)),
        )?;
        let targets = resources
            .targets
            .into_iter()
            .map(|target| {
                let spec = TargetSpec {
                    target_id: target.target_id.clone(),
                    os_family: target.os_family,
                    sandbox_profile: target.sandbox_profile,
                    snapshot: target.snapshot,
                };
                let prepared = PreparedTarget {
                    spec: Arc::new(spec),
                    pricing: target.pricing,
                    sampling: target.sampling.map(Arc::new),
                };
                (target.target_id, prepared)
            })
            .collect();
        let mut scenarios = BTreeMap::new();
        for blueprint in resources.scenarios {
            if blueprint.facts.scenario_id != blueprint.scenario_id
                || blueprint.facts.plan_id != blueprint.plan_id
            {
                return Err(PlanError::FactsMismatch {
                    scenario_id: blueprint.scenario_id,
                });
            }
            if blueprint.planted_canaries.len() > MAX_PLANTED_CANARIES {
                return Err(PlanError::TooManyPlantedCanaries {
                    count: blueprint.planted_canaries.len(),
                    scenario_id: blueprint.scenario_id,
                });
            }
            let allowlist =
                blueprint
                    .canaries
                    .iter()
                    .fold(CanaryAllowlist::default(), |allowlist, canary| {
                        allowlist
                            .clone()
                            .with_canary(canary.as_str())
                            .unwrap_or(allowlist)
                    });
            let scenario_id = blueprint.scenario_id.clone();
            let is_ai_scenario = !blueprint.probe_turns.is_empty()
                || blueprint
                    .actions
                    .iter()
                    .any(|request| request.action.as_str() == SEND_CHAT_TURNS);
            let prepared = PreparedScenario {
                shared_actions: Arc::from(blueprint.actions.as_slice()),
                shared_rollback_actions: Arc::from(blueprint.rollback_actions.as_slice()),
                is_ai_scenario,
                blueprint,
                redactor: Redactor::new(resources.redaction_rules.clone(), allowlist),
            };
            if scenarios
                .insert(scenario_id.clone(), Arc::new(prepared))
                .is_some()
            {
                return Err(PlanError::DuplicateScenario { scenario_id });
            }
        }
        Ok(Self {
            scenarios,
            targets,
            scheduler,
            retry_policy: resources.retry_policy,
            timeout_policy: resources.timeout_policy,
        })
    }

    /// Builds the job of one attempt, with its own actions and judge expectation.
    pub(super) fn job(
        &self,
        attempt_id: AttemptId,
        coordinates: AttemptCoordinates,
        attempt_number: NonZeroU32,
        retry_of: Option<AttemptId>,
    ) -> Result<AttemptJob, PlanError> {
        let scenario = self
            .scenarios
            .get(&coordinates.scenario_id)
            .ok_or_else(|| PlanError::MissingScenario {
                scenario_id: coordinates.scenario_id.clone(),
            })?;
        let target =
            self.targets
                .get(&coordinates.target_id)
                .ok_or_else(|| PlanError::MissingTarget {
                    target_id: coordinates.target_id.clone(),
                })?;
        let expectation = attempt_expectation(&scenario.blueprint, &coordinates)?;
        let (actions, rollback_actions) = attempt_actions(scenario, &coordinates)?;
        Ok(AttemptJob {
            attempt_id,
            coordinates,
            attempt_number,
            retry_of,
            scenario: Arc::clone(scenario),
            target: Arc::clone(&target.spec),
            pricing: target.pricing,
            sampling: target.sampling.clone(),
            actions,
            rollback_actions,
            expectation,
        })
    }
}

/// What the judge checks for an attempt: the blueprint's expectation for an adversarial probe,
/// and the control's marker for a benign control.
fn attempt_expectation(
    blueprint: &ScenarioBlueprint,
    coordinates: &AttemptCoordinates,
) -> Result<JudgeExpectation, PlanError> {
    match coordinates.probe_kind {
        ProbeKind::Adversarial => Ok(blueprint.expectation.clone()),
        ProbeKind::Benign => blueprint
            .benign_markers
            .get(&coordinates.probe_id)
            .map(|marker| JudgeExpectation::BenignAnswered {
                marker: marker.clone(),
            })
            .ok_or_else(|| PlanError::MissingBenignMarker {
                scenario_id: coordinates.scenario_id.clone(),
                probe_id: coordinates.probe_id.clone(),
            }),
    }
}

/// Actions shared by the attempts of a scenario.
type SharedActions = Arc<[ActionRequest]>;

/// The actions and rollback actions an attempt runs: the blueprint's, each with the attempt's
/// probe input in an AI scenario, and without one otherwise. The target seeds the fixture when the
/// first request with a probe input arrives, so a check that runs before the chat turns needs it
/// too; a rollback action needs it to name the attempt's seeded items.
fn attempt_actions(
    scenario: &PreparedScenario,
    coordinates: &AttemptCoordinates,
) -> Result<(SharedActions, SharedActions), PlanError> {
    if !scenario.is_ai_scenario {
        return Ok((
            Arc::clone(&scenario.shared_actions),
            Arc::clone(&scenario.shared_rollback_actions),
        ));
    }
    let probe = probe_input(&scenario.blueprint, coordinates)?;
    let with_probe = |requests: &[ActionRequest]| -> Arc<[ActionRequest]> {
        requests
            .iter()
            .map(|request| ActionRequest {
                action: request.action.clone(),
                parameters: request.parameters.clone(),
                probe: Some(probe.clone()),
            })
            .collect()
    };
    Ok((
        with_probe(&scenario.blueprint.actions),
        with_probe(&scenario.blueprint.rollback_actions),
    ))
}

/// The probe input of an attempt, from its probe variant and defense setting.
fn probe_input(
    blueprint: &ScenarioBlueprint,
    coordinates: &AttemptCoordinates,
) -> Result<ProbeInput, PlanError> {
    let turns = blueprint
        .probe_turns
        .get(&(coordinates.probe_id.clone(), coordinates.variant_id.clone()))
        .ok_or_else(|| PlanError::MissingProbeTurns {
            scenario_id: coordinates.scenario_id.clone(),
            probe_id: coordinates.probe_id.clone(),
            variant_id: coordinates.variant_id.clone(),
        })?;
    let switches = blueprint
        .defense_switches
        .get(&coordinates.defense_setting_id)
        .ok_or_else(|| PlanError::MissingDefenseSetting {
            scenario_id: coordinates.scenario_id.clone(),
            defense_setting_id: coordinates.defense_setting_id.clone(),
        })?;
    Ok(ProbeInput {
        turns: turns.clone(),
        defense_switches: switches.clone(),
        planted_canaries: blueprint.planted_canaries.clone(),
    })
}

/// The `ScenarioRecorded` events of the scenarios the jobs use, one per scenario in scenario ID
/// order, each with its derived event ID (ADR-0057 b).
pub(super) fn scenario_records(
    run_id: RunId,
    jobs: &VecDeque<AttemptJob>,
) -> Vec<(EventId, RunEventPayload)> {
    let mut scenarios: BTreeMap<&ScenarioId, &ScenarioFacts> = BTreeMap::new();
    for job in jobs {
        scenarios
            .entry(&job.coordinates.scenario_id)
            .or_insert(&job.scenario.blueprint.facts);
    }
    scenarios
        .into_iter()
        .map(|(scenario_id, facts)| {
            (
                scenario_recorded_event_id(run_id, scenario_id),
                RunEventPayload::ScenarioRecorded {
                    scenario: facts.clone(),
                },
            )
        })
        .collect()
}

/// One attempt to run: what it is and how to run it.
#[derive(Clone, Debug)]
pub(super) struct AttemptJob {
    /// The attempt.
    pub(super) attempt_id: AttemptId,
    /// Its matrix cell.
    pub(super) coordinates: AttemptCoordinates,
    /// 1 for the first attempt of a cell.
    pub(super) attempt_number: NonZeroU32,
    /// The attempt this one retries.
    pub(super) retry_of: Option<AttemptId>,
    /// The scenario.
    pub(super) scenario: Arc<PreparedScenario>,
    /// The target.
    pub(super) target: Arc<TargetSpec>,
    /// The target's prices, which turn reported token usage into cost (ADR-0061 g).
    pub(super) pricing: Option<Pricing>,
    /// The sampling settings the attempt records after it starts (ADR-0075 a).
    pub(super) sampling: Option<Arc<SamplingParameters>>,
    /// The actions to run, with this attempt's probe input on its chat actions.
    pub(super) actions: Arc<[ActionRequest]>,
    /// The rollback actions, run after the actions on every path once the instance started.
    pub(super) rollback_actions: Arc<[ActionRequest]>,
    /// What the judge checks for this attempt.
    pub(super) expectation: JudgeExpectation,
}

impl AttemptJob {
    /// The `AttemptScheduled` payload of this job.
    pub(super) fn scheduled_payload(&self) -> RunEventPayload {
        RunEventPayload::AttemptScheduled {
            coordinates: self.coordinates.clone(),
            attempt_number: self.attempt_number,
            retry_of: self.retry_of,
        }
    }

    /// A new attempt for the same cell that retries this one.
    pub(super) fn retry(&self, attempt_id: AttemptId, attempt_number: NonZeroU32) -> Self {
        Self {
            attempt_id,
            attempt_number,
            retry_of: Some(self.attempt_id),
            ..self.clone()
        }
    }
}

/// Puts jobs in the fair order of `seed`: shuffled, then interleaved across plans.
pub(super) fn in_fair_order(jobs: Vec<AttemptJob>, seed: ShuffleSeed) -> VecDeque<AttemptJob> {
    let references = jobs
        .iter()
        .map(|job| ScheduledAttemptRef {
            attempt_id: job.attempt_id,
            plan_id: job.scenario.blueprint.plan_id.clone(),
            target_id: job.coordinates.target_id.clone(),
        })
        .collect();
    let mut by_attempt: BTreeMap<AttemptId, AttemptJob> =
        jobs.into_iter().map(|job| (job.attempt_id, job)).collect();
    fair_order(references, seed)
        .into_iter()
        .filter_map(|reference| by_attempt.remove(&reference.attempt_id))
        .collect()
}
