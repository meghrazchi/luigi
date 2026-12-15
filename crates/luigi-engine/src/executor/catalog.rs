//! The prepared resources of a run and the attempt jobs built from them.

use std::{
    collections::{BTreeMap, VecDeque},
    num::NonZeroU32,
    sync::Arc,
};

use luigi_core::{
    execution::{
        attempt_coordinates::AttemptCoordinates,
        events::payload::RunEventPayload,
        scheduling::{
            admission::SchedulerState,
            fair_order::{ScheduledAttemptRef, fair_order},
            retry::RetryPolicy,
            timeout::AttemptTimeoutPolicy,
        },
    },
    ports::execution_target::TargetSpec,
    primitives::{
        ids::{AttemptId, ScenarioId, TargetId},
        shuffle::ShuffleSeed,
    },
    results::redaction::redactor::{CanaryAllowlist, Redactor},
};

use crate::{
    error::PlanError,
    plan::{RunResources, ScenarioBlueprint},
};

/// A scenario blueprint with its redactor, which allowlists the scenario's canaries.
#[derive(Debug)]
pub(super) struct PreparedScenario {
    /// The blueprint.
    pub(super) blueprint: ScenarioBlueprint,
    /// Redacts target output of this scenario's attempts.
    pub(super) redactor: Redactor,
}

/// The run resources, checked and indexed.
pub(super) struct Catalog {
    /// Scenarios by ID.
    scenarios: BTreeMap<ScenarioId, Arc<PreparedScenario>>,
    /// Target specs by ID.
    targets: BTreeMap<TargetId, Arc<TargetSpec>>,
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
                (target.target_id, Arc::new(spec))
            })
            .collect();
        let mut scenarios = BTreeMap::new();
        for blueprint in resources.scenarios {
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
            let prepared = PreparedScenario {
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

    /// Builds the job of one attempt.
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
        Ok(AttemptJob {
            attempt_id,
            coordinates,
            attempt_number,
            retry_of,
            scenario: Arc::clone(scenario),
            target: Arc::clone(target),
        })
    }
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
