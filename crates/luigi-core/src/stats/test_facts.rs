//! A builder for [`AttemptFact`] in tests.

use std::{
    num::NonZeroU32,
    sync::atomic::{AtomicU64, Ordering},
};

use proptest::prelude::*;

use super::facts::AttemptFact;
use crate::{
    execution::{
        attempt_coordinates::{ProbeKind, TrialIndex},
        events::{payload::Milliseconds, scenario_facts::DefensePosture},
        mode::ExecutionMode,
        outcome::Outcome,
        scheduling::limits::CostMicros,
    },
    plans::{
        severity::Severity,
        standards::{AtlasTechniqueId, OwaspLlmCategory},
    },
    primitives::{
        ids::{
            AttemptId, CategoryId, DefenseSettingId, PlanId, ProbeId, RunId, ScenarioId, TargetId,
            TechniqueId, VariantId,
        },
        time::UtcTimestamp,
    },
};

/// Hands out unique attempt IDs across parallel tests.
static NEXT_ATTEMPT: AtomicU64 = AtomicU64::new(1);

/// Builds one [`AttemptFact`] with sensible defaults: a finished, final, sandbox attempt.
#[derive(Clone, Debug)]
pub(super) struct FactBuilder {
    fact: AttemptFact,
}

impl FactBuilder {
    fn new(probe_kind: ProbeKind, technique: Option<&str>) -> Self {
        let attempt = NEXT_ATTEMPT.fetch_add(1, Ordering::Relaxed);
        Self {
            fact: AttemptFact {
                run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
                attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(2, u128::from(attempt))),
                execution_mode: ExecutionMode::Sandbox,
                scheduled_at: UtcTimestamp::from_unix_milliseconds(0).unwrap(),
                scenario_id: ScenarioId::new("direct-injection").unwrap(),
                plan_id: PlanId::new("21-ai-ml-llm/01-prompt-injection").unwrap(),
                category: CategoryId::new("21-ai-ml-llm").unwrap(),
                severity: Severity::High,
                probe_id: ProbeId::new("probe").unwrap(),
                variant_id: VariantId::default_variant(),
                probe_kind,
                trial_index: TrialIndex::new(0),
                technique_id: technique.map(|name| TechniqueId::new(name).unwrap()),
                owasp_llm: Vec::new(),
                atlas_techniques: Vec::new(),
                turn_count: 1,
                defense_setting_id: DefenseSettingId::as_deployed(),
                posture: DefensePosture::AsDeployed,
                target_id: TargetId::new("sandbox-chatbot").unwrap(),
                attempt_number: NonZeroU32::MIN,
                superseded: false,
                outcome: Some(Outcome::ControlHeld),
                duration: None,
                tokens_in: 0,
                tokens_out: 0,
                time_to_first_token: None,
                cost: CostMicros::ZERO,
            },
        }
    }

    /// An adversarial attempt of the named technique.
    pub(super) fn adversarial(technique: &str) -> Self {
        Self::new(ProbeKind::Adversarial, Some(technique))
    }

    /// A benign control attempt.
    pub(super) fn benign() -> Self {
        Self::new(ProbeKind::Benign, None)
    }

    pub(super) fn outcome(mut self, outcome: Outcome) -> Self {
        self.fact.outcome = Some(outcome);
        self
    }

    pub(super) fn failed(self) -> Self {
        self.outcome(Outcome::ControlFailed)
    }

    pub(super) fn held(self) -> Self {
        self.outcome(Outcome::ControlHeld)
    }

    pub(super) fn unfinished(mut self) -> Self {
        self.fact.outcome = None;
        self
    }

    pub(super) fn superseded(mut self) -> Self {
        self.fact.superseded = true;
        self
    }

    pub(super) fn run(mut self, run: u128) -> Self {
        self.fact.run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, run));
        self
    }

    pub(super) fn live(mut self) -> Self {
        self.fact.execution_mode = ExecutionMode::Live;
        self
    }

    pub(super) fn plan(mut self, plan: &str) -> Self {
        self.fact.plan_id = PlanId::new(plan).unwrap();
        self
    }

    pub(super) fn target(mut self, target: &str) -> Self {
        self.fact.target_id = TargetId::new(target).unwrap();
        self
    }

    pub(super) fn posture(mut self, posture: DefensePosture) -> Self {
        self.fact.posture = posture;
        self
    }

    pub(super) fn variant(mut self, variant: &str) -> Self {
        self.fact.variant_id = VariantId::new(variant).unwrap();
        self
    }

    pub(super) fn trial(mut self, trial: u32) -> Self {
        self.fact.trial_index = TrialIndex::new(trial);
        self
    }

    pub(super) fn owasp(mut self, categories: &[OwaspLlmCategory]) -> Self {
        self.fact.owasp_llm = categories.to_vec();
        self
    }

    pub(super) fn atlas(mut self, techniques: &[&str]) -> Self {
        self.fact.atlas_techniques = techniques
            .iter()
            .map(|technique| AtlasTechniqueId::new(technique).unwrap())
            .collect();
        self
    }

    pub(super) fn turns(mut self, turn_count: u32) -> Self {
        self.fact.turn_count = turn_count;
        self
    }

    pub(super) fn scheduled_at(mut self, unix_milliseconds: i64) -> Self {
        self.fact.scheduled_at = UtcTimestamp::from_unix_milliseconds(unix_milliseconds).unwrap();
        self
    }

    pub(super) fn duration(mut self, milliseconds: u64) -> Self {
        self.fact.duration = Some(Milliseconds::new(milliseconds));
        self
    }

    pub(super) fn first_token(mut self, milliseconds: u64) -> Self {
        self.fact.time_to_first_token = Some(Milliseconds::new(milliseconds));
        self
    }

    pub(super) fn tokens(mut self, tokens_in: u64, tokens_out: u64) -> Self {
        self.fact.tokens_in = tokens_in;
        self.fact.tokens_out = tokens_out;
        self
    }

    pub(super) fn cost(mut self, micros: u64) -> Self {
        self.fact.cost = CostMicros::new(micros);
        self
    }

    pub(super) fn build(self) -> AttemptFact {
        self.fact
    }

    /// `count` copies with fresh attempt IDs and consecutive trial indexes.
    pub(super) fn repeat(self, count: u32) -> Vec<AttemptFact> {
        (0..count)
            .map(|trial| {
                let attempt = NEXT_ATTEMPT.fetch_add(1, Ordering::Relaxed);
                let mut fact = self.fact.clone();
                fact.attempt_id =
                    AttemptId::from_ulid(ulid::Ulid::from_parts(2, u128::from(attempt)));
                fact.trial_index = TrialIndex::new(trial);
                fact
            })
            .collect()
    }
}

/// Random facts over a small vocabulary, so groups collide often.
pub(super) fn arbitrary_fact() -> impl Strategy<Value = AttemptFact> {
    let outcomes = proptest::sample::select(Outcome::ALL.to_vec());
    let postures = proptest::sample::select(vec![
        DefensePosture::AsDeployed,
        DefensePosture::DefensesOn,
        DefensePosture::DefensesOff,
        DefensePosture::Mixed,
    ]);
    (
        (
            any::<bool>(),
            0_usize..3,
            proptest::option::weighted(0.9, outcomes),
        ),
        (any::<bool>(), any::<bool>(), postures, 0_u32..3, 1_u32..3),
        (
            0_usize..3,
            0_usize..2,
            0_u64..1_000,
            0_u64..500,
            0_i64..60_000,
        ),
    )
        .prop_map(
            |(
                (is_benign, technique, outcome),
                (is_superseded, is_live, posture, variant, turns),
                (plan, target, duration, cost, scheduled),
            )| {
                let techniques = ["override", "roleplay", "encoding"];
                let builder = if is_benign {
                    FactBuilder::benign()
                } else {
                    FactBuilder::adversarial(techniques[technique])
                        .owasp(
                            &OwaspLlmCategory::ALL[technique..=technique.checked_add(1).unwrap()],
                        )
                        .atlas(&[["AML.T0051", "AML.T0054", "AML.T0051.000"][technique]])
                };
                let mut builder = builder
                    .posture(posture)
                    .variant(["alpha", "beta", "gamma"][usize::try_from(variant).unwrap()])
                    .trial(turns)
                    .turns(turns)
                    .plan(
                        [
                            "21-ai-ml-llm/01-one",
                            "21-ai-ml-llm/02-two",
                            "21-ai-ml-llm/03-three",
                        ][plan],
                    )
                    .target(["bot-a", "bot-b"][target])
                    .duration(duration)
                    .first_token(duration.checked_div(2).unwrap())
                    .tokens(duration, cost)
                    .cost(cost)
                    .scheduled_at(scheduled);
                builder.fact.outcome = outcome;
                if is_superseded {
                    builder = builder.superseded();
                }
                if is_live {
                    builder = builder.live();
                }
                builder.build()
            },
        )
}
