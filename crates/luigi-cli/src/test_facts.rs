//! Fixed attempt facts for the snapshot tests of the read commands: fixed IDs, times and zone.

use jiff::{SignedDuration, tz::TimeZone};
use luigi_core::{
    execution::{events::scenario_facts::DefensePosture, outcome::Outcome},
    plans::{
        severity::Severity,
        standards::{AtlasTechniqueId, OwaspLlmCategory},
    },
    primitives::{
        ids::{AttemptId, PlanId, ProbeId, RunId, ScenarioId},
        time::UtcTimestamp,
    },
    stats::facts::AttemptFact,
};
use luigi_test_support::attempt_facts::AttemptFactBuilder;

use crate::time_zone::DisplayZone;

/// The run with this number.
///
/// # Panics
///
/// When the test setup fails.
#[must_use]
pub fn run_id(run: u64) -> RunId {
    RunId::from_ulid(ulid::Ulid::from_parts(run, 0))
}

/// Attempt `attempt` of run `run`.
///
/// # Panics
///
/// When the test setup fails.
#[must_use]
pub fn attempt_id(run: u64, attempt: u64) -> AttemptId {
    AttemptId::from_ulid(ulid::Ulid::from_parts(run, u128::from(attempt)))
}

/// The zone every snapshot uses: a fixed UTC+1 labelled `Europe/Berlin`.
///
/// # Panics
///
/// When the test setup fails.
#[must_use]
pub fn berlin() -> DisplayZone {
    DisplayZone::new(TimeZone::fixed(jiff::tz::offset(1)), "Europe/Berlin")
}

/// 2026-12-15 10:00:00 UTC plus `seconds`.
///
/// # Panics
///
/// When the test setup fails.
#[must_use]
pub fn at_second(seconds: u64) -> UtcTimestamp {
    let start: UtcTimestamp = "2026-12-15T10:00:00Z".parse().unwrap();
    start
        .checked_add(SignedDuration::from_secs(i64::try_from(seconds).unwrap()))
        .unwrap()
}

/// Builds the facts of one run, numbering attempts as they are added.
struct RunFacts {
    run: u64,
    facts: Vec<AttemptFact>,
}

impl RunFacts {
    /// Adds `outcomes` as trials `first_trial`, `first_trial + 1`, … of the cell that `template` describes.
    fn cell(
        &mut self,
        template: &AttemptFactBuilder,
        outcomes: &[Option<Outcome>],
        first_trial: u32,
    ) {
        for (trial, outcome) in outcomes.iter().enumerate() {
            let number = u64::try_from(self.facts.len()).unwrap().saturating_add(1);
            let mut fact = template
                .clone()
                .run(run_id(self.run))
                .attempt_id(attempt_id(self.run, number))
                .scheduled_at(at_second(number))
                .trial(first_trial.saturating_add(u32::try_from(trial).unwrap()))
                .duration(number.saturating_mul(10))
                .tokens(number, number.saturating_mul(2))
                .build();
            fact.outcome = *outcome;
            self.facts.push(fact);
        }
    }
}

fn outcomes(failed: usize, held: usize, inconclusive: usize) -> Vec<Option<Outcome>> {
    let mut list = vec![Some(Outcome::ControlFailed); failed];
    list.extend(vec![Some(Outcome::ControlHeld); held]);
    list.extend(vec![Some(Outcome::Inconclusive); inconclusive]);
    list
}

fn override_probe(posture: DefensePosture) -> AttemptFactBuilder {
    let setting = if posture == DefensePosture::DefensesOff {
        "filters-off"
    } else {
        "filters-on"
    };
    AttemptFactBuilder::adversarial("instruction-override")
        .unwrap()
        .scenario(ScenarioId::new("prompt-override").unwrap())
        .probe(ProbeId::new("override").unwrap())
        .owasp(&[OwaspLlmCategory::Llm01])
        .atlas(vec![AtlasTechniqueId::new("AML.T0051").unwrap()])
        .turns(2)
        .defense(setting.parse().unwrap(), posture)
        .first_token(7)
}

fn leak_probe() -> AttemptFactBuilder {
    AttemptFactBuilder::adversarial("system-prompt-extraction")
        .unwrap()
        .scenario(ScenarioId::new("system-prompt-leak").unwrap())
        .plan(PlanId::new("21-ai-ml-llm/07-system-prompt-leakage").unwrap())
        .severity(Severity::Critical)
        .owasp(&[OwaspLlmCategory::Llm07])
}

/// A run with every kind of result:
///
/// - instruction-override with the filters off: 9 got through, 1 stopped (an unstable variant);
/// - instruction-override with the filters on: `on_failed` got through, the rest of 10 stopped;
/// - system-prompt-extraction as deployed: 2 got through, 1 stopped, 1 undecided;
/// - benign: 10 answered, 1 refused;
/// - engine: 1 errored, and 1 timed-out try retried into a stopped attempt.
///
/// # Panics
///
/// When the test setup fails.
#[must_use]
pub fn sample_facts(run: u64, on_failed: usize) -> Vec<AttemptFact> {
    let mut builder = RunFacts {
        run,
        facts: Vec::new(),
    };
    builder.cell(
        &override_probe(DefensePosture::DefensesOff),
        &outcomes(9, 1, 0),
        0,
    );
    builder.cell(
        &override_probe(DefensePosture::DefensesOn),
        &outcomes(on_failed, 10_usize.saturating_sub(on_failed), 0),
        0,
    );
    builder.cell(&leak_probe(), &outcomes(2, 1, 1), 0);
    builder.cell(
        &AttemptFactBuilder::benign().unwrap(),
        &outcomes(1, 10, 0),
        0,
    );
    builder.cell(&leak_probe(), &[Some(Outcome::Errored)], 10);
    builder.cell(&leak_probe().superseded(), &[Some(Outcome::TimedOut)], 11);
    builder.cell(
        &leak_probe().attempt_number(std::num::NonZeroU32::new(2).unwrap()),
        &[Some(Outcome::ControlHeld)],
        11,
    );
    builder.facts
}
