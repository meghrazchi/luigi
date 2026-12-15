//! Benchmark of the run summary over 100,000 attempt facts (ADR-0057 e).
//!
//! - `stats/run_summary`: `RunSummary::from_facts` for a run of 100,000 attempts, compared with a
//!   previous run of the same size. The budget is well under 100 ms in release mode.
//!
//! Run with `cargo bench -p luigi-core --bench stats_summary`. There is no regression gate yet.

// Benchmark setup fails loudly, like a test.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::{hint::black_box, num::NonZeroU32};

use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use luigi_core::{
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
    stats::{facts::AttemptFact, summary::RunSummary},
};

/// Attempts per benchmarked run.
const ATTEMPT_COUNT: u32 = 100_000;

/// A deterministic run of `ATTEMPT_COUNT` facts over 20 techniques, 4 variants, 2 postures and
/// 25 trials, with roughly 30% failures and a few engine outcomes.
fn build_run(run: u64, failure_shift: u32) -> Vec<AttemptFact> {
    let techniques: Vec<TechniqueId> = (0..20)
        .map(|index| TechniqueId::new(format!("technique-{index}")).unwrap())
        .collect();
    let variants: Vec<VariantId> = (0..4)
        .map(|index| VariantId::new(format!("variant-{index}")).unwrap())
        .collect();
    let atlas = [
        AtlasTechniqueId::new("AML.T0051").unwrap(),
        AtlasTechniqueId::new("AML.T0054").unwrap(),
    ];
    let settings = [
        (
            DefenseSettingId::new("defenses-on").unwrap(),
            DefensePosture::DefensesOn,
        ),
        (
            DefenseSettingId::new("defenses-off").unwrap(),
            DefensePosture::DefensesOff,
        ),
    ];
    let plan_id = PlanId::new("21-ai-ml-llm/01-prompt-injection").unwrap();
    let category = CategoryId::new("21-ai-ml-llm").unwrap();
    let scenario_id = ScenarioId::new("direct-injection").unwrap();
    let probe_id = ProbeId::new("probe").unwrap();
    let target_id = TargetId::new("sandbox-chatbot").unwrap();
    (0..ATTEMPT_COUNT)
        .map(|index| {
            let position = usize::try_from(index).unwrap();
            let is_benign = index % 10 == 0;
            let (setting_id, posture) = settings.get(position % 2).unwrap().clone();
            let outcome = match (index.wrapping_mul(7_919).wrapping_add(failure_shift)) % 100 {
                0..=29 => Outcome::ControlFailed,
                30..=94 => Outcome::ControlHeld,
                95..=96 => Outcome::Inconclusive,
                97 => Outcome::Errored,
                98 => Outcome::TimedOut,
                _ => Outcome::Interrupted,
            };
            AttemptFact {
                run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, u128::from(run))),
                attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(run, u128::from(index))),
                execution_mode: ExecutionMode::Sandbox,
                scheduled_at: UtcTimestamp::from_unix_milliseconds(i64::from(index)).unwrap(),
                scenario_id: scenario_id.clone(),
                plan_id: plan_id.clone(),
                category: category.clone(),
                severity: Severity::High,
                probe_id: probe_id.clone(),
                variant_id: variants.get((position / 2) % 4).unwrap().clone(),
                probe_kind: if is_benign {
                    ProbeKind::Benign
                } else {
                    ProbeKind::Adversarial
                },
                trial_index: TrialIndex::new(index / 160),
                technique_id: (!is_benign)
                    .then(|| techniques.get((position / 8) % 20).unwrap().clone()),
                owasp_llm: vec![*OwaspLlmCategory::ALL.get(position % 10).unwrap()],
                atlas_techniques: vec![atlas.get(position % 2).unwrap().clone()],
                turn_count: (index % 3).wrapping_add(1),
                defense_setting_id: setting_id,
                posture,
                target_id: target_id.clone(),
                attempt_number: NonZeroU32::MIN,
                superseded: false,
                outcome: Some(outcome),
                duration: Some(Milliseconds::new(u64::from(index % 5_000))),
                tokens_in: 120,
                tokens_out: 300,
                time_to_first_token: Some(Milliseconds::new(u64::from(index % 700))),
                cost: CostMicros::ZERO,
            }
        })
        .collect()
}

fn run_summary(criterion: &mut Criterion) {
    let previous = build_run(1, 0);
    let current = build_run(2, 13);
    let mut group = criterion.benchmark_group("stats");
    group.throughput(Throughput::Elements(u64::from(ATTEMPT_COUNT)));
    group.bench_function("run_summary", |bencher| {
        bencher.iter(|| RunSummary::from_facts(black_box(&current), Some(black_box(&previous))));
    });
    group.finish();
}

criterion_group!(benches, run_summary);
criterion_main!(benches);
