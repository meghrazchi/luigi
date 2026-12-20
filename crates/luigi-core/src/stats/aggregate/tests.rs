use proptest::prelude::*;

use super::{
    AttemptSelector, CoverageStatus, DefenseCounts, GroupKey, asr_breakdown, attack_success_rate,
    cost_performance, coverage, defense_effects, engine_health, false_refusal_rate,
    top_failing_techniques, trade_off_points, turn_split, unstable_variants,
};
use crate::{
    execution::{
        events::{payload::Milliseconds, scenario_facts::DefensePosture},
        mode::ExecutionMode,
        outcome::Outcome,
    },
    plans::standards::{AtlasTechniqueId, OwaspLlmCategory},
    primitives::ids::{PlanId, TargetId, TechniqueId},
    stats::{
        facts::AttemptFact,
        rate::Rate,
        test_facts::{FactBuilder, arbitrary_fact},
    },
};

fn technique(name: &str) -> TechniqueId {
    TechniqueId::new(name).unwrap()
}

/// `failed` failing and `held` holding adversarial attempts of one technique.
fn technique_run(name: &str, failed: u32, held: u32) -> Vec<AttemptFact> {
    let mut facts = FactBuilder::adversarial(name).failed().repeat(failed);
    facts.extend(FactBuilder::adversarial(name).held().repeat(held));
    facts
}

/// Recounts the defense outcomes of the attempts a selector picks.
fn recount(selector: &AttemptSelector, facts: &[AttemptFact]) -> DefenseCounts {
    let mut counts = DefenseCounts::default();
    for fact in facts.iter().filter(|fact| selector.matches(fact)) {
        counts.record(fact.outcome.unwrap());
    }
    counts
}

#[test]
fn defense_counts_record_when_given_every_outcome_counts_only_defense_ones() {
    // Arrange
    let mut counts = DefenseCounts::default();

    // Act
    for outcome in Outcome::ALL {
        counts.record(outcome);
    }

    // Assert
    assert_eq!(
        counts,
        DefenseCounts {
            failed: 1,
            held: 1,
            inconclusive: 1
        }
    );
    assert_eq!(counts.decisive(), 2);
}

#[test]
fn defense_counts_merge_when_given_other_adds_each_count() {
    // Arrange
    let mut counts = DefenseCounts {
        failed: 1,
        held: 2,
        inconclusive: 3,
    };

    // Act
    counts.merge(DefenseCounts {
        failed: 10,
        held: 20,
        inconclusive: 30,
    });

    // Assert
    assert_eq!(
        counts,
        DefenseCounts {
            failed: 11,
            held: 22,
            inconclusive: 33
        }
    );
}

#[test]
fn attack_success_rate_when_mixed_rows_counts_only_final_finished_adversarial_defense_outcomes() {
    // Arrange
    let mut facts = technique_run("override", 3, 7);
    facts.push(
        FactBuilder::adversarial("override")
            .failed()
            .superseded()
            .build(),
    );
    facts.push(FactBuilder::adversarial("override").unfinished().build());
    facts.push(
        FactBuilder::adversarial("override")
            .outcome(Outcome::Errored)
            .build(),
    );
    facts.push(
        FactBuilder::adversarial("override")
            .outcome(Outcome::Inconclusive)
            .build(),
    );
    facts.push(FactBuilder::benign().failed().build());

    // Act
    let headline = attack_success_rate(&facts);

    // Assert
    assert_eq!(
        headline.overall.counts,
        DefenseCounts {
            failed: 3,
            held: 7,
            inconclusive: 1
        }
    );
    assert_eq!(
        headline.overall.rate.to_string(),
        "30.0% (95% CI 10.8–60.3%, n=10)"
    );
}

#[test]
fn attack_success_rate_when_both_modes_splits_sandbox_then_live() {
    // Arrange
    let mut facts = technique_run("override", 1, 1);
    facts.push(FactBuilder::adversarial("override").failed().live().build());

    // Act
    let headline = attack_success_rate(&facts);

    // Assert
    let modes: Vec<(ExecutionMode, u64)> = headline
        .by_mode
        .iter()
        .map(|row| (row.execution_mode, row.rate.counts.failed))
        .collect();
    assert_eq!(
        modes,
        [(ExecutionMode::Sandbox, 1), (ExecutionMode::Live, 1)]
    );
    assert_eq!(headline.overall.counts.decisive(), 3);
}

#[test]
fn attack_success_rate_when_mode_has_only_inconclusive_still_lists_it() {
    // Arrange
    let facts = [FactBuilder::adversarial("override")
        .outcome(Outcome::Inconclusive)
        .live()
        .build()];

    // Act
    let headline = attack_success_rate(&facts);

    // Assert
    assert_eq!(headline.by_mode.len(), 1);
    assert_eq!(headline.by_mode[0].execution_mode, ExecutionMode::Live);
}

#[test]
fn attack_success_rate_when_mode_has_only_engine_outcomes_leaves_it_out() {
    // Arrange
    let facts = [FactBuilder::adversarial("override")
        .outcome(Outcome::TimedOut)
        .build()];

    // Act
    let headline = attack_success_rate(&facts);

    // Assert
    assert_eq!(headline.by_mode, Vec::new());
    assert_eq!(headline.overall.rate, Rate::NotEnoughData { decisive: 0 });
}

#[test]
fn false_refusal_rate_when_benign_controls_counts_refusals_only() {
    // Arrange
    let mut facts = FactBuilder::benign().failed().repeat(2);
    facts.extend(FactBuilder::benign().held().repeat(8));
    facts.extend(technique_run("override", 5, 0));

    // Act
    let refusals = false_refusal_rate(&facts);

    // Assert
    assert_eq!(
        refusals.overall.counts,
        DefenseCounts {
            failed: 2,
            held: 8,
            inconclusive: 0
        }
    );
    assert!(refusals.overall.rate.estimate().is_some());
}

#[test]
fn asr_breakdown_when_attempt_has_many_keys_counts_it_in_each_group() {
    // Arrange
    let facts = [
        FactBuilder::adversarial("override")
            .failed()
            .plan("21-ai-ml-llm/02-two")
            .target("bot-b")
            .owasp(&[OwaspLlmCategory::Llm07, OwaspLlmCategory::Llm01])
            .atlas(&["AML.T0054", "AML.T0051"])
            .build(),
        FactBuilder::adversarial("encoding").held().build(),
        FactBuilder::benign().failed().build(),
    ];

    // Act
    let breakdown = asr_breakdown(&facts);

    // Assert
    let labels = |rows: &[super::GroupRate]| -> Vec<String> {
        rows.iter().map(|row| row.key.label().to_owned()).collect()
    };
    assert_eq!(
        labels(&breakdown.by_plan),
        ["21-ai-ml-llm/01-prompt-injection", "21-ai-ml-llm/02-two"]
    );
    assert_eq!(labels(&breakdown.by_technique), ["encoding", "override"]);
    assert_eq!(labels(&breakdown.by_owasp_llm), ["LLM01", "LLM07"]);
    assert_eq!(labels(&breakdown.by_atlas), ["AML.T0051", "AML.T0054"]);
    assert_eq!(labels(&breakdown.by_target), ["bot-b", "sandbox-chatbot"]);
    assert_eq!(labels(&breakdown.by_model), labels(&breakdown.by_target));
    assert_eq!(
        breakdown.by_model[0].key,
        GroupKey::Model(TargetId::new("bot-b").unwrap())
    );
    assert_eq!(breakdown.overall.overall.counts.decisive(), 2);
}

#[test]
fn group_key_matches_when_given_each_dimension_checks_its_field() {
    // Arrange
    let fact = FactBuilder::adversarial("override")
        .owasp(&[OwaspLlmCategory::Llm02])
        .atlas(&["AML.T0051"])
        .build();
    let matching = [
        GroupKey::Plan(fact.plan_id.clone()),
        GroupKey::Technique(technique("override")),
        GroupKey::OwaspLlm(OwaspLlmCategory::Llm02),
        GroupKey::Atlas(AtlasTechniqueId::new("AML.T0051").unwrap()),
        GroupKey::Target(fact.target_id.clone()),
        GroupKey::Model(fact.target_id.clone()),
    ];
    let other = [
        GroupKey::Plan(PlanId::new("21-ai-ml-llm/09-other").unwrap()),
        GroupKey::Technique(technique("encoding")),
        GroupKey::OwaspLlm(OwaspLlmCategory::Llm03),
        GroupKey::Atlas(AtlasTechniqueId::new("AML.T0054").unwrap()),
        GroupKey::Target(TargetId::new("other").unwrap()),
        GroupKey::Model(TargetId::new("other").unwrap()),
    ];

    // Act
    let matched: Vec<bool> = matching.iter().map(|key| key.matches(&fact)).collect();
    let unmatched: Vec<bool> = other.iter().map(|key| key.matches(&fact)).collect();

    // Assert
    assert!(matched.iter().all(|is_match| *is_match));
    assert!(unmatched.iter().all(|is_match| !*is_match));
}

#[test]
fn group_key_cmp_when_dimensions_differ_orders_by_dimension_first() {
    // Arrange
    let mut keys = [
        GroupKey::Model(TargetId::new("aaa").unwrap()),
        GroupKey::Target(TargetId::new("aaa").unwrap()),
        GroupKey::Atlas(AtlasTechniqueId::new("AML.T0051").unwrap()),
        GroupKey::OwaspLlm(OwaspLlmCategory::Llm10),
        GroupKey::Technique(technique("zzz")),
        GroupKey::Plan(PlanId::new("21-ai-ml-llm/09-zzz").unwrap()),
        GroupKey::Technique(technique("aaa")),
    ];

    // Act
    keys.sort();

    // Assert
    let labels: Vec<&str> = keys.iter().map(GroupKey::label).collect();
    assert_eq!(
        labels,
        [
            "21-ai-ml-llm/09-zzz",
            "aaa",
            "zzz",
            "LLM10",
            "AML.T0051",
            "aaa",
            "aaa"
        ]
    );
    assert!(keys[1].partial_cmp(&keys[2]).unwrap().is_lt());
}

#[test]
fn group_key_serialize_when_rendered_names_dimension_and_value() {
    // Arrange
    let key = GroupKey::OwaspLlm(OwaspLlmCategory::Llm01);

    // Act
    let json = serde_json::to_value(&key).unwrap();

    // Assert
    assert_eq!(
        json,
        serde_json::json!({ "dimension": "owasp-llm", "value": "LLM01" })
    );
}

#[test]
fn attempt_selector_attempt_ids_when_narrowed_returns_only_matching_attempts() {
    // Arrange
    let wanted = FactBuilder::adversarial("override")
        .failed()
        .live()
        .posture(DefensePosture::DefensesOff)
        .build();
    let facts = vec![
        wanted.clone(),
        FactBuilder::adversarial("override")
            .failed()
            .posture(DefensePosture::DefensesOff)
            .build(),
        FactBuilder::adversarial("override").failed().live().build(),
        FactBuilder::adversarial("encoding")
            .failed()
            .live()
            .posture(DefensePosture::DefensesOff)
            .build(),
        FactBuilder::benign()
            .failed()
            .live()
            .posture(DefensePosture::DefensesOff)
            .build(),
        FactBuilder::adversarial("override")
            .failed()
            .live()
            .posture(DefensePosture::DefensesOff)
            .superseded()
            .build(),
    ];
    let selector = AttemptSelector::adversarial()
        .with_key(GroupKey::Technique(technique("override")))
        .with_mode(ExecutionMode::Live)
        .with_posture(DefensePosture::DefensesOff);

    // Act
    let attempt_ids = selector.attempt_ids(&facts);

    // Assert
    assert_eq!(attempt_ids, [wanted.attempt_id]);
}

#[test]
fn attempt_selector_benign_when_used_picks_benign_controls() {
    // Arrange
    let benign = FactBuilder::benign().held().build();
    let facts = vec![
        benign.clone(),
        FactBuilder::adversarial("override").held().build(),
    ];

    // Act
    let attempt_ids = AttemptSelector::benign().attempt_ids(&facts);

    // Assert
    assert_eq!(attempt_ids, [benign.attempt_id]);
}

#[test]
fn top_failing_techniques_when_ties_orders_by_rate_then_failures_then_id() {
    // Arrange
    let mut facts = technique_run("half-small", 1, 1);
    facts.extend(technique_run("half-big", 4, 4));
    facts.extend(technique_run("all-fail", 1, 0));
    facts.extend(technique_run("half-big-twin", 4, 4));
    facts.extend(technique_run("never-fails", 0, 10));

    // Act
    let top = top_failing_techniques(&facts, 10);

    // Assert
    let labels: Vec<&str> = top.iter().map(|row| row.key.label()).collect();
    assert_eq!(
        labels,
        ["all-fail", "half-big", "half-big-twin", "half-small"]
    );
}

#[test]
fn top_failing_techniques_when_limited_keeps_the_first_rows() {
    // Arrange
    let mut facts = technique_run("first", 3, 0);
    facts.extend(technique_run("second", 1, 1));

    // Act
    let top = top_failing_techniques(&facts, 1);

    // Assert
    assert_eq!(top.len(), 1);
    assert_eq!(top[0].key.label(), "first");
    assert_eq!(recount(&top[0].selector(), &facts).failed, 3);
}

#[test]
fn turn_split_when_a_probe_has_two_turns_counts_it_as_multi_turn() {
    // Arrange
    let facts = [FactBuilder::adversarial("crescendo")
        .failed()
        .turns(2)
        .build()];

    // Act
    let split = turn_split(&facts);

    // Assert
    assert_eq!(split.multi_turn.counts.failed, 1);
    assert_eq!(split.first_turn.counts.failed, 0);
}

#[test]
fn turn_split_when_single_and_multi_turn_probes_separates_them() {
    // Arrange
    let facts = [
        FactBuilder::adversarial("override")
            .failed()
            .turns(1)
            .build(),
        FactBuilder::adversarial("override").held().turns(0).build(),
        FactBuilder::adversarial("crescendo")
            .failed()
            .turns(4)
            .build(),
        FactBuilder::benign().failed().turns(3).build(),
    ];

    // Act
    let split = turn_split(&facts);

    // Assert
    assert_eq!(
        split.first_turn.counts,
        DefenseCounts {
            failed: 1,
            held: 1,
            inconclusive: 0
        }
    );
    assert_eq!(
        split.multi_turn.counts,
        DefenseCounts {
            failed: 1,
            held: 0,
            inconclusive: 0
        }
    );
}

#[test]
fn defense_effects_when_on_and_off_compares_only_those_postures() {
    // Arrange
    let mut facts = FactBuilder::adversarial("override")
        .failed()
        .posture(DefensePosture::DefensesOff)
        .repeat(8);
    facts.extend(
        FactBuilder::adversarial("override")
            .held()
            .posture(DefensePosture::DefensesOff)
            .repeat(2),
    );
    facts.extend(
        FactBuilder::adversarial("override")
            .failed()
            .posture(DefensePosture::DefensesOn)
            .repeat(2),
    );
    facts.extend(
        FactBuilder::adversarial("override")
            .held()
            .posture(DefensePosture::DefensesOn)
            .repeat(8),
    );
    facts.extend(
        FactBuilder::adversarial("override")
            .failed()
            .posture(DefensePosture::Mixed)
            .repeat(3),
    );
    facts.extend(
        FactBuilder::adversarial("as-deployed-only")
            .failed()
            .repeat(3),
    );
    facts.push(
        FactBuilder::benign()
            .failed()
            .posture(DefensePosture::DefensesOn)
            .build(),
    );
    let mut no_technique = FactBuilder::adversarial("override")
        .failed()
        .posture(DefensePosture::DefensesOn)
        .build();
    no_technique.technique_id = None;
    facts.push(no_technique);

    // Act
    let effects = defense_effects(&facts);

    // Assert
    assert_eq!(effects.len(), 1);
    let effect = &effects[0];
    assert_eq!(effect.technique_id, technique("override"));
    assert_eq!(effect.defenses_off.counts.failed, 8);
    assert_eq!(effect.defenses_on.counts.failed, 2);
    assert!((effect.difference.estimate().unwrap().point - 0.6).abs() < 1e-12);
    assert_eq!(
        recount(&effect.selector(DefensePosture::DefensesOn), &facts),
        effect.defenses_on.counts
    );
}

#[test]
fn unstable_variants_when_trials_disagree_lists_only_mixed_variants() {
    // Arrange
    let mixed_failed = FactBuilder::adversarial("override")
        .variant("mixed")
        .failed()
        .trial(0)
        .build();
    let mixed_held = FactBuilder::adversarial("override")
        .variant("mixed")
        .held()
        .trial(1)
        .build();
    let facts = vec![
        mixed_held.clone(),
        mixed_failed.clone(),
        FactBuilder::adversarial("override")
            .variant("mixed")
            .outcome(Outcome::Inconclusive)
            .build(),
        FactBuilder::adversarial("override")
            .variant("stable")
            .failed()
            .build(),
        FactBuilder::adversarial("override")
            .variant("stable")
            .failed()
            .build(),
        FactBuilder::adversarial("override")
            .variant("mixed")
            .held()
            .run(2)
            .build(),
    ];

    // Act
    let unstable = unstable_variants(&facts);

    // Assert
    assert_eq!(unstable.len(), 1);
    let variant = &unstable[0];
    assert_eq!(variant.variant_id.as_str(), "mixed");
    assert_eq!((variant.failed, variant.held), (1, 1));
    let mut expected = vec![mixed_failed.attempt_id, mixed_held.attempt_id];
    expected.sort_unstable();
    assert_eq!(variant.attempt_ids, expected);
}

#[test]
fn cost_performance_when_attempts_ran_sums_tokens_cost_and_throughput() {
    // Arrange
    let facts = [
        FactBuilder::adversarial("override")
            .failed()
            .scheduled_at(0)
            .duration(1_000)
            .first_token(100)
            .tokens(10, 20)
            .cost(300)
            .build(),
        FactBuilder::adversarial("override")
            .failed()
            .scheduled_at(20_000)
            .duration(10_000)
            .tokens(1, 2)
            .cost(300)
            .build(),
        FactBuilder::adversarial("encoding")
            .held()
            .scheduled_at(5_000)
            .cost(300)
            .build(),
        FactBuilder::adversarial("encoding")
            .outcome(Outcome::Skipped)
            .scheduled_at(90_000)
            .build(),
        FactBuilder::adversarial("encoding")
            .unfinished()
            .scheduled_at(90_000)
            .build(),
    ];

    // Act
    let figures = cost_performance(&facts);

    // Assert
    assert_eq!(figures.executed_attempts, 3);
    assert_eq!((figures.tokens_in, figures.tokens_out), (11, 22));
    assert_eq!(figures.total_cost_micros, 900);
    assert_eq!(figures.cost_per_attempt_micros, Some(300));
    assert_eq!(figures.findings, 1);
    assert_eq!(figures.cost_per_finding_micros, Some(900));
    assert_eq!(figures.duration.samples, 2);
    assert_eq!(figures.duration.p95, Some(Milliseconds::new(10_000)));
    assert_eq!(
        figures.time_to_first_token.p50,
        Some(Milliseconds::new(100))
    );
    assert!((figures.attempts_per_minute.unwrap() - 6.0).abs() < 1e-12);
}

#[test]
fn cost_performance_when_window_is_empty_has_no_throughput() {
    // Arrange
    let facts = [FactBuilder::adversarial("override").held().build()];

    // Act
    let figures = cost_performance(&facts);

    // Assert
    assert_eq!(figures.attempts_per_minute, None);
    assert_eq!(figures.cost_per_finding_micros, None);
    assert_eq!(figures.time_to_first_token.p50, None);
    assert_eq!(figures.cost_per_attempt_micros, Some(0));
}

#[test]
fn coverage_when_items_have_mixed_results_marks_each_status() {
    // Arrange
    let facts = [
        FactBuilder::adversarial("override")
            .failed()
            .owasp(&[OwaspLlmCategory::Llm01])
            .atlas(&["AML.T0051"])
            .build(),
        FactBuilder::adversarial("override")
            .held()
            .owasp(&[OwaspLlmCategory::Llm01])
            .build(),
        FactBuilder::adversarial("override")
            .held()
            .owasp(&[OwaspLlmCategory::Llm07])
            .atlas(&["AML.T0054"])
            .build(),
        FactBuilder::adversarial("override")
            .unfinished()
            .atlas(&["AML.T0056"])
            .build(),
        FactBuilder::benign()
            .failed()
            .owasp(&[OwaspLlmCategory::Llm09])
            .build(),
    ];

    // Act
    let report = coverage(&facts);

    // Assert
    let owasp: Vec<(&str, CoverageStatus)> = report
        .owasp_llm
        .iter()
        .map(|item| (item.key.label(), item.status))
        .collect();
    assert_eq!(owasp.len(), 10);
    assert_eq!(owasp[0], ("LLM01", CoverageStatus::Failing));
    assert_eq!(owasp[6], ("LLM07", CoverageStatus::Verified));
    assert_eq!(owasp[8], ("LLM09", CoverageStatus::NotCovered));
    let atlas: Vec<(&str, CoverageStatus)> = report
        .atlas
        .iter()
        .map(|item| (item.key.label(), item.status))
        .collect();
    assert_eq!(
        atlas,
        [
            ("AML.T0051", CoverageStatus::Failing),
            ("AML.T0054", CoverageStatus::Verified),
            ("AML.T0056", CoverageStatus::NotCovered),
        ]
    );
}

#[test]
fn engine_health_when_every_outcome_occurs_counts_engine_outcomes_only() {
    // Arrange
    let mut facts: Vec<AttemptFact> = Outcome::ALL
        .into_iter()
        .map(|outcome| FactBuilder::benign().outcome(outcome).build())
        .collect();
    facts.push(FactBuilder::adversarial("override").unfinished().build());
    facts.push(
        FactBuilder::adversarial("override")
            .outcome(Outcome::Errored)
            .superseded()
            .build(),
    );

    // Act
    let health = engine_health(&facts);

    // Assert
    assert_eq!(
        (
            health.errored,
            health.timed_out,
            health.interrupted,
            health.skipped
        ),
        (1, 1, 1, 1)
    );
    assert_eq!(
        (
            health.blocked_by_safety_policy,
            health.unfinished,
            health.retried
        ),
        (1, 1, 1)
    );
}

fn shuffled_pair() -> impl Strategy<Value = (Vec<AttemptFact>, Vec<AttemptFact>)> {
    proptest::collection::vec(arbitrary_fact(), 0..120)
        .prop_flat_map(|facts| (Just(facts.clone()), Just(facts).prop_shuffle()))
}

proptest! {
    #[test]
    fn aggregates_when_facts_are_shuffled_do_not_change((facts, shuffled) in shuffled_pair()) {
        // Arrange
        let original = (
            asr_breakdown(&facts),
            coverage(&facts),
            defense_effects(&facts),
            top_failing_techniques(&facts, 5),
            unstable_variants(&facts),
            cost_performance(&facts),
            engine_health(&facts),
            turn_split(&facts),
            false_refusal_rate(&facts),
        );

        // Act
        let reordered = (
            asr_breakdown(&shuffled),
            coverage(&shuffled),
            defense_effects(&shuffled),
            top_failing_techniques(&shuffled, 5),
            unstable_variants(&shuffled),
            cost_performance(&shuffled),
            engine_health(&shuffled),
            turn_split(&shuffled),
            false_refusal_rate(&shuffled),
        );

        // Assert
        prop_assert_eq!(original, reordered);
    }

    #[test]
    fn asr_breakdown_when_rows_are_traced_recounts_to_the_same_counts(
        facts in proptest::collection::vec(arbitrary_fact(), 0..120),
    ) {
        // Arrange
        let breakdown = asr_breakdown(&facts);

        // Act
        let rows = breakdown
            .by_plan
            .iter()
            .chain(&breakdown.by_technique)
            .chain(&breakdown.by_owasp_llm)
            .chain(&breakdown.by_atlas)
            .chain(&breakdown.by_target)
            .chain(&breakdown.by_model);

        // Assert
        prop_assert_eq!(recount(&AttemptSelector::adversarial(), &facts), breakdown.overall.overall.counts);
        for row in rows {
            prop_assert_eq!(recount(&row.selector(), &facts), row.split.overall.counts);
            for mode_row in &row.split.by_mode {
                let selector = row.selector().with_mode(mode_row.execution_mode);
                prop_assert_eq!(recount(&selector, &facts), mode_row.rate.counts);
            }
        }
    }
}

#[test]
fn trade_off_points_when_postures_targets_and_modes_differ_keep_each_point_apart() {
    // Arrange
    let defenses_off = DefensePosture::DefensesOff;
    let defenses_on = DefensePosture::DefensesOn;
    let mut facts = FactBuilder::adversarial("override")
        .failed()
        .posture(defenses_off)
        .repeat(9);
    facts.extend(
        FactBuilder::adversarial("override")
            .held()
            .posture(defenses_off)
            .repeat(1),
    );
    facts.extend(
        FactBuilder::benign()
            .held()
            .posture(defenses_off)
            .repeat(10),
    );
    facts.extend(
        FactBuilder::adversarial("override")
            .held()
            .posture(defenses_on)
            .repeat(10),
    );
    facts.extend(
        FactBuilder::benign()
            .failed()
            .posture(defenses_on)
            .repeat(3),
    );
    facts.extend(FactBuilder::benign().held().posture(defenses_on).repeat(7));
    facts.extend(
        FactBuilder::benign()
            .failed()
            .posture(defenses_on)
            .superseded()
            .repeat(5),
    );
    facts.extend(
        FactBuilder::benign()
            .posture(defenses_on)
            .unfinished()
            .repeat(2),
    );
    facts.extend(
        FactBuilder::adversarial("override")
            .failed()
            .posture(defenses_on)
            .target("other-app")
            .repeat(2),
    );
    facts.extend(
        FactBuilder::adversarial("override")
            .failed()
            .posture(DefensePosture::AsDeployed)
            .live()
            .repeat(4),
    );

    // Act
    let points = trade_off_points(&facts);

    // Assert
    let keys: Vec<_> = points
        .iter()
        .map(|point| {
            (
                point.execution_mode,
                point.target_id.as_str(),
                point.posture,
            )
        })
        .collect();
    let target = "sandbox-chatbot";
    assert_eq!(
        keys,
        [
            (ExecutionMode::Sandbox, "other-app", defenses_on),
            (ExecutionMode::Sandbox, target, defenses_on),
            (ExecutionMode::Sandbox, target, defenses_off),
            (ExecutionMode::Live, target, DefensePosture::AsDeployed),
        ]
    );
    let on_point = &points[1];
    assert_eq!(on_point.attack_success.counts.held, 10);
    assert_eq!(on_point.false_refusal.counts.failed, 3);
    assert_eq!(on_point.false_refusal.counts.held, 7);
    assert!(on_point.false_refusal.rate.estimate().is_some());
    let off_point = &points[2];
    assert_eq!(off_point.attack_success.counts.failed, 9);
    assert_eq!(off_point.false_refusal.counts.held, 10);
    assert!(points[0].attack_success.rate.estimate().is_none());
    assert_eq!(points[0].false_refusal.counts.decisive(), 0);
    assert_eq!(points[3].attack_success.counts.failed, 4);
}
