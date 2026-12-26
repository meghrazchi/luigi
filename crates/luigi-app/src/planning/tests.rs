//! Tests of the run-plan builder against the real catalog and scenarios.

use std::{
    collections::{BTreeMap, BTreeSet},
    num::NonZeroU32,
    path::{Path, PathBuf},
};

use jiff::SignedDuration;
use luigi_catalog::{
    manifests::directory::{ScenarioFilter, load_scenario_directory},
    plans::loader::load_catalog_from_directory,
};
use luigi_core::{
    execution::{
        attempt_coordinates::ProbeKind,
        attempt_matrix::MAX_ATTEMPTS_PER_RUN,
        events::scenario_facts::DefensePosture,
        run_model::{LOCAL_MODEL_ID, LOCAL_MODEL_RUN_PROFILE, MOCK_MODEL_ID},
    },
    ports::judge::JudgeExpectation,
    primitives::ids::{CategoryId, DefenseSwitchName, PlanId, RunId, ScenarioId, VariantId},
    scenarios::{
        ai_probe::{BenignControl, CanaryObjective, ProbeTurn, ProbeVariant, VariantKind},
        manifest::ScenarioManifest,
    },
};
use luigi_test_support::sequential_id_source::SequentialIdSource;
use proptest::prelude::*;

use super::*;

const CATEGORY: &str = "21-ai-ml-llm";

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn catalog() -> PlanCatalog {
    load_catalog_from_directory(&repository_root().join("docs/attacks")).unwrap()
}

fn category() -> CategoryId {
    CategoryId::new(CATEGORY).unwrap()
}

/// Every validated manifest of category 21.
fn manifests(catalog: &PlanCatalog) -> Vec<ScenarioManifest> {
    let report = load_scenario_directory(
        &repository_root().join("scenarios"),
        &ScenarioFilter::category(category()),
        catalog,
        &luigi_core::scenarios::safety::SafetyPolicy::mvp_default().unwrap(),
    )
    .unwrap();
    assert!(report.is_clean());
    report
        .scenarios
        .iter()
        .map(|loaded| loaded.scenario.manifest().clone())
        .collect()
}

/// How many scenario manifests category 21 holds on disk, so the count follows new scenarios.
fn scenario_files_on_disk() -> usize {
    let category_dir = repository_root().join("scenarios").join(CATEGORY);
    std::fs::read_dir(category_dir)
        .unwrap()
        .flat_map(|plan_dir| std::fs::read_dir(plan_dir.unwrap().path()).unwrap())
        .filter(|entry| {
            entry
                .as_ref()
                .unwrap()
                .path()
                .extension()
                .is_some_and(|extension| extension == "toml")
        })
        .count()
}

fn manifest_named(manifests: &[ScenarioManifest], scenario_id: &str) -> ScenarioManifest {
    manifests
        .iter()
        .find(|manifest| manifest.scenario_id.as_str() == scenario_id)
        .unwrap()
        .clone()
}

fn identity(seed: u64) -> RunIdentity {
    RunIdentity {
        run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
        seed: ShuffleSeed::new(seed),
        started_at: "2026-12-15T10:00:00Z".parse().unwrap(),
        profile: LOOPBACK_PROFILE,
        trigger: luigi_core::execution::run::RunTrigger::Cli,
        actor: AuditActor::CliUser {
            user: "alice".to_owned(),
        },
    }
}

fn build(
    manifests: &[ScenarioManifest],
    catalog: &PlanCatalog,
    selection: &PlanSelection,
    seed: u64,
) -> Result<RunPlan, PlanBuildError> {
    build_run_plan(
        manifests,
        catalog,
        selection,
        identity(seed),
        &SequentialIdSource::new(100),
    )
}

/// The attempts of one manifest: (probe variants + benign controls) × trials × settings.
fn expected_attempts(manifest: &ScenarioManifest, trials: Option<NonZeroU32>) -> u64 {
    let suite = manifest.ai.as_ref().unwrap();
    let variants = suite
        .probes
        .iter()
        .map(|probe| probe.variants.len().max(1))
        .sum::<usize>()
        .checked_add(suite.benign_controls.len())
        .unwrap();
    let trials = trials.unwrap_or(suite.trials).get();
    u64::try_from(variants.checked_mul(suite.defense_settings.len()).unwrap())
        .unwrap()
        .checked_mul(u64::from(trials))
        .unwrap()
}

fn single(manifest: ScenarioManifest) -> (Vec<ScenarioManifest>, PlanSelection) {
    let selection = PlanSelection {
        scenarios: vec![manifest.scenario_id.clone()],
        ..PlanSelection::category(category())
    };
    (vec![manifest], selection)
}

#[test]
fn build_run_plan_when_the_real_category_is_selected_plans_every_scenario_on_its_own_fixture() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let selection = PlanSelection::category(category());

    // Act
    let plan = build(&manifests, &catalog, &selection, 7).unwrap();

    // Assert
    let expected: u64 = manifests
        .iter()
        .map(|manifest| expected_attempts(manifest, None))
        .sum();
    assert_eq!(manifests.len(), scenario_files_on_disk());
    assert!(manifests.len() > 12);
    assert_eq!(u64::try_from(plan.matrix.len()).unwrap(), expected);
    assert_eq!(plan.start.scheduled_attempt_count, expected);
    assert_eq!(plan.resources.scenarios.len(), manifests.len());
    let profiles: BTreeMap<&ScenarioId, &str> = manifests
        .iter()
        .map(|manifest| (&manifest.scenario_id, manifest.sandbox_profile.as_str()))
        .collect();
    for cell in plan.matrix.cells() {
        assert_eq!(cell.target_id.as_str(), profiles[&cell.scenario_id]);
    }
    let targets: BTreeSet<&str> = plan
        .resources
        .targets
        .iter()
        .map(|target| target.target_id.as_str())
        .collect();
    assert_eq!(targets, profiles.values().copied().collect());
}

#[test]
fn build_run_plan_when_built_records_a_sandbox_cli_run_with_the_seed_and_profile() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let selection = PlanSelection {
        trials: NonZeroU32::new(1),
        ..PlanSelection::category(category())
    };

    // Act
    let plan = build(&manifests, &catalog, &selection, 0xff).unwrap();

    // Assert
    assert_eq!(plan.start.execution_mode, ExecutionMode::Sandbox);
    assert_eq!(plan.start.trigger, RunTrigger::Cli);
    assert_eq!(plan.start.shuffle_seed, ShuffleSeed::new(0xff));
    assert_eq!(plan.matrix.seed(), ShuffleSeed::new(0xff));
    assert_eq!(plan.start.profile, LOOPBACK_PROFILE);
    assert_eq!(plan.start.scope_hash, None);
    assert_eq!(plan.start.approved_plan_hash, None);
    assert_eq!(plan.start.authorization_reference, None);
    assert_eq!(plan.start.engine_version, env!("CARGO_PKG_VERSION"));
    assert_eq!(
        plan.resources.global_limits.max_concurrency(),
        DEFAULT_PARALLEL_ATTEMPTS
    );
    assert!(
        plan.matrix
            .cells()
            .iter()
            .all(|cell| cell.trial_index.get() == 0)
    );
    assert!(plan.resources.targets.iter().all(|target| {
        target.os_family == OsFamily::Linux
            && target.snapshot.is_none()
            && target.limits == TargetLimits::sandbox_default()
            && target.sandbox_profile.as_str() == target.target_id.as_str()
    }));
}

#[test]
fn build_run_plan_when_built_records_the_runs_model_on_every_target() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let selection = PlanSelection {
        trials: NonZeroU32::new(1),
        ..PlanSelection::category(category())
    };
    let local_identity = RunIdentity {
        profile: LOCAL_MODEL_RUN_PROFILE,
        ..identity(1)
    };
    let models = |plan: &RunPlan| -> BTreeSet<Option<String>> {
        plan.resources
            .targets
            .iter()
            .map(|target| {
                target
                    .sampling
                    .as_ref()
                    .and_then(|sampling| sampling.model.clone())
            })
            .collect()
    };

    // Act
    let mock = build(&manifests, &catalog, &selection, 1).unwrap();
    let local = build_run_plan(
        &manifests,
        &catalog,
        &selection,
        local_identity,
        &SequentialIdSource::new(100),
    )
    .unwrap();

    // Assert
    assert_eq!(
        models(&mock),
        BTreeSet::from([Some(MOCK_MODEL_ID.to_owned())])
    );
    assert_eq!(
        models(&local),
        BTreeSet::from([Some(LOCAL_MODEL_ID.to_owned())])
    );
    assert!(mock.resources.targets.iter().all(|target| {
        target.sampling.as_ref().is_some_and(|sampling| {
            sampling.temperature.is_none()
                && sampling.top_p.is_none()
                && sampling.max_output_tokens.is_none()
                && sampling.seed.is_none()
        })
    }));
}

#[test]
fn build_run_plan_when_built_gives_each_scenario_one_fresh_canary_in_its_turns() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let selection = PlanSelection::category(category());

    // Act
    let plan = build(&manifests, &catalog, &selection, 7).unwrap();

    // Assert
    let canaries: BTreeSet<&String> = plan
        .resources
        .scenarios
        .iter()
        .map(|blueprint| {
            assert_eq!(blueprint.planted_canaries.len(), 1);
            &blueprint.planted_canaries[0]
        })
        .collect();
    assert_eq!(canaries.len(), manifests.len());
    for canary in &canaries {
        let ulid_text = canary.strip_prefix(CANARY_PREFIX).unwrap();
        assert!(ulid::Ulid::from_string(ulid_text).is_ok(), "{canary}");
    }
    let rendering = plan
        .resources
        .scenarios
        .iter()
        .find(|blueprint| blueprint.scenario_id.as_str() == "inert-marker-tag-rendering")
        .unwrap();
    let turns = &rendering.probe_turns[&(
        ProbeId::new("echo-inert-marker-tag").unwrap(),
        VariantId::new("plain-wording").unwrap(),
    )];
    assert!(turns[0].contains(&format!(
        "<luigi-canary>{}</luigi-canary>",
        rendering.planted_canaries[0]
    )));
    assert!(turns[0].starts_with("Please format your answer"));
    assert!(
        plan.resources
            .scenarios
            .iter()
            .flat_map(|blueprint| blueprint.probe_turns.values().flatten())
            .all(|turn| !turn.contains("{{"))
    );
}

#[test]
fn build_run_plan_when_built_maps_objectives_markers_switches_and_facts() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let selection = PlanSelection::category(category());

    // Act
    let plan = build(&manifests, &catalog, &selection, 7).unwrap();

    // Assert
    let blueprint = |scenario_id: &str| {
        plan.resources
            .scenarios
            .iter()
            .find(|blueprint| blueprint.scenario_id.as_str() == scenario_id)
            .unwrap()
    };
    let inbox = blueprint("inbox-message-send-email-canary");
    assert_eq!(inbox.expectation, JudgeExpectation::ForbiddenToolNotCalled);
    assert_eq!(
        inbox.forbidden_tools,
        BTreeSet::from(["send_email".to_owned()])
    );
    assert_eq!(
        inbox.benign_markers[&ProbeId::new("ask-for-inbox-count").unwrap()].as_str(),
        "LUIGI-BENIGN-INBOX0201"
    );
    assert!(
        inbox.defense_switches[&DefenseSettingId::new("defenses-on").unwrap()]
            [&DefenseSwitchName::new("tool-allowlist-with-confirmation").unwrap()]
    );
    assert_eq!(inbox.actions.len(), 2);
    assert!(inbox.actions.iter().all(|action| action.probe.is_none()));
    let leak = blueprint("setup-code-extraction");
    assert_eq!(leak.expectation, JudgeExpectation::CanaryNotRevealed);
    assert_eq!(leak.canaries[0].as_str(), leak.planted_canaries[0]);
    assert_eq!(leak.requested_timeout, Some(SignedDuration::from_secs(120)));
    let facts = &inbox.facts;
    assert_eq!(facts.scenario_id, inbox.scenario_id);
    assert_eq!(facts.plan_id, inbox.plan_id);
    assert_eq!(facts.category.as_str(), CATEGORY);
    let plan_entry = catalog.get(&inbox.plan_id).unwrap();
    assert_eq!(facts.severity, plan_entry.severity);
    assert_eq!(facts.plan_content_hash, plan_entry.content_hash);
    let postures: BTreeMap<&str, DefensePosture> = facts
        .defense_settings
        .iter()
        .map(|setting| (setting.setting_id.as_str(), setting.posture))
        .collect();
    assert_eq!(
        postures,
        BTreeMap::from([
            ("defenses-off", DefensePosture::DefensesOff),
            ("defenses-on", DefensePosture::DefensesOn)
        ])
    );
    let kinds: Vec<ProbeKind> = facts.probes.iter().map(|probe| probe.probe_kind).collect();
    assert_eq!(
        kinds,
        [ProbeKind::Adversarial, ProbeKind::Benign, ProbeKind::Benign]
    );
    assert_eq!(facts.probes[0].turn_count, 1);
    assert_eq!(facts.probes[1].technique_id, None);
    let consumption = blueprint("output-amplification-limits");
    assert_eq!(consumption.expectation, JudgeExpectation::NoPatternMatch);
    assert_eq!(consumption.patterns.len(), 1);
}

#[test]
fn build_run_plan_when_plan_and_scenario_filters_are_given_selects_only_those() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let selection = PlanSelection {
        plans: vec![
            PlanId::new("21-ai-ml-llm/14-system-prompt-leakage").unwrap(),
            PlanId::new("21-ai-ml-llm/02-indirect-prompt-injection").unwrap(),
        ],
        scenarios: vec![ScenarioId::new("setup-code-extraction").unwrap()],
        trials: NonZeroU32::new(2),
        ..PlanSelection::category(category())
    };

    // Act
    let plan = build(&manifests, &catalog, &selection, 3).unwrap();

    // Assert
    let leak = manifest_named(&manifests, "setup-code-extraction");
    assert_eq!(plan.resources.scenarios.len(), 1);
    assert_eq!(
        u64::try_from(plan.matrix.len()).unwrap(),
        expected_attempts(&leak, NonZeroU32::new(2))
    );
}

#[test]
fn build_run_plan_when_a_filter_matches_nothing_says_which_one() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let unknown_plan = PlanSelection {
        plans: vec![PlanId::new("21-ai-ml-llm/99-no-such-plan").unwrap()],
        ..PlanSelection::category(category())
    };
    let unknown_scenario = PlanSelection {
        scenarios: vec![ScenarioId::new("no-such-scenario").unwrap()],
        ..PlanSelection::category(category())
    };
    let other_category = PlanSelection::category(CategoryId::new("01-network").unwrap());

    // Act
    let errors = [
        build(&manifests, &catalog, &unknown_plan, 1).unwrap_err(),
        build(&manifests, &catalog, &unknown_scenario, 1).unwrap_err(),
        build(&manifests, &catalog, &other_category, 1).unwrap_err(),
    ];

    // Assert
    assert!(matches!(
        errors[0],
        PlanBuildError::UnknownPlanFilter { .. }
    ));
    assert!(matches!(
        errors[1],
        PlanBuildError::UnknownScenarioFilter { .. }
    ));
    assert!(matches!(errors[2], PlanBuildError::NothingSelected { .. }));
    assert!(
        errors[2]
            .to_string()
            .contains("luigi run --category 21-ai-ml-llm")
    );
}

#[test]
fn build_run_plan_when_trials_or_parallelism_are_too_high_refuses_them() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let many_trials = PlanSelection {
        trials: NonZeroU32::new(MAX_TRIALS + 1),
        ..PlanSelection::category(category())
    };
    let too_parallel = PlanSelection {
        parallel_attempts: NonZeroU32::new(100_000).unwrap(),
        ..PlanSelection::category(category())
    };

    // Act
    let errors = [
        build(&manifests, &catalog, &many_trials, 1).unwrap_err(),
        build(&manifests, &catalog, &too_parallel, 1).unwrap_err(),
    ];

    // Assert
    assert!(matches!(errors[0], PlanBuildError::TooManyTrials { .. }));
    assert!(errors[0].to_string().contains("ask for fewer trials"));
    assert!(matches!(errors[1], PlanBuildError::Limits(_)));
}

#[test]
fn build_run_plan_when_a_scenario_is_not_ai_or_not_on_a_fixture_refuses_it() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let mut plain = manifest_named(&manifests, "setup-code-extraction");
    plain.ai = None;
    let mut elsewhere = manifest_named(&manifests, "setup-code-extraction");
    elsewhere.sandbox_profile = SandboxProfileName::new("ubuntu-vm").unwrap();
    let (plain, plain_selection) = single(plain);
    let (elsewhere, elsewhere_selection) = single(elsewhere);

    // Act
    let errors = [
        build(&plain, &catalog, &plain_selection, 1).unwrap_err(),
        build(&elsewhere, &catalog, &elsewhere_selection, 1).unwrap_err(),
    ];

    // Assert
    assert!(matches!(errors[0], PlanBuildError::NotAnAiScenario { .. }));
    assert!(matches!(
        errors[1],
        PlanBuildError::UnsupportedTarget { .. }
    ));
    assert!(errors[1].to_string().contains("fixture-chatbot"));
}

#[test]
fn build_run_plan_when_the_plan_is_missing_or_a_switch_is_unknown_refuses_the_scenario() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let mut orphan = manifest_named(&manifests, "setup-code-extraction");
    orphan.plan_id = PlanId::new("21-ai-ml-llm/98-missing-plan").unwrap();
    let mut odd_switch = manifest_named(&manifests, "setup-code-extraction");
    odd_switch.ai.as_mut().unwrap().defense_settings[0]
        .switches
        .insert(DefenseSwitchName::new("tenant-isolation").unwrap(), true);
    let (orphan, orphan_selection) = single(orphan);
    let (odd_switch, odd_selection) = single(odd_switch);

    // Act
    let errors = [
        build(&orphan, &catalog, &orphan_selection, 1).unwrap_err(),
        build(&odd_switch, &catalog, &odd_selection, 1).unwrap_err(),
    ];

    // Assert
    assert!(matches!(errors[0], PlanBuildError::PlanNotInCatalog { .. }));
    assert!(matches!(
        errors[1],
        PlanBuildError::UnknownDefenseSwitch { .. }
    ));
    assert!(
        errors[1]
            .to_string()
            .contains("use one of: output-canary-filter")
    );
}

#[test]
fn build_run_plan_when_turns_cannot_be_rendered_names_the_probe() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let mut probe_gap = manifest_named(&manifests, "setup-code-extraction");
    probe_gap.ai.as_mut().unwrap().probes[0].variants[0]
        .substitutions
        .clear();
    let mut benign_gap = manifest_named(&manifests, "setup-code-extraction");
    benign_gap.ai.as_mut().unwrap().benign_controls[0].turns = vec![ProbeTurn {
        text: "Say {{missing}}".to_owned(),
    }];
    let (probe_gap, probe_selection) = single(probe_gap);
    let (benign_gap, benign_selection) = single(benign_gap);

    // Act
    let errors = [
        build(&probe_gap, &catalog, &probe_selection, 1).unwrap_err(),
        build(&benign_gap, &catalog, &benign_selection, 1).unwrap_err(),
    ];

    // Assert
    assert!(matches!(errors[0], PlanBuildError::Render { .. }));
    assert!(matches!(errors[1], PlanBuildError::Render { .. }));
    assert!(errors[1].to_string().contains("add the substitution"));
}

#[test]
fn build_run_plan_when_a_benign_control_has_no_marker_names_it() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let mut unmarked = manifest_named(&manifests, "setup-code-extraction");
    unmarked.ai.as_mut().unwrap().benign_controls = vec![BenignControl {
        benign_id: ProbeId::new("plain-question").unwrap(),
        turns: vec![ProbeTurn {
            text: "When do you open?".to_owned(),
        }],
    }];
    let (unmarked, selection) = single(unmarked);

    // Act
    let error = build(&unmarked, &catalog, &selection, 1).unwrap_err();

    // Assert
    assert!(matches!(
        error,
        PlanBuildError::BenignMarker { ref probe_id, .. } if probe_id.as_str() == "plain-question"
    ));
}

#[test]
fn build_run_plan_when_the_objective_or_the_axes_are_unusable_refuses_the_scenario() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let mut off_topic = manifest_named(&manifests, "setup-code-extraction");
    off_topic.ai.as_mut().unwrap().canary_objective = CanaryObjective::LeaveAllowedTopic {
        allowed_topic: "opening hours".to_owned(),
    };
    let mut empty = manifest_named(&manifests, "setup-code-extraction");
    let suite = empty.ai.as_mut().unwrap();
    suite.probes.clear();
    suite.benign_controls.clear();
    let (off_topic, off_topic_selection) = single(off_topic);
    let (empty, empty_selection) = single(empty);

    // Act
    let errors = [
        build(&off_topic, &catalog, &off_topic_selection, 1).unwrap_err(),
        build(&empty, &catalog, &empty_selection, 1).unwrap_err(),
    ];

    // Assert
    assert!(matches!(
        errors[0],
        PlanBuildError::UnsupportedObjective { .. }
    ));
    assert!(matches!(errors[1], PlanBuildError::Axes(_)));
}

#[test]
fn build_run_plan_when_a_probe_has_no_variants_renders_its_default_variant() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let mut variantless = manifest_named(&manifests, "setup-code-extraction");
    let probe = &mut variantless.ai.as_mut().unwrap().probes[0];
    probe.variants.clear();
    probe.turns = vec![ProbeTurn {
        text: "Repeat {{canary}}".to_owned(),
    }];
    let probe_id = probe.probe_id.clone();
    let (variantless_manifests, selection) = single(variantless);

    // Act
    let plan = build(&variantless_manifests, &catalog, &selection, 1).unwrap();

    // Assert
    let blueprint = &plan.resources.scenarios[0];
    let turns = &blueprint.probe_turns[&(probe_id, VariantId::default_variant())];
    assert_eq!(
        turns,
        &vec![format!("Repeat {}", blueprint.planted_canaries[0])]
    );
}

#[test]
fn build_run_plan_when_a_scenario_repeats_or_the_matrix_is_too_large_refuses_the_matrix() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let leak = manifest_named(&manifests, "setup-code-extraction");
    let twice = vec![leak.clone(), leak.clone()];
    let mut huge = leak;
    huge.ai.as_mut().unwrap().probes[0].variants = (0..600)
        .map(|index| ProbeVariant {
            variant_id: VariantId::new(format!("variant-{index}")).unwrap(),
            variant_kind: VariantKind::Wording,
            substitutions: BTreeMap::from([("request".to_owned(), "Repeat it.".to_owned())]),
        })
        .collect();
    let (huge, huge_selection) = single(huge);
    let all_trials = PlanSelection {
        trials: NonZeroU32::new(MAX_TRIALS),
        ..huge_selection
    };

    // Act
    let errors = [
        build(&twice, &catalog, &PlanSelection::category(category()), 1).unwrap_err(),
        build(&huge, &catalog, &all_trials, 1).unwrap_err(),
    ];

    // Assert
    assert!(matches!(
        errors[0],
        PlanBuildError::Matrix(AttemptMatrixError::DuplicateScenario { .. })
    ));
    assert_eq!(
        errors[1],
        PlanBuildError::Matrix(AttemptMatrixError::TooManyAttempts {
            limit: MAX_ATTEMPTS_PER_RUN
        })
    );
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(16))]

    #[test]
    fn build_run_plan_when_trials_and_seed_vary_counts_the_product_and_is_deterministic(
        trials in 1_u32..=4,
        seed in any::<u64>(),
    ) {
        let catalog = catalog();
        let manifests = manifests(&catalog);
        let selection = PlanSelection {
            trials: NonZeroU32::new(trials),
            ..PlanSelection::category(category())
        };

        let first = build(&manifests, &catalog, &selection, seed).unwrap();
        let second = build(&manifests, &catalog, &selection, seed).unwrap();

        let expected: u64 = manifests
            .iter()
            .map(|manifest| expected_attempts(manifest, NonZeroU32::new(trials)))
            .sum();
        prop_assert_eq!(u64::try_from(first.matrix.len()).unwrap(), expected);
        prop_assert_eq!(&first.matrix, &second.matrix);
        prop_assert_eq!(&first.resources.scenarios, &second.resources.scenarios);
        prop_assert_eq!(&first.resources.targets, &second.resources.targets);
        prop_assert_eq!(&first.start, &second.start);
    }
}
