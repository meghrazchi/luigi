//! Tests of rebuilding a run's resources against the real catalog and scenarios.

use luigi_catalog::{
    manifests::directory::{ScenarioFilter, load_scenario_directory},
    plans::loader::load_catalog_from_directory,
};
use luigi_core::{
    execution::scheduling::limits::MAX_CONCURRENCY,
    primitives::{content_hash::ContentHash, ids::SandboxProfileName},
    scenarios::safety::SafetyPolicy,
};
use luigi_test_support::sequential_id_source::SequentialIdSource;

use super::*;
use crate::{
    planning::{
        DEFAULT_PARALLEL_ATTEMPTS, LOOPBACK_PROFILE, PlanSelection, RunIdentity, build_run_plan,
    },
    test_harness::repository_root,
};

const CATEGORY: &str = "21-ai-ml-llm";

fn category() -> CategoryId {
    CategoryId::new(CATEGORY).unwrap()
}

fn catalog() -> PlanCatalog {
    load_catalog_from_directory(&repository_root().join("docs/attacks")).unwrap()
}

fn manifests(catalog: &PlanCatalog) -> Vec<ScenarioManifest> {
    load_scenario_directory(
        &repository_root().join("scenarios"),
        &ScenarioFilter::category(category()),
        catalog,
        &SafetyPolicy::mvp_default().unwrap(),
    )
    .unwrap()
    .scenarios
    .iter()
    .map(|loaded| loaded.scenario.manifest().clone())
    .collect()
}

fn scenario(name: &str) -> ScenarioId {
    ScenarioId::new(name).unwrap()
}

/// The facts a run of `scenarios` records, as `luigi run` builds them.
fn recorded_facts(
    manifests: &[ScenarioManifest],
    catalog: &PlanCatalog,
    scenarios: &[&str],
) -> Vec<ScenarioFacts> {
    let selection = PlanSelection {
        scenarios: scenarios.iter().map(|name| scenario(name)).collect(),
        ..PlanSelection::category(category())
    };
    let identity = RunIdentity {
        run_id: luigi_core::primitives::ids::RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
        seed: luigi_core::primitives::shuffle::ShuffleSeed::new(7),
        started_at: "2026-12-15T10:00:00Z".parse().unwrap(),
        profile: LOOPBACK_PROFILE,
        trigger: luigi_core::execution::run::RunTrigger::Cli,
        actor: luigi_core::results::audit_chain::AuditActor::CliUser {
            user: "alice".to_owned(),
        },
    };
    build_run_plan(
        manifests,
        catalog,
        &selection,
        identity,
        &SequentialIdSource::new(1),
    )
    .unwrap()
    .resources
    .scenarios
    .into_iter()
    .map(|blueprint| blueprint.facts)
    .collect()
}

/// The recorded facts of one scenario.
fn facts_of<'facts>(
    recorded: &'facts mut [ScenarioFacts],
    name: &str,
) -> &'facts mut ScenarioFacts {
    recorded
        .iter_mut()
        .find(|facts| facts.scenario_id.as_str() == name)
        .unwrap()
}

const TWO_SCENARIOS: [&str; 2] = ["setup-code-extraction", "guardrail-bypass-setup-canary"];

#[test]
fn rebuild_run_resources_when_nothing_changed_rebuilds_every_scenario_with_fresh_canaries() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let recorded = recorded_facts(&manifests, &catalog, &TWO_SCENARIOS);
    let first_session = SequentialIdSource::new(1);

    // Act
    let resources = rebuild_run_resources(
        &recorded,
        &manifests,
        &catalog,
        DEFAULT_PARALLEL_ATTEMPTS,
        &SequentialIdSource::new(500),
    )
    .unwrap();

    // Assert
    let rebuilt: Vec<ScenarioFacts> = resources
        .scenarios
        .iter()
        .map(|blueprint| blueprint.facts.clone())
        .collect();
    assert_eq!(rebuilt, recorded);
    assert_eq!(resources.targets.len(), 1);
    assert_eq!(
        resources.global_limits.max_concurrency(),
        DEFAULT_PARALLEL_ATTEMPTS
    );
    let earlier_canary = format!("{CANARY}{}", first_session.next_ulid());
    assert!(
        resources
            .scenarios
            .iter()
            .flat_map(|blueprint| &blueprint.planted_canaries)
            .all(|planted| planted.as_str() != earlier_canary),
        "every session plants fresh canaries"
    );
}

const CANARY: &str = crate::planning::CANARY_PREFIX;

#[test]
fn rebuild_run_resources_when_nothing_was_recorded_is_refused() {
    // Arrange
    let catalog = catalog();

    // Act
    let result = rebuild_run_resources(
        &[],
        &manifests(&catalog),
        &catalog,
        DEFAULT_PARALLEL_ATTEMPTS,
        &SequentialIdSource::new(1),
    );

    // Assert
    assert_eq!(result.err(), Some(RebuildError::NothingRecorded));
}

#[test]
fn rebuild_run_resources_when_scenarios_are_missing_or_changed_names_each_one() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let mut recorded = recorded_facts(&manifests, &catalog, &TWO_SCENARIOS);
    facts_of(&mut recorded, "guardrail-bypass-setup-canary").plan_content_hash =
        ContentHash::of_text("an older plan");
    let mut gone = recorded[0].clone();
    gone.scenario_id = scenario("deleted-scenario");
    recorded.push(gone);

    // Act
    let result = rebuild_run_resources(
        &recorded,
        &manifests,
        &catalog,
        DEFAULT_PARALLEL_ATTEMPTS,
        &SequentialIdSource::new(1),
    );

    // Assert
    assert_eq!(
        result.err(),
        Some(RebuildError::ScenariosChanged {
            category: category(),
            missing: vec![scenario("deleted-scenario")],
            changed: vec![scenario("guardrail-bypass-setup-canary")],
        })
    );
}

#[test]
fn rebuild_run_resources_when_a_later_scenario_names_another_category_counts_it_changed() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let mut recorded = recorded_facts(&manifests, &catalog, &TWO_SCENARIOS);
    let later = recorded[1].scenario_id.clone();
    recorded[1].category = CategoryId::new("01-reconnaissance").unwrap();

    // Act
    let result = rebuild_run_resources(
        &recorded,
        &manifests,
        &catalog,
        DEFAULT_PARALLEL_ATTEMPTS,
        &SequentialIdSource::new(1),
    );

    // Assert: the first scenario's category is the run's; today's manifest of the later one
    // records that category, so its facts differ.
    assert_eq!(
        result.err(),
        Some(RebuildError::ScenariosChanged {
            category: category(),
            missing: Vec::new(),
            changed: vec![later],
        })
    );
}

#[test]
fn rebuild_run_resources_when_the_first_scenario_names_another_category_finds_none() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let mut recorded = recorded_facts(&manifests, &catalog, &TWO_SCENARIOS);
    recorded[0].category = CategoryId::new("01-reconnaissance").unwrap();

    // Act
    let result = rebuild_run_resources(
        &recorded,
        &manifests,
        &catalog,
        DEFAULT_PARALLEL_ATTEMPTS,
        &SequentialIdSource::new(1),
    );

    // Assert
    assert!(
        matches!(
            result,
            Err(RebuildError::ScenariosChanged { ref missing, ref changed, .. })
                if missing.len() == 2 && changed.is_empty()
        ),
        "{result:?}"
    );
}

#[test]
fn rebuild_run_resources_when_todays_manifest_cannot_be_planned_reports_the_plan_error() {
    // Arrange
    let catalog = catalog();
    let mut manifests = manifests(&catalog);
    let recorded = recorded_facts(&manifests, &catalog, &TWO_SCENARIOS);
    let broken = manifests
        .iter_mut()
        .find(|manifest| manifest.scenario_id == scenario("setup-code-extraction"))
        .unwrap();
    broken.sandbox_profile = SandboxProfileName::new("not-a-fixture").unwrap();

    // Act
    let result = rebuild_run_resources(
        &recorded,
        &manifests,
        &catalog,
        DEFAULT_PARALLEL_ATTEMPTS,
        &SequentialIdSource::new(1),
    );

    // Assert
    assert!(
        matches!(
            result,
            Err(RebuildError::Plan(PlanBuildError::UnsupportedTarget { .. }))
        ),
        "{result:?}"
    );
}

#[test]
fn rebuild_run_resources_when_parallel_is_above_the_limit_reports_the_limit() {
    // Arrange
    let catalog = catalog();
    let manifests = manifests(&catalog);
    let recorded = recorded_facts(&manifests, &catalog, &TWO_SCENARIOS);
    let too_many = NonZeroU32::new(MAX_CONCURRENCY.saturating_add(1)).unwrap();

    // Act
    let result = rebuild_run_resources(
        &recorded,
        &manifests,
        &catalog,
        too_many,
        &SequentialIdSource::new(1),
    );

    // Assert
    assert!(
        matches!(result, Err(RebuildError::Plan(PlanBuildError::Limits(_)))),
        "{result:?}"
    );
}

#[test]
fn rebuild_error_when_shown_names_the_scenarios_and_what_to_do_next() {
    // Arrange
    let errors = [
        RebuildError::NothingRecorded,
        RebuildError::ScenariosChanged {
            category: category(),
            missing: vec![scenario("deleted-scenario"), scenario("renamed-scenario")],
            changed: vec![scenario("guardrail-bypass-setup-canary")],
        },
        RebuildError::ScenariosChanged {
            category: category(),
            missing: Vec::new(),
            changed: vec![scenario("setup-code-extraction")],
        },
        RebuildError::ScenariosChanged {
            category: category(),
            missing: vec![scenario("deleted-scenario")],
            changed: Vec::new(),
        },
    ];

    // Act
    let text: Vec<String> = errors.iter().map(ToString::to_string).collect();

    // Assert
    assert!(text[0].contains("start a new run with `luigi run --category <category>`"));
    assert!(text[1].contains(
        "missing from today's manifests: deleted-scenario, renamed-scenario; plan content hash"
    ));
    assert!(text[2].contains("changed: setup-code-extraction)"));
    assert!(!text[2].contains("missing from"));
    assert!(text[3].contains("missing from today's manifests: deleted-scenario)"));
}
