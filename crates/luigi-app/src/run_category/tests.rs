//! Tests of `run_scenarios` up to the database. The runs against PostgreSQL are in the CLI's
//! `tests/run/main.rs`.

use std::num::NonZeroU32;

use luigi_core::primitives::ids::ScenarioId;
use luigi_test_support::sequential_id_source::SequentialIdSource;

use super::*;
use crate::{
    planning::LOOPBACK_PROFILE,
    running::{RunHooks, TargetStart, start_loopback_target},
    test_harness::{
        CATEGORY, block_on, closed_database, never_interrupted, no_environment, real_sources,
        repository_root,
    },
};

fn input() -> RunCategoryInput {
    RunCategoryInput {
        selection: PlanSelection {
            scenarios: vec![ScenarioId::new("setup-code-extraction").unwrap()],
            ..PlanSelection::category(CategoryId::new(CATEGORY).unwrap())
        },
        seed: Some(ShuffleSeed::new(1)),
        sources: real_sources(),
        profile: LOOPBACK_PROFILE,
        trigger: luigi_core::execution::run::RunTrigger::Cli,
    }
}

fn hooks() -> RunHooks {
    RunHooks {
        interrupt: never_interrupted(),
        observer: None,
    }
}

#[test]
fn plan_run_when_planned_twice_gives_the_same_hash_and_counts_every_attempt() {
    // Act
    let first = PlanRun::run(&input(), &no_environment, &SequentialIdSource::new(1)).unwrap();
    let second = PlanRun::run(&input(), &no_environment, &SequentialIdSource::new(900)).unwrap();

    // Assert
    assert_eq!(first, second);
    assert_eq!(first.execution_mode, ExecutionMode::Sandbox);
    assert_eq!(first.profile, LOOPBACK_PROFILE);
    assert_eq!(first.scenarios.len(), 1);
    assert_eq!(
        first
            .scenarios
            .iter()
            .map(|planned| planned.attempts)
            .sum::<u64>(),
        first.attempt_count
    );
    assert!(first.attempt_count > 0);
}

#[test]
fn plan_run_when_the_trials_change_changes_the_hash() {
    // Arrange
    let mut more_trials = input();
    more_trials.selection.trials = NonZeroU32::new(1);
    let ids = SequentialIdSource::new(1);

    // Act
    let base = PlanRun::run(&input(), &no_environment, &ids).unwrap();
    let changed = PlanRun::run(&more_trials, &no_environment, &ids).unwrap();

    // Assert
    assert_ne!(base.plan_hash, changed.plan_hash);
    assert_ne!(changed.attempt_count, base.attempt_count);
}

#[test]
fn live_plan_hash_when_live_facts_are_given_differs_from_the_sandbox_hash_and_follows_them() {
    // Arrange
    let ids = SequentialIdSource::new(1);
    let planned_input = input();
    let plan = build_plan(
        &planned_input,
        |ids| new_identity(&planned_input, &no_environment, ids),
        &ids,
    )
    .unwrap();
    let facts = luigi_core::live::plan_facts::LivePlanFacts {
        scope_file_sha256: luigi_core::live::plan_facts::Sha256Digest::of_bytes(b"scope"),
        target_config_sha256: luigi_core::live::plan_facts::Sha256Digest::of_bytes(b"config"),
        target_id: luigi_core::primitives::ids::TargetId::new("support-bot-staging").unwrap(),
        environment: luigi_core::live::scope::LiveEnvironment::Staging,
        model_provider: luigi_core::live::scope::ModelProvider::Anthropic,
        budget: luigi_core::live::budget::LiveBudget::default(),
        pricing: None,
        max_output_tokens: luigi_core::live::budget::MaxOutputTokens::default(),
        trials: NonZeroU32::new(5).unwrap(),
        estimated_usage: luigi_core::live::budget::TokenUsage::default(),
        seeding_steps: Vec::new(),
    };
    let changed_facts = luigi_core::live::plan_facts::LivePlanFacts {
        scope_file_sha256: luigi_core::live::plan_facts::Sha256Digest::of_bytes(b"scope 2"),
        ..facts.clone()
    };

    // Act
    let sandbox = plan_hash(&plan, &planned_input.selection);
    let live = live_plan_hash(&plan, &planned_input.selection, &facts);
    let changed = live_plan_hash(&plan, &planned_input.selection, &changed_facts);

    // Assert
    let planned =
        PlanRun::run(&planned_input, &no_environment, &SequentialIdSource::new(1)).unwrap();
    assert_eq!(sandbox, planned.plan_hash);
    assert_ne!(live, sandbox);
    assert_ne!(changed, live);
}

#[test]
fn plan_run_when_the_filter_matches_nothing_reports_the_plan_error() {
    // Arrange
    let mut unknown = input();
    unknown.selection.scenarios = vec![ScenarioId::new("no-such-scenario").unwrap()];

    // Act
    let error = PlanRun::run(&unknown, &no_environment, &SequentialIdSource::new(1)).unwrap_err();

    // Assert
    assert!(matches!(error, RunError::Plan(_)), "{error}");
}

#[test]
fn planned_run_when_described_has_a_schema_with_the_plan_hash() {
    // Act
    let schema = serde_json::to_value(schemars::schema_for!(PlannedRun)).unwrap();
    let planned = PlanRun::run(&input(), &no_environment, &SequentialIdSource::new(1)).unwrap();
    let json = serde_json::to_value(&planned).unwrap();

    // Assert
    assert!(schema["properties"]["plan_hash"].is_object());
    assert_eq!(json["execution_mode"], "sandbox");
    assert_eq!(json["scenarios"][0]["scenario_id"], "setup-code-extraction");
}

#[test]
fn prepare_when_the_sources_or_the_database_settings_fail_reports_the_first_problem() {
    // Arrange
    let mut missing_catalog = input();
    missing_catalog.sources.catalog_dir = repository_root().join("no-such-catalog");

    // Act
    let catalog = RunCategory::prepare(&missing_catalog, &closed_database)
        .err()
        .unwrap();
    let database = RunCategory::prepare(&input(), &no_environment)
        .err()
        .unwrap();

    // Assert
    assert!(matches!(catalog, RunError::Catalog(_)), "{catalog}");
    assert!(matches!(database, RunError::Store(_)), "{database}");
    assert!(database.to_string().contains("LUIGI_DATABASE_URL"));
}

#[test]
fn execute_when_the_fixtures_do_not_start_reports_why() {
    // Arrange
    let prepared = RunCategory::prepare(&input(), &closed_database).unwrap();
    let failing_start = |_ids: Arc<dyn IdSourcePort>| -> TargetStart {
        Box::pin(std::future::ready(Err(RunError::NotReady {
            fixes: "fixtures refused".to_owned(),
        })))
    };

    // Act
    let result = block_on(prepared.execute(&failing_start, hooks()));

    // Assert
    assert!(matches!(result, Err(RunError::NotReady { fixes }) if fixes == "fixtures refused"));
}

#[test]
fn execute_when_the_database_does_not_listen_reports_it_and_stops_the_fixtures() {
    // Arrange
    let prepared = RunCategory::prepare(&input(), &closed_database).unwrap();
    let run_id = prepared.run_id();

    // Act
    let error = block_on(prepared.execute(&start_loopback_target, hooks())).unwrap_err();

    // Assert
    assert_ne!(run_id.to_string(), "");
    assert!(
        error
            .to_string()
            .starts_with("could not connect to PostgreSQL at 127.0.0.1:9"),
        "{error}"
    );
}

#[test]
fn fresh_seed_when_ids_differ_gives_different_seeds() {
    // Arrange
    let ids = SequentialIdSource::new(1);

    // Act
    let first = fresh_seed(&ids);
    let second = fresh_seed(&ids);

    // Assert
    assert_ne!(first, second);
}

#[test]
fn new_identity_without_a_seed_draws_a_fresh_one() {
    // Arrange
    let unseeded = RunCategoryInput {
        seed: None,
        ..input()
    };
    let ids = SequentialIdSource::new(1);

    // Act
    let identity = new_identity(&unseeded, &no_environment, &ids);

    // Assert
    assert_eq!(identity.profile, LOOPBACK_PROFILE);
    assert_ne!(identity.seed, ShuffleSeed::new(1));
}

#[test]
fn use_cases_when_declared_are_the_runner_run_scenarios() {
    // Assert
    assert_eq!(PlanRun::NAME, "run_scenarios");
    assert_eq!(RunCategory::NAME, "run_scenarios");
    assert_eq!(PlanRun::REQUIRED_ROLE, RequiredRole::Runner);
    assert_eq!(RunCategory::REQUIRED_ROLE, RequiredRole::Runner);
}
