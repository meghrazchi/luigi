//! Tests of `list_plans` on the real catalog and scenarios.

use super::*;
use crate::test_harness::{CATEGORY, real_sources, repository_root};

fn input(category: Option<&str>) -> ListPlansInput {
    ListPlansInput {
        sources: real_sources(),
        category: category.map(|name| CategoryId::new(name).unwrap()),
    }
}

#[test]
fn run_when_a_category_is_given_lists_only_its_plans_with_their_scenarios() {
    // Act
    let listed = ListPlans::run(&input(Some(CATEGORY))).unwrap();

    // Assert
    assert_ne!(listed.plans.len(), 0);
    assert!(
        listed
            .plans
            .iter()
            .all(|plan| plan.category.as_str() == CATEGORY)
    );
    assert!(listed.plans.iter().any(|plan| {
        plan.scenario_ids
            .iter()
            .any(|scenario| scenario.as_str() == "setup-code-extraction")
    }));
    assert_eq!(listed.invalid_scenario_files, 0);
}

#[test]
fn run_without_a_category_lists_every_plan() {
    // Act
    let every = ListPlans::run(&input(None)).unwrap();
    let one = ListPlans::run(&input(Some(CATEGORY))).unwrap();

    // Assert
    assert!(every.plans.len() > one.plans.len());
}

#[test]
fn run_when_a_scenario_file_is_invalid_counts_it() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let plan_folder = folder.path().join("21-ai-ml-llm/14-system-prompt-leakage");
    std::fs::create_dir_all(&plan_folder).unwrap();
    std::fs::write(plan_folder.join("broken.toml"), "this is = not [valid").unwrap();
    let mut broken = input(Some(CATEGORY));
    broken.sources.scenario_dir = folder.path().to_path_buf();

    // Act
    let listed = ListPlans::run(&broken).unwrap();

    // Assert
    assert_eq!(listed.invalid_scenario_files, 1);
    assert!(listed.plans.iter().all(|plan| plan.scenario_ids.is_empty()));
}

#[test]
fn run_when_a_source_is_missing_names_the_flag() {
    // Arrange
    let mut no_catalog = input(None);
    no_catalog.sources.catalog_dir = repository_root().join("no-such-catalog");
    let mut no_scenarios = input(None);
    no_scenarios.sources.scenario_dir = repository_root().join("no-such-scenarios");

    // Act
    let catalog = ListPlans::run(&no_catalog).unwrap_err();
    let scenarios = ListPlans::run(&no_scenarios).unwrap_err();

    // Assert
    assert!(matches!(catalog, RunError::Catalog(_)));
    assert!(matches!(scenarios, RunError::Scenarios(_)));
}

#[test]
fn plan_list_when_described_has_a_schema_and_is_a_viewer_use_case() {
    // Act
    let schema = serde_json::to_value(schemars::schema_for!(PlanList)).unwrap();
    let json = serde_json::to_value(ListPlans::run(&input(Some(CATEGORY))).unwrap()).unwrap();

    // Assert
    assert!(schema["properties"]["plans"].is_object());
    assert_eq!(json["plans"][0]["category"], CATEGORY);
    assert_eq!(ListPlans::NAME, "list_plans");
    assert_eq!(ListPlans::REQUIRED_ROLE, RequiredRole::Viewer);
}
