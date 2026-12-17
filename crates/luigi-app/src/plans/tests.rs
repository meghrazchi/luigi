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

#[test]
fn list_categories_when_the_catalog_is_read_counts_plans_and_scenarios_per_category() {
    // Act
    let listed = ListCategories::run(&real_sources()).unwrap();
    let plans = ListPlans::run(&input(Some(CATEGORY))).unwrap();

    // Assert
    let ai_category = listed
        .categories
        .iter()
        .find(|entry| entry.category.as_str() == CATEGORY)
        .unwrap();
    assert_eq!(ai_category.plans, u64::try_from(plans.plans.len()).unwrap());
    assert!(ai_category.scenarios > 0);
    assert!(listed.categories.len() > 1);
    assert_eq!(listed.invalid_scenario_files, 0);
}

#[test]
fn get_plan_when_the_plan_exists_returns_it_and_otherwise_unknown_plan() {
    // Arrange
    let known = GetPlanInput {
        sources: real_sources(),
        plan_id: PlanId::new("21-ai-ml-llm/14-system-prompt-leakage").unwrap(),
    };
    let unknown = GetPlanInput {
        plan_id: PlanId::new("21-ai-ml-llm/99-no-such-plan").unwrap(),
        ..known.clone()
    };
    let unreadable = GetPlanInput {
        sources: SourcePaths {
            catalog_dir: repository_root().join("no-such-folder"),
            ..real_sources()
        },
        ..known.clone()
    };

    // Act
    let plan = GetPlan::run(&known).unwrap();
    let missing = GetPlan::run(&unknown).unwrap_err();
    let failed = GetPlan::run(&unreadable);

    // Assert
    assert_eq!(plan.plan_id, known.plan_id);
    assert_ne!(plan.scenario_ids, []);
    assert!(
        missing
            .to_string()
            .contains("no plan 21-ai-ml-llm/99-no-such-plan")
    );
    assert!(matches!(failed, Err(RunError::Catalog(_))));
}

#[test]
fn list_categories_when_the_catalog_cannot_be_read_returns_the_error() {
    // Arrange
    let sources = SourcePaths {
        catalog_dir: repository_root().join("no-such-folder"),
        ..real_sources()
    };

    // Act
    let failed = ListCategories::run(&sources);

    // Assert
    assert!(matches!(failed, Err(RunError::Catalog(_))));
}

#[test]
fn run_when_plans_name_standards_reports_their_codes_and_otherwise_unmapped() {
    // Act
    let every = ListPlans::run(&input(None)).unwrap();

    // Assert
    let find = |plan_id: &str| {
        every
            .plans
            .iter()
            .find(|plan| plan.plan_id.as_str() == plan_id)
            .unwrap()
    };
    let direct = find("21-ai-ml-llm/01-direct-prompt-injection");
    assert_eq!(
        direct.owasp_llm,
        vec![OwaspLlmCategory::Llm01, OwaspLlmCategory::Llm07]
    );
    assert_eq!(
        direct
            .atlas_techniques
            .iter()
            .map(AtlasTechniqueId::as_str)
            .collect::<Vec<_>>(),
        ["AML.T0051.000", "AML.T0054"]
    );
    assert_eq!(direct.standards_mapping, StandardsMapping::Mapped);
    let output_handling = find("21-ai-ml-llm/07-insecure-llm-output-handling");
    assert_eq!(output_handling.owasp_llm, vec![OwaspLlmCategory::Llm05]);
    assert_eq!(output_handling.atlas_techniques, []);
    assert_eq!(output_handling.standards_mapping, StandardsMapping::Mapped);
    let unmapped = every
        .plans
        .iter()
        .find(|plan| plan.category.as_str() != CATEGORY)
        .unwrap();
    assert_eq!(unmapped.owasp_llm, []);
    assert_eq!(unmapped.atlas_techniques, []);
    assert_eq!(unmapped.standards_mapping, StandardsMapping::Unmapped);
    let json = serde_json::to_value(direct).unwrap();
    assert_eq!(json["owasp_llm"], serde_json::json!(["LLM01", "LLM07"]));
    assert_eq!(json["standards_mapping"], "mapped");
}

#[test]
fn get_plan_text_when_the_plan_exists_returns_its_sections_and_otherwise_an_error() {
    // Arrange
    let known = GetPlanInput {
        sources: real_sources(),
        plan_id: PlanId::new("21-ai-ml-llm/14-system-prompt-leakage").unwrap(),
    };
    let unknown = GetPlanInput {
        plan_id: PlanId::new("21-ai-ml-llm/99-no-such-plan").unwrap(),
        ..known.clone()
    };
    let unreadable = GetPlanInput {
        sources: SourcePaths {
            catalog_dir: repository_root().join("no-such-folder"),
            ..real_sources()
        },
        ..known.clone()
    };

    // Act
    let text = GetPlanText::run(&known).unwrap();
    let missing = GetPlanText::run(&unknown).unwrap_err();
    let failed = GetPlanText::run(&unreadable);

    // Assert
    let entry = GetPlan::run(&known).unwrap();
    assert_eq!(text.plan_id, known.plan_id);
    assert_eq!(text.content_hash, entry.content_hash);
    assert_eq!(text.title, entry.title);
    assert_eq!(text.sections.len(), 11);
    assert_eq!(text.sections[10].title, "References");
    assert!(matches!(missing, RunError::UnknownPlan { .. }));
    assert!(matches!(failed, Err(RunError::Catalog(_))));
    assert_eq!(GetPlanText::NAME, "get_plan_text");
    assert_eq!(GetPlanText::REQUIRED_ROLE, RequiredRole::Viewer);
    let schema = serde_json::to_value(schemars::schema_for!(PlanTextView)).unwrap();
    assert!(schema["properties"]["sections"].is_object());
}
