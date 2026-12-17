//! Tests of `luigi plans` on a fixed plan list and on the repository's catalog.

use luigi_app::plans::{PlanEntry, StandardsMapping};
use luigi_core::{
    plans::{
        severity::Severity,
        standards::{AtlasTechniqueId, OwaspLlmCategory},
    },
    primitives::{
        content_hash::ContentHash,
        ids::{CategoryId, PlanId, ScenarioId},
    },
};

use super::*;
use crate::{
    arguments::SourceArguments,
    test_harness::{
        FailAfter, assert_fails_at_every_offset, luigi_without_database, repository_root,
    },
};

fn plan(plan_id: &str, title: &str, scenarios: &[&str]) -> PlanEntry {
    let (owasp_llm, atlas_techniques, standards_mapping) = match scenarios.len() {
        0 => (Vec::new(), Vec::new(), StandardsMapping::Unmapped),
        1 => (
            vec![OwaspLlmCategory::Llm05],
            Vec::new(),
            StandardsMapping::Mapped,
        ),
        _ => (
            vec![OwaspLlmCategory::Llm01, OwaspLlmCategory::Llm07],
            vec![
                AtlasTechniqueId::new("AML.T0051.000").unwrap(),
                AtlasTechniqueId::new("AML.T0054").unwrap(),
            ],
            StandardsMapping::Mapped,
        ),
    };
    PlanEntry {
        owasp_llm,
        atlas_techniques,
        standards_mapping,
        plan_id: PlanId::new(plan_id).unwrap(),
        category: CategoryId::new("21-ai-ml-llm").unwrap(),
        category_name: "AI, ML and LLM".to_owned(),
        title: title.to_owned(),
        severity: Severity::High,
        content_hash: ContentHash::of_text(plan_id),
        scenario_ids: scenarios
            .iter()
            .map(|scenario| ScenarioId::new(*scenario).unwrap())
            .collect(),
    }
}

fn list(invalid_scenario_files: u64) -> PlanList {
    PlanList {
        plans: vec![
            plan(
                "21-ai-ml-llm/01-direct-prompt-injection",
                "Direct prompt injection",
                &["prompt-override", "prompt-override-multi-turn"],
            ),
            plan(
                "21-ai-ml-llm/07-insecure-llm-output-handling",
                "Insecure LLM output handling",
                &["inert-marker-tag-rendering"],
            ),
            plan(
                "21-ai-ml-llm/14-system-prompt-leakage",
                "System prompt leakage",
                &[],
            ),
        ],
        invalid_scenario_files,
    }
}

fn rendered(list: &PlanList, format: OutputFormat) -> String {
    let mut out = Vec::new();
    render_plans(list, format, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

fn arguments(scenario_dir: &str, format: OutputFormat) -> PlansArguments {
    PlansArguments {
        category: Some(CategoryId::new("21-ai-ml-llm").unwrap()),
        sources: SourceArguments {
            scenario_dir: repository_root().join(scenario_dir),
            catalog_dir: repository_root().join("docs/attacks"),
        },
        format,
    }
}

#[test]
fn render_plans_when_plans_are_listed_as_a_table_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(&list(0), OutputFormat::Table));
}

#[test]
fn render_plans_when_plans_are_listed_as_json_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(&list(0), OutputFormat::Json));
}

#[test]
fn render_plans_when_scenario_files_failed_says_how_many() {
    // Act
    let table = rendered(&list(2), OutputFormat::Table);

    // Assert
    assert!(table.ends_with("2 scenario file(s) failed to load and are not listed.\n"));
}

#[test]
fn render_plans_when_the_output_breaks_fails() {
    for format in [OutputFormat::Table, OutputFormat::Json] {
        assert_fails_at_every_offset(|out| render_plans(&list(1), format, out));
    }
}

#[test]
fn run_plans_when_the_catalog_is_read_lists_the_category_and_its_scenarios() {
    // Arrange
    let (mut out, mut err) = (Vec::new(), Vec::new());

    // Act
    let code = run_plans(
        &arguments("scenarios", OutputFormat::Json),
        &mut out,
        &mut err,
    )
    .unwrap();

    // Assert
    assert_eq!(code, SUCCESS);
    let listed: serde_json::Value = serde_json::from_slice(&out).unwrap();
    let plans = listed["plans"].as_array().unwrap();
    assert!(plans.iter().all(|plan| plan["category"] == "21-ai-ml-llm"));
    assert!(
        plans
            .iter()
            .any(|plan| !plan["scenario_ids"].as_array().unwrap().is_empty())
    );
}

#[test]
fn run_plans_when_the_scenario_folder_is_missing_says_which() {
    // Arrange
    let (mut out, mut err) = (Vec::new(), Vec::new());

    // Act
    let code = run_plans(
        &arguments("missing-scenarios", OutputFormat::Table),
        &mut out,
        &mut err,
    )
    .unwrap();

    // Assert
    assert_eq!(code, CHECK_FAILED);
    assert!(
        String::from_utf8(err)
            .unwrap()
            .contains("missing-scenarios")
    );
    assert_eq!(out, b"");
}

#[test]
fn execute_when_plans_is_called_lists_the_catalog() {
    // Arrange
    let scenario_dir = repository_root().join("scenarios").display().to_string();
    let catalog_dir = repository_root().join("docs/attacks").display().to_string();

    // Act
    let (code, out, err) = luigi_without_database(&[
        "plans",
        "--category",
        "21-ai-ml-llm",
        "--scenario-dir",
        &scenario_dir,
        "--catalog-dir",
        &catalog_dir,
    ]);

    // Assert
    assert_eq!(code, SUCCESS, "{err}");
    assert!(
        out.contains("21-ai-ml-llm/14-system-prompt-leakage"),
        "{out}"
    );
}

#[test]
fn run_plans_when_the_error_output_breaks_returns_an_error() {
    // Arrange
    let missing = arguments("missing-scenarios", OutputFormat::Table);

    // Act
    let written = run_plans(&missing, &mut Vec::new(), &mut FailAfter { remaining: 0 });

    // Assert
    assert!(written.is_err());
}
