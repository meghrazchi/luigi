//! Tests of `luigi plans` on a fixed plan list and on the repository's catalog.

use luigi_app::plans::{PlanEntry, PlanTextView, StandardsMapping};
use luigi_catalog::plans::text::{
    ListItem, PlanTextSection, TableCell, TextBlock, TextLink, TextSpan,
};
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
        plan_id: None,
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

fn span(text: &str, link: Option<TextLink>) -> TextSpan {
    TextSpan {
        text: text.to_owned(),
        strong: false,
        emphasis: false,
        code: false,
        link,
    }
}

fn paragraph(text: &str) -> TextBlock {
    TextBlock::Paragraph {
        spans: vec![span(text, None)],
    }
}

fn plan_text_view() -> PlanTextView {
    let cell = |text: &str| TableCell {
        spans: vec![span(text, None)],
    };
    PlanTextView {
        plan_id: PlanId::new("21-ai-ml-llm/14-system-prompt-leakage").unwrap(),
        content_hash: ContentHash::of_text("plan"),
        title: "System prompt leakage".to_owned(),
        sections: vec![
            PlanTextSection {
                number: 1,
                title: "Summary".to_owned(),
                blocks: vec![
                    TextBlock::Heading {
                        level: 3,
                        spans: vec![span("Phase 1", None)],
                    },
                    TextBlock::Paragraph {
                        spans: vec![
                            span("See ", None),
                            span(
                                "OWASP",
                                Some(TextLink::Web {
                                    url: "https://genai.owasp.org/".to_owned(),
                                }),
                            ),
                            span(" and ", None),
                            span(
                                "direct injection",
                                Some(TextLink::Plan {
                                    plan_id: PlanId::new("21-ai-ml-llm/01-direct-prompt-injection")
                                        .unwrap(),
                                }),
                            ),
                            span(".\nNext line.", None),
                        ],
                    },
                    TextBlock::List {
                        start: None,
                        items: vec![
                            ListItem {
                                blocks: vec![paragraph("Keep secrets out.")],
                            },
                            ListItem {
                                blocks: vec![
                                    paragraph("Check outputs."),
                                    TextBlock::List {
                                        start: Some(9),
                                        items: vec![
                                            ListItem {
                                                blocks: vec![paragraph("canary")],
                                            },
                                            ListItem {
                                                blocks: vec![paragraph("moderation")],
                                            },
                                        ],
                                    },
                                ],
                            },
                        ],
                    },
                ],
            },
            PlanTextSection {
                number: 5,
                title: "Defensive controls".to_owned(),
                blocks: vec![
                    TextBlock::Table {
                        header: vec![cell("Layer"), cell("Control")],
                        rows: vec![vec![cell("Output"), cell("Canary strings")]],
                    },
                    TextBlock::Code {
                        language: Some("toml".to_owned()),
                        text: "limit = 1\nmode = \"block\"\n".to_owned(),
                    },
                    TextBlock::Quote {
                        blocks: vec![paragraph("Assume the prompt leaks.")],
                    },
                    TextBlock::Rule,
                ],
            },
        ],
    }
}

fn rendered_text(format: OutputFormat) -> String {
    let mut out = Vec::new();
    render_plan_text(&plan_text_view(), format, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn render_plan_text_when_shown_as_text_matches_the_snapshot() {
    insta::assert_snapshot!(rendered_text(OutputFormat::Table));
}

#[test]
fn render_plan_text_when_shown_as_json_has_the_typed_blocks() {
    // Act
    let json: serde_json::Value = serde_json::from_str(&rendered_text(OutputFormat::Json)).unwrap();

    // Assert
    assert_eq!(json["sections"][0]["blocks"][0]["kind"], "heading");
    assert_eq!(
        json["sections"][0]["blocks"][1]["spans"][1]["link"]["kind"],
        "web"
    );
    assert_eq!(json["sections"][1]["blocks"][3]["kind"], "rule");
}

#[test]
fn render_plan_text_when_the_output_breaks_fails() {
    for format in [OutputFormat::Table, OutputFormat::Json] {
        assert_fails_at_every_offset(|out| render_plan_text(&plan_text_view(), format, out));
    }
}

#[test]
fn run_plans_when_a_plan_is_named_prints_its_text_or_says_it_is_unknown() {
    // Arrange
    let mut known = arguments("scenarios", OutputFormat::Table);
    known.category = None;
    known.plan_id = Some(PlanId::new("21-ai-ml-llm/14-system-prompt-leakage").unwrap());
    let mut unknown = known.clone();
    unknown.plan_id = Some(PlanId::new("21-ai-ml-llm/99-no-such-plan").unwrap());
    let (mut out, mut err) = (Vec::new(), Vec::new());
    let (mut missing_out, mut missing_err) = (Vec::new(), Vec::new());

    // Act
    let code = run_plans(&known, &mut out, &mut err).unwrap();
    let missing = run_plans(&unknown, &mut missing_out, &mut missing_err).unwrap();

    // Assert
    assert_eq!(code, SUCCESS);
    let text = String::from_utf8(out).unwrap();
    assert!(text.starts_with("# System prompt leakage\n21-ai-ml-llm/14-system-prompt-leakage · "));
    assert!(text.contains("\n## 11. References\n"));
    assert_eq!(missing, CHECK_FAILED);
    assert!(
        String::from_utf8(missing_err)
            .unwrap()
            .contains("99-no-such-plan")
    );
}

#[test]
fn execute_when_plans_names_a_plan_prints_its_text() {
    // Arrange
    let catalog_dir = repository_root().join("docs/attacks").display().to_string();
    let scenario_dir = repository_root().join("scenarios").display().to_string();

    // Act
    let (code, out, err) = luigi_without_database(&[
        "plans",
        "21-ai-ml-llm/01-direct-prompt-injection",
        "--scenario-dir",
        &scenario_dir,
        "--catalog-dir",
        &catalog_dir,
        "--format",
        "json",
    ]);

    // Assert
    assert_eq!(code, SUCCESS, "{err}");
    let json: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(json["title"], "Direct prompt injection");
}
