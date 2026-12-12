//! Snapshots of parsed plans and of a compact summary of the whole catalog.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use luigi_catalog::plans::{loader::load_catalog_from_directory, parser::parse_plan_markdown};
use luigi_core::primitives::ids::PlanId;
use serde::Serialize;

fn snapshot_plan(plan_id: &str, source: &str) -> luigi_core::plans::plan::AttackPlan {
    let plan_id = PlanId::new(plan_id).unwrap();
    parse_plan_markdown(&plan_id, source).unwrap()
}

#[test]
fn parse_plan_markdown_direct_prompt_injection_matches_snapshot() {
    // Arrange
    let source = include_str!("../../../docs/attacks/21-ai-ml-llm/01-direct-prompt-injection.md");

    // Act
    let plan = snapshot_plan("21-ai-ml-llm/01-direct-prompt-injection", source);

    // Assert
    insta::assert_json_snapshot!(plan);
}

#[test]
fn parse_plan_markdown_system_prompt_leakage_matches_snapshot() {
    // Arrange
    let source = include_str!("../../../docs/attacks/21-ai-ml-llm/14-system-prompt-leakage.md");

    // Act
    let plan = snapshot_plan("21-ai-ml-llm/14-system-prompt-leakage", source);

    // Assert
    insta::assert_json_snapshot!(plan);
}

#[test]
fn parse_plan_markdown_hash_length_extension_matches_snapshot() {
    // Arrange
    let source =
        include_str!("../../../docs/attacks/15-cryptography-data/13-hash-length-extension.md");

    // Act
    let plan = snapshot_plan("15-cryptography-data/13-hash-length-extension", source);

    // Assert
    insta::assert_json_snapshot!(plan);
}

#[test]
fn parse_plan_markdown_memory_corruption_plan_matches_snapshot() {
    // Arrange
    let source =
        include_str!("../../../docs/attacks/01-memory-corruption/01-stack-buffer-overflow.md");

    // Act
    let plan = snapshot_plan("01-memory-corruption/01-stack-buffer-overflow", source);

    // Assert
    insta::assert_json_snapshot!(plan);
}

#[test]
fn parse_plan_markdown_physical_security_plan_matches_snapshot() {
    // Arrange
    let source = include_str!("../../../docs/attacks/27-physical-security/01-badge-cloning.md");

    // Act
    let plan = snapshot_plan("27-physical-security/01-badge-cloning", source);

    // Assert
    insta::assert_json_snapshot!(plan);
}

/// One line of the catalog summary snapshot.
#[derive(Serialize)]
struct PlanSummary {
    plan_id: String,
    severity: String,
    control_count: usize,
    related_count: usize,
}

#[test]
fn load_catalog_from_directory_whole_catalog_summary_matches_snapshot() {
    // Arrange
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/attacks");

    // Act
    let catalog = load_catalog_from_directory(&root).unwrap();
    let summary: Vec<PlanSummary> = catalog
        .iter()
        .map(|plan| PlanSummary {
            plan_id: plan.plan_id.to_string(),
            severity: plan.severity.to_string(),
            control_count: plan.controls.len(),
            related_count: plan.related_plan_ids.len(),
        })
        .collect();

    // Assert
    insta::assert_json_snapshot!(summary);
}
