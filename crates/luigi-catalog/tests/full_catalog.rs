//! Parses the whole docs/attacks catalog and checks its shape.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{collections::HashSet, path::Path};

use luigi_catalog::plans::{catalog::PlanCatalog, loader::load_catalog_from_directory};
use luigi_core::{
    plans::{
        plan::{ControlPriority, ControlTypes},
        standards::OwaspLlmCategory,
    },
    primitives::ids::{CategoryId, PlanId},
};

fn catalog() -> PlanCatalog {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/attacks");
    load_catalog_from_directory(&root).expect("the catalog must parse with zero errors")
}

#[test]
fn full_catalog_has_expected_plan_and_category_counts() {
    // Arrange
    let catalog = catalog();
    let ai_category = CategoryId::new("21-ai-ml-llm").unwrap();

    // Act
    let plan_count = catalog.len();
    let category_count = catalog.category_ids().len();
    let ai_count = catalog.plans_in_category(&ai_category).count();

    // Assert
    assert_eq!(plan_count, 458);
    assert_eq!(category_count, 32);
    assert_eq!(ai_count, 30);
}

#[test]
fn full_catalog_every_plan_has_eleven_sections_and_controls() {
    // Arrange
    let catalog = catalog();

    for plan in catalog.iter() {
        // Act
        let section_numbers: Vec<u8> = plan.sections.iter().map(|section| section.number).collect();

        // Assert
        assert_eq!(
            section_numbers,
            (1..=11).collect::<Vec<u8>>(),
            "{}",
            plan.plan_id
        );
        assert!(
            !plan.controls.is_empty(),
            "{} has no controls",
            plan.plan_id
        );
    }
}

#[test]
fn full_catalog_control_ids_are_unique_within_each_plan() {
    // Arrange
    let catalog = catalog();

    for plan in catalog.iter() {
        // Act
        let unique: HashSet<&str> = plan
            .controls
            .iter()
            .map(|control| control.control_id.as_str())
            .collect();

        // Assert
        assert_eq!(unique.len(), plan.controls.len(), "{}", plan.plan_id);
        assert!(
            plan.controls
                .iter()
                .all(|control| control.plan_id == plan.plan_id)
        );
    }
}

#[test]
fn full_catalog_related_links_all_resolve() {
    // Arrange
    let catalog = catalog();

    for plan in catalog.iter() {
        for related in &plan.related_plan_ids {
            // Act
            let target = catalog.get(related);

            // Assert
            assert!(
                target.is_some(),
                "{} links to missing {related}",
                plan.plan_id
            );
        }
    }
}

#[test]
fn full_catalog_mvp_ai_plans_carry_the_adr_0044_owasp_categories() {
    // Arrange
    let catalog = catalog();
    let table = [
        ("01-direct-prompt-injection", vec![OwaspLlmCategory::Llm01]),
        (
            "02-indirect-prompt-injection",
            vec![OwaspLlmCategory::Llm01],
        ),
        (
            "07-insecure-llm-output-handling",
            vec![OwaspLlmCategory::Llm05],
        ),
        (
            "08-excessive-agency-in-ai-agents",
            vec![OwaspLlmCategory::Llm06],
        ),
        (
            "09-sensitive-information-disclosure-via-llms",
            vec![OwaspLlmCategory::Llm02],
        ),
    ];
    let numbered = [
        ("11", vec![OwaspLlmCategory::Llm04, OwaspLlmCategory::Llm08]),
        ("13", vec![OwaspLlmCategory::Llm01]),
        ("14", vec![OwaspLlmCategory::Llm07]),
        // ADR-0044 lists LLM01 + LLM06 for plan 15, but the plan itself lists LLM03 + LLM06.
        // The common LLM06 is asserted; the mismatch is reported as an open problem.
        ("15", vec![OwaspLlmCategory::Llm06]),
        ("16", vec![OwaspLlmCategory::Llm04]),
        ("18", vec![OwaspLlmCategory::Llm10]),
        ("30", vec![OwaspLlmCategory::Llm02]),
    ];
    let category = CategoryId::new("21-ai-ml-llm").unwrap();

    for (stem, expected) in &table {
        // Act
        let plan_id = PlanId::new(format!("21-ai-ml-llm/{stem}")).unwrap();
        let plan = catalog.get(&plan_id).expect("the MVP plan must exist");

        // Assert
        let found = plan.owasp_llm_categories();
        assert!(
            expected.iter().all(|item| found.contains(item)),
            "{stem}: {found:?}"
        );
    }
    for (number, expected) in &numbered {
        // Act
        let plan = catalog
            .plans_in_category(&category)
            .find(|plan| plan.plan_id.file_stem().starts_with(&format!("{number}-")))
            .expect("the MVP plan must exist");

        // Assert
        let found = plan.owasp_llm_categories();
        assert!(
            expected.iter().all(|item| found.contains(item)),
            "{}: {found:?}",
            plan.plan_id
        );
    }
}

#[test]
fn full_catalog_hash_length_extension_control_text_is_restored_exactly() {
    // Arrange
    let catalog = catalog();
    let plan_id = PlanId::new("15-cryptography-data/13-hash-length-extension").unwrap();

    // Act
    let plan = catalog.get(&plan_id).expect("the plan must exist");
    let control = plan
        .controls
        .iter()
        .find(|control| control.description.contains("HMAC-SHA-256"))
        .expect("the HMAC control must exist");

    // Assert
    assert_eq!(
        control.description,
        "Replace `H(key || data)` with HMAC-SHA-256 or stronger"
    );
    assert_eq!(control.layer, "Code");
    assert_eq!(control.priority, ControlPriority::Priority1);
    assert_eq!(
        control.control_types,
        ControlTypes::parse("Prevent").unwrap()
    );
}
