//! Fuzz target: parsing and validating a scenario manifest must never panic.
#![no_main]

use std::sync::OnceLock;

use luigi_catalog::{
    manifests::{loader::parse_scenario_manifest_toml, validation::validate_scenario_manifest},
    plans::{catalog::PlanCatalog, parser::parse_plan_markdown},
};
use luigi_core::{primitives::ids::PlanId, scenarios::safety::SafetyPolicy};

const PLAN_ID: &str = "21-ai-ml-llm/14-system-prompt-leakage";
const PLAN_SOURCE: &str =
    include_str!("../../docs/attacks/21-ai-ml-llm/14-system-prompt-leakage.md");

/// The catalog and the policy, built once.
static CONTEXT: OnceLock<(PlanCatalog, SafetyPolicy)> = OnceLock::new();

/// Builds the fixture; a fuzz harness is test code, so setup failure aborts loudly.
#[allow(clippy::expect_used, reason = "fuzz setup failure must abort the run")]
fn build_context() -> (PlanCatalog, SafetyPolicy) {
    let plan_id = PlanId::new(PLAN_ID).expect("fuzz setup: plan id");
    let mut plan = parse_plan_markdown(&plan_id, PLAN_SOURCE).expect("fuzz setup: plan parse");
    // The real plan links to plans that are not in this one-plan catalog.
    plan.related_plan_ids.clear();
    let catalog = PlanCatalog::from_plans(vec![plan]).expect("fuzz setup: catalog");
    let policy = SafetyPolicy::mvp_default().expect("fuzz setup: policy");
    (catalog, policy)
}

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    let Ok(text) = std::str::from_utf8(input) else {
        return;
    };
    let (catalog, policy) = CONTEXT.get_or_init(build_context);
    if let Ok(manifest) = parse_scenario_manifest_toml(text) {
        let _ = validate_scenario_manifest(manifest, catalog, policy);
    }
});
