//! Fuzz target: the plan markdown parser must never panic.
#![no_main]

use std::sync::OnceLock;

use luigi_core::primitives::ids::PlanId;

static PLAN_ID: OnceLock<PlanId> = OnceLock::new();

libfuzzer_sys::fuzz_target!(|input: &[u8]| {
    if let Ok(text) = std::str::from_utf8(input) {
        // A fuzz harness is test code: a broken setup must fail loudly.
        #[allow(clippy::expect_used, reason = "fuzz setup failure must abort the run")]
        let plan_id = PLAN_ID.get_or_init(|| {
            PlanId::new("21-ai-ml-llm/01-direct-prompt-injection").expect("fuzz setup: plan id")
        });
        let _ = luigi_catalog::plans::parser::parse_plan_markdown(plan_id, text);
    }
});
