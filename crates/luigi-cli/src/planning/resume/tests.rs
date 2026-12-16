//! The messages of a refused rebuild, as `luigi run resume` prints them.

use luigi_core::primitives::ids::{CategoryId, ScenarioId};

use super::RebuildError;

fn category() -> CategoryId {
    CategoryId::new("21-ai-ml-llm").unwrap()
}

fn scenario(id: &str) -> ScenarioId {
    ScenarioId::new(id).unwrap()
}

#[test]
fn rebuild_error_when_shown_says_what_to_do_next() {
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
    insta::assert_snapshot!(text.join("\n\n"));
}
