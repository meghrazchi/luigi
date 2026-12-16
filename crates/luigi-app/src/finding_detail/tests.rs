//! Tests of finding keys and `get_finding`.

use proptest::prelude::*;

use super::*;
use crate::{
    test_events::{FailingCall, SECOND_RUN, stored_runs},
    test_facts::run_id,
};

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

fn input(key: &str) -> GetFindingInput {
    GetFindingInput {
        key: key.parse().unwrap(),
        scope: ReadScope::Run(run_id(SECOND_RUN)),
        execution_mode: None,
    }
}

/// A slug of the ID grammar: `[a-z0-9]`, then `[a-z0-9.-]`, ending with `[a-z0-9]`.
fn slug() -> impl Strategy<Value = String> {
    "[a-z0-9]([a-z0-9.-]{0,20}[a-z0-9])?"
}

/// The slug of a numbered category or plan: `[a-z0-9]`, then `[a-z0-9-]`, ending with
/// `[a-z0-9]`.
fn numbered_slug() -> impl Strategy<Value = String> {
    "[a-z0-9]([a-z0-9-]{0,20}[a-z0-9])?"
}

proptest! {
    #[test]
    fn finding_key_when_shown_and_read_back_is_the_same_key(
        category in 0_u8..=99,
        category_slug in numbered_slug(),
        plan in 0_u8..=99,
        plan_slug in numbered_slug(),
        technique in proptest::option::of(slug()),
    ) {
        // Arrange
        let key = FindingKey {
            plan_id: PlanId::new(format!("{category:02}-{category_slug}/{plan:02}-{plan_slug}"))
                .unwrap(),
            technique_id: technique.map(|text| TechniqueId::new(&text).unwrap()),
        };

        // Act
        let shown = key.to_string();
        let read: FindingKey = shown.parse().unwrap();

        // Assert
        prop_assert!(!shown.contains('/'));
        prop_assert_eq!(read, key);
    }

    #[test]
    fn finding_key_when_any_text_is_read_never_panics(text in "\\PC{0,80}") {
        let _ = text.parse::<FindingKey>();
    }
}

#[test]
fn finding_key_when_the_text_is_not_a_key_is_refused_with_a_short_copy() {
    // Arrange
    let long = "x".repeat(300);
    let texts = [
        "no-separator",
        "not-a-plan~instruction-override",
        "21-ai-ml-llm~01-direct~Bad Technique",
        long.as_str(),
    ];

    // Act and assert
    for text in texts {
        let error = text.parse::<FindingKey>().unwrap_err();
        let ReadError::InvalidFindingKey { key } = &error else {
            panic!("{error:?}");
        };
        assert!(key.len() <= 200);
        assert!(error.to_string().contains("not a finding key"));
    }
}

#[test]
fn get_finding_when_the_key_got_through_returns_it_and_otherwise_not_found() {
    // Arrange
    let repository = stored_runs();

    // Act
    let found = block_on(GetFinding::run(
        &repository,
        input("21-ai-ml-llm~01-direct-prompt-injection~instruction-override"),
    ))
    .unwrap();
    let missing = block_on(GetFinding::run(
        &repository,
        input("21-ai-ml-llm~01-direct-prompt-injection~-"),
    ));
    let failed = block_on(GetFinding::run(
        &FailingCall::new(1),
        input("21-ai-ml-llm~01-direct-prompt-injection~-"),
    ));
    let failing = stored_runs();
    failing.fail_next_calls(1);
    let failed_in_memory = block_on(GetFinding::run(
        &failing,
        input("21-ai-ml-llm~01-direct-prompt-injection~-"),
    ));

    // Assert
    assert_eq!(
        found.finding_key,
        "21-ai-ml-llm~01-direct-prompt-injection~instruction-override"
    );
    assert_eq!(found.finding.failed_attempt_ids.len(), 2);
    assert_eq!(
        FindingKey::from_finding(&found.finding).to_string(),
        found.finding_key
    );
    assert!(matches!(missing, Err(ReadError::FindingNotFound { .. })));
    assert!(failed_in_memory.is_err());
    assert!(failed.unwrap_err().to_string().contains("unavailable"));
}
