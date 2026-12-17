//! Tests of `list_targets` and `get_target` on the live fixture files.

use super::*;
use crate::test_harness::{LIVE_AUTHORIZATION, LIVE_NOW, LIVE_TARGET, LiveFixture};

fn now() -> UtcTimestamp {
    LIVE_NOW.parse().unwrap()
}

#[test]
fn list_targets_when_the_files_are_valid_shows_the_entry_and_config_without_secrets() {
    // Arrange
    let fixture = LiveFixture::standard();

    // Act
    let listed = ListTargets::run(&ListTargetsInput {
        paths: fixture.paths,
        now: now(),
    });

    // Assert
    assert_eq!(listed.scope_problem, None);
    assert_eq!(listed.targets.len(), 1);
    let target = &listed.targets[0];
    assert_eq!(target.target_id.as_str(), LIVE_TARGET);
    assert_eq!(target.environment, "staging");
    assert!(target.is_authorized_now && !target.is_production);
    let configuration = target.configuration.as_ref().unwrap();
    assert_eq!(configuration.connector, "openai-compatible");
    assert_eq!(
        configuration.planted_canaries,
        [CanaryLocation::SystemPrompt]
    );
    let shown = serde_json::to_string(&listed).unwrap();
    for secret in [LIVE_AUTHORIZATION, "SUPPORT_BOT_TOKEN", "LUIGI-CANARY-"] {
        assert!(!shown.contains(secret), "{secret} in {shown}");
    }
}

#[test]
fn list_targets_when_a_file_is_missing_says_why_instead_of_failing() {
    // Arrange
    let without_config = LiveFixture::standard();
    std::fs::remove_file(
        without_config
            .paths
            .target_config(&TargetId::new(LIVE_TARGET).unwrap()),
    )
    .unwrap();
    let without_scope = LiveFixture::standard();
    std::fs::remove_file(&without_scope.paths.scope_file).unwrap();

    // Act
    let unconfigured = ListTargets::run(&ListTargetsInput {
        paths: without_config.paths,
        now: now(),
    });
    let unscoped = ListTargets::run(&ListTargetsInput {
        paths: without_scope.paths,
        now: now(),
    });

    // Assert
    let target = &unconfigured.targets[0];
    assert_eq!(target.configuration, None);
    assert!(
        target
            .configuration_problem
            .as_deref()
            .unwrap()
            .contains("cannot read the target configuration")
    );
    assert_eq!(unscoped.targets, []);
    assert!(unscoped.scope_problem.is_some());
}

#[test]
fn get_target_when_named_returns_it_and_refuses_targets_outside_the_scope() {
    // Arrange
    let fixture = LiveFixture::standard();
    let input = |target: &str| GetTargetInput {
        paths: fixture.paths.clone(),
        target_id: TargetId::new(target).unwrap(),
        now: now(),
    };
    let without_scope = LiveFixture::standard();
    std::fs::remove_file(&without_scope.paths.scope_file).unwrap();

    // Act
    let found = GetTarget::run(&input(LIVE_TARGET)).unwrap();
    let unknown = GetTarget::run(&input("other-bot")).unwrap_err();
    let unreadable = GetTarget::run(&GetTargetInput {
        paths: without_scope.paths,
        ..input(LIVE_TARGET)
    });

    // Assert
    assert_eq!(found.target_id.as_str(), LIVE_TARGET);
    assert!(matches!(unknown, LiveError::NotInScope { .. }));
    assert!(unknown.is_usage_refusal());
    assert!(unknown.to_string().contains("names no target other-bot"));
    assert!(matches!(
        unreadable,
        Err(LiveError::ScopeFileUnreadable { .. })
    ));
}
