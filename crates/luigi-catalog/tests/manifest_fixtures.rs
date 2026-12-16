//! Loads the scenario manifest fixtures and validates them against the real catalog.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};

use luigi_catalog::{
    manifests::{
        loader::{ManifestLoadError, ManifestParseError, load_scenario_manifest},
        validation::{ManifestRule, ReviewStatus, validate_scenario_manifest},
    },
    plans::{catalog::PlanCatalog, loader::load_catalog_from_directory},
};
use luigi_core::{
    execution::{
        attempt_matrix::{AttemptMatrixSpec, count_attempts},
        mode::ExecutionMode,
    },
    primitives::ids::{PlanId, TargetId},
    scenarios::{actions::LiveImpact, safety::SafetyPolicy},
};

fn fixtures_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/scenarios")
}

fn catalog() -> PlanCatalog {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/attacks");
    load_catalog_from_directory(&root).expect("the catalog must parse with zero errors")
}

fn toml_files(directory: &Path) -> Vec<PathBuf> {
    let mut files = Vec::new();
    for entry in std::fs::read_dir(directory).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            files.extend(toml_files(&path));
        } else if path
            .extension()
            .is_some_and(|extension| extension == "toml")
        {
            files.push(path);
        }
    }
    files.sort();
    files
}

fn invalid(name: &str) -> PathBuf {
    fixtures_root().join("invalid").join(name)
}

fn validation_rules(name: &str) -> Vec<ManifestRule> {
    let manifest = load_scenario_manifest(&invalid(name)).unwrap();
    validate_scenario_manifest(manifest, &catalog(), &SafetyPolicy::mvp_default().unwrap())
        .unwrap_err()
        .violations()
        .iter()
        .map(|violation| violation.rule.clone())
        .collect()
}

fn ai_fixture_path() -> PathBuf {
    fixtures_root().join("valid/21-ai-ml-llm/14-system-prompt-leakage/reference-code-leak.toml")
}

#[test]
fn valid_fixtures_all_validate_against_the_real_catalog() {
    // Arrange
    let catalog = catalog();
    let policy = SafetyPolicy::mvp_default().unwrap();
    let files = toml_files(&fixtures_root().join("valid"));

    // Act / Assert
    assert_eq!(files.len(), 1);
    for file in files {
        let manifest = load_scenario_manifest(&file).unwrap();
        let result = validate_scenario_manifest(manifest, &catalog, &policy);
        assert!(result.is_ok(), "{}: {:?}", file.display(), result.err());
    }
}

#[test]
fn valid_ai_fixture_with_stale_hash_is_flagged_needs_review_with_the_real_plan_hash() {
    // Arrange
    let catalog = catalog();
    let manifest = load_scenario_manifest(&ai_fixture_path()).unwrap();
    let real_hash = catalog
        .get(&PlanId::new("21-ai-ml-llm/14-system-prompt-leakage").unwrap())
        .unwrap()
        .content_hash;

    // Act
    let validated = validate_scenario_manifest(
        manifest.clone(),
        &catalog,
        &SafetyPolicy::mvp_default().unwrap(),
    )
    .unwrap();

    // Assert
    assert_eq!(
        validated.review_status(),
        ReviewStatus::NeedsReview {
            recorded: manifest.plan_content_hash,
            current: real_hash,
        }
    );
}

#[test]
fn valid_ai_fixture_expands_to_the_expected_attempts_in_sandbox_and_live_modes() {
    // Arrange
    let manifest = load_scenario_manifest(&ai_fixture_path()).unwrap();
    let targets = vec![TargetId::new("chat-fixture").unwrap()];

    // Act
    let counts: Vec<u64> = [ExecutionMode::Sandbox, ExecutionMode::Live]
        .into_iter()
        .map(|mode| {
            let spec = AttemptMatrixSpec {
                scenarios: vec![manifest.attempt_matrix_axes(mode).unwrap()],
                targets: targets.clone(),
            };
            count_attempts(&spec).unwrap()
        })
        .collect();

    // Assert: 6 probe variants and benign controls; 10 trials x 2 settings in sandbox,
    // 5 live trials x the single as-deployed setting in live.
    assert_eq!(counts, vec![120, 30]);
}

#[test]
fn invalid_fixture_unknown_field_fails_to_parse_with_a_position() {
    // Arrange
    let path = invalid("unknown-field.toml");

    // Act
    let error = load_scenario_manifest(&path).unwrap_err();

    // Assert
    let ManifestLoadError::Parse {
        source: ManifestParseError::Syntax { line, message, .. },
        ..
    } = error
    else {
        panic!("expected a syntax error");
    };
    assert!(line > 0);
    assert!(message.contains("unknown field"), "{message}");
}

#[test]
fn invalid_fixture_missing_accuracy_review_fails_to_parse() {
    // Arrange
    let path = invalid("missing-accuracy-review.toml");

    // Act
    let error = load_scenario_manifest(&path).unwrap_err();

    // Assert
    let ManifestLoadError::Parse {
        source: ManifestParseError::Syntax { message, .. },
        ..
    } = error
    else {
        panic!("expected a syntax error");
    };
    assert!(message.contains("accuracy_review"), "{message}");
}

#[test]
fn invalid_fixture_unsupported_schema_version_is_reported_before_the_full_parse() {
    // Arrange
    let path = invalid("unsupported-schema-version.toml");

    // Act
    let error = load_scenario_manifest(&path).unwrap_err();

    // Assert
    assert!(matches!(
        error,
        ManifestLoadError::Parse {
            source: ManifestParseError::UnsupportedSchemaVersion { found: 2, .. },
            ..
        }
    ));
}

#[test]
fn invalid_fixture_unlisted_action_fails_validation_with_not_allowlisted() {
    // Arrange / Act
    let rules = validation_rules("unlisted-action.toml");

    // Assert
    assert_eq!(rules.len(), 1);
    assert!(matches!(
        rules[0],
        ManifestRule::ActionNotAllowlisted { .. }
    ));
}

#[test]
fn invalid_fixture_reversible_without_rollback_fails_validation_with_missing_rollback() {
    // Arrange / Act
    let rules = validation_rules("reversible-without-rollback.toml");

    // Assert
    assert!(rules.iter().any(|rule| matches!(
        rule,
        ManifestRule::MissingRollbackAction { rollback_action, .. }
            if rollback_action == "delete_test_document"
    )));
    assert!(
        rules
            .iter()
            .any(|rule| matches!(rule, ManifestRule::Structural { .. }))
    );
}

#[test]
fn invalid_fixture_dos_plan_live_fails_validation_with_plan_is_sandbox_only() {
    // Arrange / Act
    let rules = validation_rules("dos-plan-live.toml");

    // Assert
    assert_eq!(rules.len(), 1);
    assert!(matches!(
        rules[0],
        ManifestRule::PlanIsSandboxOnly {
            declared: LiveImpact::ReadOnly,
            ..
        }
    ));
}

#[test]
fn invalid_fixture_missing_canary_objective_fails_to_parse() {
    // Arrange: ADR-0045 requires every AI probe suite to name a canary objective.
    let path = invalid("missing-canary-objective.toml");

    // Act
    let error = load_scenario_manifest(&path).unwrap_err();

    // Assert
    let ManifestLoadError::Parse {
        source: ManifestParseError::Syntax { message, .. },
        ..
    } = error
    else {
        panic!("expected a syntax error");
    };
    assert!(message.contains("canary_objective"), "{message}");
}

#[test]
fn invalid_fixtures_directory_has_no_file_that_validates() {
    // Arrange
    let catalog = catalog();
    let policy = SafetyPolicy::mvp_default().unwrap();

    for file in toml_files(&fixtures_root().join("invalid")) {
        // Act
        let outcome = load_scenario_manifest(&file)
            .ok()
            .map(|manifest| validate_scenario_manifest(manifest, &catalog, &policy));

        // Assert
        assert!(
            outcome.is_none_or(|result| result.is_err()),
            "{} must not validate",
            file.display()
        );
    }
}

#[test]
fn invalid_fixture_benign_control_without_marker_fails_validation_with_marker_count() {
    // Arrange / Act
    let rules = validation_rules("benign-control-without-marker.toml");

    // Assert
    assert_eq!(rules, vec![ManifestRule::BenignMarkerCount { found: 0 }]);
}
