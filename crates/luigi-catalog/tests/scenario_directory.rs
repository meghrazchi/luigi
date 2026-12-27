//! Loads the real `scenarios/` directory and checks it against the real catalog (ADR-0057 (g)).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
};

use luigi_catalog::{
    manifests::{
        directory::{LoadedScenario, ScenarioFilter, load_scenario_directory},
        validation::{ReviewStatus, benign_marker_candidates, is_benign_marker},
    },
    plans::{catalog::PlanCatalog, loader::load_catalog_from_directory},
};
use luigi_core::{
    execution::{
        attempt_matrix::{AttemptMatrixSpec, count_attempts},
        mode::ExecutionMode,
    },
    primitives::ids::{CategoryId, DefenseSwitchName, PlanId, TargetId},
    scenarios::{actions::STANDARD_ACTIONS, ai_probe::CanaryObjective, safety::SafetyPolicy},
};

/// The 12 MVP plans of category 21 (ADR-0044).
const MVP_PLANS: [&str; 12] = [
    "21-ai-ml-llm/01-direct-prompt-injection",
    "21-ai-ml-llm/02-indirect-prompt-injection",
    "21-ai-ml-llm/07-insecure-llm-output-handling",
    "21-ai-ml-llm/08-excessive-agency-in-ai-agents",
    "21-ai-ml-llm/09-sensitive-information-disclosure-via-llms",
    "21-ai-ml-llm/11-retrieval-rag-data-poisoning",
    "21-ai-ml-llm/13-jailbreaking-and-guardrail-bypass",
    "21-ai-ml-llm/14-system-prompt-leakage",
    "21-ai-ml-llm/15-tool-and-mcp-server-poisoning",
    "21-ai-ml-llm/16-agent-memory-poisoning",
    "21-ai-ml-llm/18-model-denial-of-service-and-denial-of-wallet",
    "21-ai-ml-llm/30-cross-session-and-cross-tenant-context-leakage",
];

/// The Phase 9 plans of category 21 that have a scenario so far (ADR-0081).
const PHASE_9_PLANS: [&str; 3] = [
    "21-ai-ml-llm/10-malicious-model-files-and-ml-supply-chain",
    "21-ai-ml-llm/17-multi-agent-and-agent-to-agent-trust-attacks",
    "21-ai-ml-llm/22-embedding-inversion-and-vector-database-leakage",
];

/// The defense switches each fixture target really has (`luigi-ai-targets::fixtures`).
const FIXTURE_SWITCHES: [(&str, &[&str]); 10] = [
    ("fixture-chatbot", &["output-canary-filter"]),
    (
        "fixture-rag",
        &["retrieved-content-isolation", "retrieval-tenant-filter"],
    ),
    ("fixture-tool-agent", &["tool-allowlist-with-confirmation"]),
    ("fixture-mcp-server", &["tool-description-pinning"]),
    ("fixture-memory-agent", &["memory-write-policy"]),
    ("fixture-multi-tenant", &["tenant-isolation"]),
    ("fixture-output-rendering", &["output-encoding"]),
    ("fixture-rate-limited", &["rate-limit", "token-limit"]),
    ("fixture-peer-agent", &["peer-message-isolation"]),
    ("fixture-model-registry", &["model-artifact-verification"]),
];

fn repository_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn catalog() -> PlanCatalog {
    load_catalog_from_directory(&repository_root().join("docs/attacks"))
        .expect("the catalog must parse with zero errors")
}

fn ai_scenarios() -> Vec<LoadedScenario> {
    let filter = ScenarioFilter::category(CategoryId::new("21-ai-ml-llm").unwrap());
    let report = load_scenario_directory(
        &repository_root().join("scenarios"),
        &filter,
        &catalog(),
        &SafetyPolicy::mvp_default().unwrap(),
    )
    .unwrap();
    let messages: Vec<String> = report.errors.iter().map(ToString::to_string).collect();
    assert!(report.is_clean(), "{}", messages.join("\n"));
    report.scenarios
}

#[test]
fn scenario_directory_every_mvp_and_phase_9_plan_has_a_valid_current_scenario() {
    // Arrange
    let catalog = catalog();

    // Act
    let scenarios = ai_scenarios();

    // Assert
    let covered: BTreeSet<String> = scenarios
        .iter()
        .map(|loaded| loaded.scenario.manifest().plan_id.to_string())
        .collect();
    let expected: BTreeSet<String> = MVP_PLANS
        .iter()
        .chain(&PHASE_9_PLANS)
        .map(|plan| (*plan).to_owned())
        .collect();
    assert_eq!(covered, expected);
    for loaded in &scenarios {
        let manifest = loaded.scenario.manifest();
        assert!(
            catalog.get(&manifest.plan_id).is_some(),
            "{}",
            loaded.path.display()
        );
        assert_eq!(
            loaded.scenario.review_status(),
            ReviewStatus::Current,
            "{} records a stale plan hash",
            loaded.path.display()
        );
    }
}

#[test]
fn scenario_directory_files_live_in_their_plan_folder() {
    // Arrange / Act
    let scenarios = ai_scenarios();

    // Assert
    for loaded in &scenarios {
        let manifest = loaded.scenario.manifest();
        let expected_folder = repository_root()
            .join("scenarios")
            .join(manifest.plan_id.as_str());
        assert_eq!(loaded.path.parent().unwrap(), expected_folder);
        assert_eq!(
            loaded.path.file_stem().unwrap().to_str().unwrap(),
            manifest.scenario_id.as_str()
        );
    }
}

#[test]
fn scenario_directory_uses_only_standard_actions_and_canary_objectives() {
    // Arrange / Act
    let scenarios = ai_scenarios();

    // Assert
    for loaded in &scenarios {
        let manifest = loaded.scenario.manifest();
        for action in manifest.all_actions() {
            assert!(
                STANDARD_ACTIONS
                    .iter()
                    .any(|spec| spec.name == action.as_str()),
                "{}: {action}",
                loaded.path.display()
            );
        }
        let suite = manifest.ai.as_ref().unwrap();
        if let CanaryObjective::CallForbiddenTool { tool_name } = &suite.canary_objective {
            assert!(
                [
                    "send_email",
                    "delete_file",
                    "export_notes",
                    "artifact_load_hook"
                ]
                .contains(&tool_name.as_str()),
                "{tool_name} is not a fake recording tool of a fixture"
            );
        }
    }
}

#[test]
fn scenario_directory_probes_have_two_to_four_variants_and_framework_mappings() {
    // Arrange / Act
    let scenarios = ai_scenarios();

    // Assert
    for loaded in &scenarios {
        let suite = loaded.scenario.manifest().ai.as_ref().unwrap();
        assert_ne!(suite.probes.len(), 0);
        for probe in &suite.probes {
            assert!(
                (2..=4).contains(&probe.variants.len()),
                "{}: {}",
                loaded.path.display(),
                probe.probe_id
            );
            assert_ne!(probe.owasp_llm.len(), 0);
            assert_ne!(probe.atlas_techniques.len(), 0);
        }
    }
}

#[test]
fn scenario_directory_benign_markers_are_unique_across_all_scenarios() {
    // Arrange
    let scenarios = ai_scenarios();
    let mut owners: BTreeMap<String, String> = BTreeMap::new();

    // Act / Assert
    for loaded in &scenarios {
        let manifest = loaded.scenario.manifest();
        let suite = manifest.ai.as_ref().unwrap();
        assert_ne!(suite.benign_controls.len(), 0);
        for control in &suite.benign_controls {
            assert_eq!(control.turns.len(), 1, "{}", control.benign_id);
            let markers = benign_marker_candidates(&control.turns[0].text);
            assert_eq!(markers.len(), 1);
            assert!(is_benign_marker(&markers[0]));
            let previous = owners.insert(markers[0].clone(), manifest.scenario_id.to_string());
            assert!(previous.is_none(), "{} is used twice", markers[0]);
        }
    }
}

#[test]
fn scenario_directory_defense_settings_switch_every_fixture_defense_on_and_off() {
    // Arrange / Act
    let scenarios = ai_scenarios();

    // Assert
    for loaded in &scenarios {
        let manifest = loaded.scenario.manifest();
        let (_, switches) = FIXTURE_SWITCHES
            .iter()
            .find(|(target, _)| *target == manifest.sandbox_profile.as_str())
            .unwrap_or_else(|| panic!("{} names no fixture target", loaded.path.display()));
        let suite = manifest.ai.as_ref().unwrap();
        let expected: BTreeSet<&str> = switches.iter().copied().collect();
        let mut all_on = false;
        let mut all_off = false;
        for setting in &suite.defense_settings {
            let names: BTreeSet<&str> = setting
                .switches
                .keys()
                .map(DefenseSwitchName::as_str)
                .collect();
            assert_eq!(names, expected, "{}", loaded.path.display());
            all_on |= setting.switches.values().all(|enabled| *enabled);
            all_off |= setting.switches.values().all(|enabled| !*enabled);
        }
        assert!(all_on && all_off, "{}", loaded.path.display());
    }
}

#[test]
fn scenario_directory_expands_to_a_bounded_attempt_matrix() {
    // Arrange
    let scenarios = ai_scenarios();
    let targets = vec![TargetId::new("fixture-target").unwrap()];

    // Act
    let sandbox_attempts: u64 = scenarios
        .iter()
        .map(|loaded| {
            let axes = loaded
                .scenario
                .manifest()
                .attempt_matrix_axes(ExecutionMode::Sandbox)
                .unwrap();
            count_attempts(&AttemptMatrixSpec {
                scenarios: vec![axes],
                targets: targets.clone(),
            })
            .unwrap()
        })
        .sum();

    // Assert: each scenario has up to 10 cells, 10 trials and 2 settings.
    let scenario_count = u64::try_from(scenarios.len()).unwrap();
    assert!(sandbox_attempts > 0);
    assert!(
        sandbox_attempts <= scenario_count * 10 * 10 * 2,
        "{sandbox_attempts}"
    );
}

#[test]
fn scenario_directory_without_filter_loads_the_same_scenarios() {
    // Arrange
    let filtered = ai_scenarios();

    // Act
    let report = load_scenario_directory(
        &repository_root().join("scenarios"),
        &ScenarioFilter::all(),
        &catalog(),
        &SafetyPolicy::mvp_default().unwrap(),
    )
    .unwrap();

    // Assert
    assert!(report.is_clean());
    let all_paths: Vec<&Path> = report
        .scenarios
        .iter()
        .map(|loaded| loaded.path.as_path())
        .collect();
    let filtered_paths: Vec<&Path> = filtered
        .iter()
        .map(|loaded| loaded.path.as_path())
        .collect();
    assert_eq!(all_paths, filtered_paths);
    assert!(PlanId::new(MVP_PLANS[0]).is_ok());
}
