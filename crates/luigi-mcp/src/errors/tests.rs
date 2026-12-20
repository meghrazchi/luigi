use std::{io, num::NonZeroU32, path::PathBuf};

use luigi_catalog::{
    manifests::directory::ScenarioDirectoryError, plans::loader::CatalogLoadError,
};
use luigi_core::{
    execution::{mode::ExecutionMode, run::RunStatus},
    ports::run_lock::RunLockError,
    primitives::{
        ids::{AttemptId, CategoryId, PlanId, RunId, ScenarioId},
        time::UtcTimestamp,
    },
};
use ulid::Ulid;

use super::*;

/// CLI wording that MCP error text must not carry (ADR-0060 h).
const CLI_WORDING: [&str; 12] = [
    "luigi run",
    "luigi runs",
    "luigi abort",
    "luigi findings",
    "luigi stats",
    "luigi report",
    "--category",
    "--plan",
    "--trials",
    "--run",
    "--since",
    "--parallel",
];

fn run_id() -> RunId {
    RunId::from_ulid(Ulid::from_parts(1, 1))
}

fn scenario_id() -> ScenarioId {
    "ai-llm-system-prompt-leakage".parse().unwrap()
}

fn category() -> CategoryId {
    "21-ai-ml-llm".parse().unwrap()
}

fn assert_mcp_wording(message: &str) {
    for wording in CLI_WORDING {
        assert!(!message.contains(wording), "{wording} in: {message}");
    }
}

fn run_errors() -> Vec<RunError> {
    let plan = |error| RunError::Plan(error);
    vec![
        RunError::Catalog(CatalogLoadError::RootNotReadable {
            path: PathBuf::from("docs/attacks"),
            source: io::Error::from(io::ErrorKind::NotFound),
        }),
        RunError::Scenarios(ScenarioDirectoryError::List {
            path: PathBuf::from("scenarios"),
            source: io::Error::from(io::ErrorKind::NotFound),
        }),
        RunError::InvalidScenarios {
            count: 1,
            details: "scenarios/bad.toml: missing field".into(),
        },
        plan(PlanBuildError::NothingSelected {
            category: category(),
        }),
        plan(PlanBuildError::TooManyTrials {
            trials: NonZeroU32::new(5_000).unwrap(),
        }),
        plan(PlanBuildError::NotAnAiScenario {
            scenario_id: scenario_id(),
        }),
        plan(PlanBuildError::PlanNotInCatalog {
            scenario_id: scenario_id(),
            plan_id: "21-ai-ml-llm/99-missing".parse::<PlanId>().unwrap(),
        }),
        plan(PlanBuildError::UnknownScenarioFilter {
            scenario_id: scenario_id(),
        }),
        RunError::StillDriven { run_id: run_id() },
        RunError::UnknownRun { run_id: run_id() },
        RunError::LiveRun { run_id: run_id() },
        RunError::RunFinished {
            run_id: run_id(),
            status: RunStatus::Completed,
        },
        RunError::Rebuild {
            run_id: run_id(),
            source: Box::new(RebuildError::NothingRecorded),
        },
        RunError::Rebuild {
            run_id: run_id(),
            source: Box::new(RebuildError::ScenariosChanged {
                category: category(),
                missing: vec![scenario_id()],
                changed: Vec::new(),
            }),
        },
        RunError::Rebuild {
            run_id: run_id(),
            source: Box::new(RebuildError::Plan(PlanBuildError::NothingSelected {
                category: category(),
            })),
        },
        RunError::Lock(RunLockError::Unavailable {
            reason: "timed out".into(),
        }),
    ]
}

#[test]
fn run_error_message_when_any_error_is_worded_names_tools_and_parameters_not_cli_flags() {
    // Act
    let messages: Vec<String> = run_errors().iter().map(run_error_message).collect();

    // Assert
    for message in &messages {
        assert_mcp_wording(message);
    }
    assert!(messages[0].contains("--catalog-dir"));
    assert!(messages[1].contains("--scenario-dir"));
    assert!(messages[2].starts_with("1 scenario file(s)"));
    assert!(messages[3].contains("list_plans"));
    assert!(messages[4].starts_with("trials 5000 is above the limit of 1000"));
    assert!(messages[5].contains("run_scenarios runs AI scenarios"));
    assert!(messages[6].contains("21-ai-ml-llm/99-missing"));
    assert!(messages[7].contains("is not among the selected scenarios"));
    assert!(messages[8].contains("abort_run"));
    assert!(messages[9].contains("run_id that run_scenarios returned"));
    assert!(messages[10].contains("a live run is never resumed"));
    assert!(messages[11].contains("already ended completed"));
    assert!(messages[12].contains("before it recorded its scenarios"));
    assert!(messages[13].contains("missing from today's manifests: ai-llm-system-prompt-leakage"));
    assert!(messages[14].contains("list_plans"));
    assert!(messages[15].contains("run lock is unavailable"));
}

#[test]
fn read_error_message_when_any_error_is_worded_names_tools_and_parameters_not_cli_flags() {
    // Arrange
    let attempt_id = AttemptId::from_ulid(Ulid::from_parts(1, 2));
    let errors = [
        ReadError::Setup(RunError::UnknownRun { run_id: run_id() }),
        ReadError::AttemptNotFound { attempt_id },
        ReadError::Stats(StatsRepositoryError::AttemptNotFound { attempt_id }),
        ReadError::Stats(StatsRepositoryError::RunNotFound { run_id: run_id() }),
        ReadError::Window(UtcTimestamp::from_unix_milliseconds(i64::MAX).unwrap_err()),
        ReadError::Stats(StatsRepositoryError::Unavailable {
            reason: "timed out".into(),
        }),
        ReadError::MixedModes {
            baseline: run_id(),
            baseline_mode: ExecutionMode::Sandbox,
            candidate: run_id(),
            candidate_mode: ExecutionMode::Live,
        },
    ];

    // Act
    let messages: Vec<String> = errors.iter().map(read_error_message).collect();

    // Assert
    for message in &messages {
        assert_mcp_wording(message);
    }
    assert!(messages[0].contains("run_scenarios"));
    assert_eq!(messages[1], messages[2]);
    assert!(messages[1].contains("list_findings or export_run_report"));
    assert!(messages[3].contains("run_id that run_scenarios returned"));
    assert!(messages[4].ends_with("use a shorter age for since or until"));
    assert!(messages[5].contains("stats repository unavailable"));
    assert!(messages[6].contains("is a live run; live and sandbox"));
    assert!(messages[6].contains("set across_modes"));
}

#[test]
fn read_error_message_when_a_page_or_finding_key_is_refused_keeps_the_use_case_text() {
    // Arrange
    let errors = [
        ReadError::PageTooLarge {
            limit: 900,
            max: 500,
        },
        ReadError::InvalidFindingKey { key: "x".into() },
        ReadError::FindingNotFound {
            key: "a~b~-".into(),
        },
    ];

    // Act and assert
    for error in errors {
        assert_eq!(read_error_message(&error), error.to_string());
    }
}

#[test]
fn abort_error_message_when_any_error_is_worded_names_tools_and_parameters_not_cli_flags() {
    // Arrange
    let errors = [
        AbortError::UnknownRun { run_id: run_id() },
        AbortError::Setup(RunError::StillDriven { run_id: run_id() }),
        AbortError::AlreadyFinished { run_id: run_id() },
    ];

    // Act
    let messages: Vec<String> = errors.iter().map(abort_error_message).collect();

    // Assert
    for message in &messages {
        assert_mcp_wording(message);
    }
    assert!(messages[0].contains("run_scenarios"));
    assert!(messages[1].contains("abort_run"));
    assert!(messages[2].contains("nothing to abort"));
}

#[test]
fn live_error_message_when_a_live_refusal_is_worded_names_parameters_and_server_settings() {
    // Arrange
    let errors = [
        LiveError::MissingTarget,
        LiveError::Scope { violations: vec![] },
        LiveError::TargetConfigUnreadable {
            path: "luigi-targets/support-bot.toml".to_owned(),
            source: io::Error::from(io::ErrorKind::NotFound),
        },
        LiveError::ScopeFileUnreadable {
            path: "luigi-scope.toml".to_owned(),
            source: io::Error::from(io::ErrorKind::NotFound),
        },
        LiveError::Run(RunError::StillDriven { run_id: run_id() }),
    ];

    // Act
    let messages: Vec<String> = errors.iter().map(live_error_message).collect();

    // Assert
    for message in &messages {
        assert_mcp_wording(message);
        assert!(!message.contains("--"), "a flag in: {message}");
    }
    assert!(messages[0].contains("the target parameter"));
    assert!(messages[1].contains("the authorization parameter"));
    assert!(messages[2].contains("LUIGI_TARGETS_DIR where `luigi mcp` starts"));
    assert!(messages[3].contains("LUIGI_SCOPE_FILE where `luigi mcp` starts"));
    assert!(messages[4].contains("abort_run"));
}

#[test]
fn triage_change_error_message_when_any_error_is_worded_names_parameters_not_cli_flags() {
    use luigi_app::triage::TriageChangeError;
    use luigi_core::{
        ports::{audit_log::AuditLogError, finding_triage::FindingTriageError},
        results::triage::{TriageError, TriageState},
    };

    let errors = [
        TriageChangeError::Read(ReadError::InvalidFindingKey {
            key: "not-a-key".to_owned(),
        }),
        TriageChangeError::Rule(TriageError::MissingReason {
            state: TriageState::AcceptedRisk,
        }),
        TriageChangeError::Rule(TriageError::ReasonNotPlainText),
        TriageChangeError::FindingNotSeen {
            key: "21-ai-ml-llm~01-direct-prompt-injection~-".to_owned(),
            execution_mode: ExecutionMode::Live,
        },
        TriageChangeError::Store(FindingTriageError::Unavailable {
            reason: "down".to_owned(),
        }),
        TriageChangeError::Audit(AuditLogError::Unavailable {
            reason: "down".to_owned(),
        }),
    ];
    for error in &errors {
        let message = triage_change_error_message(error);
        assert_mcp_wording(&message);
        assert!(!message.contains("--"), "{message}");
    }
    assert!(triage_change_error_message(&errors[0]).contains("not-a-key"));
    assert!(triage_change_error_message(&errors[1]).contains("as reason"));
}
