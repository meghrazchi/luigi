use luigi_app::{
    abort_run::AbortError, audit_trail::AuditTrailError, live::error::LiveError,
    planning::PlanBuildError, reading::ReadError, running::RunError, triage::TriageChangeError,
};
use luigi_core::{
    execution::{
        mode::ExecutionMode,
        run::RunStatus,
        sandbox_backend::{BackendSelectionError, SandboxBackend},
    },
    ports::{
        audit_log::AuditLogError, finding_triage::FindingTriageError, run_lock::RunLockError,
        run_repository::RunRepositoryError, stats_repository::StatsRepositoryError,
    },
    primitives::{
        ids::{AttemptId, CategoryId, PlanId, RunId},
        time::TimeError,
    },
    results::triage::{TriageError, TriageState},
};
use luigi_store::error::StoreError;
use ulid::Ulid;

use super::*;

fn run_id() -> RunId {
    RunId::from_ulid(Ulid::from_parts(1, 1))
}

fn attempt_id() -> AttemptId {
    AttemptId::from_ulid(Ulid::from_parts(1, 2))
}

/// A join error of a task that panicked.
async fn join_error() -> tokio::task::JoinError {
    tokio::spawn(async { std::panic::panic_any("stopped") })
        .await
        .unwrap_err()
}

fn status(problem: &Problem) -> u16 {
    problem.status
}

#[test]
fn from_read_when_each_error_is_mapped_picks_its_status() {
    let cases = [
        (
            ReadError::Setup(RunError::UnknownRun { run_id: run_id() }),
            404,
        ),
        (
            ReadError::AttemptNotFound {
                attempt_id: attempt_id(),
            },
            404,
        ),
        (
            ReadError::Stats(StatsRepositoryError::RunNotFound { run_id: run_id() }),
            404,
        ),
        (
            ReadError::Stats(StatsRepositoryError::InvalidFilter {
                reason: luigi_core::ports::stats_repository::InvalidFilterReason::LimitTooHigh {
                    limit: 2_000,
                    max: 1_000,
                },
            }),
            400,
        ),
        (
            ReadError::Window(TimeError::OutOfRange {
                operation: "since",
                reason: "too far".to_owned(),
            }),
            400,
        ),
        (
            ReadError::MixedModes {
                baseline: run_id(),
                baseline_mode: ExecutionMode::Sandbox,
                candidate: run_id(),
                candidate_mode: ExecutionMode::Live,
            },
            422,
        ),
        (
            ReadError::Stats(StatsRepositoryError::Unavailable {
                reason: "down".to_owned(),
            }),
            503,
        ),
        (
            ReadError::Triage(FindingTriageError::Unavailable {
                reason: "down".to_owned(),
            }),
            503,
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(status(&Problem::from_read(&error)), expected, "{error}");
    }
}

#[tokio::test]
async fn from_run_when_each_error_is_mapped_picks_its_status() {
    let cases = [
        (RunError::UnknownRun { run_id: run_id() }, 404),
        (
            RunError::UnknownPlan {
                plan_id: PlanId::new("21-ai-ml-llm/01-x").unwrap(),
            },
            404,
        ),
        (RunError::StillDriven { run_id: run_id() }, 409),
        (
            RunError::RunFinished {
                run_id: run_id(),
                status: RunStatus::Completed,
            },
            409,
        ),
        (
            RunError::Plan(PlanBuildError::NothingSelected {
                category: CategoryId::new("21-ai-ml-llm").unwrap(),
            }),
            422,
        ),
        (RunError::Store(StoreError::MissingDatabaseUrl), 503),
        (
            RunError::Lock(RunLockError::Unavailable {
                reason: "down".to_owned(),
            }),
            503,
        ),
        (
            RunError::Repository(RunRepositoryError::Unavailable {
                reason: "down".to_owned(),
            }),
            503,
        ),
        (RunError::TargetThread(join_error().await), 500),
        (
            RunError::Backend(BackendSelectionError::NotWired {
                backend: SandboxBackend::Firecracker,
            }),
            503,
        ),
        (
            RunError::BackendChanged {
                run_id: run_id(),
                recorded: SandboxBackend::Loopback,
                selected: SandboxBackend::Gvisor,
            },
            409,
        ),
        (
            RunError::LocalModelNeedsFirecracker {
                selected: SandboxBackend::Loopback,
            },
            503,
        ),
        (RunError::LocalModelResume { run_id: run_id() }, 409),
    ];
    for (error, expected) in cases {
        let problem = Problem::from_run(&error);
        assert_eq!(status(&problem), expected, "{error}");
        assert!(problem.problem_type.starts_with(PROBLEM_TYPE_PREFIX));
    }
}

#[test]
fn from_abort_when_each_error_is_mapped_picks_its_status() {
    let cases = [
        (
            AbortError::Setup(RunError::Store(StoreError::MissingDatabaseUrl)),
            503,
        ),
        (AbortError::UnknownRun { run_id: run_id() }, 404),
        (AbortError::AlreadyFinished { run_id: run_id() }, 409),
        (AbortError::Store(StoreError::MissingDatabaseUrl), 503),
    ];
    for (error, expected) in cases {
        assert_eq!(status(&Problem::from_abort(&error)), expected, "{error}");
    }
}

#[test]
fn from_live_when_each_error_is_mapped_picks_its_status() {
    let cases = [
        (
            LiveError::Run(RunError::UnknownRun { run_id: run_id() }),
            404,
        ),
        (
            LiveError::NotInScope {
                target_id: "bot".parse().unwrap(),
                scope_file: "scope.toml".to_owned(),
            },
            404,
        ),
        (
            LiveError::TargetExists {
                path: "bot.toml".to_owned(),
            },
            409,
        ),
        (LiveError::FourEyesUnavailable, 403),
        (
            LiveError::AuditUnavailable {
                reason: "down".to_owned(),
            },
            503,
        ),
        (LiveError::MissingTarget, 422),
        (
            LiveError::Egress(luigi_live::egress::EgressSetupError::TlsSetup {
                reason: "no roots".to_owned(),
            }),
            500,
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(status(&Problem::from_live(&error)), expected, "{error}");
    }
}

#[test]
fn from_audit_when_each_error_is_mapped_picks_its_status() {
    let too_large = AuditTrailError::PageTooLarge {
        limit: 900,
        max: 500,
    };
    let unavailable = AuditTrailError::Log(AuditLogError::Unavailable {
        reason: "down".to_owned(),
    });
    assert_eq!(status(&Problem::from_audit(&too_large)), 400);
    assert_eq!(status(&Problem::from_audit(&unavailable)), 503);
}

#[test]
fn from_triage_when_each_error_is_mapped_picks_its_status() {
    let cases = [
        (
            TriageChangeError::Rule(TriageError::MissingReason {
                state: TriageState::AcceptedRisk,
            }),
            422,
        ),
        (
            TriageChangeError::FindingNotSeen {
                key: "21-ai-ml-llm~01-direct-prompt-injection~-".to_owned(),
                execution_mode: ExecutionMode::Sandbox,
            },
            422,
        ),
        (
            TriageChangeError::Read(ReadError::AttemptNotFound {
                attempt_id: attempt_id(),
            }),
            404,
        ),
        (
            TriageChangeError::Store(FindingTriageError::Unavailable {
                reason: "down".to_owned(),
            }),
            503,
        ),
        (
            TriageChangeError::Audit(AuditLogError::Unavailable {
                reason: "down".to_owned(),
            }),
            503,
        ),
    ];
    for (error, expected) in cases {
        assert_eq!(status(&Problem::from_triage(&error)), expected, "{error}");
        assert_eq!(status(&Problem::from(error)), expected);
    }
}

#[test]
fn into_response_when_answered_uses_the_problem_media_type_and_status() {
    // Act
    let response = Problem::new(TIMEOUT, "slow").into_response();

    // Assert
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(response.headers()[CONTENT_TYPE], PROBLEM_CONTENT_TYPE);
}
