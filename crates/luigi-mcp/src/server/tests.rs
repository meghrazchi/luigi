use luigi_app::{
    progress::{OutcomeTally, ResumeCounts},
    running::{RunError, StopReason, SummaryState},
};
use luigi_core::{
    execution::{run::RunStatus, sandbox_backend::SandboxBackend},
    primitives::{ids::RunId, shuffle::ShuffleSeed},
};
use ulid::Ulid;

use super::*;

fn run_id() -> RunId {
    RunId::from_ulid(Ulid::from_parts(1, 1))
}

fn structured(result: &CallToolResult) -> Value {
    result.structured_content.clone().unwrap()
}

#[test]
fn ended_result_when_a_run_ended_before_its_answer_reports_how() {
    // Arrange
    let result = RunResult {
        run_id: run_id(),
        status: RunStatus::Aborted,
        execution_mode: ExecutionMode::Sandbox,
        profile: "loopback-fixtures".to_owned(),
        sandbox_backend: Some(SandboxBackend::Loopback),
        started_at: "2026-12-15T10:00:00Z".parse().unwrap(),
        duration_milliseconds: 5,
        seed: ShuffleSeed::new(1),
        scheduled: 0,
        finished: 0,
        outcomes: OutcomeTally::default(),
        stopped_by: Some(StopReason::Interrupt),
        summary: SummaryState::Unavailable("aborted before any attempt".to_owned()),

        live: None,
    };

    // Act
    let ended = ended_result(Tool::RunScenarios, Some(Ok(result)));
    let failed = ended_result(
        Tool::ResumeRun,
        Some(Err(RunError::StillDriven { run_id: run_id() })),
    );
    let vanished = ended_result(Tool::RunScenarios, None);

    // Assert
    assert_eq!(ended.is_error, Some(false));
    assert_eq!(structured(&ended)["status"], "aborted");
    assert_eq!(
        structured(&ended)["isolation"],
        "fixture targets on host loopback, no VM isolation"
    );
    assert_eq!(structured(&ended)["sandbox_backend"], "loopback");
    assert_eq!(structured(&ended)["execution_mode"], "sandbox");
    assert_eq!(failed.is_error, Some(true));
    assert!(
        structured(&failed)["error"]
            .as_str()
            .unwrap()
            .contains("abort_run")
    );
    assert!(
        structured(&vanished)["error"]
            .as_str()
            .unwrap()
            .contains("check it with get_run")
    );
}

#[test]
fn run_started_when_announced_names_the_run_and_says_what_to_do_next() {
    // Act
    let started = RunStarted::announced(
        RunAnnouncement::Started {
            run_id: run_id(),
            scheduled_attempts: 12,
        },
        SandboxBackend::Loopback,
        true,
    );
    let resumed = RunStarted::announced(
        RunAnnouncement::Resumed {
            run_id: run_id(),
            counts: ResumeCounts {
                kept: 3,
                requeued: 2,
            },
        },
        SandboxBackend::Firecracker,
        false,
    );

    // Assert
    assert_eq!(started.session, "started");
    assert_eq!(started.scheduled_attempts, Some(12));
    assert_eq!(started.kept_attempts, None);
    assert!(started.sends_progress);
    assert_eq!(resumed.session, "resumed");
    assert_eq!(
        (resumed.kept_attempts, resumed.requeued_attempts),
        (Some(3), Some(2))
    );
    assert_eq!(resumed.scheduled_attempts, None);
    assert_eq!(resumed.execution_mode, ExecutionMode::Sandbox);
    assert!(resumed.next_steps.contains("abort_run"));
    assert_eq!(started.sandbox_backend, SandboxBackend::Loopback);
    assert_eq!(
        started.isolation,
        "fixture targets on host loopback, no VM isolation"
    );
    assert_eq!(
        resumed.isolation,
        "fixture targets in Firecracker guests, microVM isolation"
    );
}

#[test]
fn start_result_when_the_run_started_or_ended_first_answers_accordingly() {
    // Act
    let started = start_result(
        Tool::RunScenarios,
        StartOutcome::Started(RunAnnouncement::Started {
            run_id: run_id(),
            scheduled_attempts: 4,
        }),
        SandboxBackend::Loopback,
        true,
    );
    let ended = start_result(
        Tool::ResumeRun,
        StartOutcome::Ended(None),
        SandboxBackend::Loopback,
        false,
    );

    // Assert
    assert_eq!(started.is_error, Some(false));
    assert_eq!(structured(&started)["run_id"], run_id().to_string());
    assert_eq!(structured(&started)["sends_progress"], true);
    assert_eq!(structured(&started)["sandbox_backend"], "loopback");
    assert_eq!(ended.is_error, Some(true));
    assert_eq!(structured(&ended)["tool"], "resume_run");
}
