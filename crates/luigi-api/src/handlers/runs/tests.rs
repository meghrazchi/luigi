use axum::response::IntoResponse;
use luigi_app::{
    progress::{OutcomeTally, ResumeCounts},
    running::{RunError, RunResult, StopReason, SummaryState},
};
use luigi_core::{
    execution::run::RunStatus,
    primitives::{ids::RunId, shuffle::ShuffleSeed},
};
use ulid::Ulid;

use super::*;

fn run_id() -> RunId {
    RunId::from_ulid(Ulid::from_parts(1, 1))
}

fn status(answer: Answer) -> StatusCode {
    match answer {
        Ok(response) => response.status(),
        Err(problem) => problem.into_response().status(),
    }
}

#[test]
fn start_answer_when_the_run_started_or_ended_first_answers_accordingly() {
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
    let backend = SandboxBackend::Loopback;
    let started = start_answer(
        StartOutcome::Started(RunAnnouncement::Started {
            run_id: run_id(),
            scheduled_attempts: 4,
        }),
        backend,
    );
    let ended = start_answer(StartOutcome::Ended(Some(Box::new(Ok(result)))), backend);
    let failed = start_answer(
        StartOutcome::Ended(Some(Box::new(Err(RunError::StillDriven {
            run_id: run_id(),
        })))),
        backend,
    );
    let vanished = start_answer(StartOutcome::Ended(None), backend);

    // Assert
    assert_eq!(status(started), StatusCode::ACCEPTED);
    assert_eq!(status(ended), StatusCode::OK);
    assert_eq!(status(failed), StatusCode::CONFLICT);
    assert_eq!(status(vanished), StatusCode::INTERNAL_SERVER_ERROR);
}

#[test]
fn run_started_when_announced_names_the_run_and_its_stream() {
    // Act
    let started = RunStarted::announced(
        RunAnnouncement::Started {
            run_id: run_id(),
            scheduled_attempts: 12,
        },
        SandboxBackend::Loopback,
    );
    let resumed = RunStarted::announced(
        RunAnnouncement::Resumed {
            run_id: run_id(),
            counts: ResumeCounts {
                kept: 3,
                requeued: 2,
            },
        },
        SandboxBackend::Gvisor,
    );

    // Assert
    assert_eq!(started.session, "started");
    assert_eq!(started.scheduled_attempts, Some(12));
    assert_eq!(
        started.events_url,
        format!("/api/v1/runs/{}/events", run_id())
    );
    assert_eq!(resumed.session, "resumed");
    assert_eq!(
        (resumed.kept_attempts, resumed.requeued_attempts),
        (Some(3), Some(2))
    );
    assert_eq!(
        (started.sandbox_backend, started.isolation),
        (
            SandboxBackend::Loopback,
            "fixture targets on host loopback, no VM isolation"
        )
    );
    assert_eq!(resumed.sandbox_backend, SandboxBackend::Gvisor);
}
