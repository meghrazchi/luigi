//! Tests of the run driver: completion, Ctrl-C, abort requests and progress.

use std::future::{pending, ready};

use luigi_core::execution::run::RunStatus;

use super::*;
use crate::{
    progress::ProgressPrinter,
    test_harness::{SharedBuffer, fake_executor, small_plan},
};

/// Abort requests that always answer the same.
struct ScriptedAborts {
    answer: Option<bool>,
}

impl AbortRequests for ScriptedAborts {
    fn is_abort_requested(
        &self,
        _run_id: RunId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        ready(self.answer.ok_or(StoreError::MissingDatabaseUrl))
    }
}

fn never() -> InterruptFuture {
    Box::pin(pending())
}

fn pressed() -> InterruptFuture {
    Box::pin(ready(Ok(())))
}

fn no_handler() -> InterruptFuture {
    Box::pin(ready(Err(std::io::Error::other("no signal handler"))))
}

/// Drives a one-trial plan of one scenario on fakes.
fn drive_with(
    answer: Option<bool>,
    interrupt: InterruptFuture,
    progress: Option<ProgressPrinter>,
    plan: RunPlan,
) -> Result<SessionEnd, EngineError> {
    drive_work(
        answer,
        interrupt,
        progress,
        SessionWork::Start(Box::new(plan)),
    )
}

/// Drives one session of any kind on fakes.
fn drive_work(
    answer: Option<bool>,
    interrupt: InterruptFuture,
    progress: Option<ProgressPrinter>,
    work: SessionWork,
) -> Result<SessionEnd, EngineError> {
    let (executor, tally, _repository) = fake_executor();
    let aborts = ScriptedAborts { answer };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(drive(
        &executor,
        work,
        &tally,
        SessionHooks {
            abort_requests: &aborts,
            abort_poll_interval: Duration::from_millis(1),
            interrupt,
            progress,
            announcement: "Run started.".to_owned(),
        },
    ))
}

fn plan() -> RunPlan {
    small_plan("setup-code-extraction", 1)
}

#[test]
fn drive_when_resuming_a_run_that_was_never_stored_returns_the_engine_error() {
    // Arrange
    let RunPlan {
        start,
        resources,
        actor,
        ..
    } = plan();
    let run_id = start.run_id;
    let work = SessionWork::Resume(Box::new(luigi_engine::executor::ResumeRequest {
        run_id,
        resources,
        actor,
    }));

    // Act
    let result = drive_work(Some(false), never(), None, work);

    // Assert
    assert_eq!(result.err(), Some(EngineError::RunNotFound { run_id }));
}

#[test]
fn drive_when_nothing_stops_the_run_completes_and_prints_final_progress() {
    // Arrange
    let buffer = SharedBuffer::default();
    let printer = ProgressPrinter::new(buffer.sink(false));
    let scheduled = plan().start.scheduled_attempt_count;

    // Act
    let end = drive_with(Some(false), never(), Some(printer), plan()).unwrap();

    // Assert
    assert_eq!(end.report.status, RunStatus::Completed);
    assert_eq!(end.stopped_by, None);
    let text = buffer.text();
    assert!(text.contains(&format!("Progress: {scheduled}/{scheduled} finished")));
    assert_eq!(text.matches("Run started.\n").count(), 1, "{text}");
}

#[test]
fn drive_when_the_run_is_still_going_announces_it_once_at_a_progress_tick() {
    // Arrange: a long run on a terminal, stopped with Ctrl-C after a few progress ticks.
    let buffer = SharedBuffer::default();
    let printer = ProgressPrinter::new(buffer.sink(true));
    let late_ctrl_c: InterruptFuture = Box::pin(async {
        tokio::time::sleep(Duration::from_millis(700)).await;
        Ok(())
    });

    // Act
    let end = drive_with(
        Some(false),
        late_ctrl_c,
        Some(printer),
        small_plan("setup-code-extraction", 1000),
    )
    .unwrap();

    // Assert
    assert_eq!(end.stopped_by, Some(StopReason::Interrupt));
    let text = buffer.text();
    assert_eq!(text.matches("Run started.\n").count(), 1, "{text}");
    assert!(text.ends_with("\x1b[K\n"), "{text}");
}

#[test]
fn drive_when_ctrl_c_is_pressed_aborts_the_run() {
    // Act
    let end = drive_with(Some(false), pressed(), None, plan()).unwrap();

    // Assert
    assert_eq!(end.report.status, RunStatus::Aborted);
    assert_eq!(end.stopped_by, Some(StopReason::Interrupt));
}

#[test]
fn drive_when_no_signal_handler_can_be_installed_runs_to_the_end() {
    // Act
    let end = drive_with(Some(false), no_handler(), None, plan()).unwrap();

    // Assert
    assert_eq!(end.report.status, RunStatus::Completed);
    assert_eq!(end.stopped_by, None);
}

#[test]
fn drive_when_an_abort_is_requested_aborts_the_run() {
    // Arrange: enough attempts that the run is still going at the first check.
    let long_plan = small_plan("setup-code-extraction", 100);

    // Act
    let end = drive_with(Some(true), never(), None, long_plan).unwrap();

    // Assert
    assert_eq!(end.report.status, RunStatus::Aborted);
    assert_eq!(end.stopped_by, Some(StopReason::AbortRequest));
    assert!(end.report.finished_attempts <= end.report.scheduled_attempts);
}

#[test]
fn drive_when_the_abort_check_fails_keeps_running() {
    // Act
    let end = drive_with(None, never(), None, plan()).unwrap();

    // Assert
    assert_eq!(end.report.status, RunStatus::Completed);
}

#[test]
fn drive_when_the_plan_is_inconsistent_returns_the_engine_error() {
    // Arrange
    let mut broken = plan();
    broken.start.scheduled_attempt_count = broken.start.scheduled_attempt_count.saturating_add(1);

    // Act
    let result = drive_with(Some(false), never(), None, broken);

    // Assert
    assert!(matches!(
        result,
        Err(EngineError::Plan(
            luigi_engine::error::PlanError::AttemptCountMismatch { .. }
        ))
    ));
}
