//! Tests of the run driver: completion, Ctrl-C, abort requests and progress.

use std::{
    future::{pending, ready},
    sync::Mutex,
};

use luigi_core::execution::run::RunStatus;

use super::*;
use crate::test_harness::{fake_executor, small_plan};

/// What a recording observer saw, in order.
#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Vec<String>>>);

impl Seen {
    fn entries(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

/// An observer that records every call.
struct RecordingObserver {
    seen: Seen,
    interval: Duration,
}

impl RunObserver for RecordingObserver {
    fn progress_interval(&self) -> Duration {
        self.interval
    }

    fn run_announced(&mut self, announcement: &RunAnnouncement) {
        self.seen
            .0
            .lock()
            .unwrap()
            .push(format!("announced {}", announcement.run_id()));
    }

    fn progress_changed(&mut self, counts: ProgressCounts, _elapsed_milliseconds: u64) {
        self.seen
            .0
            .lock()
            .unwrap()
            .push(format!("progress {}/{}", counts.finished, counts.scheduled));
    }

    fn session_ended(&mut self) {
        self.seen.0.lock().unwrap().push("ended".to_owned());
    }
}

fn recording(seen: &Seen, interval: Duration) -> Box<dyn RunObserver> {
    Box::new(RecordingObserver {
        seen: seen.clone(),
        interval,
    })
}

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
    observer: Option<Box<dyn RunObserver>>,
    plan: RunPlan,
) -> Result<SessionEnd, EngineError> {
    drive_work(
        answer,
        interrupt,
        observer,
        SessionWork::Start(Box::new(plan)),
    )
}

/// Drives one session of any kind on fakes.
fn drive_work(
    answer: Option<bool>,
    interrupt: InterruptFuture,
    observer: Option<Box<dyn RunObserver>>,
    work: SessionWork,
) -> Result<SessionEnd, EngineError> {
    let (executor, tally, _repository) = fake_executor();
    let announcement = RunAnnouncement::Started {
        run_id: work.run_id(),
        scheduled_attempts: 1,
    };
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
            observer,
            announcement,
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
fn drive_when_nothing_stops_the_run_completes_and_reports_final_progress() {
    // Arrange
    let seen = Seen::default();
    let observer = Some(recording(&seen, Duration::from_secs(2)));
    let plan = plan();
    let scheduled = plan.start.scheduled_attempt_count;
    let run_id = plan.start.run_id;

    // Act
    let end = drive_with(Some(false), never(), observer, plan).unwrap();

    // Assert
    assert_eq!(end.report.status, RunStatus::Completed);
    assert_eq!(end.stopped_by, None);
    let entries = seen.entries();
    assert_eq!(
        entries
            .iter()
            .filter(|entry| **entry == format!("announced {run_id}"))
            .count(),
        1,
        "{entries:?}"
    );
    assert_eq!(
        entries.iter().rev().take(2).cloned().collect::<Vec<_>>(),
        [
            "ended".to_owned(),
            format!("progress {scheduled}/{scheduled}")
        ]
    );
}

#[test]
fn drive_when_the_run_is_still_going_announces_it_once_at_a_progress_tick() {
    // Arrange: a long run with frequent progress, interrupted after a few progress ticks.
    let seen = Seen::default();
    let observer = Some(recording(&seen, Duration::from_millis(250)));
    let late_ctrl_c: InterruptFuture = Box::pin(async {
        tokio::time::sleep(Duration::from_millis(700)).await;
        Ok(())
    });

    // Act
    let end = drive_with(
        Some(false),
        late_ctrl_c,
        observer,
        small_plan("setup-code-extraction", 1000),
    )
    .unwrap();

    // Assert
    assert_eq!(end.stopped_by, Some(StopReason::Interrupt));
    let entries = seen.entries();
    let announced: Vec<usize> = entries
        .iter()
        .enumerate()
        .filter(|(_, entry)| entry.starts_with("announced"))
        .map(|(index, _)| index)
        .collect();
    assert_eq!(announced.len(), 1, "{entries:?}");
    assert!(
        entries.len() > announced[0] + 3,
        "announced at a progress tick, well before the end: {entries:?}"
    );
    assert_eq!(entries.last().map(String::as_str), Some("ended"));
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
