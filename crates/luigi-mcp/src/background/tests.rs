use std::{path::Path, sync::Arc, time::Duration};

use luigi_app::{
    planning::{LOOPBACK_PROFILE, PlanSelection},
    progress::ResumeCounts,
    resume_run::{ResumeRun, ResumeRunInput},
    run_category::{RunCategory, RunCategoryInput},
    running::{SourcePaths, TargetStart},
};
use luigi_core::{
    execution::run::RunTrigger,
    primitives::ids::{CategoryId, IdSourcePort, PlanId},
};
use rmcp::model::NumberOrString;
use ulid::Ulid;

use super::*;

/// Settings of a database on a closed port: they read, and nothing ever connects.
fn closed_database(name: &str) -> Option<String> {
    (name == "LUIGI_DATABASE_URL").then(|| "postgres://luigi@127.0.0.1:9/luigi".to_owned())
}

fn sources() -> SourcePaths {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    SourcePaths {
        scenario_dir: root.join("scenarios"),
        catalog_dir: root.join("docs/attacks"),
    }
}

fn run_id() -> RunId {
    RunId::from_ulid(Ulid::from_parts(1, 1))
}

/// A fixture starter that waits a moment and fails, so no run reaches the database.
fn failing_target(_ids: Arc<dyn luigi_core::primitives::ids::IdSourcePort>) -> TargetStart {
    Box::pin(async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        Err(RunError::NotReady {
            fixes: "the fixtures are switched off in this test".to_owned(),
        })
    })
}

/// A fixture starter whose task panics, so the run ends without a result.
fn panicking_target(_ids: Arc<dyn IdSourcePort>) -> TargetStart {
    panic!("the fixtures panicked in this test")
}

fn prepared_run() -> PreparedWork {
    let input = RunCategoryInput {
        selection: PlanSelection {
            plans: vec![PlanId::new("21-ai-ml-llm/14-system-prompt-leakage").unwrap()],
            ..PlanSelection::category(CategoryId::new("21-ai-ml-llm").unwrap())
        },
        seed: None,
        sources: sources(),
        profile: LOOPBACK_PROFILE,
        trigger: RunTrigger::Mcp,
    };
    PreparedWork::Run(Box::new(
        RunCategory::prepare(&input, &closed_database).unwrap(),
    ))
}

fn prepared_resume() -> PreparedWork {
    let input = ResumeRunInput {
        run_id: run_id(),
        parallel: std::num::NonZeroU32::MIN,
        sources: sources(),
    };
    PreparedWork::Resume(Box::new(
        ResumeRun::prepare(input, &closed_database).unwrap(),
    ))
}

fn launch(
    supervisor: &RunSupervisor,
    work: PreparedWork,
    start_target: &'static TargetStarter,
) -> (Launch, CancellationToken, CancellationToken) {
    let run_token = supervisor.run_token();
    let request_token = CancellationToken::new();
    let launch = Launch {
        work,
        start_target,
        progress: None,
        run_token: run_token.clone(),
        request_token: request_token.clone(),
    };
    (launch, run_token, request_token)
}

fn observer() -> (
    McpObserver,
    oneshot::Receiver<RunAnnouncement>,
    mpsc::Receiver<ProgressNotificationParam>,
) {
    let (announced_sender, announced) = oneshot::channel();
    let (sender, updates) = mpsc::channel(PROGRESS_BUFFER);
    let observer = McpObserver {
        announced: Some(announced_sender),
        progress: Some((ProgressToken(NumberOrString::Number(7)), sender)),
        run_id: None,
        last_finished: None,
    };
    (observer, announced, updates)
}

fn counts(scheduled: u64, in_flight: u64, finished: u64) -> ProgressCounts {
    ProgressCounts {
        scheduled,
        in_flight,
        finished,
    }
}

#[tokio::test]
async fn start_when_the_fixtures_fail_ends_with_their_error_for_runs_and_resumes() {
    for work in [prepared_run(), prepared_resume()] {
        // Arrange
        let supervisor = RunSupervisor::default();
        let (launch, run_token, _request_token) = launch(&supervisor, work, &failing_target);

        // Act
        let outcome = supervisor.start(launch).await;

        // Assert
        let StartOutcome::Ended(Some(ended)) = outcome else {
            panic!("expected an error, got {outcome:?}");
        };
        assert!(ended.unwrap_err().to_string().contains("switched off"));
        assert!(!run_token.is_cancelled());
        supervisor.abort_all_and_wait().await;
        assert!(run_token.is_cancelled());
    }
}

#[tokio::test]
async fn start_when_the_request_is_cancelled_first_aborts_the_run() {
    // Arrange
    let supervisor = RunSupervisor::default();
    let (launch, run_token, request_token) = launch(&supervisor, prepared_run(), &failing_target);
    request_token.cancel();

    // Act
    let outcome = supervisor.start(launch).await;

    // Assert
    assert!(run_token.is_cancelled());
    assert!(matches!(outcome, StartOutcome::Ended(Some(_))));
}

#[tokio::test]
async fn start_when_the_run_task_dies_ends_without_a_result() {
    // Arrange
    let supervisor = RunSupervisor::default();
    let (launch, _run_token, _request_token) =
        launch(&supervisor, prepared_run(), &panicking_target);

    // Act
    let outcome = supervisor.start(launch).await;

    // Assert
    assert!(matches!(outcome, StartOutcome::Ended(None)));
}

#[tokio::test]
async fn await_start_when_the_start_is_announced_answers_with_the_announcement() {
    // Arrange
    let (announced_sender, announced) = oneshot::channel();
    let (_ended_sender, ended) = oneshot::channel();
    let (request_token, run_token) = (CancellationToken::new(), CancellationToken::new());
    announced_sender
        .send(RunAnnouncement::Started {
            run_id: run_id(),
            scheduled_attempts: 3,
        })
        .unwrap();

    // Act
    let outcome = await_start(announced, ended, &request_token, &run_token).await;

    // Assert
    assert!(matches!(
        outcome,
        StartOutcome::Started(RunAnnouncement::Started {
            scheduled_attempts: 3,
            ..
        })
    ));
    assert!(!run_token.is_cancelled());
}

#[tokio::test]
async fn interrupt_on_when_the_token_is_cancelled_resolves() {
    // Arrange
    let token = CancellationToken::new();
    let interrupt = interrupt_on(token.clone());

    // Act
    token.cancel();

    // Assert
    assert!(interrupt.await.is_ok());
}

#[test]
fn mcp_observer_when_attempts_finish_sends_growing_progress_after_the_announcement() {
    // Arrange
    let (mut observer, mut announced, mut updates) = observer();
    let announcement = RunAnnouncement::Resumed {
        run_id: run_id(),
        counts: ResumeCounts::default(),
    };

    // Act
    observer.progress_changed(counts(4, 1, 0), 10);
    observer.run_announced(&announcement);
    observer.run_announced(&announcement);
    observer.progress_changed(counts(4, 2, 1), 20);
    observer.progress_changed(counts(4, 1, 1), 30);
    observer.progress_changed(counts(4, 0, 4), 40);
    observer.session_ended();
    observer.progress_changed(counts(4, 0, 5), 50);

    // Assert
    assert_eq!(observer.progress_interval(), PROGRESS_INTERVAL);
    assert_eq!(announced.try_recv().unwrap(), announcement);
    let first = updates.try_recv().unwrap();
    assert_eq!((first.progress, first.total), (1.0, Some(4.0)));
    assert_eq!(
        first.message.as_deref(),
        Some(
            format!(
                "run {}: 1 of 4 scheduled attempts finished, 2 in flight",
                run_id()
            )
            .as_str()
        )
    );
    assert_eq!(updates.try_recv().unwrap().progress, 4.0);
    assert!(updates.try_recv().is_err());
}

#[test]
fn progress_number_when_a_count_is_above_u32_shows_the_largest_u32() {
    assert_eq!(progress_number(3), 3.0);
    assert_eq!(progress_number(u64::MAX), f64::from(u32::MAX));
}
