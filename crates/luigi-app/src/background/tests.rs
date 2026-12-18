use std::{
    path::Path,
    sync::{Arc, Mutex},
    time::Duration,
};

use luigi_core::{
    execution::{run::RunTrigger, run_model::RunModel},
    primitives::ids::{CategoryId, IdSourcePort, PlanId, RunId},
};
use ulid::Ulid;

use super::*;
use crate::{
    planning::PlanSelection,
    progress::ResumeCounts,
    resume_run::{ResumeRun, ResumeRunInput},
    run_category::{RunCategory, RunCategoryInput, RunPurpose},
    running::{SourcePaths, TargetChoice, TargetStart},
};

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
fn failing_target(_choice: TargetChoice, _ids: Arc<dyn IdSourcePort>) -> TargetStart {
    Box::pin(async {
        tokio::time::sleep(Duration::from_millis(50)).await;
        Err(RunError::NotReady {
            fixes: "the fixtures are switched off in this test".to_owned(),
        })
    })
}

/// A fixture starter whose task panics, so the run ends without a result.
fn panicking_target(_choice: TargetChoice, _ids: Arc<dyn IdSourcePort>) -> TargetStart {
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
        purpose: RunPurpose::Standard,
        model: RunModel::Mock,
        trigger: RunTrigger::WebUi,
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
        observer: None,
        run_token: run_token.clone(),
        request_token: request_token.clone(),
    };
    (launch, run_token, request_token)
}

/// An observer that writes down what it saw.
#[derive(Clone, Default)]
struct RecordingObserver {
    seen: Arc<Mutex<Vec<String>>>,
}

impl RunObserver for RecordingObserver {
    fn progress_interval(&self) -> Duration {
        Duration::from_millis(250)
    }

    fn run_announced(&mut self, announcement: &RunAnnouncement) {
        self.seen
            .lock()
            .unwrap()
            .push(format!("announced {}", announcement.run_id()));
    }

    fn progress_changed(&mut self, counts: ProgressCounts, elapsed_milliseconds: u64) {
        self.seen.lock().unwrap().push(format!(
            "progress {} {elapsed_milliseconds}",
            counts.finished
        ));
    }

    fn session_ended(&mut self) {
        self.seen.lock().unwrap().push("ended".to_owned());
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

#[tokio::test]
async fn track_when_the_supervisor_stops_waits_for_the_task() {
    // Arrange
    let supervisor = RunSupervisor::default();
    let (sender, receiver) = oneshot::channel();

    // Act
    supervisor.track(async move {
        sender.send(()).ok();
    });
    supervisor.abort_all_and_wait().await;

    // Assert
    assert!(receiver.await.is_ok());
}

#[test]
fn announcing_observer_when_an_adapter_observes_passes_everything_on_and_announces_once() {
    // Arrange
    let recorder = RecordingObserver::default();
    let (sender, mut announced) = oneshot::channel();
    let mut observer = AnnouncingObserver {
        announced: Some(sender),
        inner: Some(Box::new(recorder.clone())),
    };
    let announcement = RunAnnouncement::Resumed {
        run_id: run_id(),
        counts: ResumeCounts::default(),
    };
    let counts = ProgressCounts {
        scheduled: 2,
        in_flight: 1,
        finished: 1,
    };

    // Act
    observer.run_announced(&announcement);
    observer.run_announced(&announcement);
    observer.progress_changed(counts, 9);
    observer.session_ended();

    // Assert
    assert_eq!(observer.progress_interval(), Duration::from_millis(250));
    assert_eq!(announced.try_recv().unwrap(), announcement);
    assert_eq!(
        *recorder.seen.lock().unwrap(),
        [
            format!("announced {}", run_id()),
            format!("announced {}", run_id()),
            "progress 1 9".to_owned(),
            "ended".to_owned()
        ]
    );
}

#[test]
fn announcing_observer_without_an_adapter_observer_only_announces() {
    // Arrange
    let (sender, mut announced) = oneshot::channel();
    let mut observer = AnnouncingObserver {
        announced: Some(sender),
        inner: None,
    };
    let announcement = RunAnnouncement::Started {
        run_id: run_id(),
        scheduled_attempts: 1,
    };

    // Act
    observer.run_announced(&announcement);
    observer.progress_changed(ProgressCounts::default(), 1);
    observer.session_ended();

    // Assert
    assert_eq!(observer.progress_interval(), DEFAULT_PROGRESS_INTERVAL);
    assert_eq!(announced.try_recv().unwrap(), announcement);
}
