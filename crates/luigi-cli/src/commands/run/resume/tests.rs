//! Tests of `luigi run resume` up to the database. The runs against PostgreSQL are in
//! `tests/run/resume.rs`.

use std::{
    num::NonZeroU32,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use clap::Parser;
use luigi_core::{
    execution::{
        events::{payload::Milliseconds, sequencer::RunEventSequencer},
        mode::ExecutionMode,
        outcome::Outcome,
        run::RunStart,
    },
    ports::{
        run_lock::{HeldRunLock, RunLockPort},
        run_repository::RunRepositoryPort,
    },
    primitives::{
        content_hash::ContentHash,
        ids::{AttemptId, EventId},
    },
};
use luigi_engine::plan::RunPlan;
use luigi_test_support::{
    fakes::{
        audit_log::InMemoryAuditLog, run_lock::InMemoryRunLocks,
        run_repository::InMemoryRunRepository,
    },
    sequential_id_source::SequentialIdSource,
};

use super::*;
use crate::{
    arguments::{CliArguments, Command, DisplayArguments, OutputFormat, RunAction, RunCommand},
    commands::{CHECK_FAILED, USAGE_ERROR, run::run_run_command},
    test_harness::{FailAfter, SharedBuffer, block_on, real_sources, small_plan, with_context},
};

fn plan() -> RunPlan {
    small_plan("setup-code-extraction", 1)
}

fn sandbox_start() -> RunStart {
    plan().start
}

fn live_start() -> RunStart {
    RunStart {
        execution_mode: ExecutionMode::Live,
        scope_hash: Some(ContentHash::of_text("scope")),
        approved_plan_hash: Some(ContentHash::of_text("plan")),
        authorization_reference: Some("ticket-1".to_owned()),
        ..sandbox_start()
    }
}

fn facts() -> ScenarioFacts {
    plan().resources.scenarios[0].facts.clone()
}

/// Seals `payloads` as the run's events, in order.
fn events(start: &RunStart, payloads: Vec<RunEventPayload>) -> Vec<RunEventEnvelope> {
    let mut sequencer = RunEventSequencer::new(start.run_id);
    payloads
        .into_iter()
        .zip(1_u128..)
        .map(|(payload, number)| {
            sequencer
                .seal(
                    EventId::from_ulid(ulid::Ulid::from_parts(5, number)),
                    None,
                    start.started_at,
                    payload,
                )
                .unwrap()
        })
        .collect()
}

fn started(start: &RunStart) -> RunEventPayload {
    RunEventPayload::RunStarted {
        run: Run::start(start.clone()).unwrap(),
    }
}

fn recorded(scenario: ScenarioFacts) -> RunEventPayload {
    RunEventPayload::ScenarioRecorded { scenario }
}

fn finished(status: RunStatus) -> RunEventPayload {
    RunEventPayload::RunFinished { status }
}

fn recorded_run(start: &RunStart, payloads: Vec<RunEventPayload>) -> RecordedRun {
    RecordedRun::from_events(&events(start, payloads)).unwrap()
}

fn run_id() -> RunId {
    sandbox_start().run_id
}

#[test]
fn from_events_when_the_run_was_never_started_is_none() {
    // Act
    let folded = RecordedRun::from_events(&events(&sandbox_start(), vec![recorded(facts())]));

    // Assert
    assert_eq!(folded, None);
}

#[test]
fn from_events_when_resumed_before_keeps_the_last_status_and_each_scenario_once() {
    // Arrange
    let start = sandbox_start();
    let mut other = facts();
    other.scenario_id = luigi_core::primitives::ids::ScenarioId::new("other-scenario").unwrap();

    // Act
    let folded = recorded_run(
        &start,
        vec![
            started(&start),
            recorded(facts()),
            recorded(other.clone()),
            recorded(facts()),
            finished(RunStatus::Interrupted),
            started(&live_start()),
            finished(RunStatus::Completed),
        ],
    );

    // Assert
    assert_eq!(folded.run, Run::start(start).unwrap());
    assert_eq!(folded.status, RunStatus::Completed);
    assert_eq!(folded.scenarios, vec![facts(), other]);
}

#[test]
fn from_events_when_no_run_finished_is_stored_is_running() {
    // Arrange
    let start = sandbox_start();

    // Act
    let folded = recorded_run(&start, vec![started(&start)]);

    // Assert
    assert_eq!(folded.status, RunStatus::Running);
    assert_eq!(folded.scenarios, Vec::new());
}

/// A rebuild that must not be reached.
fn unreachable_rebuild(
    _category: &CategoryId,
    _scenarios: &[ScenarioFacts],
) -> Result<RunResources, RunCommandError> {
    Err(RunCommandError::NotReady {
        fixes: "the rebuild ran".to_owned(),
    })
}

#[test]
fn check_resumable_when_the_run_is_live_is_refused_before_anything_else() {
    // Arrange
    let start = live_start();
    let run = recorded_run(
        &start,
        vec![started(&start), finished(RunStatus::Completed)],
    );

    // Act
    let error = run.check_resumable(&unreachable_rebuild).unwrap_err();

    // Assert
    assert!(matches!(error, RunCommandError::LiveRun { .. }), "{error}");
    assert_eq!(error.exit_code(), USAGE_ERROR);
}

#[test]
fn check_resumable_when_the_run_completed_or_was_aborted_is_refused() {
    for status in [RunStatus::Completed, RunStatus::Aborted] {
        // Arrange
        let start = sandbox_start();
        let run = recorded_run(
            &start,
            vec![started(&start), recorded(facts()), finished(status)],
        );

        // Act
        let error = run.check_resumable(&unreachable_rebuild).unwrap_err();

        // Assert
        assert!(
            matches!(error, RunCommandError::RunFinished { status: ended, .. } if ended == status),
            "{error}"
        );
        assert_eq!(error.exit_code(), CHECK_FAILED);
    }
}

#[test]
fn check_resumable_when_no_scenario_was_recorded_is_refused() {
    // Arrange
    let start = sandbox_start();
    let run = recorded_run(&start, vec![started(&start)]);

    // Act
    let error = run.check_resumable(&unreachable_rebuild).unwrap_err();

    // Assert
    assert!(
        matches!(&error, RunCommandError::Rebuild { source, .. } if **source == RebuildError::NothingRecorded),
        "{error}"
    );
}

#[test]
fn check_resumable_when_interrupted_or_running_rebuilds_from_the_recorded_category() {
    for status in [Some(RunStatus::Interrupted), None] {
        // Arrange
        let start = sandbox_start();
        let payloads = [started(&start), recorded(facts())]
            .into_iter()
            .chain(status.map(finished))
            .collect();
        let run = recorded_run(&start, payloads);
        let resources = plan().resources;

        // Act
        let rebuilt = run.check_resumable(&|category, scenarios| {
            assert_eq!(category.as_str(), "21-ai-ml-llm");
            assert_eq!(scenarios, [facts()]);
            Ok(resources.clone())
        });

        // Assert
        assert_eq!(rebuilt.unwrap().scenarios.len(), 1);
    }
}

#[test]
fn announcement_when_attempts_finished_and_did_not_names_both_counts() {
    // Arrange
    let RunPlan { start, matrix, .. } = small_plan("setup-code-extraction", 2);
    let mut sequencer = RunEventSequencer::new(start.run_id);
    let mut seal = |attempt: u128, payload| {
        sequencer
            .seal(
                EventId::from_ulid(ulid::Ulid::from_parts(6, attempt)),
                Some(luigi_core::primitives::ids::AttemptId::from_ulid(
                    ulid::Ulid::from_parts(8, attempt),
                )),
                start.started_at,
                payload,
            )
            .unwrap()
    };
    let mut stored = Vec::new();
    for (attempt, coordinates) in (1_u128..).zip(matrix.into_cells()) {
        stored.push(seal(
            attempt,
            RunEventPayload::AttemptScheduled {
                coordinates,
                attempt_number: std::num::NonZeroU32::MIN,
                retry_of: None,
            },
        ));
    }
    stored.push(seal(
        1,
        RunEventPayload::AttemptFinished {
            outcome: luigi_core::execution::outcome::Outcome::ControlHeld,
            duration: luigi_core::execution::events::payload::Milliseconds::new(5),
        },
    ));
    let tally = RunTally::default();
    tally.record(&stored);

    // Act
    let text = announcement(run_id(), &tally);

    // Assert
    assert!(stored.len() > 2);
    insta::assert_snapshot!(text);
}

#[test]
fn run_command_error_when_resume_is_refused_says_what_to_do_next() {
    // Arrange
    let run_id = run_id();
    let errors = [
        RunCommandError::StillDriven { run_id },
        RunCommandError::UnknownRun { run_id },
        RunCommandError::LiveRun { run_id },
        RunCommandError::RunFinished {
            run_id,
            status: RunStatus::Completed,
        },
        RunCommandError::RunFinished {
            run_id,
            status: RunStatus::Aborted,
        },
        RunCommandError::Rebuild {
            run_id,
            source: Box::new(RebuildError::ScenariosChanged {
                category: CategoryId::new("21-ai-ml-llm").unwrap(),
                missing: vec![luigi_core::primitives::ids::ScenarioId::new("deleted").unwrap()],
                changed: vec![
                    luigi_core::primitives::ids::ScenarioId::new("setup-code-extraction").unwrap(),
                ],
            }),
        },
    ];

    // Act
    let text: Vec<String> = errors
        .iter()
        .map(|error| format!("[exit {}] {error}", error.exit_code()))
        .collect();

    // Assert
    insta::assert_snapshot!(text.join("\n\n"));
}

#[test]
fn lock_run_when_the_run_is_free_held_or_unreachable_takes_refuses_or_reports() {
    // Arrange
    let locks = InMemoryRunLocks::new();

    // Act
    let (first, second, unreachable) = block_on(async {
        let first = super::super::lock_run(&locks, run_id()).await;
        let second = super::super::lock_run(&locks, run_id()).await;
        locks.fail_next_calls(1);
        let unreachable = super::super::lock_run(&locks, run_id()).await;
        (first, second, unreachable)
    });

    // Assert
    assert_eq!(first.unwrap().run_id(), run_id());
    assert!(matches!(second, Err(RunCommandError::StillDriven { .. })));
    assert!(matches!(unreachable, Err(RunCommandError::Lock(_))));
}

fn resume_arguments() -> ResumeArguments {
    ResumeArguments {
        run_id: run_id(),
        parallel: crate::planning::DEFAULT_PARALLEL_ATTEMPTS,
        sources: real_sources(),
        display: DisplayArguments {
            format: OutputFormat::Table,
            time_zone: "UTC".parse().unwrap(),
        },
    }
}

/// A process environment, as the CLI reads it.
type Environment = dyn Fn(&str) -> Option<String>;

const fn no_database(_name: &str) -> Option<String> {
    None
}

fn closed_database(name: &str) -> Option<String> {
    (name == "LUIGI_DATABASE_URL").then(|| "postgres://luigi@127.0.0.1:9/luigi".to_owned())
}

#[test]
fn run_resume_when_no_database_is_configured_or_listens_reports_it() {
    // Arrange
    let environments: [&Environment; 2] = [&no_database, &closed_database];

    // Act
    let outcomes: Vec<(u8, String)> = environments
        .into_iter()
        .map(|environment| {
            let mut err = Vec::new();
            let code = with_context(environment, &SharedBuffer::default(), |context| {
                run_resume(&resume_arguments(), context, &mut Vec::new(), &mut err).unwrap()
            });
            (code, String::from_utf8(err).unwrap())
        })
        .collect();

    // Assert
    assert_eq!(outcomes[0].0, CHECK_FAILED);
    assert!(
        outcomes[0]
            .1
            .starts_with("error: no database is configured"),
        "{}",
        outcomes[0].1
    );
    assert_eq!(outcomes[1].0, CHECK_FAILED);
    assert!(
        outcomes[1]
            .1
            .starts_with("error: could not connect to PostgreSQL at 127.0.0.1:9"),
        "{}",
        outcomes[1].1
    );
}

#[test]
fn run_resume_when_the_error_cannot_be_written_returns_the_output_error() {
    // Act
    let result = with_context(&|_| None, &SharedBuffer::default(), |context| {
        run_resume(
            &resume_arguments(),
            context,
            &mut Vec::new(),
            &mut FailAfter { remaining: 0 },
        )
    });

    // Assert
    assert!(result.is_err());
}

#[test]
fn run_run_command_when_resume_is_parsed_runs_the_resume() {
    // Arrange
    let Command::Run(parsed) =
        CliArguments::try_parse_from(["luigi", "run", "resume", "01J0000000000000000000000R"])
            .unwrap()
            .command
    else {
        panic!("not a run command");
    };
    let command = RunCommand {
        action: Some(RunAction::Resume(resume_arguments())),
        ..parsed
    };
    let mut err = Vec::new();

    // Act
    let code = with_context(&|_| None, &SharedBuffer::default(), |context| {
        run_run_command(&command, context, &mut Vec::new(), &mut err).unwrap()
    });

    // Assert
    assert_eq!(code, CHECK_FAILED);
    assert!(
        String::from_utf8(err)
            .unwrap()
            .contains("LUIGI_DATABASE_URL")
    );
}

#[test]
fn with_run_lock_when_the_run_is_free_runs_the_work_and_frees_the_run() {
    // Arrange
    let locks = InMemoryRunLocks::new();

    // Act
    let result = block_on(super::super::with_run_lock(&locks, run_id(), async {
        Ok(locks.held_runs())
    }));

    // Assert
    assert_eq!(result.unwrap(), vec![run_id()]);
    assert_eq!(locks.held_runs(), Vec::<RunId>::new());
}

#[test]
fn with_run_lock_when_the_run_is_held_or_the_lock_fails_never_starts_the_work() {
    // Arrange
    let locks = InMemoryRunLocks::new();
    let is_started = AtomicBool::new(false);
    let work = || async {
        is_started.store(true, Ordering::SeqCst);
        Ok(())
    };

    // Act
    let (held, unreachable) = block_on(async {
        let holder = locks.try_lock_run(run_id()).await.unwrap().unwrap();
        let held = super::super::with_run_lock(&locks, run_id(), work()).await;
        holder.release().await.unwrap();
        locks.fail_next_calls(1);
        let unreachable = super::super::with_run_lock(&locks, run_id(), work()).await;
        (held, unreachable)
    });

    // Assert
    assert!(matches!(held, Err(RunCommandError::StillDriven { .. })));
    assert!(matches!(unreachable, Err(RunCommandError::Lock(_))));
    assert!(!is_started.load(Ordering::SeqCst));
}

#[test]
fn resume_and_run_when_the_fixtures_do_not_start_reports_why() {
    // Arrange
    let failing_start = |_ids: Arc<dyn IdSourcePort>| -> super::super::TargetStart {
        Box::pin(std::future::ready(Err(RunCommandError::NotReady {
            fixes: "fixtures refused".to_owned(),
        })))
    };

    // Act
    let result = with_context(&closed_database, &SharedBuffer::default(), |context| {
        resume_and_run(&resume_arguments(), context, &failing_start)
    });

    // Assert
    assert!(
        matches!(result, Err(RunCommandError::NotReady { fixes }) if fixes == "fixtures refused")
    );
}

/// Runs `future` on a runtime with timers, as the reconciliation needs.
fn run_async<Output>(future: impl Future<Output = Output>) -> Output {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
        .block_on(future)
}

/// The fakes a resume reads and writes, with one try per storage call.
struct Fakes {
    repository: InMemoryRunRepository,
    audit_log: InMemoryAuditLog,
}

impl Fakes {
    /// Stores the small plan's run with its first attempt finished, ending with `ending`.
    fn with_run(ending: Option<RunStatus>) -> Self {
        let fakes = Self {
            repository: InMemoryRunRepository::new(),
            audit_log: InMemoryAuditLog::new(),
        };
        let plan = plan();
        let start = plan.start.clone();
        let mut sequencer = RunEventSequencer::new(start.run_id);
        let ids = SequentialIdSource::new(100);
        let mut seal = |attempt_id: Option<AttemptId>, payload: RunEventPayload| {
            sequencer
                .seal(
                    EventId::generate(&ids),
                    attempt_id,
                    start.started_at,
                    payload,
                )
                .unwrap()
        };
        let mut stored = vec![seal(None, started(&start)), seal(None, recorded(facts()))];
        let attempt_ids: Vec<AttemptId> = plan
            .matrix
            .into_cells()
            .into_iter()
            .map(|coordinates| {
                let attempt_id = AttemptId::generate(&ids);
                stored.push(seal(
                    Some(attempt_id),
                    RunEventPayload::AttemptScheduled {
                        coordinates,
                        attempt_number: NonZeroU32::MIN,
                        retry_of: None,
                    },
                ));
                attempt_id
            })
            .collect();
        stored.push(seal(
            Some(attempt_ids[0]),
            RunEventPayload::AttemptStarted { sandbox_id: None },
        ));
        stored.push(seal(
            Some(attempt_ids[0]),
            RunEventPayload::AttemptFinished {
                outcome: Outcome::ControlHeld,
                duration: Milliseconds::new(5),
            },
        ));
        stored.extend(ending.map(|status| seal(None, finished(status))));
        run_async(fakes.repository.append_events(stored)).unwrap();
        fakes
    }

    fn stores(&self) -> ResumeStores<'_, InMemoryRunRepository, InMemoryAuditLog> {
        ResumeStores {
            repository: &self.repository,
            audit_log: &self.audit_log,
            backoff: StorageBackoff::new(Duration::from_millis(1), Duration::from_millis(1), 1),
        }
    }

    /// Prepares the resume, recording whether the partitions step ran.
    fn prepare(
        &self,
        arguments: &ResumeArguments,
        partitions: Result<(), RunCommandError>,
    ) -> (Result<DriveSession, RunCommandError>, bool) {
        let is_prepared = AtomicBool::new(false);
        let partitions = async {
            is_prepared.store(true, Ordering::SeqCst);
            partitions
        };
        let result = run_async(prepare_resume(
            &self.stores(),
            partitions,
            arguments,
            AuditActor::CliUser {
                user: "alice".to_owned(),
            },
            Arc::new(SequentialIdSource::new(500)),
        ));
        (result, is_prepared.load(Ordering::SeqCst))
    }

    fn audited_actions(&self) -> Vec<String> {
        self.audit_log
            .records()
            .into_iter()
            .map(|record| record.entry.action)
            .collect()
    }
}

#[test]
fn prepare_resume_when_a_crash_left_the_run_running_reconciles_it_and_keeps_the_finished_attempt() {
    // Arrange
    let fakes = Fakes::with_run(None);

    // Act
    let (result, is_prepared) = fakes.prepare(&resume_arguments(), Ok(()));

    // Assert
    let session = result.unwrap();
    assert!(is_prepared);
    assert_eq!(fakes.audited_actions(), ["run.interrupt"]);
    assert_eq!(session.work.run_id(), run_id());
    assert_eq!(session.header.seed, plan().start.shuffle_seed);
    assert_eq!(session.header.profile, plan().start.profile);
    let counts = session.tally.resume_counts();
    assert_eq!(counts.kept, 1);
    assert!(counts.requeued > 0);
    assert!(session.announcement.contains("1 finished attempts kept"));
}

#[test]
fn prepare_resume_when_the_run_was_interrupted_resumes_it_without_reconciling() {
    // Arrange
    let fakes = Fakes::with_run(Some(RunStatus::Interrupted));
    let before = fakes.repository.stored_event_count();

    // Act
    let (result, is_prepared) = fakes.prepare(&resume_arguments(), Ok(()));

    // Assert
    assert!(result.is_ok());
    assert!(is_prepared);
    assert_eq!(fakes.audited_actions(), Vec::<String>::new());
    assert_eq!(fakes.repository.stored_event_count(), before);
}

#[test]
fn prepare_resume_when_a_check_fails_writes_nothing_and_skips_the_partitions() {
    // Arrange
    let unknown = Fakes::with_run(None);
    let unreachable = Fakes::with_run(None);
    unreachable.repository.fail_next_calls(1);
    let no_catalog = Fakes::with_run(None);
    let mut missing_catalog = resume_arguments();
    missing_catalog.sources.catalog_dir = missing_catalog.sources.catalog_dir.join("missing");
    let too_parallel = Fakes::with_run(None);
    let above_the_limit = ResumeArguments {
        parallel: NonZeroU32::MAX,
        ..resume_arguments()
    };
    let other_run = ResumeArguments {
        run_id: RunId::from_ulid(ulid::Ulid::from_parts(8, 8)),
        ..resume_arguments()
    };

    // Act
    let outcomes = [
        unknown.prepare(&other_run, Ok(())),
        unreachable.prepare(&resume_arguments(), Ok(())),
        no_catalog.prepare(&missing_catalog, Ok(())),
        too_parallel.prepare(&above_the_limit, Ok(())),
    ];

    // Assert
    let [unknown_run, unreachable_store, missing, unplannable] = outcomes;
    assert!(matches!(
        unplannable.0,
        Err(RunCommandError::Rebuild { .. })
    ));
    assert!(!unplannable.1);
    assert!(matches!(
        unknown_run.0,
        Err(RunCommandError::UnknownRun { .. })
    ));
    assert!(matches!(
        unreachable_store.0,
        Err(RunCommandError::Repository(_))
    ));
    assert!(matches!(missing.0, Err(RunCommandError::Catalog(_))));
    assert!(!unknown_run.1 && !unreachable_store.1 && !missing.1);
    for fakes in [&unknown, &unreachable, &no_catalog, &too_parallel] {
        assert_eq!(fakes.audited_actions(), Vec::<String>::new());
    }
}

#[test]
fn prepare_resume_when_the_partitions_or_the_reconciliation_fail_reports_it() {
    // Arrange
    let no_partitions = Fakes::with_run(None);
    let before = no_partitions.repository.stored_event_count();
    let no_audit = Fakes::with_run(None);
    no_audit.audit_log.fail_next_calls(10);

    // Act
    let (partitions, _) = no_partitions.prepare(
        &resume_arguments(),
        Err(RunCommandError::NotReady {
            fixes: "no partitions".to_owned(),
        }),
    );
    let (reconciliation, _) = no_audit.prepare(&resume_arguments(), Ok(()));

    // Assert
    assert!(matches!(partitions, Err(RunCommandError::NotReady { .. })));
    assert_eq!(no_partitions.repository.stored_event_count(), before);
    assert_eq!(no_partitions.audited_actions(), Vec::<String>::new());
    assert!(matches!(reconciliation, Err(RunCommandError::Engine(_))));
}
