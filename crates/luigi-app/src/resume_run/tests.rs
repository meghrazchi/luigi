//! Tests of `resume_run` up to the database. The runs against PostgreSQL are in the CLI's
//! `tests/run/resume.rs`.

use std::{
    num::NonZeroU32,
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

use luigi_core::{
    execution::{
        events::{payload::Milliseconds, sequencer::RunEventSequencer},
        mode::ExecutionMode,
        outcome::Outcome,
        run::RunStart,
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
    planning::DEFAULT_PARALLEL_ATTEMPTS,
    running::session::RunAnnouncement,
    test_harness::{closed_database, never_interrupted, no_environment, real_sources, small_plan},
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
) -> Result<RunResources, RunError> {
    Err(RunError::NotReady {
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
    let error = run
        .check_resumable(SandboxBackend::Loopback, &unreachable_rebuild)
        .unwrap_err();

    // Assert
    assert!(matches!(error, RunError::LiveRun { .. }), "{error}");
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
        let error = run
            .check_resumable(SandboxBackend::Loopback, &unreachable_rebuild)
            .unwrap_err();

        // Assert
        assert!(
            matches!(error, RunError::RunFinished { status: ended, .. } if ended == status),
            "{error}"
        );
    }
}

#[test]
fn check_resumable_when_the_run_used_the_local_model_is_refused_with_a_hint() {
    // Arrange
    let start = RunStart {
        profile: luigi_core::execution::run_model::LOCAL_MODEL_RUN_PROFILE.to_owned(),
        ..sandbox_start()
    };
    let run = recorded_run(&start, vec![started(&start), recorded(facts())]);

    // Act
    let error = run
        .check_resumable(SandboxBackend::Firecracker, &unreachable_rebuild)
        .unwrap_err();

    // Assert
    assert!(
        matches!(error, RunError::LocalModelResume { .. }),
        "{error}"
    );
    assert!(
        error.to_string().contains("luigi run --model local"),
        "{error}"
    );
}

#[test]
fn check_resumable_when_another_backend_is_selected_is_refused_with_the_recorded_one() {
    // Arrange
    let start = sandbox_start();
    let run = recorded_run(&start, vec![started(&start), recorded(facts())]);

    // Act
    let error = run
        .check_resumable(SandboxBackend::Firecracker, &unreachable_rebuild)
        .unwrap_err();

    // Assert
    assert!(
        matches!(
            error,
            RunError::BackendChanged {
                recorded: SandboxBackend::Loopback,
                selected: SandboxBackend::Firecracker,
                ..
            }
        ),
        "{error}"
    );
    assert!(
        error
            .to_string()
            .contains("set LUIGI_SANDBOX_BACKEND=loopback to resume it"),
        "{error}"
    );
}

#[test]
fn check_resumable_when_no_scenario_was_recorded_is_refused() {
    // Arrange
    let start = sandbox_start();
    let run = recorded_run(&start, vec![started(&start)]);

    // Act
    let error = run
        .check_resumable(SandboxBackend::Loopback, &unreachable_rebuild)
        .unwrap_err();

    // Assert
    assert!(
        matches!(&error, RunError::Rebuild { source, .. } if **source == RebuildError::NothingRecorded),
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
        let rebuilt = run.check_resumable(SandboxBackend::Loopback, &|category, scenarios| {
            assert_eq!(category.as_str(), "21-ai-ml-llm");
            assert_eq!(scenarios, [facts()]);
            Ok(resources.clone())
        });

        // Assert
        assert_eq!(rebuilt.unwrap().scenarios.len(), 1);
    }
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
                usage: None,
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
        input: &ResumeRunInput,
        partitions: Result<(), RunError>,
    ) -> (Result<DriveSession, RunError>, bool) {
        let is_prepared = AtomicBool::new(false);
        let partitions = async {
            is_prepared.store(true, Ordering::SeqCst);
            partitions
        };
        let result = run_async(prepare_resume(
            &self.stores(),
            partitions,
            ResumeSelection {
                input,
                backend: SandboxBackend::Loopback,
            },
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
    let (result, is_prepared) = fakes.prepare(&resume_input(), Ok(()));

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
    assert_eq!(
        session.announcement,
        RunAnnouncement::Resumed {
            run_id: run_id(),
            counts
        }
    );
}

#[test]
fn prepare_resume_when_the_run_was_interrupted_resumes_it_without_reconciling() {
    // Arrange
    let fakes = Fakes::with_run(Some(RunStatus::Interrupted));
    let before = fakes.repository.stored_event_count();

    // Act
    let (result, is_prepared) = fakes.prepare(&resume_input(), Ok(()));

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
    let mut missing_catalog = resume_input();
    missing_catalog.sources.catalog_dir = missing_catalog.sources.catalog_dir.join("missing");
    let too_parallel = Fakes::with_run(None);
    let above_the_limit = ResumeRunInput {
        parallel: NonZeroU32::MAX,
        ..resume_input()
    };
    let other_run = ResumeRunInput {
        run_id: RunId::from_ulid(ulid::Ulid::from_parts(8, 8)),
        ..resume_input()
    };

    // Act
    let outcomes = [
        unknown.prepare(&other_run, Ok(())),
        unreachable.prepare(&resume_input(), Ok(())),
        no_catalog.prepare(&missing_catalog, Ok(())),
        too_parallel.prepare(&above_the_limit, Ok(())),
    ];

    // Assert
    let [unknown_run, unreachable_store, missing, unplannable] = outcomes;
    assert!(matches!(unplannable.0, Err(RunError::Rebuild { .. })));
    assert!(!unplannable.1);
    assert!(matches!(unknown_run.0, Err(RunError::UnknownRun { .. })));
    assert!(matches!(unreachable_store.0, Err(RunError::Repository(_))));
    assert!(matches!(missing.0, Err(RunError::Catalog(_))));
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
        &resume_input(),
        Err(RunError::NotReady {
            fixes: "no partitions".to_owned(),
        }),
    );
    let (reconciliation, _) = no_audit.prepare(&resume_input(), Ok(()));

    // Assert
    assert!(matches!(partitions, Err(RunError::NotReady { .. })));
    assert_eq!(no_partitions.repository.stored_event_count(), before);
    assert_eq!(no_partitions.audited_actions(), Vec::<String>::new());
    assert!(matches!(reconciliation, Err(RunError::Engine(_))));
}

fn resume_input() -> ResumeRunInput {
    ResumeRunInput {
        run_id: run_id(),
        parallel: DEFAULT_PARALLEL_ATTEMPTS,
        sources: real_sources(),
    }
}

#[test]
fn prepare_when_no_database_is_configured_reports_it() {
    // Act
    let error = ResumeRun::prepare(resume_input(), &no_environment)
        .err()
        .unwrap();

    // Assert
    assert!(matches!(error, RunError::Store(_)));
    assert!(error.to_string().contains("LUIGI_DATABASE_URL"), "{error}");
}

#[test]
fn execute_when_the_fixtures_do_not_start_reports_why() {
    // Arrange
    let prepared = ResumeRun::prepare(resume_input(), &closed_database).unwrap();
    let failing_start =
        |_choice: TargetChoice, _ids: Arc<dyn IdSourcePort>| -> crate::running::TargetStart {
            Box::pin(std::future::ready(Err(RunError::NotReady {
                fixes: "fixtures refused".to_owned(),
            })))
        };
    let hooks = RunHooks {
        interrupt: never_interrupted(),
        observer: None,
    };

    // Act
    let result = run_async(prepared.execute(&failing_start, hooks));

    // Assert
    assert!(matches!(result, Err(RunError::NotReady { fixes }) if fixes == "fixtures refused"));
}

#[test]
fn execute_when_the_database_does_not_listen_reports_it_and_stops_the_fixtures() {
    // Arrange
    let prepared = ResumeRun::prepare(resume_input(), &closed_database).unwrap();
    let hooks = RunHooks {
        interrupt: never_interrupted(),
        observer: None,
    };

    // Act
    let result = run_async(prepared.execute(&crate::running::start_run_target, hooks));

    // Assert
    let error = result.unwrap_err();
    assert!(
        error
            .to_string()
            .starts_with("could not connect to PostgreSQL at 127.0.0.1:9"),
        "{error}"
    );
}

#[test]
fn use_case_when_declared_is_the_runner_resume_run() {
    // Assert
    assert_eq!(ResumeRun::NAME, "resume_run");
    assert_eq!(ResumeRun::REQUIRED_ROLE, RequiredRole::Runner);
}

/// Plans a resume of the fakes' run on `locks`.
fn plan_resume(
    fakes: &Fakes,
    locks: &InMemoryRunLocks,
    input: &ResumeRunInput,
) -> Result<PlannedResume, RunError> {
    run_async(PlanResume::run(
        &fakes.repository,
        locks,
        input,
        SandboxBackend::Loopback,
        &SequentialIdSource::new(700),
    ))
}

#[test]
fn plan_resume_when_a_crash_left_the_run_running_counts_without_writing() {
    // Arrange
    let fakes = Fakes::with_run(None);
    let before = fakes.repository.stored_event_count();

    // Act
    let planned = plan_resume(&fakes, &InMemoryRunLocks::new(), &resume_input()).unwrap();

    // Assert
    assert_eq!(planned.run_id, run_id());
    assert_eq!(planned.execution_mode, ExecutionMode::Sandbox);
    assert_eq!(planned.status, RunStatus::Running);
    assert_eq!(planned.profile, plan().start.profile);
    assert_eq!(planned.sandbox_backend, SandboxBackend::Loopback);
    assert_eq!(planned.scenarios, [facts().scenario_id]);
    assert_eq!(planned.kept_attempts, 1);
    assert!(planned.requeued_attempts > 0);
    assert_eq!(planned.parallel_attempts, DEFAULT_PARALLEL_ATTEMPTS);
    assert_eq!(fakes.repository.stored_event_count(), before);
    assert_eq!(fakes.audited_actions(), Vec::<String>::new());
}

#[test]
fn plan_resume_when_a_check_fails_refuses_as_a_resume_does() {
    // Arrange
    let fakes = Fakes::with_run(None);
    let driven = InMemoryRunLocks::new();
    let held = run_async(driven.try_lock_run(run_id())).unwrap();
    let broken = InMemoryRunLocks::new();
    broken.fail_next_calls(1);
    let unreachable = Fakes::with_run(None);
    unreachable.repository.fail_next_calls(1);
    let finished = Fakes::with_run(Some(RunStatus::Completed));
    let other_run = ResumeRunInput {
        run_id: RunId::from_ulid(ulid::Ulid::from_parts(8, 8)),
        ..resume_input()
    };

    // Act
    let still_driven = plan_resume(&fakes, &driven, &resume_input());
    let no_lock = plan_resume(&fakes, &broken, &resume_input());
    let no_events = plan_resume(&unreachable, &InMemoryRunLocks::new(), &resume_input());
    let unknown = plan_resume(&fakes, &InMemoryRunLocks::new(), &other_run);
    let ended = plan_resume(&finished, &InMemoryRunLocks::new(), &resume_input());

    // Assert
    assert!(held.is_some());
    assert!(matches!(still_driven, Err(RunError::StillDriven { .. })));
    assert!(matches!(no_lock, Err(RunError::Lock(_))));
    assert!(matches!(no_events, Err(RunError::Repository(_))));
    assert!(matches!(unknown, Err(RunError::UnknownRun { .. })));
    assert!(matches!(ended, Err(RunError::RunFinished { .. })));
}

#[test]
fn plan_resume_when_declared_is_the_runner_resume_run_dry_run() {
    assert_eq!(PlanResume::NAME, ResumeRun::NAME);
    assert_eq!(PlanResume::REQUIRED_ROLE, ResumeRun::REQUIRED_ROLE);
}
