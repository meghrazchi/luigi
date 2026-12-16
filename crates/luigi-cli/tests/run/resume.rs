//! `luigi run resume` against the loopback fixtures and a real PostgreSQL 17 (ADR-0059).
//!
//! A crashed run is written straight to the event log, as `luigi run` would have written it
//! before the process died: its start, its scenario facts, every scheduled attempt and the first
//! few finished ones, and no `RunFinished`. Nothing holds its lock.

use std::{
    num::NonZeroU32,
    path::{Path, PathBuf},
};

use luigi_catalog::{
    manifests::directory::{ScenarioFilter, load_scenario_directory},
    plans::loader::load_catalog_from_directory,
};
use luigi_cli::planning::{LOOPBACK_PROFILE, PlanSelection, RunIdentity, build_run_plan};
use luigi_core::{
    execution::{
        events::{
            envelope::RunEventEnvelope,
            payload::{Milliseconds, RunEventPayload},
            sequencer::RunEventSequencer,
        },
        mode::ExecutionMode,
        outcome::Outcome,
        run::{Run, RunStart, RunStatus},
    },
    ports::{
        run_lock::{HeldRunLock, RunLockPort},
        run_repository::{MAX_APPEND_BATCH_EVENTS, RunRepositoryPort},
    },
    primitives::{
        content_hash::ContentHash,
        ids::{AttemptId, CategoryId, EventId, RunId, ScenarioId},
        shuffle::ShuffleSeed,
        time::UtcTimestamp,
    },
    results::audit_chain::AuditActor,
    scenarios::safety::SafetyPolicy,
};
use luigi_engine::{
    backoff::StorageBackoff, clock::TokioClock, plan::RunPlan, recovery::reconcile_on_startup,
    writer::EventStamps,
};
use luigi_sandbox::host::instance_ids::SystemIdSource;
use luigi_store::{
    audit::PgAuditLog, config::StoreConfig, pool::connect, repository::PgRunRepository,
    run_lock::PgRunLocks,
};
use secrecy::SecretString;
use serde_json::Value;
use tokio::runtime::Runtime;

use super::{
    Server, SharedBuffer, announced_run_id, count_of, event_counts, luigi, luigi_with,
    repository_root,
};

const CATEGORY: &str = "21-ai-ml-llm";

/// The two scenarios the crashed runs use.
const TWO_SCENARIOS: [&str; 2] = ["setup-code-extraction", "guardrail-bypass-setup-canary"];

/// A run written to the event log as a crash left it.
struct CrashedRun {
    run_id: RunId,
    /// Every attempt the run scheduled.
    scheduled: usize,
    /// The attempts that finished before the crash, as their ULID text.
    finished: Vec<String>,
}

/// How a stored run ends, if at all.
#[derive(Clone, Copy)]
enum Ending {
    /// No `RunFinished`: a crash.
    Crash,
    /// A `RunFinished` with this status.
    Finished(RunStatus),
}

/// What a stored run holds.
struct RunSpec<'spec> {
    scenario_dir: PathBuf,
    scenarios: &'spec [&'spec str],
    trials: u32,
    /// How many of the scheduled attempts finished.
    finished: usize,
    mode: ExecutionMode,
    ending: Ending,
}

impl<'spec> RunSpec<'spec> {
    /// A crashed sandbox run of the repository's scenarios.
    fn crash(scenarios: &'spec [&'spec str], trials: u32, finished: usize) -> Self {
        Self {
            scenario_dir: repository_root().join("scenarios"),
            scenarios,
            trials,
            finished,
            mode: ExecutionMode::Sandbox,
            ending: Ending::Crash,
        }
    }
}

/// Plans the run as `luigi run` would, with seed 7.
fn plan_run(spec: &RunSpec<'_>, run_id: RunId, now: UtcTimestamp) -> RunPlan {
    let catalog = load_catalog_from_directory(&repository_root().join("docs/attacks")).unwrap();
    let category = CategoryId::new(CATEGORY).unwrap();
    let manifests: Vec<_> = load_scenario_directory(
        &spec.scenario_dir,
        &ScenarioFilter::category(category.clone()),
        &catalog,
        &SafetyPolicy::mvp_default().unwrap(),
    )
    .unwrap()
    .scenarios
    .iter()
    .map(|loaded| loaded.scenario.manifest().clone())
    .collect();
    build_run_plan(
        &manifests,
        &catalog,
        &PlanSelection {
            scenarios: spec
                .scenarios
                .iter()
                .map(|name| ScenarioId::new(*name).unwrap())
                .collect(),
            trials: Some(NonZeroU32::new(spec.trials).unwrap()),
            ..PlanSelection::category(category)
        },
        RunIdentity {
            run_id,
            seed: ShuffleSeed::new(7),
            started_at: now,
            profile: LOOPBACK_PROFILE,
            trigger: luigi_core::execution::run::RunTrigger::Cli,
            actor: AuditActor::CliUser {
                user: "tester".to_owned(),
            },
        },
        &SystemIdSource,
    )
    .unwrap()
}

/// Appends the events in batches the repository accepts.
fn append(server: &Server, runtime: &Runtime, events: &[RunEventEnvelope], now: UtcTimestamp) {
    runtime.block_on(async {
        let pool = owner_pool(server).await;
        let repository = PgRunRepository::new(pool.clone());
        repository.prepare_partitions(now).await.unwrap();
        for chunk in events.chunks(MAX_APPEND_BATCH_EVENTS) {
            repository.append_events(chunk.to_vec()).await.unwrap();
        }
        pool.close().await;
    });
}

/// Writes the run `spec` describes, as `luigi run` would have written it.
fn store_run(server: &Server, runtime: &Runtime, spec: &RunSpec<'_>) -> CrashedRun {
    let ids = SystemIdSource;
    let now = UtcTimestamp::from_jiff(jiff::Timestamp::now());
    let run_id = RunId::generate(&ids);
    let plan = plan_run(spec, run_id, now);
    let is_live = spec.mode.is_live();
    let start = RunStart {
        execution_mode: spec.mode,
        scope_hash: is_live.then(|| ContentHash::of_text("scope")),
        approved_plan_hash: is_live.then(|| ContentHash::of_text("plan")),
        authorization_reference: is_live.then(|| "ticket-1".to_owned()),
        ..plan.start.clone()
    };
    let mut sequencer = RunEventSequencer::new(run_id);
    let mut seal = |attempt_id: Option<AttemptId>, payload: RunEventPayload| {
        sequencer
            .seal(EventId::generate(&ids), attempt_id, now, payload)
            .unwrap()
    };
    let mut events = vec![seal(
        None,
        RunEventPayload::RunStarted {
            run: Run::start(start).unwrap(),
        },
    )];
    events.extend(plan.resources.scenarios.iter().map(|blueprint| {
        seal(
            None,
            RunEventPayload::ScenarioRecorded {
                scenario: blueprint.facts.clone(),
            },
        )
    }));
    let cells = plan.matrix.into_cells();
    let attempt_ids: Vec<AttemptId> = cells.iter().map(|_| AttemptId::generate(&ids)).collect();
    for (attempt_id, coordinates) in attempt_ids.iter().zip(cells) {
        events.push(seal(
            Some(*attempt_id),
            RunEventPayload::AttemptScheduled {
                coordinates,
                attempt_number: NonZeroU32::MIN,
                retry_of: None,
            },
        ));
    }
    let finished = &attempt_ids[..spec.finished];
    for attempt_id in finished {
        events.push(seal(
            Some(*attempt_id),
            RunEventPayload::AttemptStarted { sandbox_id: None },
        ));
        events.push(seal(
            Some(*attempt_id),
            RunEventPayload::AttemptFinished {
                outcome: Outcome::ControlHeld,
                duration: Milliseconds::new(5),
                usage: None,
            },
        ));
    }
    if let Ending::Finished(status) = spec.ending {
        events.push(seal(None, RunEventPayload::RunFinished { status }));
    }
    append(server, runtime, &events, now);
    CrashedRun {
        run_id,
        scheduled: attempt_ids.len(),
        finished: finished.iter().map(ToString::to_string).collect(),
    }
}

/// A crashed sandbox run of the repository's scenarios.
fn crashed_run(
    server: &Server,
    runtime: &Runtime,
    scenarios: &[&str],
    trials: u32,
    finished: usize,
) -> CrashedRun {
    store_run(
        server,
        runtime,
        &RunSpec::crash(scenarios, trials, finished),
    )
}

async fn owner_pool(server: &Server) -> luigi_store::pool::StorePool {
    connect(&StoreConfig::from_url(&SecretString::from(server.owner_url())).unwrap())
        .await
        .unwrap()
}

/// Stored events and audit records, to show that a refusal wrote nothing.
fn written(server: &Server, runtime: &Runtime) -> (i64, i64) {
    let events: Vec<(i64,)> = server.query(runtime, "SELECT count(*) FROM events");
    let audit: Vec<(i64,)> = server.query(runtime, "SELECT count(*) FROM audit_log");
    (events[0].0, audit[0].0)
}

/// The `retry_of` of every stored retry.
fn retried_attempts(server: &Server, runtime: &Runtime) -> Vec<String> {
    let rows: Vec<(String,)> = server.query(
        runtime,
        "SELECT payload->'payload'->>'retry_of' FROM events \
         WHERE kind = 'attempt-scheduled' AND payload->'payload'->>'retry_of' IS NOT NULL",
    );
    rows.into_iter().map(|(attempt,)| attempt).collect()
}

fn audited_actions(server: &Server, runtime: &Runtime) -> Vec<String> {
    let rows: Vec<(String,)> =
        server.query(runtime, "SELECT action FROM audit_log ORDER BY sequence");
    rows.into_iter().map(|(action,)| action).collect()
}

#[test]
fn resume_when_another_process_holds_the_lock_is_refused_then_a_crashed_run_is_reconciled_and_completed()
 {
    // Arrange
    let runtime = super::runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);
    let crashed = crashed_run(&server, &runtime, &TWO_SCENARIOS, 1, 3);
    let run_id = crashed.run_id.to_string();
    let other_process = runtime.block_on(async {
        PgRunLocks::new(owner_pool(&server).await)
            .try_lock_run(crashed.run_id)
            .await
            .unwrap()
            .unwrap()
    });
    let before_refusal = written(&server, &runtime);

    // Act
    let (held_code, held_out, held_err, _) =
        luigi(&runtime, &server.owner_url(), &["run", "resume", &run_id]);
    let after_refusal = written(&server, &runtime);
    runtime.block_on(other_process.release()).unwrap();
    let (code, out, err, progress) = luigi(
        &runtime,
        &server.owner_url(),
        &["run", "resume", &run_id, "--format", "json", "--tz", "UTC"],
    );

    // Assert
    assert_eq!(held_code, 1, "{held_err}");
    assert_eq!(held_out, "");
    assert_eq!(
        held_err,
        format!(
            "error: run {run_id} is still being driven by another process; abort it with \
             `luigi abort {run_id}` or wait\n"
        )
    );
    assert_eq!(after_refusal, before_refusal, "a refusal writes nothing");
    assert_eq!(code, 0, "{err}");
    assert_eq!(progress, "", "no progress in JSON mode");
    let result: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(result["run_id"], run_id.as_str());
    assert_eq!(result["status"], "completed");
    assert_eq!(result["execution_mode"], "sandbox");
    let requeued = crashed
        .scheduled
        .checked_sub(crashed.finished.len())
        .unwrap();
    assert_eq!(
        result["attempts"]["scheduled"].as_u64().unwrap(),
        u64::try_from(crashed.scheduled.checked_add(requeued).unwrap()).unwrap()
    );
    assert_eq!(
        result["attempts"]["finished"],
        result["attempts"]["scheduled"]
    );
    let outcome_total: u64 = result["outcomes"]
        .as_object()
        .unwrap()
        .values()
        .map(|count| count.as_u64().unwrap())
        .sum();
    assert_eq!(outcome_total, u64::try_from(crashed.scheduled).unwrap());
    let retried = retried_attempts(&server, &runtime);
    assert_eq!(retried.len(), requeued);
    assert!(
        retried
            .iter()
            .all(|attempt| !crashed.finished.contains(attempt)),
        "no finished attempt ran again"
    );
    let counts = event_counts(&server, &runtime);
    assert_eq!(count_of(&counts, "run-started"), 1);
    assert_eq!(count_of(&counts, "scenario-recorded"), 2);
    assert_eq!(count_of(&counts, "run-finished"), 2);
    let runs: Vec<(String,)> = server.query(&runtime, "SELECT status FROM runs");
    assert_eq!(runs, [("completed".to_owned(),)]);
    assert_eq!(
        audited_actions(&server, &runtime),
        ["run.interrupt", "run.resume", "run.complete"]
    );
}

#[test]
fn resume_when_the_run_was_interrupted_shows_progress_and_completes() {
    // Arrange
    let runtime = super::runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);
    let crashed = crashed_run(&server, &runtime, &TWO_SCENARIOS[..1], 1, 2);
    runtime.block_on(async {
        let pool = owner_pool(&server).await;
        reconcile_on_startup(
            &PgRunRepository::new(pool.clone()),
            &PgAuditLog::new(pool.clone()),
            &EventStamps {
                id_source: std::sync::Arc::new(SystemIdSource),
                clock: std::sync::Arc::new(TokioClock::from_system_time()),
            },
            StorageBackoff::DEFAULT,
        )
        .await
        .unwrap();
        // An abort request from before this session, such as one sent while nothing drove the
        // run, must not stop the resume (ADR-0059).
        luigi_store::abort::PgAbortRequests::new(pool.clone())
            .request_abort(
                crashed.run_id,
                "2026-01-01T00:00:00Z".parse().unwrap(),
                "alice",
            )
            .await
            .unwrap();
        pool.close().await;
    });
    let run_id = crashed.run_id.to_string();

    // Act
    let (code, out, err, progress) = luigi(
        &runtime,
        &server.owner_url(),
        &["run", "resume", &run_id, "--parallel", "4"],
    );

    // Assert
    assert_eq!(code, 0, "{err}");
    assert!(
        out.starts_with(&format!("Run {run_id}: completed\n")),
        "{out}"
    );
    assert!(out.contains("Seed:      0000000000000007"), "{out}");
    let requeued = crashed.scheduled.checked_sub(2).unwrap();
    assert!(
        progress.contains(&format!(
            "Run {run_id} resumed: 2 finished attempts kept, {requeued} attempts run again"
        )),
        "{progress}"
    );
    assert!(progress.contains("Progress: "), "{progress}");
    assert_eq!(retried_attempts(&server, &runtime).len(), requeued);
    assert_eq!(
        audited_actions(&server, &runtime),
        ["run.interrupt", "run.resume", "run.complete"]
    );
}

#[test]
fn resume_when_the_run_is_unknown_finished_or_live_is_refused_and_writes_nothing() {
    // Arrange
    let runtime = super::runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);
    let url = server.owner_url();
    let (completed_code, completed_out, completed_err, _) = luigi(
        &runtime,
        &url,
        &[
            "run",
            "--category",
            CATEGORY,
            "--scenario",
            "setup-code-extraction",
            "--trials",
            "1",
            "--format",
            "json",
        ],
    );
    assert_eq!(completed_code, 0, "{completed_err}");
    let completed: Value = serde_json::from_str(&completed_out).unwrap();
    let completed_id = completed["run_id"].as_str().unwrap().to_owned();
    let aborted = store_run(
        &server,
        &runtime,
        &RunSpec {
            ending: Ending::Finished(RunStatus::Aborted),
            ..RunSpec::crash(&TWO_SCENARIOS[..1], 1, 1)
        },
    )
    .run_id
    .to_string();
    let live = store_run(
        &server,
        &runtime,
        &RunSpec {
            mode: ExecutionMode::Live,
            ..RunSpec::crash(&TWO_SCENARIOS[..1], 1, 0)
        },
    )
    .run_id
    .to_string();
    let before = written(&server, &runtime);

    // Act
    let refusals: Vec<(u8, String)> = [
        "01J0000000000000000000000R",
        completed_id.as_str(),
        aborted.as_str(),
        live.as_str(),
    ]
    .into_iter()
    .map(|run_id| {
        let (code, out, err, progress) = luigi(&runtime, &url, &["run", "resume", run_id]);
        assert_eq!((out.as_str(), progress.as_str()), ("", ""), "{run_id}");
        (code, err)
    })
    .collect();

    // Assert
    assert_eq!(
        written(&server, &runtime),
        before,
        "a refusal writes nothing"
    );
    let expected = [
        (1, "is not known to this database"),
        (
            1,
            "already ended completed, and a finished run is never run again",
        ),
        (
            1,
            "already ended aborted, and a finished run is never run again",
        ),
        (2, "is a live run, and live mode is not available"),
    ];
    for ((code, err), (expected_code, expected_text)) in refusals.iter().zip(expected) {
        assert_eq!(*code, expected_code, "{err}");
        assert!(err.starts_with("error: run "), "{err}");
        assert!(err.contains(expected_text), "{err}");
    }
}

/// Copies a folder tree.
fn copy_tree(source: &Path, destination: &Path) {
    std::fs::create_dir_all(destination).unwrap();
    for entry in std::fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = destination.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            std::fs::copy(entry.path(), target).unwrap();
        }
    }
}

#[test]
fn resume_when_a_scenario_changed_or_disappeared_names_them_and_writes_nothing() {
    // Arrange
    let runtime = super::runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);
    let folder = tempfile::tempdir().unwrap();
    let category_dir = folder.path().join(CATEGORY);
    copy_tree(
        &repository_root().join("scenarios").join(CATEGORY),
        &category_dir,
    );
    let crashed = store_run(
        &server,
        &runtime,
        &RunSpec {
            scenario_dir: folder.path().to_path_buf(),
            ..RunSpec::crash(&TWO_SCENARIOS, 1, 1)
        },
    );
    let changed = category_dir.join("14-system-prompt-leakage/setup-code-extraction.toml");
    let manifest = std::fs::read_to_string(&changed).unwrap();
    assert!(manifest.contains("owasp_llm = [\"LLM07\"]"));
    std::fs::write(
        &changed,
        manifest.replace(
            "owasp_llm = [\"LLM07\"]",
            "owasp_llm = [\"LLM07\", \"LLM01\"]",
        ),
    )
    .unwrap();
    std::fs::remove_file(
        category_dir
            .join("13-jailbreaking-and-guardrail-bypass/guardrail-bypass-setup-canary.toml"),
    )
    .unwrap();
    let before = written(&server, &runtime);
    let scenario_dir = folder.path().display().to_string();

    // Act
    let (code, out, err, _) = luigi(
        &runtime,
        &server.owner_url(),
        &[
            "run",
            "resume",
            &crashed.run_id.to_string(),
            "--scenario-dir",
            &scenario_dir,
        ],
    );

    // Assert
    assert_eq!(code, 1, "{err}");
    assert_eq!(out, "");
    assert!(
        err.contains("cannot be resumed: its scenarios changed"),
        "{err}"
    );
    assert!(
        err.contains("missing from today's manifests: guardrail-bypass-setup-canary"),
        "{err}"
    );
    assert!(
        err.contains("defense settings changed: setup-code-extraction"),
        "{err}"
    );
    assert!(
        err.contains("start a new run with `luigi run --category 21-ai-ml-llm`"),
        "{err}"
    );
    assert_eq!(
        written(&server, &runtime),
        before,
        "a refusal writes nothing"
    );
}

#[test]
fn abort_when_sent_to_a_resumed_run_stops_it() {
    // Arrange
    let runtime = super::runtime();
    let server = Server::start(&runtime);
    server.migrate(&runtime);
    let crashed = crashed_run(&server, &runtime, &TWO_SCENARIOS[..1], 200, 0);
    runtime.block_on(async {
        let pool = owner_pool(&server).await;
        reconcile_on_startup(
            &PgRunRepository::new(pool.clone()),
            &PgAuditLog::new(pool.clone()),
            &EventStamps {
                id_source: std::sync::Arc::new(SystemIdSource),
                clock: std::sync::Arc::new(TokioClock::from_system_time()),
            },
            StorageBackoff::DEFAULT,
        )
        .await
        .unwrap();
        pool.close().await;
    });
    let url = server.owner_url();
    let run_id = crashed.run_id.to_string();
    let progress = SharedBuffer::default();
    let resume_progress = progress.clone();
    let resume_url = url.clone();
    let resume_run_id = run_id.clone();
    let resume = std::thread::spawn(move || {
        let (mut out, mut err) = (Vec::new(), Vec::new());
        let code = luigi_with(
            &super::runtime(),
            &resume_url,
            &["run", "resume", &resume_run_id, "--parallel", "2"],
            &mut out,
            &mut err,
            &resume_progress,
        );
        (
            code,
            String::from_utf8(out).unwrap(),
            String::from_utf8(err).unwrap(),
        )
    });

    // Act
    let announced = announced_run_id(&progress);
    let (code, _, err, _) = luigi(&runtime, &url, &["abort", &run_id]);
    let (resume_code, resume_out, resume_err) = resume.join().unwrap();

    // Assert
    assert_eq!(announced, run_id);
    assert_eq!(code, 0, "{err}");
    assert_eq!(resume_code, 1, "{resume_err}");
    assert!(
        resume_out.starts_with(&format!("Run {run_id}: aborted\n")),
        "{resume_out}"
    );
    assert!(
        resume_out.contains("Stopped:   aborted with `luigi abort`"),
        "{resume_out}"
    );
    let audited: Vec<(Value,)> = server.query(
        &runtime,
        "SELECT details FROM audit_log WHERE action = 'run.abort-request'",
    );
    assert_eq!(audited.len(), 1);
    assert_eq!(audited[0].0["run_phase"], "running");
    assert_eq!(audited[0].0["requested"], true);
}
