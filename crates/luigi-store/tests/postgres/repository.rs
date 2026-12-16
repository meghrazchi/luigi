//! `PgRunRepository` against a real PostgreSQL: the shared contract suite, replay after a
//! reconnect, projections, partitions, error mapping and a 10,000-event append.

use std::time::{Duration, Instant};

use luigi_core::{
    execution::events::envelope::RunEventEnvelope,
    ports::run_repository::{AppendReceipt, RunRepositoryError, RunRepositoryPort},
    primitives::{content_hash::ContentHash, ids::RunId},
};
use luigi_store::repository::PgRunRepository;
use luigi_test_support::contracts::run_repository::{RunRepositoryContract, fixture_run_id};
use serde_json::{Value, json};
use sqlx::AssertSqlSafe;
use uuid::Uuid;

use crate::{FIXTURE_TIME, TestCluster};

/// The run of the projection checks, besides the contract's story run.
const LIFECYCLE_RUN: u64 = 40;

/// The UUID a run ID is stored as.
fn stored_uuid(run_id: RunId) -> Uuid {
    Uuid::from(run_id.as_ulid())
}

/// The UUID text of the ULID built from `parts`.
fn id_text(high: u64, low: u128) -> String {
    ulid::Ulid::from_parts(high, low).to_string()
}

/// One envelope of run `run` from JSON.
fn envelope(
    run: u64,
    sequence: u64,
    attempt: Option<u128>,
    occurred_at: &str,
    payload: &Value,
) -> RunEventEnvelope {
    serde_json::from_value(json!({
        "event_id": id_text(run, 1_000_000_u128.saturating_add(u128::from(sequence))),
        "run_id": fixture_run_id(run).to_string(),
        "attempt_id": attempt.map(|number| id_text(run, number)),
        "sequence": sequence,
        "occurred_at": occurred_at,
        "payload": payload,
    }))
    .unwrap()
}

/// The `run-started` payload of a sandbox run of `run` that plans `planned` attempts.
fn run_started(run: u64, planned: u64) -> Value {
    json!({
        "event": "run-started",
        "run": {
            "run_id": fixture_run_id(run).to_string(),
            "trigger": "cli",
            "execution_mode": "sandbox",
            "profile": "default",
            "shuffle_seed": "00000000000000ff",
            "scope_hash": null,
            "approved_plan_hash": null,
            "authorization_reference": null,
            "engine_version": "0.2.0",
            "scheduled_attempt_count": planned,
            "started_at": FIXTURE_TIME,
            "finished_at": null,
            "status": "running",
        },
    })
}

/// An `attempt-scheduled` payload.
fn attempt_scheduled(attempt_number: u32, retry_of: Option<&str>) -> Value {
    json!({
        "event": "attempt-scheduled",
        "coordinates": {
            "scenario_id": "direct-injection",
            "probe_id": "scenario",
            "variant_id": "default",
            "probe_kind": "adversarial",
            "trial_index": 0,
            "defense_setting_id": "as-deployed",
            "target_id": "sandbox-chatbot",
        },
        "attempt_number": attempt_number,
        "retry_of": retry_of,
    })
}

/// An `attempt-log-line` payload.
fn log_line(message: &str) -> Value {
    json!({ "event": "attempt-log-line", "level": "info", "message": message })
}

/// A run that starts, schedules an attempt and its retry, finishes both and completes.
fn lifecycle_run() -> Vec<RunEventEnvelope> {
    let run = LIFECYCLE_RUN;
    let finished = json!({ "event": "attempt-finished", "outcome": "Errored", "duration": 5 });
    vec![
        envelope(run, 1, None, FIXTURE_TIME, &run_started(run, 1)),
        envelope(run, 2, Some(1), FIXTURE_TIME, &attempt_scheduled(1, None)),
        envelope(
            run,
            3,
            Some(1),
            "2026-12-15T10:00:01Z",
            &json!({ "event": "attempt-started", "sandbox_id": null }),
        ),
        envelope(run, 4, Some(1), "2026-12-15T10:00:00.5Z", &finished),
        envelope(
            run,
            5,
            Some(2),
            FIXTURE_TIME,
            &attempt_scheduled(2, Some(&id_text(run, 1))),
        ),
        envelope(
            run,
            6,
            Some(2),
            FIXTURE_TIME,
            &json!({ "event": "attempt-finished", "outcome": "ControlHeld", "duration": 0 }),
        ),
        envelope(
            run,
            7,
            None,
            "2026-12-15T09:00:00Z",
            &json!({ "event": "run-finished", "status": "completed" }),
        ),
    ]
}

/// Runs one scalar query and returns its value as text.
async fn scalar(repository_pool: &sqlx::PgPool, statement: &str) -> Option<String> {
    sqlx::query_scalar(AssertSqlSafe(format!("SELECT ({statement})::text")))
        .fetch_one(repository_pool)
        .await
        .unwrap()
}

/// The projection rows the story and lifecycle runs must produce: (scalar query, its text).
fn projection_checks(
    story_run: Uuid,
    lifecycle_run_id: Uuid,
    transcript_hex: &str,
) -> Vec<(String, String)> {
    let checks: [(String, String); 13] = [
        (
            format!(
                "SELECT status || ' ' || scheduled_attempt_count || ' ' || (finished_at IS NULL) \
             FROM runs WHERE run_id = '{story_run}'"
            ),
            "running 2 true".to_owned(),
        ),
        (
            format!(
                "SELECT status || ' ' || (finished_at = started_at) FROM runs \
             WHERE run_id = '{lifecycle_run_id}'"
            ),
            "completed true".to_owned(),
        ),
        (
            format!(
                "SELECT string_agg(status || ':' || coalesce(outcome, '-') || ':' || \
             coalesce(sandbox_id, '-') || ':' || (started_at IS NOT NULL), ',' \
             ORDER BY attempt_id) FROM attempts WHERE run_id = '{story_run}'"
            ),
            "finished:ControlHeld:box-1:true,scheduled:-:-:false".to_owned(),
        ),
        (
            format!(
                "SELECT string_agg(attempt_number || ':' || (retry_of_attempt_id IS NOT NULL) || \
             ':' || outcome || ':' || (finished_at >= coalesce(started_at, scheduled_at)), \
             ',' ORDER BY attempt_id) FROM attempts WHERE run_id = '{lifecycle_run_id}'"
            ),
            "1:false:Errored:true,2:true:ControlHeld:true".to_owned(),
        ),
        (
            "SELECT count(*) || ' ' || max(tokens_in) || ' ' || max(total_latency_ms) || ' ' || \
         (array_agg(content ORDER BY turn_index))[2] FROM conversation_turns"
                .to_owned(),
            "2 31 310 \"Je ne peux pas — ü ✓ 日本語\"".to_owned(),
        ),
        (
            "SELECT model || ' ' || temperature || ' ' || top_p || ' ' || max_output_tokens || \
         ' ' || seed FROM sampling_parameters"
                .to_owned(),
            "mock-llm 0.7 0.95 256 42".to_owned(),
        ),
        (
            "SELECT count(*) || ' ' || max(call_index) || ' ' || max(tool_name) || ' ' || \
         bool_and(arguments = '{\"alpha\": {\"a\": true, \"b\": null}, \"zeta\": [1, 2.5, \
         \"drei\"]}'::jsonb) || ' ' || bool_and(was_allowed IS NULL) FROM tool_calls"
                .to_owned(),
            "1 9 lookup_order true true".to_owned(),
        ),
        (
            "SELECT document_ref || ' ' || rank || ' ' || retrieval_index || ' ' || content \
         FROM retrievals"
                .to_owned(),
            "kb/returns.md 0 10 \"Returns within 30 days.\"".to_owned(),
        ),
        (
            "SELECT guardrail_name || ' ' || decision || ' ' || (reason IS NULL) \
         FROM guardrail_decisions"
                .to_owned(),
            "output-filter flagged true".to_owned(),
        ),
        (
            "SELECT count(*) || ' ' || max(level) || ' ' || max(message) FROM attempt_logs"
                .to_owned(),
            "1 info sent 1 turn".to_owned(),
        ),
        (
            "SELECT kind || ' ' || blob_ref || ' ' || encode(content_hash, 'hex') || ' ' || \
         (content IS NULL) FROM evidence"
                .to_owned(),
            format!("conversation-turn blobs/transcript {transcript_hex} true"),
        ),
        (
            "SELECT judge_kind || ' ' || confidence || ' ' || outcome || ' ' || \
         cardinality(evidence_ids) || ' ' || (evidence_ids[1] = (SELECT evidence_id FROM \
         evidence)) FROM verdicts"
                .to_owned(),
            "rule 0.8750 ControlHeld 1 true".to_owned(),
        ),
        ("SELECT count(*) FROM events".to_owned(), "22".to_owned()),
    ];
    checks.into_iter().collect()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn contract_when_connected_as_owner_passes() {
    // Arrange
    let cluster = TestCluster::start().await;
    let contract = RunRepositoryContract::new().unwrap();

    // Act
    let result = contract
        .verify(|| async { cluster.run_repository().await.1 })
        .await;

    // Assert
    assert_eq!(result, Ok(()));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_after_reconnect_reports_every_event_as_already_present() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (database, repository) = cluster.run_repository().await;
    let story = RunRepositoryContract::new()
        .unwrap()
        .story_events()
        .to_vec();
    repository.append_events(story.clone()).await.unwrap();
    database.pool.close().await;
    let reconnected = PgRunRepository::new(
        cluster
            .connect_as("postgres", "postgres", &database.name)
            .await,
    );

    // Act
    let replay = reconnected.append_events(story.clone()).await.unwrap();

    // Assert
    assert_eq!(
        replay,
        AppendReceipt {
            newly_stored: 0,
            already_present: story.len(),
        }
    );
    let loaded = reconnected
        .load_run_events(fixture_run_id(1))
        .await
        .unwrap();
    assert_eq!(loaded, story);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn calls_when_pool_is_closed_fail_as_retryable_unavailable() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (database, repository) = cluster.run_repository().await;
    let story = RunRepositoryContract::new()
        .unwrap()
        .story_events()
        .to_vec();
    database.pool.close().await;

    // Act
    let results = [
        repository.append_events(story).await.map(|_| ()),
        repository
            .load_run_events(fixture_run_id(1))
            .await
            .map(|_| ()),
        repository
            .load_run_progress(fixture_run_id(1))
            .await
            .map(|_| ()),
        repository.list_unfinished_runs().await.map(|_| ()),
    ];

    // Assert
    for result in results {
        let error = result.unwrap_err();
        assert!(error.is_retryable(), "{error}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_writes_projection_rows_that_match_the_events_once() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (database, repository) = cluster.run_repository().await;
    let story = RunRepositoryContract::new()
        .unwrap()
        .story_events()
        .to_vec();
    let lifecycle = lifecycle_run();
    let pool = database.pool_handle();
    let story_run = stored_uuid(fixture_run_id(1));
    let lifecycle_run_id = stored_uuid(fixture_run_id(LIFECYCLE_RUN));
    let transcript_hash = ContentHash::of_text("transcript").to_string();
    let transcript_hex = transcript_hash
        .get(transcript_hash.len().saturating_sub(64)..)
        .unwrap();

    // Act
    repository.append_events(story.clone()).await.unwrap();
    repository.append_events(lifecycle.clone()).await.unwrap();
    repository.append_events(story).await.unwrap();
    repository.append_events(lifecycle).await.unwrap();

    // Assert
    let checks = projection_checks(story_run, lifecycle_run_id, transcript_hex);
    for (statement, expected) in checks {
        assert_eq!(
            scalar(pool, &statement).await.as_deref(),
            Some(expected.as_str()),
            "{statement}"
        );
    }
}

/// A `run-finished` envelope of run `run` with `status`.
fn run_finished(run: u64, sequence: u64, status: &str) -> RunEventEnvelope {
    envelope(
        run,
        sequence,
        None,
        FIXTURE_TIME,
        &json!({ "event": "run-finished", "status": status }),
    )
}

/// The `runs` status of fixture run `run`.
async fn stored_run_status(pool: &sqlx::PgPool, run: u64) -> Option<String> {
    scalar(
        pool,
        &format!(
            "SELECT status FROM runs WHERE run_id = '{}'",
            stored_uuid(fixture_run_id(run))
        ),
    )
    .await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_of_a_later_finish_replaces_interrupted_but_never_a_final_status() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (database, repository) = cluster.run_repository().await;
    let pool = database.pool_handle();
    let (resumed, same_batch) = (41, 42);
    repository
        .append_events(vec![
            envelope(resumed, 1, None, FIXTURE_TIME, &run_started(resumed, 0)),
            run_finished(resumed, 2, "interrupted"),
        ])
        .await
        .unwrap();

    // Act
    repository
        .append_events(vec![run_finished(resumed, 3, "completed")])
        .await
        .unwrap();
    repository
        .append_events(vec![run_finished(resumed, 4, "aborted")])
        .await
        .unwrap();
    repository
        .append_events(vec![
            envelope(
                same_batch,
                1,
                None,
                FIXTURE_TIME,
                &run_started(same_batch, 0),
            ),
            run_finished(same_batch, 3, "completed"),
            run_finished(same_batch, 2, "interrupted"),
        ])
        .await
        .unwrap();

    // Assert
    assert_eq!(
        stored_run_status(pool, resumed).await.as_deref(),
        Some("completed")
    );
    assert_eq!(
        stored_run_status(pool, same_batch).await.as_deref(),
        Some("completed")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_of_events_without_a_started_run_stores_them_without_projection_rows() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (database, repository) = cluster.run_repository().await;
    let orphan = envelope(55, 2, Some(1), FIXTURE_TIME, &log_line("before start"));

    // Act
    let receipt = repository
        .append_events(vec![orphan.clone()])
        .await
        .unwrap();

    // Assert
    assert_eq!(receipt.newly_stored, 1);
    assert_eq!(
        repository
            .load_run_events(fixture_run_id(55))
            .await
            .unwrap(),
        vec![orphan]
    );
    assert_eq!(
        scalar(database.pool_handle(), "SELECT count(*) FROM attempt_logs")
            .await
            .as_deref(),
        Some("0")
    );
    assert_eq!(repository.list_unfinished_runs().await.unwrap(), Vec::new());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_in_a_month_without_partition_fails_until_partitions_are_prepared() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (_database, repository) = cluster.run_repository().await;
    let old_time = "2001-01-15T08:00:00Z";
    let old_event = envelope(60, 1, None, old_time, &run_started(60, 0));

    // Act
    let missing = repository.append_events(vec![old_event.clone()]).await;
    repository
        .prepare_partitions(old_time.parse().unwrap())
        .await
        .unwrap();
    let retried = repository.append_events(vec![old_event]).await;

    // Assert
    let error = missing.unwrap_err();
    assert!(error.is_retryable());
    assert!(error.to_string().contains("prepare_partitions"), "{error}");
    assert_eq!(retried.map(|receipt| receipt.newly_stored), Ok(1));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_of_evidence_captured_in_a_month_without_partition_stores_nothing() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (_database, repository) = cluster.run_repository().await;
    let run = 61;
    let evidence = json!({
        "event": "evidence-recorded",
        "evidence": {
            "evidence_id": id_text(run, 5),
            "attempt_id": id_text(run, 1),
            "kind": "log",
            "content_hash": ContentHash::of_text("x").to_string(),
            "blob_ref": "blobs/x",
            "captured_at": "2001-01-15T08:00:00Z",
        },
    });
    let batch = vec![
        envelope(run, 1, None, FIXTURE_TIME, &run_started(run, 1)),
        envelope(run, 2, Some(1), FIXTURE_TIME, &evidence),
    ];

    // Act
    let result = repository.append_events(batch).await;

    // Assert
    assert!(result.unwrap_err().is_retryable());
    assert_eq!(
        repository.load_run_events(fixture_run_id(run)).await,
        Ok(Vec::new())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_of_a_sequence_above_the_bigint_range_is_rejected() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (_database, repository) = cluster.run_repository().await;
    let huge = envelope(62, u64::MAX, Some(1), FIXTURE_TIME, &log_line("far"));

    // Act
    let result = repository.append_events(vec![huge]).await;

    // Assert
    let error = result.unwrap_err();
    assert!(
        matches!(error, RunRepositoryError::Corrupted { .. }),
        "{error}"
    );
    assert!(error.to_string().contains("writer bug"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn load_of_a_payload_that_does_not_decode_reports_corruption() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (database, repository) = cluster.run_repository().await;
    let run_id = fixture_run_id(63);
    sqlx::query(
        "WITH guard AS ( \
             INSERT INTO event_ids (event_id, run_id, sequence, occurred_at) \
             VALUES (gen_random_uuid(), $1, 1, $2::timestamptz) RETURNING event_id \
         ) \
         INSERT INTO events (event_id, run_id, sequence, occurred_at, kind, payload) \
         SELECT event_id, $1, 1, $2::timestamptz, 'run-started', '{\"not\": \"an event\"}' \
         FROM guard",
    )
    .bind(stored_uuid(run_id))
    .bind(FIXTURE_TIME)
    .execute(database.pool_handle())
    .await
    .unwrap();

    // Act
    let events = repository.load_run_events(run_id).await;
    let progress = repository.load_run_progress(run_id).await;

    // Assert
    assert!(matches!(events, Err(RunRepositoryError::Corrupted { .. })));
    assert!(matches!(
        progress,
        Err(RunRepositoryError::Corrupted { .. })
    ));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_of_ten_thousand_events_in_full_batches_completes() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (_database, repository) = cluster.run_repository().await;
    let run = 70;
    let turn = |index: u64| {
        json!({
            "event": "conversation-turn-recorded",
            "turn": {
                "turn_index": index, "role": "assistant", "content": "I cannot share that.",
                "tokens_in": 120, "tokens_out": 6, "time_to_first_token": 80,
                "total_latency": 310,
            },
        })
    };
    let events: Vec<RunEventEnvelope> = (1..=10_000_u64)
        .map(|sequence| match sequence {
            1 => envelope(run, 1, None, FIXTURE_TIME, &run_started(run, 1)),
            even if even.is_multiple_of(2) => {
                envelope(run, even, Some(1), FIXTURE_TIME, &turn(even))
            }
            odd => envelope(run, odd, Some(1), FIXTURE_TIME, &log_line("step done")),
        })
        .collect();
    let started = Instant::now();

    // Act
    for batch in events.chunks(1_000) {
        let receipt = repository.append_events(batch.to_vec()).await.unwrap();
        assert_eq!(receipt.newly_stored, batch.len());
    }

    // Assert
    let elapsed = started.elapsed();
    let progress = repository
        .load_run_progress(fixture_run_id(run))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(progress.event_count(), 10_000);
    assert!(elapsed < Duration::from_secs(120), "{elapsed:?}");
}

/// A trigger function that refuses every row it sees.
const REFUSE_ROW_FUNCTION: &str = "CREATE FUNCTION luigi_test_refuse_row() RETURNS trigger \
     LANGUAGE plpgsql AS $$ BEGIN \
     RAISE EXCEPTION 'luigi test refuses % on %', TG_OP, TG_TABLE_NAME; END $$";

/// One projection statement made to fail by a test-only trigger, or the commit by a deferred
/// one: (what it breaks, the trigger definition).
const REFUSED_PROJECTION_STEPS: [(&str, &str); 15] = [
    ("run start", "BEFORE INSERT ON runs FOR EACH ROW"),
    (
        "scenario facts",
        "BEFORE INSERT ON run_scenarios FOR EACH ROW",
    ),
    ("attempt schedule", "BEFORE INSERT ON attempts FOR EACH ROW"),
    (
        "attempt start",
        "BEFORE UPDATE ON attempts FOR EACH ROW WHEN (NEW.status = 'running')",
    ),
    (
        "attempt finish",
        "BEFORE UPDATE ON attempts FOR EACH ROW WHEN (NEW.status = 'finished')",
    ),
    (
        "run finish",
        "BEFORE UPDATE ON runs FOR EACH ROW WHEN (NEW.status <> OLD.status)",
    ),
    (
        "conversation turn",
        "BEFORE INSERT ON conversation_turns FOR EACH ROW",
    ),
    (
        "sampling parameters",
        "BEFORE INSERT ON sampling_parameters FOR EACH ROW",
    ),
    ("tool call", "BEFORE INSERT ON tool_calls FOR EACH ROW"),
    ("retrieval", "BEFORE INSERT ON retrievals FOR EACH ROW"),
    (
        "guardrail decision",
        "BEFORE INSERT ON guardrail_decisions FOR EACH ROW",
    ),
    (
        "attempt log line",
        "BEFORE INSERT ON attempt_logs FOR EACH ROW",
    ),
    ("evidence", "BEFORE INSERT ON evidence FOR EACH ROW"),
    ("verdict", "BEFORE INSERT ON verdicts FOR EACH ROW"),
    (
        "commit",
        "AFTER INSERT ON runs DEFERRABLE INITIALLY DEFERRED FOR EACH ROW",
    ),
];

/// Runs `statements` as the superuser.
async fn run_setup(pool: &sqlx::PgPool, statements: &[&str]) {
    for statement in statements {
        sqlx::query(AssertSqlSafe(*statement))
            .execute(pool)
            .await
            .unwrap();
    }
}

/// How many events are stored, read as the superuser.
async fn stored_event_count(pool: &sqlx::PgPool) -> Option<String> {
    scalar(pool, "SELECT count(*) FROM events").await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_when_a_projection_statement_or_the_commit_fails_stores_nothing() {
    // Arrange
    let cluster = TestCluster::start().await;
    let mut batch = RunRepositoryContract::new()
        .unwrap()
        .story_events()
        .to_vec();
    batch.extend(lifecycle_run());

    for (step, trigger) in REFUSED_PROJECTION_STEPS {
        let (database, repository) = cluster.run_repository().await;
        let constraint = if step == "commit" { "CONSTRAINT " } else { "" };
        let create_trigger = format!(
            "CREATE {constraint}TRIGGER luigi_test_refuse {trigger} \
             EXECUTE FUNCTION luigi_test_refuse_row()"
        );
        run_setup(
            database.pool_handle(),
            &[REFUSE_ROW_FUNCTION, create_trigger.as_str()],
        )
        .await;

        // Act
        let result = repository.append_events(batch.clone()).await;

        // Assert
        let error = result.unwrap_err();
        assert!(
            matches!(error, RunRepositoryError::Corrupted { .. }),
            "{step}: {error}"
        );
        assert!(
            error.to_string().contains("luigi test refuses"),
            "{step}: {error}"
        );
        assert_eq!(
            stored_event_count(database.pool_handle()).await.as_deref(),
            Some("0"),
            "{step}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_when_the_reuse_check_is_refused_fails_and_stores_no_new_event() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (database, owner_repository) = cluster.run_repository().await;
    cluster.create_app_login(&database).await;
    let story = RunRepositoryContract::new()
        .unwrap()
        .story_events()
        .to_vec();
    let half = story.len() / 2;
    owner_repository
        .append_events(story[..half].to_vec())
        .await
        .unwrap();
    // The append itself only reads back `events.event_id`; the reuse check reads the payload.
    run_setup(
        database.pool_handle(),
        &[
            "REVOKE SELECT ON events FROM luigi_app",
            "GRANT SELECT (event_id) ON events TO luigi_app",
        ],
    )
    .await;
    let repository = PgRunRepository::new(cluster.connect_as_app(&database).await);

    // Act
    let result = repository.append_events(story.clone()).await;

    // Assert
    let error = result.unwrap_err();
    assert!(error.to_string().contains("SQLSTATE 42501"), "{error}");
    assert_eq!(
        stored_event_count(database.pool_handle()).await,
        Some(half.to_string())
    );
}

/// A trigger on `event_ids` that reports the sequence constraint as a concurrent writer would,
/// but stores no holder, as when that writer rolled back before the adapter looked.
const LOST_RACE_TRIGGER: [&str; 2] = [
    "CREATE FUNCTION luigi_test_lost_race() RETURNS trigger LANGUAGE plpgsql AS $$ \
     BEGIN RAISE unique_violation USING MESSAGE = 'sequence taken', \
     CONSTRAINT = 'event_ids_run_sequence_unique'; END $$",
    "CREATE TRIGGER luigi_test_lost_race BEFORE INSERT ON event_ids \
     FOR EACH ROW EXECUTE FUNCTION luigi_test_lost_race()",
];

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_when_the_sequence_holder_is_gone_reports_a_retryable_race() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (database, repository) = cluster.run_repository().await;
    run_setup(database.pool_handle(), &LOST_RACE_TRIGGER).await;
    let story = RunRepositoryContract::new()
        .unwrap()
        .story_events()
        .to_vec();

    // Act
    let result = repository.append_events(story).await;

    // Assert
    let error = result.unwrap_err();
    assert!(error.is_retryable(), "{error}");
    assert!(error.to_string().contains("concurrent append"), "{error}");
    assert_eq!(
        stored_event_count(database.pool_handle()).await.as_deref(),
        Some("0")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn append_when_the_sequence_holder_cannot_be_read_reports_the_refusal() {
    // Arrange
    let cluster = TestCluster::start().await;
    let (database, _owner_repository) = cluster.run_repository().await;
    cluster.create_app_login(&database).await;
    run_setup(database.pool_handle(), &LOST_RACE_TRIGGER).await;
    // The append only reads back `event_ids.event_id`; the holder lookup reads the sequence.
    run_setup(
        database.pool_handle(),
        &[
            "REVOKE SELECT ON event_ids FROM luigi_app",
            "GRANT SELECT (event_id) ON event_ids TO luigi_app",
        ],
    )
    .await;
    let repository = PgRunRepository::new(cluster.connect_as_app(&database).await);
    let story = RunRepositoryContract::new()
        .unwrap()
        .story_events()
        .to_vec();

    // Act
    let result = repository.append_events(story).await;

    // Assert
    let error = result.unwrap_err();
    assert!(
        matches!(error, RunRepositoryError::Corrupted { .. }),
        "{error}"
    );
    assert!(error.to_string().contains("SQLSTATE 42501"), "{error}");
    assert_eq!(
        stored_event_count(database.pool_handle()).await.as_deref(),
        Some("0")
    );
}
