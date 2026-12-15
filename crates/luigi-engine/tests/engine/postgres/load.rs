//! The Phase 3 load criterion: many attempts in parallel against PostgreSQL with zero lost
//! events, and the attempt rate.
//!
//! The default size keeps the normal suite fast and asserts completion only. Set
//! `LUIGI_LOAD_ATTEMPTS=100000` and `LUIGI_LOAD_MIN_RATE=300` for the full exit criterion; the
//! `load` CI job does that on an 8-core Linux runner. The measured rate is printed to stderr
//! (`--no-capture` shows it). The rate threshold is the throughput regression gate.

use std::{sync::Arc, time::Instant};

use luigi_core::execution::run::RunStatus;
use luigi_engine::{control::RunControl, executor::ExecutorConfig};
use luigi_judge::rules::judge::RuleJudge;

use super::{PgHarness, PgServer, mock_llm_plan, mock_llm_target};
use crate::Shape;

/// Attempts in the normal suite.
const DEFAULT_ATTEMPTS: usize = 2_000;

/// Scenarios and targets of the load run; trials fill up the requested attempt count.
const LOAD_SCENARIOS: usize = 10;
const LOAD_TARGETS: usize = 4;

/// Concurrency limits of the load run: enough to keep the writer busy.
const PER_TARGET_CONCURRENCY: u32 = 64;
const GLOBAL_CONCURRENCY: u32 = 256;

fn requested_attempts() -> usize {
    std::env::var("LUIGI_LOAD_ATTEMPTS")
        .ok()
        .map_or(DEFAULT_ATTEMPTS, |value| value.parse().unwrap())
}

fn minimum_rate() -> Option<f64> {
    std::env::var("LUIGI_LOAD_MIN_RATE")
        .ok()
        .map(|value| value.parse().unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn execute_when_many_attempts_run_against_postgres_loses_no_event() {
    // Arrange
    let cells_per_trial = LOAD_SCENARIOS.checked_mul(LOAD_TARGETS).unwrap();
    let trials = requested_attempts().div_ceil(cells_per_trial);
    let shape = Shape::new(LOAD_SCENARIOS, u32::try_from(trials).unwrap(), LOAD_TARGETS);
    let server = PgServer::start().await;
    let mut harness = PgHarness::new(&server, false).await;
    let target = Arc::new(mock_llm_target(&harness.ids));
    let executor = harness.executor(
        target,
        Arc::new(RuleJudge::new()),
        ExecutorConfig::default(),
    );
    let run_id = harness.run_id();
    let run_plan = mock_llm_plan(shape, run_id, PER_TARGET_CONCURRENCY, GLOBAL_CONCURRENCY);
    let scheduled = run_plan.matrix.len();

    // Act
    let started = Instant::now();
    let report = executor
        .execute(run_plan, &RunControl::default())
        .await
        .unwrap();
    let elapsed = started.elapsed();

    // Assert
    let rate = f64::from(u32::try_from(scheduled).unwrap()) / elapsed.as_secs_f64();
    eprintln!(
        "load: {scheduled} attempts, {} events in {:.1} s = {rate:.0} attempts/s",
        report.persisted_events,
        elapsed.as_secs_f64()
    );
    let expected = i64::try_from(scheduled).unwrap();
    assert_eq!(report.status, RunStatus::Completed);
    assert_eq!(report.scheduled_attempts, scheduled);
    assert_eq!(report.finished_attempts, scheduled);
    assert_eq!(harness.repository.acknowledged_finishes(), scheduled);
    assert_eq!(
        harness.count_events(run_id, "attempt-scheduled").await,
        expected
    );
    assert_eq!(
        harness.count_events(run_id, "attempt-finished").await,
        expected
    );
    assert_eq!(harness.attempts_not_finished_once(run_id).await, 0);
    assert_eq!(
        harness
            .count_events(run_id, "conversation-turn-recorded")
            .await,
        expected
    );
    assert_eq!(harness.count_events(run_id, "run-finished").await, 1);
    assert_eq!(harness.run_status(run_id).await, "completed");
    assert_eq!(
        harness.stored_event_count(run_id).await,
        i64::try_from(report.persisted_events).unwrap()
    );
    if let Some(minimum) = minimum_rate() {
        assert!(
            rate >= minimum,
            "{rate:.0} attempts/s is below the {minimum:.0} attempts/s gate"
        );
    }
}
