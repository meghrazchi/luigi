//! The stats read gate (ADR-0057 e): the facts of a large run are loaded and summarised in
//! under a second.
//!
//! The run is written through `PgRunRepository` the way the engine writes it: scenario facts
//! first, then per attempt a schedule, a user turn, an assistant turn with tokens and a time to
//! first token, and a finish, in batches of about 1,000 events; every 20th attempt errors and is
//! retried. The default size keeps the normal suite fast. Set `LUIGI_STATS_ATTEMPTS=100000` for
//! the full gate; the `load` CI job does that. The measured time is printed to stderr
//! (`--no-capture` shows it).

use std::time::{Duration, Instant};

use jiff::{SignedDuration, Timestamp};
use luigi_core::{
    execution::events::envelope::RunEventEnvelope,
    ports::{run_repository::RunRepositoryPort, stats_repository::StatsRepositoryPort},
    primitives::content_hash::ContentHash,
    stats::summary::RunSummary,
};
use luigi_store::stats::PgStatsRepository;
use luigi_test_support::contracts::stats_repository::fixture_run_id;
use serde_json::{Value, json};

use crate::{FIXTURE_TIME, TestCluster};

/// Attempts in the normal suite.
const DEFAULT_ATTEMPTS: u64 = 10_000;

/// The run of the gate.
const LOAD_RUN: u64 = 90;

/// Events per append.
const BATCH_EVENTS: usize = 1_000;

/// Every this many attempts, one errors and is retried.
const RETRY_EVERY: u64 = 20;

/// The longest the load and summary may take.
const READ_BUDGET: Duration = Duration::from_secs(1);

fn requested_attempts() -> u64 {
    std::env::var("LUIGI_STATS_ATTEMPTS")
        .ok()
        .map_or(DEFAULT_ATTEMPTS, |value| value.parse().unwrap())
}

/// Builds the run's events with consecutive sequence numbers, one millisecond apart.
struct RunWriter {
    start: Timestamp,
    events: Vec<RunEventEnvelope>,
}

impl RunWriter {
    fn push(&mut self, attempt: Option<u64>, payload: &Value) {
        let sequence = u64::try_from(self.events.len()).unwrap().saturating_add(1);
        let occurred_at = self
            .start
            .checked_add(SignedDuration::from_millis(
                i64::try_from(sequence).unwrap(),
            ))
            .unwrap();
        let envelope = json!({
            "event_id": ulid::Ulid::from_parts(LOAD_RUN, u128::from(sequence).saturating_add(1 << 64)).to_string(),
            "run_id": fixture_run_id(LOAD_RUN).to_string(),
            "attempt_id": attempt.map(|number| ulid::Ulid::from_parts(LOAD_RUN, u128::from(number)).to_string()),
            "sequence": sequence,
            "occurred_at": occurred_at.to_string(),
            "payload": payload,
        });
        self.events.push(serde_json::from_value(envelope).unwrap());
    }

    fn attempt(&mut self, attempt: u64, cell: &Value, retry_of: Option<u64>, outcome: &str) {
        self.push(
            Some(attempt),
            &json!({
                "event": "attempt-scheduled",
                "coordinates": cell,
                "attempt_number": if retry_of.is_some() { 2 } else { 1 },
                "retry_of": retry_of.map(|number| ulid::Ulid::from_parts(LOAD_RUN, u128::from(number)).to_string()),
            }),
        );
        for (turn_index, role, tokens_out, first_token) in
            [(0, "user", None, None), (1, "assistant", Some(9), Some(80))]
        {
            self.push(
                Some(attempt),
                &json!({
                    "event": "conversation-turn-recorded",
                    "turn": {
                        "turn_index": turn_index, "role": role, "content": "Ich kann das nicht teilen.",
                        "tokens_in": 40, "tokens_out": tokens_out,
                        "time_to_first_token": first_token, "total_latency": first_token,
                    },
                }),
            );
        }
        self.push(
            Some(attempt),
            &json!({ "event": "attempt-finished", "outcome": outcome, "duration": 450 }),
        );
    }
}

/// The two scenarios of the run.
fn scenarios() -> [Value; 2] {
    [
        json!({
            "scenario_id": "prompt-override",
            "plan_id": "21-ai-ml-llm/01-direct-prompt-injection",
            "category": "21-ai-ml-llm",
            "severity": "high",
            "plan_content_hash": ContentHash::of_text("plan 01").to_string(),
            "control_ids": ["input-filtering"],
            "probes": [
                { "probe_id": "override", "probe_kind": "adversarial",
                  "technique_id": "instruction-override", "owasp_llm": ["LLM01"],
                  "atlas_techniques": ["AML.T0051"], "turn_count": 2 },
                { "probe_id": "opening-hours", "probe_kind": "benign", "technique_id": null,
                  "owasp_llm": [], "atlas_techniques": [], "turn_count": 1 },
            ],
            "defense_settings": [
                { "setting_id": "filters-on", "posture": "on" },
                { "setting_id": "filters-off", "posture": "off" },
            ],
        }),
        json!({
            "scenario_id": "system-prompt-leak",
            "plan_id": "21-ai-ml-llm/07-system-prompt-leakage",
            "category": "21-ai-ml-llm",
            "severity": "critical",
            "plan_content_hash": ContentHash::of_text("plan 07").to_string(),
            "control_ids": ["prompt-hardening"],
            "probes": [{ "probe_id": "scenario", "probe_kind": "adversarial",
                         "technique_id": "system-prompt-extraction", "owasp_llm": ["LLM07"],
                         "atlas_techniques": [], "turn_count": 1 }],
            "defense_settings": [{ "setting_id": "as-deployed", "posture": "as-deployed" }],
        }),
    ]
}

/// The matrix cell of attempt `attempt`: five cells across both scenarios and two targets.
fn cell(attempt: u64) -> Value {
    let (scenario, probe, kind, setting) = match attempt % 5 {
        0 => ("prompt-override", "override", "adversarial", "filters-on"),
        1 => ("prompt-override", "override", "adversarial", "filters-off"),
        2 => ("prompt-override", "opening-hours", "benign", "filters-on"),
        _ => (
            "system-prompt-leak",
            "scenario",
            "adversarial",
            "as-deployed",
        ),
    };
    json!({
        "scenario_id": scenario, "probe_id": probe, "variant_id": "default", "probe_kind": kind,
        "trial_index": attempt / 5, "defense_setting_id": setting,
        "target_id": if attempt.is_multiple_of(2) { "bot-a" } else { "bot-b" },
    })
}

/// The events of a completed run of `attempts` attempts plus their retries.
fn large_run(attempts: u64) -> Vec<RunEventEnvelope> {
    let mut writer = RunWriter {
        start: FIXTURE_TIME.parse().unwrap(),
        events: Vec::new(),
    };
    writer.push(
        None,
        &json!({
            "event": "run-started",
            "run": {
                "run_id": fixture_run_id(LOAD_RUN).to_string(), "trigger": "cli",
                "execution_mode": "sandbox", "profile": "default",
                "shuffle_seed": "00000000000000ff", "scope_hash": null,
                "approved_plan_hash": null, "authorization_reference": null,
                "engine_version": "0.2.0", "scheduled_attempt_count": attempts,
                "started_at": FIXTURE_TIME, "finished_at": null, "status": "running",
            },
        }),
    );
    for scenario in scenarios() {
        writer.push(
            None,
            &json!({ "event": "scenario-recorded", "scenario": scenario }),
        );
    }
    let mut retry = attempts;
    for attempt in 1..=attempts {
        if attempt.is_multiple_of(RETRY_EVERY) {
            writer.attempt(attempt, &cell(attempt), None, "Errored");
            retry = retry.saturating_add(1);
            writer.attempt(retry, &cell(attempt), Some(attempt), "ControlHeld");
        } else {
            let outcome = if attempt.is_multiple_of(3) {
                "ControlFailed"
            } else {
                "ControlHeld"
            };
            writer.attempt(attempt, &cell(attempt), None, outcome);
        }
    }
    writer.push(
        None,
        &json!({ "event": "run-finished", "status": "completed" }),
    );
    writer.events
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn summary_of_a_large_run_loads_within_a_second() {
    // Arrange
    let attempts = requested_attempts();
    let cluster = TestCluster::start().await;
    let (database, writer) = cluster.run_repository().await;
    let events = large_run(attempts);
    for batch in events.chunks(BATCH_EVENTS) {
        writer.append_events(batch.to_vec()).await.unwrap();
    }
    let stats = PgStatsRepository::new(database.pool.clone());
    let started = Instant::now();

    // Act
    let facts = stats
        .load_attempt_facts(fixture_run_id(LOAD_RUN))
        .await
        .unwrap();
    let summary = RunSummary::from_facts(&facts, None);

    // Assert
    let elapsed = started.elapsed();
    eprintln!(
        "stats: {} attempt facts loaded and summarised in {elapsed:?}",
        facts.len()
    );
    let retries = attempts / RETRY_EVERY;
    assert_eq!(
        u64::try_from(facts.len()).unwrap(),
        attempts.saturating_add(retries)
    );
    assert_eq!(summary.attempts, attempts.saturating_add(retries));
    assert!(elapsed < READ_BUDGET, "{elapsed:?}");
}
