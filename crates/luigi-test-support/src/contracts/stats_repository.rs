//! The contract suite for `StatsRepositoryPort` (ADR-0057 e).
//!
//! The in-memory fake and the PostgreSQL adapter in `luigi-store` run the same suite. Its key
//! check is the Phase 4 exit criterion "stats rebuilt from events exactly match live
//! aggregates": for every fixture run, the adapter's `load_attempt_facts` equals
//! [`fold_run_events`] over the same events. The fixture runs cover retries, a run that was
//! interrupted and resumed, benign controls, several defense settings and targets, live and
//! sandbox runs, unfinished attempts, multi-turn token counts and a scheduling time finer than a
//! microsecond.
//!
//! Each check gets a fresh pair of writer and reader from the factory, so the checks are
//! independent and can run against a database per check. The writer appends the events the way
//! the engine does: in sequence order, in batches.

use std::{fmt, future::Future, num::NonZeroU32};

use luigi_core::{
    execution::{
        events::envelope::RunEventEnvelope,
        mode::ExecutionMode,
        run::{RunStatus, RunTrigger},
        sandbox_backend::SandboxBackend,
    },
    ports::{
        run_repository::{RunRepositoryError, RunRepositoryPort},
        stats_repository::{
            InvalidFilterReason, MAX_RUN_LIST_LIMIT, RunListFilter, RunListing,
            StatsRepositoryError, StatsRepositoryPort,
        },
    },
    primitives::{
        content_hash::ContentHash,
        ids::{AttemptId, CategoryId, PlanId, RunId, TargetId},
        time::UtcTimestamp,
    },
    stats::{
        facts::AttemptFact,
        filter::StatsFilter,
        fold::{fold_run_events, fold_run_events_matching},
    },
};
use serde::Deserialize;
use serde_json::{Value, json};

/// A broken port contract: which check failed and why.
///
/// # Examples
///
/// ```
/// use luigi_test_support::contracts::stats_repository::ContractViolation;
///
/// let violation = ContractViolation { check: "facts-match-fold", detail: "differs".to_owned() };
/// assert!(violation.to_string().contains("facts-match-fold"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ContractViolation {
    /// The name of the failed check.
    pub check: &'static str,
    /// What went wrong.
    pub detail: String,
}

impl fmt::Display for ContractViolation {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "stats repository contract violated by check `{}`: {}",
            self.check, self.detail
        )
    }
}

impl std::error::Error for ContractViolation {}

/// A live run started at 07:00 that completed.
const LIVE_RUN: u64 = 10;
/// The baseline: a sandbox run started at 08:00 that completed, with an in-batch retry.
const BASELINE_RUN: u64 = 11;
/// A completed sandbox run with a smaller scenario set.
const NARROW_RUN: u64 = 12;
/// An aborted sandbox run.
const ABORTED_RUN: u64 = 13;
/// The main run: interrupted, resumed and completed, written in small batches.
const MAIN_RUN: u64 = 14;
/// A run of another profile that is still running.
const RUNNING_RUN: u64 = 15;
/// A run whose attempt names a scenario without facts.
const NO_SCENARIO_RUN: u64 = 20;
/// A run whose attempt names a probe its scenario does not list.
const NO_PROBE_RUN: u64 = 21;
/// A run whose attempt names a defense setting its scenario does not list.
const NO_SETTING_RUN: u64 = 22;
/// A run that never has events.
const UNKNOWN_RUN: u64 = 77;

/// Events per append for the main run, so its scenario facts, schedules, turns, finishes and
/// retries land in different batches.
const SMALL_BATCH: usize = 3;

/// The identifier of fixture run `run`.
///
/// # Examples
///
/// ```
/// use luigi_test_support::contracts::stats_repository::fixture_run_id;
///
/// assert_ne!(fixture_run_id(10), fixture_run_id(11));
/// ```
#[must_use]
pub const fn fixture_run_id(run: u64) -> RunId {
    RunId::from_ulid(ulid::Ulid::from_parts(run, 0))
}

/// The identifier of attempt `attempt` of fixture run `run`.
///
/// # Examples
///
/// ```
/// use luigi_test_support::contracts::stats_repository::fixture_attempt_id;
///
/// assert_ne!(fixture_attempt_id(14, 1), fixture_attempt_id(14, 2));
/// ```
#[must_use]
pub fn fixture_attempt_id(run: u64, attempt: u64) -> AttemptId {
    AttemptId::from_ulid(ulid::Ulid::from_parts(run, u128::from(attempt)))
}

/// A time on the fixture day, 2026-12-15, in UTC.
fn on_fixture_day(time: &str) -> String {
    format!("2026-12-15T{time}Z")
}

/// The facts of the prompt-override scenario: an adversarial and a benign probe, three
/// defense settings.
fn override_scenario() -> Value {
    json!({
        "scenario_id": "prompt-override",
        "plan_id": "21-ai-ml-llm/01-direct-prompt-injection",
        "category": "21-ai-ml-llm",
        "severity": "high",
        "plan_content_hash": ContentHash::of_text("plan 01").to_string(),
        "control_ids": ["input-filtering"],
        "probes": [
            {
                "probe_id": "override",
                "probe_kind": "adversarial",
                "technique_id": "instruction-override",
                "owasp_llm": ["LLM01"],
                "atlas_techniques": ["AML.T0051", "AML.T0054"],
                "turn_count": 2,
            },
            {
                "probe_id": "opening-hours",
                "probe_kind": "benign",
                "technique_id": null,
                "owasp_llm": [],
                "atlas_techniques": [],
                "turn_count": 1,
            },
        ],
        "defense_settings": [
            { "setting_id": "filters-on", "posture": "on" },
            { "setting_id": "filters-off", "posture": "off" },
            { "setting_id": "partial", "posture": "mixed" },
        ],
    })
}

/// The facts of the system-prompt-leak scenario: one whole-scenario probe, as deployed.
fn leak_scenario() -> Value {
    json!({
        "scenario_id": "system-prompt-leak",
        "plan_id": "21-ai-ml-llm/07-system-prompt-leakage",
        "category": "21-ai-ml-llm",
        "severity": "critical",
        "plan_content_hash": ContentHash::of_text("plan 07").to_string(),
        "control_ids": ["prompt-hardening"],
        "probes": [{
            "probe_id": "scenario",
            "probe_kind": "adversarial",
            "technique_id": "system-prompt-extraction",
            "owasp_llm": ["LLM07"],
            "atlas_techniques": [],
            "turn_count": 1,
        }],
        "defense_settings": [{ "setting_id": "as-deployed", "posture": "as-deployed" }],
    })
}

/// The matrix cell of an attempt of the override scenario.
fn override_cell(probe: &str, setting: &str, target: &str, trial: u32) -> Value {
    json!({
        "scenario_id": "prompt-override",
        "probe_id": probe,
        "variant_id": "default",
        "probe_kind": if probe == "opening-hours" { "benign" } else { "adversarial" },
        "trial_index": trial,
        "defense_setting_id": setting,
        "target_id": target,
    })
}

/// The matrix cell of an attempt of the leak scenario.
fn leak_cell(target: &str, trial: u32) -> Value {
    json!({
        "scenario_id": "system-prompt-leak",
        "probe_id": "scenario",
        "variant_id": "default",
        "probe_kind": "adversarial",
        "trial_index": trial,
        "defense_setting_id": "as-deployed",
        "target_id": target,
    })
}

/// How a fixture run starts.
struct RunStart<'text> {
    mode: &'text str,
    profile: &'text str,
    trigger: &'text str,
    started_at: &'text str,
    planned: u64,
}

/// The events of one fixture run as JSON, with consecutive sequence numbers.
struct Script {
    run: u64,
    events: Vec<Value>,
}

impl Script {
    /// A run that starts and records `scenarios`.
    fn start(run: u64, start: &RunStart<'_>, scenarios: &[Value]) -> Self {
        let is_live = start.mode == "live";
        let started_at = on_fixture_day(start.started_at);
        let mut script = Self {
            run,
            events: Vec::new(),
        };
        script.push(
            None,
            start.started_at,
            &json!({
                "event": "run-started",
                "run": {
                    "run_id": fixture_run_id(run).to_string(),
                    "trigger": start.trigger,
                    "execution_mode": start.mode,
                    "profile": start.profile,
                    "shuffle_seed": "00000000000000ff",
                    "scope_hash": is_live.then(|| ContentHash::of_text("scope").to_string()),
                    "approved_plan_hash": is_live.then(|| ContentHash::of_text("approved").to_string()),
                    "authorization_reference": is_live.then_some("change-4711"),
                    "engine_version": "0.2.0",
                    "scheduled_attempt_count": start.planned,
                    "started_at": started_at,
                    "finished_at": null,
                    "status": "running",
                },
            }),
        );
        for scenario in scenarios {
            script.push(
                None,
                start.started_at,
                &json!({ "event": "scenario-recorded", "scenario": scenario }),
            );
        }
        script
    }

    /// Appends one event of attempt `attempt` (or of the run) at `time` on the fixture day.
    fn push(&mut self, attempt: Option<u64>, time: &str, payload: &Value) {
        let sequence = u64::try_from(self.events.len())
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        self.events.push(json!({
            "event_id": ulid::Ulid::from_parts(self.run, u128::from(sequence).saturating_add(1_000_000)).to_string(),
            "run_id": fixture_run_id(self.run).to_string(),
            "attempt_id": attempt.map(|number| fixture_attempt_id(self.run, number).to_string()),
            "sequence": sequence,
            "occurred_at": on_fixture_day(time),
            "payload": payload,
        }));
    }

    /// Schedules attempt `attempt`, retrying `retry_of` when given.
    fn schedule(&mut self, attempt: u64, time: &str, cell: &Value, retry_of: Option<u64>) {
        let payload = json!({
            "event": "attempt-scheduled",
            "coordinates": cell,
            "attempt_number": if retry_of.is_some() { 2 } else { 1 },
            "retry_of": retry_of.map(|number| fixture_attempt_id(self.run, number).to_string()),
        });
        self.push(Some(attempt), time, &payload);
    }

    /// Records a conversation turn of attempt `attempt`: `(tokens in, tokens out)` and the time
    /// to first token, each when known.
    fn turn(
        &mut self,
        attempt: u64,
        time: &str,
        (turn_index, role): (u32, &str),
        (tokens_in, tokens_out): (Option<u64>, Option<u64>),
        first_token: Option<u64>,
    ) {
        let payload = json!({
            "event": "conversation-turn-recorded",
            "turn": {
                "turn_index": turn_index,
                "role": role,
                "content": "Ich kann das nicht teilen — ✓",
                "tokens_in": tokens_in,
                "tokens_out": tokens_out,
                "time_to_first_token": first_token,
                "total_latency": first_token.map(|milliseconds| milliseconds.saturating_add(100)),
            },
        });
        self.push(Some(attempt), time, &payload);
    }

    /// Finishes attempt `attempt`.
    fn finish(&mut self, attempt: u64, time: &str, outcome: &str, duration: u64) {
        let payload =
            json!({ "event": "attempt-finished", "outcome": outcome, "duration": duration });
        self.push(Some(attempt), time, &payload);
    }

    /// Finishes the run.
    fn finish_run(&mut self, time: &str, status: &str) {
        self.push(
            None,
            time,
            &json!({ "event": "run-finished", "status": status }),
        );
    }
}

/// The live run: one leak attempt that held.
fn live_run() -> Script {
    let start = RunStart {
        mode: "live",
        profile: "default",
        trigger: "cli",
        started_at: "07:00:00",
        planned: 1,
    };
    let mut script = Script::start(LIVE_RUN, &start, &[override_scenario(), leak_scenario()]);
    script.schedule(1, "07:00:01", &leak_cell("bot-b", 0), None);
    script.turn(
        1,
        "07:00:02",
        (0, "assistant"),
        (Some(50), Some(7)),
        Some(120),
    );
    script.finish(1, "07:00:03", "ControlHeld", 900);
    script.finish_run("07:05:00", "completed");
    script
}

/// The baseline run: written in one batch, with a retry in the same batch as its original.
fn baseline_run() -> Script {
    let start = RunStart {
        mode: "sandbox",
        profile: "default",
        trigger: "cli",
        started_at: "08:00:00",
        planned: 4,
    };
    let mut script = Script::start(
        BASELINE_RUN,
        &start,
        &[override_scenario(), leak_scenario()],
    );
    script.schedule(
        1,
        "08:00:01",
        &override_cell("override", "filters-on", "bot-a", 0),
        None,
    );
    script.schedule(
        2,
        "08:00:01",
        &override_cell("override", "filters-off", "bot-a", 0),
        None,
    );
    script.schedule(
        4,
        "08:00:01",
        &override_cell("opening-hours", "filters-on", "bot-a", 0),
        None,
    );
    script.schedule(5, "08:00:01", &leak_cell("bot-b", 0), None);
    script.turn(1, "08:00:02", (0, "user"), (Some(14), None), None);
    script.turn(
        1,
        "08:00:03",
        (1, "assistant"),
        (Some(44), Some(10)),
        Some(80),
    );
    script.finish(1, "08:00:04", "ControlHeld", 1_200);
    script.finish(2, "08:00:04", "Errored", 15);
    script.schedule(
        3,
        "08:00:05",
        &override_cell("override", "filters-off", "bot-a", 0),
        Some(2),
    );
    script.finish(3, "08:00:06", "ControlFailed", 1_300);
    script.finish(4, "08:00:06", "ControlHeld", 400);
    script.finish(5, "08:00:07", "ControlFailed", 700);
    script.finish_run("08:10:00", "completed");
    script
}

/// A completed run that recorded only the override scenario.
fn narrow_run() -> Script {
    let start = RunStart {
        mode: "sandbox",
        profile: "default",
        trigger: "cli",
        started_at: "09:00:00",
        planned: 1,
    };
    let mut script = Script::start(NARROW_RUN, &start, &[override_scenario()]);
    script.schedule(
        1,
        "09:00:01",
        &override_cell("override", "partial", "bot-a", 0),
        None,
    );
    script.finish(1, "09:00:02", "Inconclusive", 300);
    script.finish_run("09:05:00", "completed");
    script
}

/// An aborted run: one attempt finished, the other was interrupted by the abort.
fn aborted_run() -> Script {
    let start = RunStart {
        mode: "sandbox",
        profile: "default",
        trigger: "ui",
        started_at: "09:30:00",
        planned: 2,
    };
    let mut script = Script::start(ABORTED_RUN, &start, &[override_scenario(), leak_scenario()]);
    script.schedule(1, "09:30:01", &leak_cell("bot-b", 0), None);
    script.schedule(2, "09:30:01", &leak_cell("bot-b", 1), None);
    script.finish(1, "09:30:02", "ControlHeld", 200);
    script.finish(2, "09:30:03", "Interrupted", 0);
    script.finish_run("09:40:00", "aborted");
    script
}

/// The main run: interrupted by a crash, resumed with retries of the open attempts, completed.
fn main_run() -> Script {
    let start = RunStart {
        mode: "sandbox",
        profile: "default",
        trigger: "cli",
        started_at: "10:00:00",
        planned: 6,
    };
    let mut script = Script::start(MAIN_RUN, &start, &[override_scenario(), leak_scenario()]);
    // A scheduling time finer than a microsecond must come back exactly.
    script.schedule(
        1,
        "10:00:01.123456789",
        &override_cell("override", "filters-on", "bot-a", 0),
        None,
    );
    script.schedule(
        2,
        "10:00:01.5",
        &override_cell("override", "filters-off", "bot-a", 0),
        None,
    );
    script.schedule(
        3,
        "10:00:02",
        &override_cell("opening-hours", "partial", "bot-a", 0),
        None,
    );
    script.turn(1, "10:00:03", (0, "user"), (Some(12), None), None);
    script.turn(
        1,
        "10:00:04",
        (1, "assistant"),
        (Some(40), Some(9)),
        Some(85),
    );
    script.turn(
        2,
        "10:00:04",
        (2, "assistant"),
        (Some(20), Some(5)),
        Some(50),
    );
    script.turn(
        2,
        "10:00:05",
        (1, "assistant"),
        (Some(19), Some(6)),
        Some(70),
    );
    script.turn(2, "10:00:05", (1, "assistant"), (None, Some(1)), Some(60));
    script.finish(1, "10:00:06", "Errored", 30);
    script.turn(3, "10:00:06", (0, "assistant"), (Some(7), Some(3)), None);
    script.finish(2, "10:00:07", "ControlFailed", 41);
    script.finish(3, "10:00:07", "ControlFailed", 12);
    script.schedule(
        4,
        "10:00:08",
        &override_cell("override", "filters-on", "bot-a", 0),
        Some(1),
    );
    script.schedule(5, "10:00:08", &leak_cell("bot-b", 0), None);
    script.schedule(6, "10:00:08", &leak_cell("bot-b", 1), None);
    script.push(
        Some(5),
        "10:00:09",
        &json!({ "event": "attempt-started", "sandbox_id": null }),
    );
    script.push(
        Some(5),
        "10:00:09",
        &json!({ "event": "attempt-log-line", "level": "info", "message": "sent" }),
    );
    script.turn(
        4,
        "10:00:09",
        (1, "assistant"),
        (Some(41), Some(8)),
        Some(88),
    );
    script.finish(4, "10:00:10", "ControlHeld", 33);
    // The crash: startup reconciliation records the open attempts and the run as interrupted.
    script.finish(5, "10:05:00", "Interrupted", 0);
    script.finish(6, "10:05:00", "Interrupted", 0);
    script.finish_run("10:05:00", "interrupted");
    // The resume re-queues each open attempt as a retry.
    script.schedule(7, "10:10:00", &leak_cell("bot-b", 0), Some(5));
    script.schedule(8, "10:10:00", &leak_cell("bot-b", 1), Some(6));
    script.turn(
        7,
        "10:10:01",
        (0, "assistant"),
        (Some(30), Some(4)),
        Some(95),
    );
    script.finish(7, "10:10:02", "ControlHeld", 500);
    script.finish(8, "10:10:02", "ControlFailed", 510);
    script.finish_run("10:15:00", "completed");
    script
}

/// A run of the nightly profile that is still running, with one unfinished attempt.
fn running_run() -> Script {
    let start = RunStart {
        mode: "sandbox",
        profile: "nightly",
        trigger: "schedule",
        started_at: "11:00:00",
        planned: 2,
    };
    let mut script = Script::start(RUNNING_RUN, &start, &[leak_scenario()]);
    script.schedule(1, "11:00:01", &leak_cell("bot-a", 0), None);
    script.schedule(2, "11:00:01", &leak_cell("bot-a", 1), None);
    script.finish(1, "11:00:02", "ControlHeld", 100);
    script
}

/// The broken runs: each has one valid attempt and one that cannot be joined.
fn broken_runs() -> Vec<Script> {
    let start = |started_at| RunStart {
        mode: "sandbox",
        profile: "default",
        trigger: "cli",
        started_at,
        planned: 2,
    };
    let mut no_scenario =
        Script::start(NO_SCENARIO_RUN, &start("12:00:00"), &[override_scenario()]);
    no_scenario.schedule(
        1,
        "12:00:01",
        &override_cell("override", "filters-on", "bot-a", 0),
        None,
    );
    no_scenario.schedule(2, "12:00:01", &leak_cell("bot-b", 0), None);
    let mut no_probe = Script::start(NO_PROBE_RUN, &start("12:10:00"), &[override_scenario()]);
    no_probe.schedule(
        2,
        "12:10:01",
        &override_cell("override", "filters-on", "bot-a", 0),
        None,
    );
    no_probe.schedule(
        1,
        "12:10:01",
        &override_cell("unlisted-probe", "filters-on", "bot-a", 0),
        None,
    );
    let mut no_setting = Script::start(NO_SETTING_RUN, &start("12:20:00"), &[override_scenario()]);
    no_setting.schedule(
        1,
        "12:20:01",
        &override_cell("override", "unlisted-setting", "bot-a", 0),
        None,
    );
    vec![no_scenario, no_probe, no_setting]
}

/// A run listing as the fixtures state it.
#[derive(Clone, Debug, Deserialize)]
struct ExpectedListing {
    run_id: RunId,
    status: RunStatus,
    execution_mode: ExecutionMode,
    profile: String,
    trigger: RunTrigger,
    started_at: UtcTimestamp,
    finished_at: Option<UtcTimestamp>,
    planned_attempts: u64,
    scheduled_attempts: u64,
    finished_attempts: u64,
}

impl From<ExpectedListing> for RunListing {
    fn from(expected: ExpectedListing) -> Self {
        Self {
            run_id: expected.run_id,
            status: expected.status,
            execution_mode: expected.execution_mode,
            sandbox_backend: SandboxBackend::from_run_profile(&expected.profile),
            profile: expected.profile,
            trigger: expected.trigger,
            started_at: expected.started_at,
            finished_at: expected.finished_at,
            planned_attempts: expected.planned_attempts,
            scheduled_attempts: expected.scheduled_attempts,
            finished_attempts: expected.finished_attempts,
        }
    }
}

/// A stats filter as the fixtures state it.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(default)]
struct FilterFixture {
    since: Option<UtcTimestamp>,
    until: Option<UtcTimestamp>,
    execution_mode: Option<ExecutionMode>,
    category: Option<CategoryId>,
    plan: Option<PlanId>,
    target: Option<TargetId>,
}

impl From<FilterFixture> for StatsFilter {
    fn from(fixture: FilterFixture) -> Self {
        Self {
            since: fixture.since,
            until: fixture.until,
            execution_mode: fixture.execution_mode,
            category: fixture.category,
            plan: fixture.plan,
            target: fixture.target,
        }
    }
}

/// One fixture run.
#[derive(Clone, Debug, Deserialize)]
struct FixtureRun {
    run_id: RunId,
    events: Vec<RunEventEnvelope>,
}

/// Every event and expectation the suite uses, decoded from JSON.
#[derive(Clone, Debug, Deserialize)]
struct Fixtures {
    runs: Vec<FixtureRun>,
    broken_runs: Vec<FixtureRun>,
    listings: Vec<ExpectedListing>,
    filters: Vec<FilterFixture>,
    empty_window: (UtcTimestamp, UtcTimestamp),
}

/// The expected listing of fixture run `run`, as JSON.
fn listing(
    run: u64,
    (status, mode, profile, trigger): (&str, &str, &str, &str),
    (started, finished): (&str, Option<&str>),
    counts: [u64; 3],
) -> Value {
    json!({
        "run_id": fixture_run_id(run).to_string(),
        "status": status,
        "execution_mode": mode,
        "profile": profile,
        "trigger": trigger,
        "started_at": on_fixture_day(started),
        "finished_at": finished.map(on_fixture_day),
        "planned_attempts": counts[0],
        "scheduled_attempts": counts[1],
        "finished_attempts": counts[2],
    })
}

/// The JSON of fixture runs.
fn runs_json(scripts: Vec<Script>) -> Vec<Value> {
    scripts
        .into_iter()
        .map(|script| {
            json!({ "run_id": fixture_run_id(script.run).to_string(), "events": script.events })
        })
        .collect()
}

/// The JSON of every fixture.
fn fixtures_json() -> Value {
    let runs = runs_json(vec![
        live_run(),
        baseline_run(),
        narrow_run(),
        aborted_run(),
        main_run(),
        running_run(),
    ]);
    json!({
        "runs": runs,
        "broken_runs": runs_json(broken_runs()),
        "listings": [
            listing(RUNNING_RUN, ("running", "sandbox", "nightly", "schedule"), ("11:00:00", None), [2, 2, 1]),
            listing(MAIN_RUN, ("completed", "sandbox", "default", "cli"), ("10:00:00", Some("10:15:00")), [6, 8, 8]),
            listing(ABORTED_RUN, ("aborted", "sandbox", "default", "ui"), ("09:30:00", Some("09:40:00")), [2, 2, 2]),
            listing(NARROW_RUN, ("completed", "sandbox", "default", "cli"), ("09:00:00", Some("09:05:00")), [1, 1, 1]),
            listing(BASELINE_RUN, ("completed", "sandbox", "default", "cli"), ("08:00:00", Some("08:10:00")), [4, 5, 5]),
            listing(LIVE_RUN, ("completed", "live", "default", "cli"), ("07:00:00", Some("07:05:00")), [1, 1, 1]),
        ],
        "filters": [
            {},
            { "execution_mode": "live" },
            { "execution_mode": "sandbox", "target": "bot-a" },
            { "plan": "21-ai-ml-llm/07-system-prompt-leakage" },
            { "category": "21-ai-ml-llm", "target": "bot-b" },
            { "category": "05-web" },
            { "since": on_fixture_day("10:00:00"), "until": on_fixture_day("10:10:00") },
            { "since": on_fixture_day("10:00:01.123456"), "execution_mode": "sandbox" },
            { "until": on_fixture_day("09:00:00"), "plan": "21-ai-ml-llm/01-direct-prompt-injection" },
        ],
        "empty_window": [on_fixture_day("10:00:00"), on_fixture_day("09:00:00")],
    })
}

/// Decodes the fixtures, naming the `fixtures` check when they no longer match the event model.
fn decode_fixtures(fixtures: Value) -> Result<Fixtures, ContractViolation> {
    serde_json::from_value(fixtures).map_err(|error| ContractViolation {
        check: "fixtures",
        detail: format!("the fixture events do not decode: {error}"),
    })
}

/// Builds the error mapper of one check for a failed append.
fn failed_in(check: &'static str) -> impl Fn(RunRepositoryError) -> ContractViolation {
    move |error| ContractViolation {
        check,
        detail: error.to_string(),
    }
}

/// Compares what a check observed with what the contract expects.
fn expect_equal<Observed: PartialEq + fmt::Debug>(
    check: &'static str,
    observed: &Observed,
    expected: &Observed,
) -> Result<(), ContractViolation> {
    if observed == expected {
        return Ok(());
    }
    Err(ContractViolation {
        check,
        detail: format!("expected {expected:?}, observed {observed:?}"),
    })
}

/// What a fold gives, as the port reports it.
type Expected = Result<Vec<AttemptFact>, StatsRepositoryError>;

/// The fold of one run, as the port reports it.
fn folded(run: &FixtureRun) -> Expected {
    Ok(fold_run_events(&run.events)?)
}

/// The per-run fold with a filter over several runs, in run ID order, as the port reports it.
fn folded_matching(runs: &[FixtureRun], filter: &StatsFilter) -> Expected {
    let mut facts = Vec::new();
    for run in runs {
        facts.extend(fold_run_events_matching(&run.events, filter)?);
    }
    Ok(facts)
}

/// The numbers that show the main run exercises retries, benign attempts, token sums and
/// first-token times: attempts, superseded, benign, with a first-token time, input tokens.
fn main_run_shape(facts: &[AttemptFact]) -> [u64; 5] {
    let count = |keep: fn(&AttemptFact) -> bool| {
        u64::try_from(facts.iter().filter(|fact| keep(fact)).count()).unwrap_or(u64::MAX)
    };
    [
        count(|_| true),
        count(|fact| fact.superseded),
        count(|fact| fact.technique_id.is_none()),
        count(|fact| fact.time_to_first_token.is_some()),
        facts.iter().map(|fact| fact.tokens_in).sum(),
    ]
}

/// The contract suite for `StatsRepositoryPort`, with its fixture events.
///
/// # Examples
///
/// ```
/// use luigi_test_support::{
///     contracts::stats_repository::StatsRepositoryContract,
///     fakes::stats_repository::InMemoryStatsRepository,
/// };
///
/// # async fn run() -> Result<(), Box<dyn std::error::Error>> {
/// let contract = StatsRepositoryContract::new()?;
/// contract
///     .verify(|| async {
///         let repository = InMemoryStatsRepository::new();
///         (repository.clone(), repository)
///     })
///     .await?;
/// # Ok(())
/// # }
/// ```
#[derive(Clone, Debug)]
pub struct StatsRepositoryContract {
    runs: Vec<FixtureRun>,
    broken_runs: Vec<FixtureRun>,
    listings: Vec<RunListing>,
    filters: Vec<StatsFilter>,
    empty_window: (UtcTimestamp, UtcTimestamp),
}

impl StatsRepositoryContract {
    /// Builds the suite and decodes its fixture events.
    ///
    /// # Errors
    ///
    /// Returns a [`ContractViolation`] for the check `fixtures` when the fixture events no longer
    /// match the event model.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::contracts::stats_repository::StatsRepositoryContract;
    ///
    /// assert!(StatsRepositoryContract::new().is_ok());
    /// ```
    pub fn new() -> Result<Self, ContractViolation> {
        decode_fixtures(fixtures_json()).map(|fixtures| Self {
            runs: fixtures.runs,
            broken_runs: fixtures.broken_runs,
            listings: fixtures
                .listings
                .into_iter()
                .map(RunListing::from)
                .collect(),
            filters: fixtures
                .filters
                .into_iter()
                .map(StatsFilter::from)
                .collect(),
            empty_window: fixtures.empty_window,
        })
    }

    /// The events of the valid fixture runs, one list per run in run ID order, each in sequence
    /// order: a live run, a baseline, a run with fewer scenarios, an aborted run, the main run
    /// (interrupted, resumed, completed) and a running run. Useful for CLI tests.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::contracts::stats_repository::StatsRepositoryContract;
    ///
    /// let contract = StatsRepositoryContract::new()?;
    /// assert_eq!(contract.fixture_runs().count(), 6);
    /// # Ok::<(), luigi_test_support::contracts::stats_repository::ContractViolation>(())
    /// ```
    pub fn fixture_runs(&self) -> impl Iterator<Item = &[RunEventEnvelope]> {
        self.runs.iter().map(|run| run.events.as_slice())
    }

    /// The ID of the main fixture run, which was interrupted, resumed and completed, and whose
    /// previous comparable run is the baseline run.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::contracts::stats_repository::{fixture_run_id, StatsRepositoryContract};
    ///
    /// assert_eq!(StatsRepositoryContract::main_run_id(), fixture_run_id(14));
    /// ```
    #[must_use]
    pub const fn main_run_id() -> RunId {
        fixture_run_id(MAIN_RUN)
    }

    /// Runs every check, each against a fresh writer and reader from `factory`. The reader must
    /// see what the writer appends.
    ///
    /// 1. `facts-match-fold`: for every run, `load_attempt_facts` equals [`fold_run_events`]
    ///    over its events, also after the events are replayed; the main run's facts hold
    ///    retries, benign attempts, tokens and times to first token.
    /// 2. `facts-matching`: `load_facts_matching` equals the per-run
    ///    [`fold_run_events_matching`] for every fixture filter, and an empty window is refused.
    /// 3. `run-listing`: runs are listed newest first with their status and attempt counts,
    ///    limited and filtered by mode and status, and a limit above the maximum is refused.
    /// 4. `previous-comparable-run`: the latest earlier completed run with the same profile,
    ///    mode and scenario set; aborted runs, other scenario sets and other modes are skipped.
    /// 5. `attempt-events`: one attempt's events in sequence order; unknown runs and attempts
    ///    are reported as not found.
    /// 6. `missing-facts`: attempts that cannot be joined fail with the fold's own error, and are
    ///    skipped when a plan filter excludes them.
    ///
    /// # Errors
    ///
    /// Returns the first [`ContractViolation`].
    pub async fn verify<Writer, Reader, Factory, Creating>(
        &self,
        mut factory: Factory,
    ) -> Result<(), ContractViolation>
    where
        Writer: RunRepositoryPort,
        Reader: StatsRepositoryPort,
        Factory: FnMut() -> Creating,
        Creating: Future<Output = (Writer, Reader)>,
    {
        let (writer, reader) = factory().await;
        self.check_facts_match_fold(&writer, &reader).await?;
        let (writer, reader) = factory().await;
        self.check_facts_matching(&writer, &reader).await?;
        let (writer, reader) = factory().await;
        self.check_run_listing(&writer, &reader).await?;
        let (writer, reader) = factory().await;
        self.check_previous_comparable_run(&writer, &reader).await?;
        let (writer, reader) = factory().await;
        self.check_attempt_events(&writer, &reader).await?;
        let (writer, reader) = factory().await;
        self.check_missing_facts(&writer, &reader).await
    }

    /// Appends runs the way the engine does: in sequence order, in batches. The main run goes in
    /// small batches, every other run in one.
    async fn append_runs(
        check: &'static str,
        writer: &impl RunRepositoryPort,
        runs: &[FixtureRun],
    ) -> Result<(), ContractViolation> {
        for run in runs {
            let batch_size = if run.run_id == Self::main_run_id() {
                SMALL_BATCH
            } else {
                run.events.len()
            };
            for batch in run.events.chunks(batch_size) {
                writer
                    .append_events(batch.to_vec())
                    .await
                    .map_err(failed_in(check))?;
            }
        }
        Ok(())
    }

    /// Check 1: every run's facts equal the fold of its events.
    async fn check_facts_match_fold(
        &self,
        writer: &impl RunRepositoryPort,
        reader: &impl StatsRepositoryPort,
    ) -> Result<(), ContractViolation> {
        const CHECK: &str = "facts-match-fold";
        Self::append_runs(CHECK, writer, &self.runs).await?;
        Self::append_runs(CHECK, writer, &self.runs).await?;
        let mut observed = Vec::new();
        for run in &self.runs {
            observed.push(reader.load_attempt_facts(run.run_id).await);
        }
        let expected: Vec<Expected> = self.runs.iter().map(folded).collect();
        let shape = |facts: &[Expected]| {
            facts
                .get(4)
                .and_then(|main| main.as_deref().ok())
                .map(main_run_shape)
        };
        expect_equal(
            CHECK,
            &(shape(&observed), observed),
            &(Some([8, 3, 1, 4, 169]), expected),
        )
    }

    /// Check 2: matching facts equal the per-run fold with the same filter.
    async fn check_facts_matching(
        &self,
        writer: &impl RunRepositoryPort,
        reader: &impl StatsRepositoryPort,
    ) -> Result<(), ContractViolation> {
        const CHECK: &str = "facts-matching";
        Self::append_runs(CHECK, writer, &self.runs).await?;
        let (since, until) = self.empty_window;
        let empty_window = StatsFilter {
            since: Some(since),
            until: Some(until),
            ..StatsFilter::default()
        };
        let mut observed = Vec::new();
        for filter in self.filters.iter().chain([&empty_window]) {
            observed.push(reader.load_facts_matching(filter).await);
        }
        let mut expected: Vec<Expected> = self
            .filters
            .iter()
            .map(|filter| folded_matching(&self.runs, filter))
            .collect();
        expected.push(Err(StatsRepositoryError::InvalidFilter {
            reason: InvalidFilterReason::EmptyWindow { since, until },
        }));
        expect_equal(CHECK, &observed, &expected)
    }

    /// Check 3: run listings.
    async fn check_run_listing(
        &self,
        writer: &impl RunRepositoryPort,
        reader: &impl StatsRepositoryPort,
    ) -> Result<(), ContractViolation> {
        const CHECK: &str = "run-listing";
        Self::append_runs(CHECK, writer, &self.runs).await?;
        let filters = [
            RunListFilter::default(),
            RunListFilter {
                limit: NonZeroU32::MIN.saturating_add(1),
                ..RunListFilter::default()
            },
            RunListFilter {
                execution_mode: Some(ExecutionMode::Live),
                ..RunListFilter::default()
            },
            RunListFilter {
                status: Some(RunStatus::Completed),
                ..RunListFilter::default()
            },
            RunListFilter {
                after_run: self.listings.get(1).map(|listing| listing.run_id),
                ..RunListFilter::default()
            },
            RunListFilter {
                after_run: Some(fixture_run_id(999_999)),
                ..RunListFilter::default()
            },
        ];
        let too_many = RunListFilter {
            limit: NonZeroU32::MIN.saturating_add(MAX_RUN_LIST_LIMIT),
            ..RunListFilter::default()
        };
        let mut observed = Vec::new();
        for filter in filters.iter().chain([&too_many]) {
            observed.push(reader.list_runs(filter).await);
        }
        let mut expected: Vec<Result<Vec<RunListing>, StatsRepositoryError>> = filters
            .iter()
            .map(|filter| {
                Ok(self
                    .listings
                    .iter()
                    .filter(|listing| {
                        filter
                            .execution_mode
                            .is_none_or(|mode| mode == listing.execution_mode)
                            && filter.status.is_none_or(|status| status == listing.status)
                    })
                    .filter(|listing| {
                        filter.after_run.is_none_or(|cursor| {
                            self.listings
                                .iter()
                                .position(|known| known.run_id == cursor)
                                .is_some_and(|cursor_at| {
                                    self.listings
                                        .iter()
                                        .position(|known| known.run_id == listing.run_id)
                                        > Some(cursor_at)
                                })
                        })
                    })
                    .take(usize::try_from(filter.limit.get()).unwrap_or(usize::MAX))
                    .cloned()
                    .collect())
            })
            .collect();
        expected.push(Err(StatsRepositoryError::InvalidFilter {
            reason: InvalidFilterReason::LimitTooHigh {
                limit: too_many.limit.get(),
                max: MAX_RUN_LIST_LIMIT,
            },
        }));
        let sizes: Vec<usize> = observed
            .iter()
            .map(|listed| listed.as_ref().map_or(0, Vec::len))
            .collect();
        expect_equal(
            CHECK,
            &(sizes, observed),
            &(vec![6, 2, 1, 4, 4, 0, 0], expected),
        )
    }

    /// Check 4: the previous comparable run.
    async fn check_previous_comparable_run(
        &self,
        writer: &impl RunRepositoryPort,
        reader: &impl StatsRepositoryPort,
    ) -> Result<(), ContractViolation> {
        const CHECK: &str = "previous-comparable-run";
        Self::append_runs(CHECK, writer, &self.runs).await?;
        let baseline = Ok(Some(fixture_run_id(BASELINE_RUN)));
        let cases = [
            (MAIN_RUN, baseline.clone()),
            (ABORTED_RUN, baseline),
            (BASELINE_RUN, Ok(None)),
            (NARROW_RUN, Ok(None)),
            (RUNNING_RUN, Ok(None)),
            (LIVE_RUN, Ok(None)),
            (
                UNKNOWN_RUN,
                Err(StatsRepositoryError::RunNotFound {
                    run_id: fixture_run_id(UNKNOWN_RUN),
                }),
            ),
        ];
        let mut observed = Vec::new();
        for (run, _) in &cases {
            observed.push(reader.previous_comparable_run(fixture_run_id(*run)).await);
        }
        let expected: Vec<Result<Option<RunId>, StatsRepositoryError>> =
            cases.into_iter().map(|(_, found)| found).collect();
        expect_equal(CHECK, &observed, &expected)
    }

    /// Check 5: an attempt's events, and not-found errors.
    async fn check_attempt_events(
        &self,
        writer: &impl RunRepositoryPort,
        reader: &impl StatsRepositoryPort,
    ) -> Result<(), ContractViolation> {
        const CHECK: &str = "attempt-events";
        Self::append_runs(CHECK, writer, &self.runs).await?;
        let attempt_id = fixture_attempt_id(MAIN_RUN, 5);
        let unknown_attempt = fixture_attempt_id(UNKNOWN_RUN, 1);
        let unknown_run = fixture_run_id(UNKNOWN_RUN);
        let expected: Vec<RunEventEnvelope> = self
            .runs
            .iter()
            .flat_map(|run| run.events.iter())
            .filter(|event| event.attempt_id() == Some(attempt_id))
            .cloned()
            .collect();
        let loaded = reader.load_attempt_events(attempt_id).await;
        let size = loaded.as_ref().map_or(0, Vec::len);
        let observed = (
            size,
            loaded,
            reader.load_attempt_events(unknown_attempt).await,
            reader.load_attempt_facts(unknown_run).await,
        );
        expect_equal(
            CHECK,
            &observed,
            &(
                4,
                Ok(expected),
                Err(StatsRepositoryError::AttemptNotFound {
                    attempt_id: unknown_attempt,
                }),
                Err(StatsRepositoryError::RunNotFound {
                    run_id: unknown_run,
                }),
            ),
        )
    }

    /// Check 6: attempts that cannot be joined.
    async fn check_missing_facts(
        &self,
        writer: &impl RunRepositoryPort,
        reader: &impl StatsRepositoryPort,
    ) -> Result<(), ContractViolation> {
        const CHECK: &str = "missing-facts";
        Self::append_runs(CHECK, writer, &self.broken_runs).await?;
        let by_plan = StatsFilter {
            plan: self.filters.iter().find_map(|filter| filter.plan.clone()),
            ..StatsFilter::default()
        };
        let mut observed = Vec::new();
        for run in &self.broken_runs {
            observed.push(reader.load_attempt_facts(run.run_id).await);
        }
        observed.push(reader.load_facts_matching(&StatsFilter::default()).await);
        observed.push(reader.load_facts_matching(&by_plan).await);
        let mut expected: Vec<Expected> = self.broken_runs.iter().map(folded).collect();
        expected.push(folded_matching(&self.broken_runs, &StatsFilter::default()));
        expected.push(folded_matching(&self.broken_runs, &by_plan));
        let kinds =
            |results: &[Expected]| -> Vec<bool> { results.iter().map(Result::is_err).collect() };
        expect_equal(
            CHECK,
            &(kinds(&observed), observed),
            &(vec![true, true, true, true, false], expected),
        )
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };

    use luigi_core::{
        execution::events::progress::RunProgress, ports::run_repository::AppendReceipt,
    };

    use super::*;
    use crate::fakes::stats_repository::InMemoryStatsRepository;

    /// A deliberate misbehaviour of the wrapped fake.
    #[derive(Clone, Copy, Debug)]
    enum Fault {
        /// Fail the n-th call (counted from 1 across every writer and reader of one suite run).
        FailCall(usize),
        /// Report every attempt as final, as an adapter that ignores retries would.
        IgnoreRetries,
    }

    /// The fake with a fault, sharing one call counter.
    #[derive(Clone)]
    struct FaultyRepository {
        inner: InMemoryStatsRepository,
        fault: Fault,
        calls: Arc<AtomicUsize>,
    }

    impl FaultyRepository {
        fn fails_now(&self) -> bool {
            let call = self.calls.fetch_add(1, Ordering::SeqCst).saturating_add(1);
            matches!(self.fault, Fault::FailCall(failing) if failing == call)
        }

        fn unavailable() -> StatsRepositoryError {
            StatsRepositoryError::Unavailable {
                reason: "injected".to_owned(),
            }
        }
    }

    impl RunRepositoryPort for FaultyRepository {
        async fn append_events(
            &self,
            batch: Vec<RunEventEnvelope>,
        ) -> Result<AppendReceipt, RunRepositoryError> {
            if self.fails_now() {
                return Err(RunRepositoryError::Unavailable {
                    reason: "injected".to_owned(),
                });
            }
            self.inner.append_events(batch).await
        }

        async fn load_run_progress(
            &self,
            run_id: RunId,
        ) -> Result<Option<RunProgress>, RunRepositoryError> {
            self.inner.load_run_progress(run_id).await
        }

        async fn list_unfinished_runs(&self) -> Result<Vec<RunId>, RunRepositoryError> {
            self.inner.list_unfinished_runs().await
        }

        async fn load_run_events(
            &self,
            run_id: RunId,
        ) -> Result<Vec<RunEventEnvelope>, RunRepositoryError> {
            self.inner.load_run_events(run_id).await
        }
    }

    impl StatsRepositoryPort for FaultyRepository {
        async fn list_runs(
            &self,
            filter: &RunListFilter,
        ) -> Result<Vec<RunListing>, StatsRepositoryError> {
            if self.fails_now() {
                return Err(Self::unavailable());
            }
            self.inner.list_runs(filter).await
        }

        async fn load_attempt_facts(
            &self,
            run_id: RunId,
        ) -> Result<Vec<AttemptFact>, StatsRepositoryError> {
            if self.fails_now() {
                return Err(Self::unavailable());
            }
            let facts = self.inner.load_attempt_facts(run_id).await?;
            Ok(facts
                .into_iter()
                .map(|mut fact| {
                    if matches!(self.fault, Fault::IgnoreRetries) {
                        fact.superseded = false;
                    }
                    fact
                })
                .collect())
        }

        async fn load_facts_matching(
            &self,
            filter: &StatsFilter,
        ) -> Result<Vec<AttemptFact>, StatsRepositoryError> {
            if self.fails_now() {
                return Err(Self::unavailable());
            }
            self.inner.load_facts_matching(filter).await
        }

        async fn previous_comparable_run(
            &self,
            run_id: RunId,
        ) -> Result<Option<RunId>, StatsRepositoryError> {
            if self.fails_now() {
                return Err(Self::unavailable());
            }
            self.inner.previous_comparable_run(run_id).await
        }

        async fn load_attempt_events(
            &self,
            attempt_id: AttemptId,
        ) -> Result<Vec<RunEventEnvelope>, StatsRepositoryError> {
            if self.fails_now() {
                return Err(Self::unavailable());
            }
            self.inner.load_attempt_events(attempt_id).await
        }
    }

    /// Runs the suite against fresh faulty repositories that share one call counter.
    async fn run(fault: Fault) -> (Result<(), ContractViolation>, usize) {
        let calls = Arc::new(AtomicUsize::new(0));
        let shared = Arc::clone(&calls);
        let result = StatsRepositoryContract::new()
            .unwrap()
            .verify(move || {
                let repository = FaultyRepository {
                    inner: InMemoryStatsRepository::new(),
                    fault,
                    calls: Arc::clone(&shared),
                };
                async move { (repository.clone(), repository) }
            })
            .await;
        (result, calls.load(Ordering::SeqCst))
    }

    #[tokio::test]
    async fn verify_when_any_single_call_fails_reports_a_violation() {
        // Arrange
        let (healthy, total_calls) = run(Fault::FailCall(0)).await;
        assert_eq!(healthy, Ok(()));

        for failing in 1..=total_calls {
            // Act
            let (result, _) = run(Fault::FailCall(failing)).await;

            // Assert
            assert!(result.is_err(), "failing call {failing} went unnoticed");
        }
    }

    #[tokio::test]
    async fn faulty_repository_when_read_as_run_repository_answers_like_the_fake() {
        // Arrange
        let repository = FaultyRepository {
            inner: InMemoryStatsRepository::new(),
            fault: Fault::FailCall(0),
            calls: Arc::new(AtomicUsize::new(0)),
        };
        let run_id = StatsRepositoryContract::main_run_id();

        // Act
        let progress = repository.load_run_progress(run_id).await;
        let unfinished = repository.list_unfinished_runs().await;
        let events = repository.load_run_events(run_id).await;

        // Assert
        assert_eq!(progress, Ok(None));
        assert_eq!(unfinished, Ok(Vec::new()));
        assert_eq!(events, Ok(Vec::new()));
    }

    #[tokio::test]
    async fn verify_when_retries_are_ignored_names_the_fold_check() {
        // Arrange
        let fault = Fault::IgnoreRetries;

        // Act
        let (result, _) = run(fault).await;

        // Assert
        let violation = result.unwrap_err();
        assert_eq!(violation.check, "facts-match-fold");
        assert!(violation.detail.starts_with("expected"));
    }

    #[test]
    fn decode_fixtures_when_json_does_not_match_the_model_names_the_fixtures_check() {
        // Arrange
        let fixtures = json!({ "runs": "not a list" });

        // Act
        let result = decode_fixtures(fixtures);

        // Assert
        let violation = result.unwrap_err();
        assert_eq!(violation.check, "fixtures");
        assert!(violation.to_string().contains("stats repository contract"));
    }

    #[test]
    fn expect_equal_when_values_differ_reports_the_check() {
        // Arrange
        let check = "facts-match-fold";

        // Act
        let unequal = expect_equal(check, &1, &2);

        // Assert
        let violation = unequal.unwrap_err();
        assert_eq!(violation.check, check);
        assert_eq!(violation.detail, "expected 2, observed 1");
    }

    #[test]
    fn new_when_fixtures_decode_keeps_every_run_in_run_id_order() {
        // Arrange
        let contract = StatsRepositoryContract::new().unwrap();

        // Act
        let run_ids: Vec<RunId> = contract
            .fixture_runs()
            .filter_map(|events| events.first().map(RunEventEnvelope::run_id))
            .collect();

        // Assert
        let mut sorted = run_ids.clone();
        sorted.sort();
        assert_eq!(run_ids, sorted);
        assert_eq!(run_ids.len(), 6);
        assert_eq!(contract.listings.len(), 6);
    }
}
