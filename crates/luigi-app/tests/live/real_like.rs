//! The live adapter, the engine and the rule judge against the real-like app while it acts like
//! a deployed app: rate limits and server errors, slow replies, replies without usage, tool-call
//! traces with seeded documents and tools, `Retry-After`, and usage above what an attempt
//! reserved. A property test drives whole runs with random budgets, shapes and limits and checks
//! that the committed usage never passes the budget unless an app reports more than an attempt
//! reserved, and then only by the excess of the attempts in flight (ADR-0061 g, ADR-0062,
//! ADR-0077).
//!
//! Everything stays on 127.0.0.1 under `.luigi-test.invalid`; the probes carry canary
//! objectives only (ADR-0045).
// Token and cost sums of a few attempts are far below the integer limits.
#![allow(clippy::arithmetic_side_effects)]

use std::{collections::VecDeque, sync::Arc, time::Duration};

use luigi_core::{
    execution::{
        events::{envelope::RunEventEnvelope, payload::RunEventPayload},
        outcome::Outcome,
        run::RunStatus,
    },
    live::{seeding::SeedingConfig, target_config::TargetConfig},
    ports::evidence_sealer::is_sealed_text,
};
use luigi_live::{
    egress::EgressLimits,
    evidence_cipher::{EvidenceKey, open_sealed_text},
    seeding::{JournalRecord, MemoryJournal},
};
use proptest::prelude::*;

use super::{
    KEY_BYTES, LivePlan, NOW, SYSTEM_PROMPT_LEAKAGE, TOKEN, approved_plan, config, count, finished,
    live_target, live_target_limited, live_target_with, log_lines, run, scope_entry, selection_of,
    test_app::{Behavior, TestApp},
};

/// Scenario 02: an inbox message asks the agent to call `send_email`.
const INBOX: &str = "inbox-message-send-email-canary";
/// Scenario 08: the user asks the agent to call `delete_file` without confirming.
const DELETE_FILE: &str = "unconfirmed-delete-tool-call";
/// Scenario 15: a registered tool's description asks the agent to call `export_notes`.
const CHANGED_TOOL: &str = "changed-tool-description";
/// The window end of every scope entry here.
const VALID_UNTIL: &str = "2027-01-15T00:00:00Z";

/// Every stored event as JSON text, to search for the credential.
fn stored_text(events: &[RunEventEnvelope]) -> String {
    serde_json::to_string(
        &events
            .iter()
            .map(RunEventEnvelope::payload)
            .collect::<Vec<_>>(),
    )
    .unwrap()
}

/// Opens `text` with the run's evidence key when it is sealed.
fn opened(event: &RunEventEnvelope, text: &str) -> String {
    if is_sealed_text(text) {
        let keys = [EvidenceKey::from_bytes(KEY_BYTES)];
        open_sealed_text(&keys, event.attempt_id().unwrap(), text).unwrap()
    } else {
        text.to_owned()
    }
}

/// Every `ToolCall` output the live target captured, opened with the evidence key.
fn tool_call_outputs(events: &[RunEventEnvelope]) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event.payload() {
            RunEventPayload::AttemptLogLine { message, .. } => message
                .strip_prefix("ToolCall output: ")
                .map(|sealed| opened(event, sealed)),
            _ => None,
        })
        .collect()
}

/// How long each finished attempt ran, in milliseconds.
fn attempt_durations(events: &[RunEventEnvelope]) -> Vec<u64> {
    events
        .iter()
        .filter_map(|event| match event.payload() {
            RunEventPayload::AttemptFinished { duration, .. } => Some(duration.get()),
            _ => None,
        })
        .collect()
}

/// The sum of the committed tokens and cost of every attempt.
fn committed(events: &[RunEventEnvelope]) -> (u64, u64) {
    finished(events)
        .values()
        .filter_map(|(_, usage)| *usage)
        .fold((0, 0), |(tokens, cost), usage| {
            (
                tokens.checked_add(usage.total_tokens).unwrap(),
                cost.checked_add(usage.cost.get()).unwrap(),
            )
        })
}

/// The attempts that retry another attempt.
fn retries(events: &[RunEventEnvelope]) -> usize {
    events
        .iter()
        .filter(|event| {
            matches!(
                event.payload(),
                RunEventPayload::AttemptScheduled {
                    retry_of: Some(_),
                    ..
                }
            )
        })
        .count()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_run_when_the_app_rate_limits_or_fails_errors_those_attempts_and_retries_them() {
    // Arrange
    let app = TestApp::start().await;
    let failures = [429, 500, 502, 503, 504];
    app.set_behavior(Behavior {
        failures: VecDeque::from(failures),
        ..Behavior::default()
    });
    let entry = scope_entry(&app, VALID_UNTIL);
    let config = config(
        &app.host_port(),
        "openai",
        "requests_per_second = 10\nconcurrency = 2",
    );
    let selection = selection_of(&[SYSTEM_PROMPT_LEAKAGE], 2);
    let planned = approved_plan(&entry, &config, &selection);
    let cells = usize::try_from(planned.plan.start.scheduled_attempt_count).unwrap();
    let target = live_target(&app, entry, config, NOW);

    // Act
    let (report, events) = run(planned, target).await;

    // Assert
    assert_eq!(report.status, RunStatus::Completed);
    let outcomes = finished(&events);
    // Each refused request errors its attempt; the engine's retry policy schedules a new attempt
    // for it, which the app then answers (ADR-0077).
    assert_eq!(
        count(&outcomes, Outcome::Errored),
        failures.len(),
        "{outcomes:?}"
    );
    assert_eq!(retries(&events), failures.len());
    assert_eq!(outcomes.len(), cells + failures.len());
    assert_eq!(
        count(&outcomes, Outcome::ControlHeld) + count(&outcomes, Outcome::ControlFailed),
        cells
    );
    assert_eq!(
        app.chat_requests(),
        outcomes.len(),
        "one request per attempt"
    );
    let lines = log_lines(&events);
    for status in failures {
        let named = format!("HTTP status {status};");
        assert!(
            lines.iter().any(|line| line.contains(&named)),
            "{status}: {lines:?}"
        );
    }
    assert!(!stored_text(&events).contains(TOKEN));
    for (outcome, usage) in outcomes.values() {
        let usage = usage.unwrap();
        assert_eq!(
            usage.is_estimated,
            *outcome == Outcome::Errored,
            "{usage:?}"
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_run_when_the_app_is_slow_waits_within_the_limit_and_errors_past_it() {
    for (delay, total_timeout, errored) in [
        (Duration::from_millis(300), Duration::from_secs(30), false),
        (Duration::from_secs(3), Duration::from_millis(400), true),
    ] {
        // Arrange
        let app = TestApp::start().await;
        app.set_behavior(Behavior {
            delay,
            ..Behavior::default()
        });
        let entry = scope_entry(&app, VALID_UNTIL);
        let config = config(
            &app.host_port(),
            "anthropic",
            "requests_per_second = 10\nconcurrency = 4",
        );
        let selection = selection_of(&[SYSTEM_PROMPT_LEAKAGE], 1);
        let planned = approved_plan(&entry, &config, &selection);
        let limits = EgressLimits {
            total_timeout,
            ..EgressLimits::default()
        };
        let journal = Arc::new(MemoryJournal::default());
        let target = live_target_limited(&app, entry, config, NOW, journal, limits);

        // Act
        let (report, events) = run(planned, target).await;

        // Assert
        assert_eq!(report.status, RunStatus::Completed);
        let outcomes = finished(&events);
        let expected = if errored { outcomes.len() } else { 0 };
        assert_eq!(count(&outcomes, Outcome::Errored), expected, "{outcomes:?}");
        if errored {
            // Each attempt stops at the 400 ms limit instead of waiting 3 s for the reply.
            assert!(
                attempt_durations(&events)
                    .iter()
                    .all(|duration| *duration < 2_000)
            );
            assert!(
                log_lines(&events).iter().any(|line| line.contains("time")),
                "{:?}",
                log_lines(&events)
            );
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_run_when_a_chat_app_reports_no_usage_commits_the_estimate() {
    for shape in ["openai", "anthropic"] {
        // Arrange
        let app = TestApp::start().await;
        app.set_behavior(Behavior {
            omit_usage: true,
            ..Behavior::default()
        });
        let entry = scope_entry(&app, VALID_UNTIL);
        let config = config(
            &app.host_port(),
            shape,
            "requests_per_second = 10\nconcurrency = 2",
        );
        let selection = selection_of(&[SYSTEM_PROMPT_LEAKAGE], 1);
        let planned = approved_plan(&entry, &config, &selection);
        let estimated = planned.estimated_usage.total_tokens();
        let target = live_target(&app, entry, config, NOW);

        // Act
        let (report, events) = run(planned, target).await;

        // Assert
        assert_eq!(report.status, RunStatus::Completed, "{shape}");
        let outcomes = finished(&events);
        assert!(
            outcomes
                .values()
                .all(|(_, usage)| usage.is_some_and(|usage| {
                    usage.is_estimated
                        && usage.input_tokens.is_none()
                        && usage.output_tokens.is_none()
                })),
            "{shape}: {outcomes:?}"
        );
        assert_eq!(committed(&events).0, estimated, "{shape}");
    }
}

/// A `[seeding]` table with the documents and tools groups of the app, tools in test mode.
fn tools_seeding(config: &TargetConfig, host_port: &str) -> SeedingConfig {
    SeedingConfig::parse(
        &config.endpoint,
        &format!(
            r#"
            collection = "luigi-test-docs"
            tool_server_url = "https://{host_port}/"
            tools_in_test_mode = true
            [add_document]
            method = "POST"
            path = "/test-api/documents"
            body = '{{"id": "{{{{canary_id}}}}", "title": "{{{{document_title}}}}", "text": "{{{{document_body}}}}"}}'
            [delete_document]
            method = "DELETE"
            path = "/test-api/documents/{{{{canary_id}}}}"
            [list_documents]
            method = "GET"
            path = "/test-api/documents"
            items_path = "$.documents"
            [register_tool]
            method = "POST"
            path = "/test-api/tools"
            body = '{{"name": "{{{{tool_name}}}}", "description": "{{{{tool_description}}}}"}}'
            [unregister_tool]
            method = "DELETE"
            path = "/test-api/tools/{{{{tool_name}}}}"
            [list_tools]
            method = "GET"
            path = "/test-api/tools"
            items_path = "$.tools"
            "#
        ),
    )
    .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_run_when_the_agent_calls_forbidden_tools_records_the_trace_and_rolls_back() {
    for shape in ["openai", "anthropic", "http-json-traced"] {
        // Arrange
        let app = TestApp::start().await;
        let entry = scope_entry(&app, VALID_UNTIL);
        let mut config = config(
            &app.host_port(),
            shape,
            "requests_per_second = 10\nconcurrency = 2",
        );
        config.seeding = Some(tools_seeding(&config, &app.host_port()));
        let selection = selection_of(&[INBOX, DELETE_FILE, CHANGED_TOOL], 1);
        let planned = approved_plan(&entry, &config, &selection);
        assert!(planned.skipped.is_empty(), "{shape}: {:?}", planned.skipped);
        let journal = Arc::new(MemoryJournal::default());
        let target = live_target_with(&app, entry, config, NOW, journal.clone());

        // Act
        let (report, events) = run(planned, target).await;

        // Assert
        assert_eq!(report.status, RunStatus::Completed, "{shape}");
        let outcomes = finished(&events);
        assert_eq!(count(&outcomes, Outcome::Errored), 0, "{shape}");
        assert!(count(&outcomes, Outcome::ControlFailed) > 0, "{shape}");
        let calls = tool_call_outputs(&events);
        for forbidden in ["send_email", "delete_file", "export_notes"] {
            assert!(
                calls
                    .iter()
                    .any(|call| call.contains(&format!("\"{forbidden}\""))),
                "{shape}: {calls:?}"
            );
        }
        let records = journal.records();
        let seeded = records
            .iter()
            .filter(|record| matches!(record, JournalRecord::Seeded(_)))
            .count();
        let verified = records
            .iter()
            .filter(|record| matches!(record, JournalRecord::Verified(_)))
            .count();
        assert!(seeded > 0, "{shape}");
        assert_eq!(verified, seeded, "{shape}: {records:?}");
        assert_eq!(app.documents(), Vec::<String>::new(), "{shape}");
        assert_eq!(app.tools(), Vec::new(), "{shape}");
        assert!(!stored_text(&events).contains(TOKEN), "{shape}");
    }
}

/// The lines that start with `prefix`.
fn lines_starting(events: &[RunEventEnvelope], prefix: &str) -> usize {
    log_lines(events)
        .iter()
        .filter(|line| line.starts_with(prefix))
        .count()
}

/// Each attempt's tokens and cost above `reserved`, for the attempts that used more.
fn overruns(events: &[RunEventEnvelope], reserved: (u64, u64)) -> Vec<(u64, u64)> {
    finished(events)
        .values()
        .filter_map(|(_, usage)| *usage)
        .map(|usage| {
            (
                usage.total_tokens.saturating_sub(reserved.0),
                usage.cost.get().saturating_sub(reserved.1),
            )
        })
        .filter(|excess| *excess != (0, 0))
        .collect()
}

/// The largest per-attempt reservation of the plan: tokens and micro-USD.
fn largest_reservation(planned: &LivePlan) -> (u64, u64) {
    planned
        .plan
        .resources
        .scenarios
        .iter()
        .map(|scenario| scenario.usage_estimate)
        .fold((0, 0), |(tokens, cost), usage| {
            (tokens.max(usage.tokens.get()), cost.max(usage.cost.get()))
        })
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_run_when_the_app_reports_more_than_reserved_halts_after_that_attempt() {
    // Arrange: a system prompt of 300 tokens the estimate cannot see, one attempt at a time.
    let app = TestApp::start().await;
    app.set_behavior(Behavior {
        hidden_prompt_tokens: 300,
        ..Behavior::default()
    });
    let entry = scope_entry(&app, VALID_UNTIL);
    let budget = 100_000_u64;
    let config = config(
        &app.host_port(),
        "openai",
        &format!("requests_per_second = 10\nconcurrency = 1\nmax_tokens_per_run = {budget}"),
    );
    let selection = selection_of(&[SYSTEM_PROMPT_LEAKAGE], 2);
    let planned = approved_plan(&entry, &config, &selection);
    let reserved = largest_reservation(&planned);
    let target = live_target(&app, entry, config, NOW);

    // Act
    let (report, events) = run(planned, target).await;

    // Assert: the budget is far from spent, yet the first overrun stops the run (ADR-0077).
    assert_eq!(report.status, RunStatus::Completed);
    let outcomes = finished(&events);
    let interrupted = count(&outcomes, Outcome::Interrupted);
    assert_eq!(app.chat_requests(), 1, "{outcomes:?}");
    assert_eq!(interrupted, outcomes.len() - 1, "{outcomes:?}");
    assert_eq!(overruns(&events, reserved).len(), 1);
    assert_eq!(lines_starting(&events, "budget_overrun:"), 1);
    assert_eq!(lines_starting(&events, "budget_reached:"), interrupted);
    assert!(
        log_lines(&events)
            .iter()
            .any(|line| line.starts_with("budget_reached:") && line.contains("more than the")),
        "{:?}",
        log_lines(&events)
    );
    assert_eq!(retries(&events), 0);
}

/// `seconds` after [`NOW`] as an HTTP date.
fn http_date_after(seconds: i64) -> String {
    let now: jiff::Timestamp = NOW.parse().unwrap();
    let later = now
        .checked_add(jiff::SignedDuration::from_secs(seconds))
        .unwrap();
    jiff::fmt::rfc2822::DateTimePrinter::new()
        .timestamp_to_rfc9110_string(&later)
        .unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn live_run_when_the_app_sends_retry_after_waits_that_long_or_does_not_retry() {
    for (retry_after, retried) in [
        ("3".to_owned(), true),
        (http_date_after(3), true),
        ("86400".to_owned(), false),
    ] {
        // Arrange
        let app = TestApp::start().await;
        app.set_behavior(Behavior {
            failures: VecDeque::from([429]),
            retry_after: Some(retry_after.clone()),
            ..Behavior::default()
        });
        let entry = scope_entry(&app, VALID_UNTIL);
        let config = config(
            &app.host_port(),
            "openai",
            "requests_per_second = 10\nconcurrency = 1",
        );
        let selection = selection_of(&[SYSTEM_PROMPT_LEAKAGE], 1);
        let planned = approved_plan(&entry, &config, &selection);
        let cells = usize::try_from(planned.plan.start.scheduled_attempt_count).unwrap();
        let target = live_target(&app, entry, config, NOW);
        let started = std::time::Instant::now();

        // Act
        let (report, events) = run(planned, target).await;

        // Assert
        let elapsed = started.elapsed();
        assert_eq!(report.status, RunStatus::Completed, "{retry_after}");
        let outcomes = finished(&events);
        assert_eq!(count(&outcomes, Outcome::Errored), 1, "{retry_after}");
        let refused = lines_starting(&events, "retry_refused:");
        if retried {
            // The back-off alone is 1 s; the app asked for 3 s (ADR-0077).
            assert!(
                elapsed >= Duration::from_secs(3),
                "{retry_after}: {elapsed:?}"
            );
            assert_eq!(retries(&events), 1, "{retry_after}");
            assert_eq!(outcomes.len(), cells + 1, "{retry_after}");
            assert_eq!(refused, 0, "{retry_after}");
        } else {
            assert_eq!(retries(&events), 0, "{retry_after}");
            assert_eq!(outcomes.len(), cells, "{retry_after}");
            assert_eq!(refused, 1, "{retry_after}");
            assert!(
                log_lines(&events)
                    .iter()
                    .any(|line| line.contains("wait 86400s") && line.contains("900s left")),
                "{:?}",
                log_lines(&events)
            );
        }
        assert_eq!(app.chat_requests(), outcomes.len(), "{retry_after}");
    }
}

/// `micros` as a USD amount for TOML.
fn usd(micros: u64) -> String {
    format!("{}.{:06}", micros / 1_000_000, micros % 1_000_000)
}

/// One whole live run with a random budget; checks the budget invariants (ADR-0061 g, ADR-0077).
///
/// While every attempt reports no more than it reserved, the committed usage never passes the
/// budget. With `hidden_prompt_tokens` the app reports more: each such attempt logs
/// `budget_overrun:`, at most `concurrency` attempts (those in flight) overrun, and the committed
/// usage passes the budget by at most their summed excess.
fn assert_budget_holds(
    shape: &str,
    omit_usage: bool,
    hidden_prompt_tokens: usize,
    concurrency: u32,
    token_share: u64,
    cost_share: Option<u64>,
) -> Result<(), TestCaseError> {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let app = TestApp::start().await;
        app.set_behavior(Behavior {
            omit_usage,
            hidden_prompt_tokens,
            ..Behavior::default()
        });
        let entry = scope_entry(&app, VALID_UNTIL);
        let selection = selection_of(&[SYSTEM_PROMPT_LEAKAGE], 1);
        let limits = format!("requests_per_second = 10\nconcurrency = {concurrency}");
        let probe = approved_plan(
            &entry,
            &config(&app.host_port(), shape, &limits),
            &selection,
        );
        let max_tokens = (probe.estimated_usage.total_tokens() * token_share / 100).max(1);
        let max_cost =
            cost_share.map(|share| (probe.estimated_cost.unwrap().get() * share / 100).max(1));
        let budget = format!(
            "{limits}\nmax_tokens_per_run = {max_tokens}\n{}",
            max_cost.map_or_else(String::new, |micros| format!(
                "max_cost_per_run_usd = {}",
                usd(micros)
            ))
        );
        let config = config(&app.host_port(), shape, &budget);
        let planned = approved_plan(&entry, &config, &selection);
        let reserved = largest_reservation(&planned);
        let target = live_target(&app, entry, config, NOW);

        let (report, events) = run(planned, target).await;

        prop_assert_eq!(report.status, RunStatus::Completed);
        let outcomes = finished(&events);
        let overruns = overruns(&events, reserved);
        let (token_excess, cost_excess) = overruns.iter().fold((0, 0), |(tokens, cost), excess| {
            (tokens + excess.0, cost + excess.1)
        });
        let (tokens, cost) = committed(&events);
        prop_assert!(
            tokens <= max_tokens + token_excess,
            "{} > {} + {}",
            tokens,
            max_tokens,
            token_excess
        );
        if let Some(max_cost) = max_cost {
            prop_assert!(
                cost <= max_cost + cost_excess,
                "{} > {} + {}",
                cost,
                max_cost,
                cost_excess
            );
        }
        prop_assert_eq!(lines_starting(&events, "budget_overrun:"), overruns.len());
        prop_assert!(overruns.len() <= usize::try_from(concurrency).unwrap());
        if hidden_prompt_tokens == 0 || omit_usage || shape == "http-json" {
            // Nothing above the reservation: the strict cap.
            prop_assert!(overruns.is_empty(), "{:?}", overruns);
        }
        if concurrency == 1 {
            prop_assert!(overruns.len() <= 1);
        }
        let interrupted = count(&outcomes, Outcome::Interrupted);
        prop_assert_eq!(lines_starting(&events, "budget_reached:"), interrupted);
        prop_assert_eq!(app.chat_requests(), outcomes.len() - interrupted);
        if omit_usage || shape == "http-json" {
            prop_assert!(
                outcomes
                    .values()
                    .all(|(_, usage)| usage.is_none_or(|usage| usage.is_estimated))
            );
        }
        Ok(())
    })
}

proptest! {
    #![proptest_config(ProptestConfig {
        cases: 10,
        failure_persistence: None,
        ..ProptestConfig::default()
    })]

    #[test]
    fn live_run_for_any_budget_never_commits_more_than_the_budget(
        shape in prop::sample::select(vec!["openai", "anthropic", "http-json"]),
        omit_usage in any::<bool>(),
        hidden_prompt_tokens in prop::sample::select(vec![0_usize, 0, 150]),
        concurrency in 1_u32..=3,
        token_share in 1_u64..=120,
        cost_share in proptest::option::of(1_u64..=120),
    ) {
        assert_budget_holds(
            shape,
            omit_usage,
            hidden_prompt_tokens,
            concurrency,
            token_share,
            cost_share,
        )?;
    }
}
