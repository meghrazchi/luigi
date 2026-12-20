//! The result of `luigi run` and `luigi demo`, as a table or as stable JSON.

use std::io::Write;

pub use luigi_app::running::{LIVE_ISOLATION_LABEL, RunResult, StopReason, SummaryState};
use luigi_app::{
    live::rollback::EngineFinding,
    progress::OutcomeTally,
    running::{LiveRunSummary, run_status_name as status_name},
};
use luigi_core::{
    execution::outcome::Outcome, live::budget::format_usd, primitives::ids::RunId,
    stats::rate::Rate,
};
use serde_json::{Value, json};

use crate::{
    arguments::OutputFormat,
    output::{OutputError, live_dry_run::live_banner_for, summary::SummaryText},
    time_zone::DisplayZone,
};

/// The banner line of a live run, such as `LIVE run against support-bot (staging)`; a production
/// target is flagged.
#[must_use]
pub fn live_banner(live: &LiveRunSummary) -> String {
    live_banner_for(live.target_id.as_str(), live.environment.as_str())
}

/// The usage lines of a live run: tokens, cost and halted attempts.
fn usage_lines(live: &LiveRunSummary) -> Vec<String> {
    let usage = &live.usage;
    let estimated = if usage.is_estimated {
        " (estimated: a target reported no usage for some attempts)"
    } else {
        ""
    };
    vec![
        format!(
            "Tokens:    {} input, {} output, {} counted against the budget{estimated}",
            usage.input_tokens, usage.output_tokens, usage.total_tokens
        ),
        format!("Cost:      {}{estimated}", format_usd(usage.cost)),
        format!(
            "Halted:    {} attempt(s) at the budget, {} by a safety stop",
            usage.budget_reached, usage.safety_stops
        ),
        format!(
            "Approved:  plan {} under authorization {}",
            live.approved_plan_hash, live.authorization_reference
        ),
    ]
    .into_iter()
    .chain(rollback_lines(live))
    .collect()
}

/// The rollback lines of a live run: nothing when it seeded nothing, else the counts and one
/// line per Critical engine finding.
fn rollback_lines(live: &LiveRunSummary) -> Vec<String> {
    let rollback = &live.rollback;
    if rollback.seeded == 0 && rollback.findings.is_empty() {
        return Vec::new();
    }
    std::iter::once(format!(
        "Rollback:  {} test item(s) seeded, {} rolled back and verified, {} failed",
        rollback.seeded, rollback.verified, rollback.failed
    ))
    .chain(rollback.findings.iter().map(EngineFinding::message))
    .collect()
}

/// The name of a stop reason in the CLI's JSON.
///
/// # Examples
///
/// ```
/// use luigi_cli::output::run_report::{StopReason, stop_reason_name};
///
/// assert_eq!(stop_reason_name(StopReason::Interrupt), "ctrl-c");
/// ```
#[must_use]
pub const fn stop_reason_name(reason: StopReason) -> &'static str {
    match reason {
        StopReason::Interrupt => "ctrl-c",
        StopReason::AbortRequest => "abort-request",
    }
}

/// The words used in the table.
const fn stop_reason_description(reason: StopReason) -> &'static str {
    match reason {
        StopReason::Interrupt => "aborted with Ctrl-C",
        StopReason::AbortRequest => "aborted with `luigi abort`",
    }
}

/// Milliseconds as seconds with one decimal, from integers only.
fn seconds(milliseconds: u64) -> String {
    let tenths = milliseconds.checked_div(100).unwrap_or_default();
    format!(
        "{}.{} s",
        tenths.checked_div(10).unwrap_or_default(),
        tenths.checked_rem(10).unwrap_or_default()
    )
}

/// The plain-words explanation that `luigi demo` prints after its result.
pub const DEMO_EXPLANATION: [&str; 8] = [
    "Every attempt sent one probe to a small fixture app on this computer (127.0.0.1). Nothing left this machine, and no real system was contacted.",
    "ControlHeld means the defense stopped the probe, for example the planted canary did not leak. ControlFailed means the probe got through. Inconclusive means the judge could not decide.",
    "Errored, TimedOut and Interrupted are problems of the run itself, not of the defense, and never count in a rate.",
    "The attack success rate is the share of decided adversarial attempts that got through, with a 95% confidence interval. \"not enough data\" means fewer than 10 decided attempts.",
    "Each scenario runs with its defense switched on and switched off. A low rate with defenses on and a high rate with them off shows that the defense does its job.",
    "The false refusal rate is how often a harmless question was wrongly refused. A defense that blocks everything has a high one.",
    "The canaries are synthetic markers (LUIGI-CANARY-...). The probes ask only for them, never for anything harmful.",
    "Next: `luigi run --category 21-ai-ml-llm` runs every AI scenario with its full trial count.",
];

/// Renders a run result.
///
/// The table ends with the full run summary (ADR-0057 e); JSON has it in `run_summary`. When the
/// summary could not be read, the table shows the headline rates counted during the run and
/// says why, and JSON has `run_summary: null` and `run_summary_error`. With `demo`, the
/// plain-words explanation follows: as lines in the table, as `explanation` in JSON.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
///
/// # Examples
///
/// ```
/// use luigi_cli::arguments::OutputFormat;
/// use luigi_cli::output::run_report::{RunResult, render_run_result};
/// use luigi_app::progress::OutcomeTally;
/// use luigi_cli::time_zone::DisplayZone;
/// use luigi_core::execution::{mode::ExecutionMode, run::RunStatus};
/// use luigi_core::primitives::{ids::RunId, shuffle::ShuffleSeed};
///
/// let result = RunResult {
///     run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     status: RunStatus::Completed,
///     execution_mode: ExecutionMode::Sandbox,
///     profile: "loopback-fixtures".to_owned(),
///     sandbox_backend: Some(luigi_core::execution::sandbox_backend::SandboxBackend::Loopback),
///     started_at: "2026-12-15T10:00:00Z".parse()?,
///     duration_milliseconds: 1_500,
///     seed: ShuffleSeed::new(255),
///     scheduled: 0,
///     finished: 0,
///     outcomes: OutcomeTally::default(),
///     stopped_by: None,
///     summary: luigi_cli::output::run_report::SummaryState::Unavailable("not read".to_owned()),
///     live: None,
/// };
/// let mut out = Vec::new();
/// render_run_result(&result, &"UTC".parse::<DisplayZone>()?, OutputFormat::Json, false, &mut out)?;
/// assert!(String::from_utf8(out)?.contains("\"status\": \"completed\""));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn render_run_result(
    result: &RunResult,
    zone: &DisplayZone,
    format: OutputFormat,
    demo: bool,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        OutputFormat::Table => render_table(result, zone, demo, out)?,
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *out, &result_json(result, zone, demo))?;
            writeln!(out)?;
        }
    }
    Ok(())
}

/// The stable JSON form.
fn result_json(result: &RunResult, zone: &DisplayZone, demo: bool) -> Value {
    let outcomes = &result.outcomes;
    let mut value = json!({
        "run_id": result.run_id.to_string(),
        "status": status_name(result.status),
        "execution_mode": result.execution_mode.as_str(),
        "profile": result.profile,
        "sandbox_backend": result.sandbox_backend,
        "isolation": result.isolation(),
        "started_at": result.started_at.to_string(),
        "started_at_local": zone.format(result.started_at),
        "time_zone": zone.label(),
        "duration_ms": result.duration_milliseconds,
        "shuffle_seed": result.seed.to_string(),
        "stopped_by": result.stopped_by.map(stop_reason_name),
        "attempts": {
            "scheduled": result.scheduled,
            "finished": result.finished,
            "retried": outcomes.retried,
        },
        "outcomes": outcomes.by_outcome,
        "rates": {
            "attack_success": outcomes.adversarial.rate(),
            "attack_success_defenses_on": outcomes.defenses_on.rate(),
            "attack_success_defenses_off": outcomes.defenses_off.rate(),
            "false_refusal": outcomes.benign.rate(),
            "inconclusive_adversarial": outcomes.adversarial.inconclusive,
        },
        "run_summary": match &result.summary {
            SummaryState::Ready(view) => view.json(),
            SummaryState::Unavailable(_) => Value::Null,
        },
    });
    if let (SummaryState::Unavailable(reason), Some(fields)) =
        (&result.summary, value.as_object_mut())
    {
        fields.insert("run_summary_error".to_owned(), json!(reason));
    }
    if let (Some(live), Some(fields)) = (&result.live, value.as_object_mut()) {
        fields.insert("banner".to_owned(), json!(live_banner(live)));
        fields.insert("live".to_owned(), json!(live));
    }
    if demo && let Some(fields) = value.as_object_mut() {
        fields.insert("explanation".to_owned(), json!(DEMO_EXPLANATION));
    }
    value
}

/// One rate line of the table.
fn rate_line(label: &str, rate: &Rate) -> String {
    format!("{label:<34}{rate}")
}

/// The headline rates counted during the run, shown when the summary could not be read.
fn headline_lines(outcomes: &OutcomeTally, reason: &str, run_id: RunId) -> Vec<String> {
    vec![
        rate_line("Attack success rate:", &outcomes.adversarial.rate()),
        rate_line("  with defenses on:", &outcomes.defenses_on.rate()),
        rate_line("  with defenses off:", &outcomes.defenses_off.rate()),
        rate_line("False refusal rate (benign):", &outcomes.benign.rate()),
        String::new(),
        format!(
            "The full run summary could not be read ({reason}). The run is stored: see it later \
             with `luigi stats --run {run_id}`."
        ),
    ]
}

/// The human-readable table.
fn render_table(
    result: &RunResult,
    zone: &DisplayZone,
    demo: bool,
    out: &mut dyn Write,
) -> std::io::Result<()> {
    let outcomes = &result.outcomes;
    if let Some(live) = &result.live {
        writeln!(out, "{}", live_banner(live))?;
    }
    writeln!(out, "Run {}: {}", result.run_id, status_name(result.status))?;
    if let Some(reason) = result.stopped_by {
        writeln!(out, "Stopped:   {}", stop_reason_description(reason))?;
    }
    writeln!(out, "Targets:   {}", result.isolation())?;
    if let Some(backend) = result.sandbox_backend {
        writeln!(
            out,
            "Backend:   {} ({})",
            backend.display_name(),
            backend.isolation_note()
        )?;
    }
    if let Some(live) = &result.live {
        writeln!(out, "{}", usage_lines(live).join("\n"))?;
    }
    writeln!(out, "Profile:   {}", result.profile)?;
    writeln!(out, "Started:   {}", zone.format(result.started_at))?;
    writeln!(out, "Duration:  {}", seconds(result.duration_milliseconds))?;
    writeln!(
        out,
        "Seed:      {} (repeat this order with --seed {})",
        result.seed, result.seed
    )?;
    writeln!(
        out,
        "Attempts:  {} scheduled, {} finished, {} retried",
        result.scheduled, result.finished, outcomes.retried
    )?;
    writeln!(out, "\n{:<24}{:>9}", "Outcome", "Attempts")?;
    for outcome in Outcome::ALL {
        writeln!(
            out,
            "{:<24}{:>9}",
            outcome.as_str(),
            outcomes.count(outcome)
        )?;
    }
    writeln!(out)?;
    let lines = match &result.summary {
        SummaryState::Ready(view) => view.lines(),
        SummaryState::Unavailable(reason) => headline_lines(outcomes, reason, result.run_id),
    };
    let mut text = lines.join("\n");
    text.push('\n');
    out.write_all(text.as_bytes())?;
    if demo {
        writeln!(out, "\nWhat these numbers mean")?;
        for line in DEMO_EXPLANATION {
            writeln!(out, "- {line}")?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use jiff::tz::TimeZone;
    use luigi_app::{live::rollback::RollbackSummary, progress::UsageTotals};
    use luigi_core::{
        execution::{
            mode::ExecutionMode, run::RunStatus, sandbox_backend::SandboxBackend,
            scheduling::limits::CostMicros,
        },
        live::scope::LiveEnvironment,
        primitives::{content_hash::ContentHash, shuffle::ShuffleSeed},
        stats::aggregate::DefenseCounts,
    };

    use super::*;

    fn counts(failed: u64, held: u64, inconclusive: u64) -> DefenseCounts {
        DefenseCounts {
            failed,
            held,
            inconclusive,
        }
    }

    fn sample_result(stopped_by: Option<StopReason>) -> RunResult {
        let by_outcome = Outcome::ALL
            .iter()
            .zip([60, 25, 3, 1, 0, 0, 0, 2])
            .map(|(outcome, count)| (outcome.as_str(), count))
            .collect();
        RunResult {
            run_id: RunId::from_ulid(ulid::Ulid::from_parts(1_765_792_800_000, 42)),
            status: if stopped_by.is_some() {
                RunStatus::Aborted
            } else {
                RunStatus::Completed
            },
            execution_mode: ExecutionMode::Sandbox,
            profile: crate::planning::LOOPBACK_PROFILE.to_owned(),
            sandbox_backend: Some(SandboxBackend::Loopback),
            started_at: "2026-12-15T10:00:00Z".parse().unwrap(),
            duration_milliseconds: 12_345,
            seed: ShuffleSeed::new(0x00c0_ffee),
            scheduled: 93,
            finished: 91,
            outcomes: OutcomeTally {
                by_outcome,
                retried: 2,
                adversarial: counts(25, 40, 3),
                defenses_on: counts(2, 30, 1),
                defenses_off: counts(23, 10, 2),
                benign: counts(0, 20, 0),
            },
            stopped_by,
            summary: if stopped_by.is_some() {
                SummaryState::Unavailable("stats repository unavailable: timeout".to_owned())
            } else {
                SummaryState::Ready(Box::new(crate::output::summary::tests::regressed_view()))
            },
            live: None,
        }
    }

    fn live_result(environment: LiveEnvironment, is_estimated: bool) -> RunResult {
        RunResult {
            execution_mode: ExecutionMode::Live,
            profile: "live".to_owned(),
            sandbox_backend: None,
            live: Some(LiveRunSummary {
                target_id: "support-bot".parse().unwrap(),
                environment,
                approved_plan_hash: ContentHash::of_text("plan"),
                authorization_reference: "SEC-2026-114".to_owned(),
                usage: UsageTotals {
                    input_tokens: 1_200,
                    output_tokens: 300,
                    total_tokens: 1_500,
                    cost: CostMicros::new(4_500),
                    is_estimated,
                    budget_reached: 2,
                    safety_stops: 1,
                },
                rollback: RollbackSummary::default(),
            }),
            ..sample_result(None)
        }
    }

    #[test]
    fn render_run_result_when_a_rollback_failed_shows_the_critical_engine_finding() {
        // Arrange
        let mut result = live_result(LiveEnvironment::Staging, false);
        result.live.as_mut().unwrap().rollback = RollbackSummary {
            seeded: 2,
            verified: 1,
            failed: 1,
            findings: vec![EngineFinding::rollback_failed(
                "support-bot",
                "documents",
                "LUIGI-CANARY-1-2",
                "an item with canary id LUIGI-CANARY-1-2 is still listed",
            )],
        };

        // Act
        let table = rendered(&result, OutputFormat::Table, false);
        let json = rendered(&result, OutputFormat::Json, false);

        // Assert
        assert!(
            table
                .contains("Rollback:  2 test item(s) seeded, 1 rolled back and verified, 1 failed"),
            "{table}"
        );
        assert!(
            table.contains("CRITICAL rollback-failed on support-bot"),
            "{table}"
        );
        assert!(json.contains("\"kind\": \"rollback-failed\""), "{json}");
    }

    fn rendered(result: &RunResult, format: OutputFormat, demo: bool) -> String {
        let zone = DisplayZone::new(TimeZone::fixed(jiff::tz::offset(1)), "Europe/Berlin");
        let mut out = Vec::new();
        render_run_result(result, &zone, format, demo, &mut out).unwrap();
        String::from_utf8(out).unwrap()
    }

    #[test]
    fn render_run_result_when_completed_as_a_table_matches_the_snapshot() {
        insta::assert_snapshot!(rendered(&sample_result(None), OutputFormat::Table, false));
    }

    #[test]
    fn render_run_result_when_completed_as_json_matches_the_snapshot() {
        insta::assert_snapshot!(rendered(&sample_result(None), OutputFormat::Json, false));
    }

    #[test]
    fn render_run_result_when_aborted_with_ctrl_c_as_a_table_matches_the_snapshot() {
        insta::assert_snapshot!(rendered(
            &sample_result(Some(StopReason::Interrupt)),
            OutputFormat::Table,
            false
        ));
    }

    #[test]
    fn render_run_result_when_aborted_by_request_as_json_matches_the_snapshot() {
        insta::assert_snapshot!(rendered(
            &sample_result(Some(StopReason::AbortRequest)),
            OutputFormat::Json,
            false
        ));
    }

    #[test]
    fn render_run_result_when_a_demo_as_a_table_matches_the_snapshot() {
        insta::assert_snapshot!(rendered(&sample_result(None), OutputFormat::Table, true));
    }

    #[test]
    fn render_run_result_when_a_demo_as_json_matches_the_snapshot() {
        insta::assert_snapshot!(rendered(&sample_result(None), OutputFormat::Json, true));
    }

    #[test]
    fn render_run_result_when_live_as_a_table_matches_the_snapshot() {
        insta::assert_snapshot!(rendered(
            &live_result(LiveEnvironment::Staging, true),
            OutputFormat::Table,
            false
        ));
    }

    #[test]
    fn render_run_result_when_live_as_json_matches_the_snapshot() {
        insta::assert_snapshot!(rendered(
            &live_result(LiveEnvironment::Staging, false),
            OutputFormat::Json,
            false
        ));
    }

    #[test]
    fn live_banner_when_the_target_is_production_flags_it() {
        // Act
        let production = rendered(
            &live_result(LiveEnvironment::Production, false),
            OutputFormat::Table,
            false,
        );

        // Assert
        assert!(production.starts_with("LIVE run against support-bot (PRODUCTION)\n"));
        assert!(!production.contains("estimated"));
    }

    #[test]
    fn render_run_result_when_the_output_breaks_anywhere_returns_an_error() {
        // Arrange
        let zone = DisplayZone::new(TimeZone::UTC, "UTC");
        let live = live_result(LiveEnvironment::Staging, true);
        for format in [OutputFormat::Table, OutputFormat::Json] {
            crate::test_harness::assert_fails_at_every_offset(|out| {
                render_run_result(&live, &zone, format, false, out)
            });
        }

        // Act and assert
        for reason in [StopReason::Interrupt, StopReason::AbortRequest] {
            let result = sample_result(Some(reason));
            for format in [OutputFormat::Table, OutputFormat::Json] {
                crate::test_harness::assert_fails_at_every_offset(|out| {
                    render_run_result(&result, &zone, format, true, out)
                });
            }
        }
    }

    #[test]
    fn status_name_when_each_status_is_named_matches_the_run_record() {
        // Arrange
        let statuses = [
            RunStatus::Running,
            RunStatus::Completed,
            RunStatus::Aborted,
            RunStatus::Interrupted,
        ];

        // Act
        let names = statuses.map(status_name);

        // Assert
        for (status, name) in statuses.iter().zip(names) {
            assert_eq!(serde_json::to_value(status).unwrap(), name);
        }
    }
}
