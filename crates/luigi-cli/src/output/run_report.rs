//! The result of `luigi run` and `luigi demo`, as a table or as stable JSON.

use std::io::Write;

use luigi_core::{
    execution::{outcome::Outcome, run::RunStatus},
    primitives::{ids::RunId, shuffle::ShuffleSeed, time::UtcTimestamp},
    stats::rate::Rate,
};
use serde_json::{Value, json};

use crate::{
    arguments::OutputFormat,
    commands::runs::status_name,
    output::{OutputError, summary::SummaryView},
    progress::OutcomeTally,
    time_zone::DisplayZone,
};

/// How targets run in local fixture runs (ADR-0057 f). Every result shows it.
pub const ISOLATION_LABEL: &str = "fixture targets on host loopback, no VM isolation";

/// Why a run stopped before all its attempts finished.
///
/// # Examples
///
/// ```
/// use luigi_cli::output::run_report::StopReason;
///
/// assert_eq!(StopReason::Interrupt.as_str(), "ctrl-c");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StopReason {
    /// Ctrl-C in the terminal that runs it.
    Interrupt,
    /// `luigi abort` from another process.
    AbortRequest,
}

impl StopReason {
    /// The name used in JSON.
    ///
    /// # Examples
    ///
    /// See [`StopReason`].
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Interrupt => "ctrl-c",
            Self::AbortRequest => "abort-request",
        }
    }

    /// The words used in the table.
    const fn description(self) -> &'static str {
        match self {
            Self::Interrupt => "aborted with Ctrl-C",
            Self::AbortRequest => "aborted with `luigi abort`",
        }
    }
}

/// The run summary, or why it could not be read.
///
/// # Examples
///
/// ```
/// use luigi_cli::output::run_report::SummaryState;
///
/// let state = SummaryState::Unavailable("the database went away".to_owned());
/// assert!(matches!(state, SummaryState::Unavailable(_)));
/// ```
#[derive(Clone, Debug, PartialEq)]
pub enum SummaryState {
    /// The summary, read back from the stored run.
    Ready(Box<SummaryView>),
    /// The run is stored, but its summary could not be read; the message says why.
    Unavailable(String),
}

/// Everything the result shows.
///
/// # Examples
///
/// See [`render_run_result`].
#[derive(Clone, Debug, PartialEq)]
pub struct RunResult {
    /// The run.
    pub run_id: RunId,
    /// Its final status.
    pub status: RunStatus,
    /// The run profile, which labels how targets ran.
    pub profile: String,
    /// When it started.
    pub started_at: UtcTimestamp,
    /// How long it ran.
    pub duration_milliseconds: u64,
    /// The recorded shuffle seed.
    pub seed: ShuffleSeed,
    /// Attempts stored as scheduled.
    pub scheduled: u64,
    /// Attempts stored as finished.
    pub finished: u64,
    /// The final outcomes.
    pub outcomes: OutcomeTally,
    /// Why it stopped early, if it did.
    pub stopped_by: Option<StopReason>,
    /// The full run summary from the stats repository (ADR-0057 e).
    pub summary: SummaryState,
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
/// use luigi_cli::progress::OutcomeTally;
/// use luigi_cli::time_zone::DisplayZone;
/// use luigi_core::execution::run::RunStatus;
/// use luigi_core::primitives::{ids::RunId, shuffle::ShuffleSeed};
///
/// let result = RunResult {
///     run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     status: RunStatus::Completed,
///     profile: "loopback-fixtures".to_owned(),
///     started_at: "2026-12-15T10:00:00Z".parse()?,
///     duration_milliseconds: 1_500,
///     seed: ShuffleSeed::new(255),
///     scheduled: 0,
///     finished: 0,
///     outcomes: OutcomeTally::default(),
///     stopped_by: None,
///     summary: luigi_cli::output::run_report::SummaryState::Unavailable("not read".to_owned()),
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
        "execution_mode": "sandbox",
        "profile": result.profile,
        "isolation": ISOLATION_LABEL,
        "started_at": result.started_at.to_string(),
        "started_at_local": zone.format(result.started_at),
        "time_zone": zone.label(),
        "duration_ms": result.duration_milliseconds,
        "shuffle_seed": result.seed.to_string(),
        "stopped_by": result.stopped_by.map(StopReason::as_str),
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
    writeln!(out, "Run {}: {}", result.run_id, status_name(result.status))?;
    if let Some(reason) = result.stopped_by {
        writeln!(out, "Stopped:   {}", reason.description())?;
    }
    writeln!(out, "Targets:   {ISOLATION_LABEL}")?;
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
    use luigi_core::stats::aggregate::DefenseCounts;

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
            profile: crate::planning::LOOPBACK_PROFILE.to_owned(),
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
        }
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
    fn render_run_result_when_the_output_breaks_anywhere_returns_an_error() {
        // Arrange
        let zone = DisplayZone::new(TimeZone::UTC, "UTC");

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
