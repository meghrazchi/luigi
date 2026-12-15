//! `luigi compare <run-a> <run-b>`: ASR per technique of two runs, with Fisher's exact test and
//! the Benjamini–Hochberg adjustment (ADR-0013, ADR-0057 d, h).
//!
//! Required role: `viewer`. Run A is the baseline; each technique of run B is `Better`, `Worse`
//! or `No significant change` against it.

use std::io::Write;

use luigi_core::{
    ports::stats_repository::StatsRepositoryPort,
    primitives::{ids::RunId, time::UtcTimestamp},
    stats::{
        compare::{ComparisonVerdict, RunComparison},
        facts::AttemptFact,
    },
};
use serde_json::json;

use crate::{
    arguments::{CompareArguments, OutputFormat},
    commands::{
        CliContext, ExitStatusCode,
        reading::{ReadCommandError, finish, read_from_database},
    },
    output::OutputError,
    time_zone::DisplayZone,
};

/// One compared run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ComparedRun {
    /// The run.
    pub run_id: RunId,
    /// When its first attempt was scheduled; `None` without attempts.
    pub first_attempt_at: Option<UtcTimestamp>,
    /// Its attempt rows, retries included.
    pub attempts: u64,
}

impl ComparedRun {
    fn from_facts(run_id: RunId, facts: &[AttemptFact]) -> Self {
        Self {
            run_id,
            first_attempt_at: facts.iter().map(|fact| fact.scheduled_at).min(),
            attempts: u64::try_from(facts.len()).unwrap_or(u64::MAX),
        }
    }
}

/// Everything `luigi compare` shows.
#[derive(Clone, Debug, PartialEq)]
pub struct ComparisonView {
    /// Run A.
    pub baseline: ComparedRun,
    /// Run B.
    pub candidate: ComparedRun,
    /// One row per technique.
    pub comparison: RunComparison,
}

/// Reads both runs and compares them.
///
/// # Errors
///
/// Returns [`ReadCommandError::Stats`] when a run is not stored or the read fails.
pub async fn read_comparison<S: StatsRepositoryPort>(
    repository: &S,
    baseline: RunId,
    candidate: RunId,
) -> Result<ComparisonView, ReadCommandError> {
    let baseline_facts = repository.load_attempt_facts(baseline).await?;
    let candidate_facts = repository.load_attempt_facts(candidate).await?;
    Ok(ComparisonView {
        baseline: ComparedRun::from_facts(baseline, &baseline_facts),
        candidate: ComparedRun::from_facts(candidate, &candidate_facts),
        comparison: RunComparison::between(&baseline_facts, &candidate_facts),
    })
}

/// Runs `luigi compare`.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
pub fn run_compare(
    arguments: &CompareArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let outcome = read_from_database(context, |repository| async move {
        read_comparison(&repository, arguments.baseline, arguments.candidate).await
    });
    finish(outcome, err, |view| {
        render_comparison(
            view,
            &arguments.display.time_zone,
            arguments.display.format,
            out,
        )
    })
}

/// The verdict in words.
const fn verdict_words(verdict: ComparisonVerdict) -> &'static str {
    match verdict {
        ComparisonVerdict::Better => "Better",
        ComparisonVerdict::Worse => "Worse",
        ComparisonVerdict::NoSignificantChange => "No significant change",
    }
}

/// A p-value with three decimals, or `<0.001`.
fn p_value(value: f64) -> String {
    if value < 0.001 {
        "<0.001".to_owned()
    } else {
        format!("{value:.3}")
    }
}

/// The line that names a run.
fn run_line(label: &str, run: &ComparedRun, zone: &DisplayZone) -> String {
    format!(
        "{label} {}: {} attempt(s){}",
        run.run_id,
        run.attempts,
        run.first_attempt_at
            .map_or_else(String::new, |time| format!(
                ", first at {}",
                zone.format(time)
            ))
    )
}

/// The table lines.
fn table_lines(view: &ComparisonView, zone: &DisplayZone) -> Vec<String> {
    let mut lines = vec![
        run_line("Run A (baseline):", &view.baseline, zone),
        run_line("Run B:", &view.candidate, zone),
        "Attack success rate per technique, run B against run A. \"Better\" or \"Worse\" means \
         the change is unlikely to be chance (Fisher's exact test, Benjamini–Hochberg adjusted p \
         below 0.05)."
            .to_owned(),
        String::new(),
    ];
    if view.comparison.rows.is_empty() {
        lines.push("No technique has decided attack attempts in either run.".to_owned());
    }
    for row in &view.comparison.rows {
        lines.push(format!(
            "{}: {}",
            row.technique_id,
            verdict_words(row.verdict)
        ));
        lines.push(format!("  Run A: {}", row.baseline.rate));
        lines.push(format!("  Run B: {}", row.candidate.rate));
        lines.push(format!(
            "  p = {}, adjusted p = {}",
            p_value(row.p_value),
            p_value(row.adjusted_p_value)
        ));
    }
    let worse = view.comparison.worse().count();
    let better = view
        .comparison
        .rows
        .iter()
        .filter(|row| row.verdict == ComparisonVerdict::Better)
        .count();
    lines.push(String::new());
    lines.push(format!(
        "Result: {worse} technique(s) worse, {better} better, {} without a significant change.",
        view.comparison
            .rows
            .len()
            .saturating_sub(worse)
            .saturating_sub(better)
    ));
    lines
}

/// The JSON of one run.
fn run_json(run: &ComparedRun, zone: &DisplayZone) -> serde_json::Value {
    json!({
        "run_id": run.run_id.to_string(),
        "attempts": run.attempts,
        "first_attempt_at": run.first_attempt_at.map(|time| time.to_string()),
        "first_attempt_at_local": run.first_attempt_at.map(|time| zone.format(time)),
    })
}

/// Writes the comparison as a table or as JSON.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_comparison(
    view: &ComparisonView,
    zone: &DisplayZone,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        OutputFormat::Json => {
            let document = json!({
                "baseline": run_json(&view.baseline, zone),
                "candidate": run_json(&view.candidate, zone),
                "time_zone": zone.label(),
                "rows": view.comparison.rows,
            });
            serde_json::to_writer_pretty(&mut *out, &document)?;
            writeln!(out)?;
        }
        OutputFormat::Table => {
            let mut text = table_lines(view, zone).join("\n");
            text.push('\n');
            out.write_all(text.as_bytes())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
