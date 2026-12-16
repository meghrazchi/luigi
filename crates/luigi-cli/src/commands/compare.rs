//! `luigi compare <run-a> <run-b>`: ASR per technique of two runs, with Fisher's exact test and
//! the Benjamini–Hochberg adjustment (ADR-0013, ADR-0057 d, h).
//!
//! Required role: `viewer`. Run A is the baseline; each technique of run B is `Better`, `Worse`
//! or `No significant change` against it.

use std::io::Write;

use luigi_app::compare::{CompareRuns, CompareRunsInput};
pub use luigi_app::compare::{ComparedRun, ComparisonView};
use luigi_core::stats::compare::ComparisonVerdict;
use serde_json::json;

use crate::{
    arguments::{CompareArguments, OutputFormat},
    commands::{
        CliContext, ExitStatusCode,
        reading::{finish, read_from_database},
    },
    output::OutputError,
    time_zone::DisplayZone,
};

/// Runs `luigi compare`: the [`CompareRuns`] use case, rendered.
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
    let input = CompareRunsInput {
        baseline: arguments.baseline,
        candidate: arguments.candidate,
    };
    let outcome = read_from_database(context, |repository| async move {
        CompareRuns::run(&repository, input).await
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
