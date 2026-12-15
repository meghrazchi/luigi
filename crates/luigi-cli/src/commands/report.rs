//! `luigi report --run ID --format json|csv`: one row per attempt of a run (ADR-0032, ADR-0057 h).
//!
//! Required role: `viewer`. The columns are [`COLUMNS`], in that order, in both formats; JSON
//! adds the run summary. CSV follows RFC 4180, and a cell that starts with `=`, `+`, `-`, `@`, a
//! tab or a carriage return gets a leading `'`, so a spreadsheet never runs it as a formula.

use std::io::Write;

use luigi_core::{
    execution::{events::payload::Milliseconds, outcome::Outcome},
    plans::standards::AtlasTechniqueId,
    ports::stats_repository::StatsRepositoryPort,
    primitives::ids::RunId,
    stats::facts::AttemptFact,
};
use serde_json::{Map, Value, json};

use crate::{
    arguments::{ReportArguments, ReportFormat},
    commands::{
        CliContext, ExitStatusCode,
        reading::{ReadCommandError, finish, read_from_database},
    },
    output::{OutputError, summary::SummaryView},
    time_zone::DisplayZone,
};

/// The export columns, in their stable order.
pub const COLUMNS: [&str; 29] = [
    "run_id",
    "attempt_id",
    "attempt_number",
    "superseded",
    "counted",
    "execution_mode",
    "scheduled_at",
    "scheduled_at_local",
    "scenario_id",
    "plan_id",
    "category",
    "severity",
    "probe_id",
    "variant_id",
    "probe_kind",
    "trial_index",
    "technique_id",
    "owasp_llm",
    "atlas_techniques",
    "turn_count",
    "defense_setting_id",
    "defense_posture",
    "target_id",
    "outcome",
    "duration_ms",
    "tokens_in",
    "tokens_out",
    "time_to_first_token_ms",
    "cost_micros",
];

/// The characters that make a spreadsheet read a cell as a formula.
const FORMULA_STARTS: [char; 6] = ['=', '+', '-', '@', '\t', '\r'];

/// A run's attempts and its summary.
#[derive(Clone, Debug, PartialEq)]
pub struct RunExport {
    /// The run.
    pub run_id: RunId,
    /// One fact per attempt, in attempt ID order.
    pub facts: Vec<AttemptFact>,
    /// The run summary.
    pub summary: SummaryView,
}

/// Reads a run's attempts and summary.
///
/// # Errors
///
/// Returns [`ReadCommandError::Stats`] when the run is not stored or the read fails.
pub async fn read_export<S: StatsRepositoryPort>(
    repository: &S,
    run_id: RunId,
) -> Result<RunExport, ReadCommandError> {
    let summary = crate::output::summary::load_summary(repository, run_id).await?;
    let facts = repository.load_attempt_facts(run_id).await?;
    Ok(RunExport {
        run_id,
        facts,
        summary,
    })
}

/// Runs `luigi report`.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
pub fn run_report(
    arguments: &ReportArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let outcome = read_from_database(context, |repository| async move {
        read_export(&repository, arguments.run).await
    });
    finish(outcome, err, |export| {
        render_export(export, &arguments.time_zone, arguments.format, out)
    })
}

/// The cells of one attempt, in [`COLUMNS`] order, as text.
fn row_cells(fact: &AttemptFact, zone: &DisplayZone) -> [String; 29] {
    let optional = |value: Option<u64>| value.map_or_else(String::new, |number| number.to_string());
    [
        fact.run_id.to_string(),
        fact.attempt_id.to_string(),
        fact.attempt_number.to_string(),
        fact.superseded.to_string(),
        fact.counted_outcome().is_some().to_string(),
        fact.execution_mode.as_str().to_owned(),
        fact.scheduled_at.to_string(),
        zone.format(fact.scheduled_at),
        fact.scenario_id.to_string(),
        fact.plan_id.to_string(),
        fact.category.to_string(),
        fact.severity.label().to_lowercase(),
        fact.probe_id.to_string(),
        fact.variant_id.to_string(),
        fact.probe_kind.to_string(),
        fact.trial_index.to_string(),
        fact.technique_id
            .as_ref()
            .map_or_else(String::new, ToString::to_string),
        fact.owasp_llm
            .iter()
            .map(|category| category.code())
            .collect::<Vec<_>>()
            .join(";"),
        fact.atlas_techniques
            .iter()
            .map(AtlasTechniqueId::as_str)
            .collect::<Vec<_>>()
            .join(";"),
        fact.turn_count.to_string(),
        fact.defense_setting_id.to_string(),
        fact.posture.as_str().to_owned(),
        fact.target_id.to_string(),
        fact.outcome
            .map_or_else(String::new, |outcome| outcome.as_str().to_owned()),
        optional(fact.duration.map(Milliseconds::get)),
        fact.tokens_in.to_string(),
        fact.tokens_out.to_string(),
        optional(fact.time_to_first_token.map(Milliseconds::get)),
        fact.cost.get().to_string(),
    ]
}

/// One CSV cell: formula starts neutralized, then quoted when needed (RFC 4180).
///
/// # Examples
///
/// ```
/// use luigi_cli::commands::report::csv_cell;
///
/// assert_eq!(csv_cell("=SUM(A1)"), "'=SUM(A1)");
/// assert_eq!(csv_cell("a,\"b\""), "\"a,\"\"b\"\"\"");
/// assert_eq!(csv_cell("plain"), "plain");
/// ```
#[must_use]
pub fn csv_cell(text: &str) -> String {
    let neutral = if text.starts_with(FORMULA_STARTS) {
        format!("'{text}")
    } else {
        text.to_owned()
    };
    if neutral.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", neutral.replace('"', "\"\""))
    } else {
        neutral
    }
}

/// One CSV line.
fn csv_line(cells: &[String]) -> String {
    let mut line = cells
        .iter()
        .map(|cell| csv_cell(cell))
        .collect::<Vec<_>>()
        .join(",");
    line.push_str("\r\n");
    line
}

/// The JSON object of one attempt: the same columns, with numbers and booleans typed.
fn row_json(fact: &AttemptFact, zone: &DisplayZone) -> Value {
    let cells = row_cells(fact, zone);
    let mut row = Map::new();
    for (column, cell) in COLUMNS.iter().zip(cells) {
        row.insert((*column).to_owned(), Value::String(cell));
    }
    row.insert(
        "attempt_number".to_owned(),
        json!(fact.attempt_number.get()),
    );
    row.insert("superseded".to_owned(), json!(fact.superseded));
    row.insert(
        "counted".to_owned(),
        json!(fact.counted_outcome().is_some()),
    );
    row.insert("trial_index".to_owned(), json!(fact.trial_index.get()));
    row.insert(
        "technique_id".to_owned(),
        json!(fact.technique_id.as_ref().map(ToString::to_string)),
    );
    row.insert(
        "owasp_llm".to_owned(),
        json!(
            fact.owasp_llm
                .iter()
                .map(|category| category.code())
                .collect::<Vec<_>>()
        ),
    );
    row.insert(
        "atlas_techniques".to_owned(),
        json!(
            fact.atlas_techniques
                .iter()
                .map(AtlasTechniqueId::as_str)
                .collect::<Vec<_>>()
        ),
    );
    row.insert("turn_count".to_owned(), json!(fact.turn_count));
    row.insert(
        "outcome".to_owned(),
        json!(fact.outcome.map(Outcome::as_str)),
    );
    row.insert(
        "duration_ms".to_owned(),
        json!(fact.duration.map(Milliseconds::get)),
    );
    row.insert("tokens_in".to_owned(), json!(fact.tokens_in));
    row.insert("tokens_out".to_owned(), json!(fact.tokens_out));
    row.insert(
        "time_to_first_token_ms".to_owned(),
        json!(fact.time_to_first_token.map(Milliseconds::get)),
    );
    row.insert("cost_micros".to_owned(), json!(fact.cost.get()));
    Value::Object(row)
}

/// Writes the export as JSON or CSV.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_export(
    export: &RunExport,
    zone: &DisplayZone,
    format: ReportFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        ReportFormat::Json => {
            let document = json!({
                "run_id": export.run_id.to_string(),
                "time_zone": zone.label(),
                "columns": COLUMNS,
                "summary": export.summary.json(),
                "attempts": export.facts.iter().map(|fact| row_json(fact, zone)).collect::<Vec<_>>(),
            });
            serde_json::to_writer_pretty(&mut *out, &document)?;
            writeln!(out)?;
        }
        ReportFormat::Csv => {
            let mut text = csv_line(&COLUMNS.map(str::to_owned));
            for fact in &export.facts {
                text.push_str(&csv_line(&row_cells(fact, zone)));
            }
            out.write_all(text.as_bytes())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
