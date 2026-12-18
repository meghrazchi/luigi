//! `luigi runs`: the stored runs, newest first (ADR-0057 h), or one run with
//! `luigi runs <RUN-ID>`, as the MCP tool `get_run` shows it (ADR-0060 g).
//!
//! Required role: `viewer`. Exit codes as for every read command (see
//! [`crate::commands::reading`]).

use std::io::Write;

use luigi_app::{
    running::run_status_name as status_name,
    runs::{GetRun, GetRunInput, ListRuns, ListRunsInput},
};
use luigi_core::{
    execution::sandbox_backend::SandboxBackend,
    ports::stats_repository::{RunListing, StatsRepositoryPort},
};
use serde_json::{Value, json};

use crate::{
    arguments::{OutputFormat, RunsArguments},
    commands::{
        CliContext, ExitStatusCode,
        reading::{ReadCommandError, finish, read_events_from_database, read_from_database},
    },
    output::{OutputError, stat_text::aligned, untrusted::escape_inline},
    time_zone::DisplayZone,
};

/// The use case input of the arguments.
fn list_input(arguments: &RunsArguments) -> ListRunsInput {
    ListRunsInput {
        limit: arguments.limit,
        execution_mode: arguments
            .mode
            .map(crate::arguments::ModeFilter::execution_mode),
        status: arguments
            .status
            .map(crate::arguments::StatusFilter::run_status),
        after_run: None,
    }
}

/// Reads the runs the arguments ask for, through the [`ListRuns`] use case.
///
/// # Errors
///
/// Returns [`ReadCommandError::Stats`] when the limit is above 1000 or the read fails.
pub async fn read_runs<S: StatsRepositoryPort>(
    repository: &S,
    arguments: &RunsArguments,
) -> Result<Vec<RunListing>, ReadCommandError> {
    ListRuns::run(repository, list_input(arguments))
        .await
        .map(|list| list.runs)
}

/// Runs `luigi runs`.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
pub fn run_runs(
    arguments: &RunsArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let zone = &arguments.display.time_zone;
    let format = arguments.display.format;
    if let Some(run_id) = arguments.run_id {
        let outcome = read_events_from_database(context, |repository| async move {
            GetRun::run(&repository, GetRunInput { run_id }).await
        });
        return finish(outcome, err, |listing| {
            render_run(listing, zone, format, out)
        });
    }
    let outcome = read_from_database(context, |repository| async move {
        read_runs(&repository, arguments).await
    });
    finish(outcome, err, |listings| {
        render_runs(listings, zone, format, out)
    })
}

/// Writes one run as a table or as JSON.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_run(
    listing: &RunListing,
    zone: &DisplayZone,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        OutputFormat::Json => {
            let document = json!({
                "time_zone": zone.label(),
                "run": listing_json(listing, zone),
            });
            serde_json::to_writer_pretty(&mut *out, &document)?;
            writeln!(out)?;
            Ok(())
        }
        OutputFormat::Table => render_runs(std::slice::from_ref(listing), zone, format, out),
    }
}

/// One run as JSON.
fn listing_json(listing: &RunListing, zone: &DisplayZone) -> Value {
    json!({
        "run_id": listing.run_id.to_string(),
        "status": status_name(listing.status),
        "execution_mode": listing.execution_mode.as_str(),
        "profile": listing.profile,
        "sandbox_backend": listing.sandbox_backend,
        "trigger": listing.trigger,
        "started_at": listing.started_at.to_string(),
        "started_at_local": zone.format(listing.started_at),
        "finished_at": listing.finished_at.map(|time| time.to_string()),
        "finished_at_local": listing.finished_at.map(|time| zone.format(time)),
        "planned_attempts": listing.planned_attempts,
        "scheduled_attempts": listing.scheduled_attempts,
        "finished_attempts": listing.finished_attempts,
    })
}

/// Writes the runs as a table or as JSON.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_runs(
    listings: &[RunListing],
    zone: &DisplayZone,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        OutputFormat::Json => {
            let document = json!({
                "time_zone": zone.label(),
                "runs": listings.iter().map(|listing| listing_json(listing, zone)).collect::<Vec<_>>(),
            });
            serde_json::to_writer_pretty(&mut *out, &document)?;
            writeln!(out)?;
        }
        OutputFormat::Table => {
            let mut text = String::new();
            if listings.is_empty() {
                text.push_str(
                    "No runs are stored yet. Start one with `luigi demo` or `luigi run --category \
                     21-ai-ml-llm`.\n",
                );
            } else {
                let mut rows = vec![
                    [
                        "Run",
                        "Status",
                        "Mode",
                        "Backend",
                        "Started",
                        "Finished attempts",
                        "Profile",
                    ]
                    .map(str::to_owned)
                    .to_vec(),
                ];
                rows.extend(listings.iter().map(|listing| {
                    vec![
                        listing.run_id.to_string(),
                        status_name(listing.status).to_owned(),
                        listing.execution_mode.as_str().to_owned(),
                        listing
                            .sandbox_backend
                            .map_or("-", SandboxBackend::display_name)
                            .to_owned(),
                        zone.format(listing.started_at),
                        format!(
                            "{} of {} scheduled ({} planned)",
                            listing.finished_attempts,
                            listing.scheduled_attempts,
                            listing.planned_attempts
                        ),
                        escape_inline(&listing.profile),
                    ]
                }));
                for line in aligned(&rows) {
                    text.push_str(&line);
                    text.push('\n');
                }
                text.push_str(
                    "\nSee a run's results with `luigi stats --run <run>`, what got through with \
                     `luigi findings --run <run>`.\n",
                );
            }
            out.write_all(text.as_bytes())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
