//! `luigi runs`: the stored runs, newest first (ADR-0057 h).
//!
//! Required role: `viewer`. Exit codes as for every read command (see
//! [`crate::commands::reading`]).

use std::io::Write;

use luigi_core::{
    execution::run::RunStatus,
    ports::stats_repository::{RunListFilter, RunListing, StatsRepositoryPort},
};
use serde_json::{Value, json};

use crate::{
    arguments::{OutputFormat, RunsArguments},
    commands::{
        CliContext, ExitStatusCode,
        reading::{ReadCommandError, finish, read_from_database},
    },
    output::{OutputError, stat_text::aligned, untrusted::escape_inline},
    time_zone::DisplayZone,
};

/// The listing filter of the arguments.
fn list_filter(arguments: &RunsArguments) -> RunListFilter {
    RunListFilter {
        limit: arguments.limit,
        execution_mode: arguments
            .mode
            .map(crate::arguments::ModeFilter::execution_mode),
        status: arguments
            .status
            .map(crate::arguments::StatusFilter::run_status),
    }
}

/// Reads the runs the arguments ask for.
///
/// # Errors
///
/// Returns [`ReadCommandError::Stats`] when the limit is above 1000 or the read fails.
pub async fn read_runs<S: StatsRepositoryPort>(
    repository: &S,
    arguments: &RunsArguments,
) -> Result<Vec<RunListing>, ReadCommandError> {
    Ok(repository.list_runs(&list_filter(arguments)).await?)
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
    let outcome = read_from_database(context, |repository| async move {
        read_runs(&repository, arguments).await
    });
    finish(outcome, err, |listings| {
        render_runs(
            listings,
            &arguments.display.time_zone,
            arguments.display.format,
            out,
        )
    })
}

/// The lowercase status name, as the run record stores it.
pub(crate) const fn status_name(status: RunStatus) -> &'static str {
    match status {
        RunStatus::Running => "running",
        RunStatus::Completed => "completed",
        RunStatus::Aborted => "aborted",
        RunStatus::Interrupted => "interrupted",
    }
}

/// One run as JSON.
fn listing_json(listing: &RunListing, zone: &DisplayZone) -> Value {
    json!({
        "run_id": listing.run_id.to_string(),
        "status": status_name(listing.status),
        "execution_mode": listing.execution_mode.as_str(),
        "profile": listing.profile,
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
