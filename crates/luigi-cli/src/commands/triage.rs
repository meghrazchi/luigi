//! `luigi findings triage <KEY>` and `luigi findings history <KEY>`: what a person decided about
//! a finding (ADR-0066 b).
//!
//! Required roles: `analyst` for `triage`, `viewer` for `history` (ADR-0027). A triage change is
//! an append-only record with the actor, the UTC time and the reason, and an audit record; it
//! never changes run results or statistics. A finding marked `fixed` or `accepted-risk` that got
//! through again later is shown as "seen again". The reason is plain text a person typed; it is
//! shown escaped and never placed in a prompt (ADR-0029).
//!
//! Exit codes: `0` when the change is stored or the history is read, `1` when it is refused or
//! the database fails, `2` for invalid usage.

use std::io::Write;

pub use luigi_app::triage::{TriageChange, TriageChangeError, TriageHistory};
use luigi_app::{
    finding_detail::FindingKey,
    setup::local_actor,
    triage::{
        FindingTriage, GetFindingTriage, GetFindingTriageInput, TriageFinding, TriageFindingInput,
        TriagePorts,
    },
};
use luigi_core::results::triage::{TriageReason, TriageRecord};
use luigi_sandbox::host::instance_ids::SystemIdSource;
use luigi_store::{audit::PgAuditLog, stats::PgStatsRepository, triage::PgFindingTriage};
use serde_json::{Value, json};

use crate::{
    arguments::{FindingsHistoryArguments, FindingsTriageArguments, OutputFormat},
    commands::{
        CHECK_FAILED, CliContext, ExitStatusCode, SUCCESS,
        findings::{seen_again_json, seen_again_line},
        reading::{finish, now, read_with_triage, ready_pool},
    },
    output::OutputError,
    time_zone::DisplayZone,
};

/// Runs `luigi findings triage`: the [`TriageFinding`] use case, rendered.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
pub fn run_findings_triage(
    arguments: &FindingsTriageArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let outcome = triage_input(arguments).and_then(|input| {
        let pool = ready_pool(context).map_err(TriageChangeError::Read)?;
        let stats = PgStatsRepository::new(pool.clone());
        let triage = PgFindingTriage::new(pool.clone());
        let audit = PgAuditLog::new(pool);
        let ports = TriagePorts {
            stats: &stats,
            triage: &triage,
            audit: &audit,
        };
        context.runtime.block_on(TriageFinding::run(
            &ports,
            input,
            local_actor(context.environment),
            now(),
            &SystemIdSource,
        ))
    });
    match outcome {
        Ok(change) => render_triage_change(
            &change,
            &arguments.display.time_zone,
            arguments.display.format,
            out,
        )
        .map(|()| SUCCESS),
        Err(error) => report_triage_failure(&error, err),
    }
}

/// Writes why a triage change was refused and returns `1`.
fn report_triage_failure(
    error: &TriageChangeError,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    writeln!(err, "error: {error}")?;
    Ok(CHECK_FAILED)
}

/// The use case input of the arguments: a finding key and a reason that read.
fn triage_input(
    arguments: &FindingsTriageArguments,
) -> Result<TriageFindingInput, TriageChangeError> {
    let key: FindingKey = arguments
        .finding
        .key
        .parse()
        .map_err(TriageChangeError::Read)?;
    let reason = arguments
        .reason
        .as_deref()
        .map(TriageReason::new)
        .transpose()
        .map_err(TriageChangeError::Rule)?
        .flatten();
    Ok(TriageFindingInput {
        key,
        execution_mode: arguments.finding.mode.execution_mode(),
        state: arguments.state.state(),
        reason,
    })
}

/// Runs `luigi findings history`: the [`GetFindingTriage`] use case, rendered.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
pub fn run_findings_history(
    arguments: &FindingsHistoryArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let execution_mode = arguments.finding.mode.execution_mode();
    let outcome = arguments.finding.key.parse().and_then(|key| {
        read_with_triage(context, |stats, triage| async move {
            GetFindingTriage::run(
                &stats,
                &triage,
                GetFindingTriageInput {
                    key,
                    execution_mode,
                },
            )
            .await
        })
    });
    finish(outcome, err, |history| {
        render_triage_history(
            history,
            &arguments.display.time_zone,
            arguments.display.format,
            out,
        )
    })
}

/// Replaces control characters other than line breaks with their escape, so typed text cannot
/// move the cursor. Line breaks are indented under the first line.
fn plain_text(text: &str) -> String {
    text.chars()
        .map(|character| match character {
            '\n' => "\n      ".to_owned(),
            other if other.is_control() => other.escape_default().collect(),
            other => other.to_string(),
        })
        .collect()
}

/// The table lines of one record.
fn record_lines(record: &TriageRecord, zone: &DisplayZone) -> Vec<String> {
    let mut lines = vec![format!(
        "  {}  {} by {}",
        zone.format(record.recorded_at()),
        record.state(),
        plain_text(record.actor())
    )];
    if let Some(reason) = record.reason() {
        lines.push(format!("    Reason: {}", plain_text(reason.as_str())));
    }
    lines
}

/// One record as JSON, with its local time.
fn record_json(record: &TriageRecord, zone: &DisplayZone) -> Value {
    json!({
        "state": record.state(),
        "execution_mode": record.key().execution_mode,
        "actor": record.actor(),
        "recorded_at": record.recorded_at().to_string(),
        "recorded_at_local": zone.format(record.recorded_at()),
        "reason": record.reason().map(TriageReason::as_str),
    })
}

/// The current triage as JSON.
fn triage_json(triage: &FindingTriage, zone: &DisplayZone) -> Value {
    json!({
        "execution_mode": triage.execution_mode,
        "state": triage.state,
        "seen_again": seen_again_json(triage.seen_again.as_ref(), zone),
    })
}

/// Writes a stored triage change as a table or as JSON.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_triage_change(
    change: &TriageChange,
    zone: &DisplayZone,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        OutputFormat::Table => {
            writeln!(
                out,
                "Finding {} ({}) is now {}.",
                change.finding_key, change.triage.execution_mode, change.triage.state
            )?;
            for line in record_lines(&change.record, zone) {
                writeln!(out, "{line}")?;
            }
            if let Some(seen) = &change.triage.seen_again {
                writeln!(out, "{}", seen_again_line(seen, zone))?;
            }
            writeln!(out, "Audit: record {}", change.audit.sequence.get())?;
            writeln!(
                out,
                "Triage never changes run results or statistics. See the history with `luigi \
                 findings history {}`.",
                change.finding_key
            )?;
        }
        OutputFormat::Json => {
            let document = json!({
                "finding_key": change.finding_key,
                "time_zone": zone.label(),
                "triage": triage_json(&change.triage, zone),
                "record": record_json(&change.record, zone),
                "audit_sequence": change.audit.sequence.get(),
            });
            serde_json::to_writer_pretty(&mut *out, &document)?;
            writeln!(out)?;
        }
    }
    Ok(())
}

/// Writes a finding's triage history as a table or as JSON.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_triage_history(
    history: &TriageHistory,
    zone: &DisplayZone,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        OutputFormat::Table => {
            writeln!(
                out,
                "Finding {} ({}): {}.",
                history.finding_key, history.triage.execution_mode, history.triage.state
            )?;
            if let Some(seen) = &history.triage.seen_again {
                writeln!(out, "{}", seen_again_line(seen, zone))?;
            }
            if history.history.is_empty() {
                writeln!(
                    out,
                    "Nobody has triaged it yet. Change it with `luigi findings triage {} --state \
                     <state>`.",
                    history.finding_key
                )?;
            } else {
                writeln!(out, "History, newest first:")?;
                for record in &history.history {
                    for line in record_lines(record, zone) {
                        writeln!(out, "{line}")?;
                    }
                }
            }
        }
        OutputFormat::Json => {
            let document = json!({
                "finding_key": history.finding_key,
                "time_zone": zone.label(),
                "triage": triage_json(&history.triage, zone),
                "history": history
                    .history
                    .iter()
                    .map(|record| record_json(record, zone))
                    .collect::<Vec<_>>(),
            });
            serde_json::to_writer_pretty(&mut *out, &document)?;
            writeln!(out)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
