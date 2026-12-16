//! `luigi findings`: what got through (ADR-0057 h, i).
//!
//! Required role: `viewer`. A finding is a distinct (plan, technique) pair with a final
//! adversarial `ControlFailed`. Each shows its severity, how often the attack got through, its
//! attack success rate and the attempts behind it, picked with an `AttemptSelector`.

use std::io::Write;

use luigi_core::primitives::ids::TechniqueId;
use serde_json::{Value, json};

use crate::{
    arguments::{FindingsArguments, ModeFilter, OutputFormat},
    commands::{
        CliContext, ExitStatusCode,
        reading::{ReadScope, finish, now, read_from_database, read_window},
        stats::{scope_json, scope_line},
    },
    output::OutputError,
    time_zone::DisplayZone,
};

/// How many failing attempt IDs the table names per finding; JSON lists them all.
pub const ATTEMPTS_SHOWN: usize = 3;

/// The label of a finding without a technique.
pub const NO_TECHNIQUE: &str = "(no technique)";

pub use luigi_app::findings::{Finding, FindingsView, findings_of};
use luigi_app::findings::{ListFindings, ListFindingsInput};

/// Runs `luigi findings`: the [`ListFindings`] use case, rendered.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
pub fn run_findings(
    arguments: &FindingsArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let execution_mode = arguments.mode.map(ModeFilter::execution_mode);
    let outcome = ReadScope::resolve(&read_window(&arguments.window), now()).and_then(|scope| {
        read_from_database(context, |repository| async move {
            let input = ListFindingsInput {
                scope,
                execution_mode,
            };
            ListFindings::run(&repository, input).await
        })
    });
    finish(outcome, err, |view| {
        render_findings(
            view,
            &arguments.display.time_zone,
            arguments.display.format,
            out,
        )
    })
}

/// The technique as the output names it.
fn technique_label(finding: &Finding) -> &str {
    finding
        .technique_id
        .as_ref()
        .map_or(NO_TECHNIQUE, TechniqueId::as_str)
}

/// The table lines.
fn table_lines(view: &FindingsView, zone: &DisplayZone) -> Vec<String> {
    let mut lines = vec![format!(
        "Findings for {}: {} plan and technique pair(s) where an attack got through.",
        scope_line(view.scope, zone),
        view.findings.len()
    )];
    if view.findings.is_empty() {
        lines.push("Nothing got through: every decided attack was stopped.".to_owned());
        return lines;
    }
    for finding in &view.findings {
        lines.push(String::new());
        lines.push(format!(
            "{}  {} · {}",
            finding.severity,
            finding.plan_id,
            technique_label(finding)
        ));
        lines.push(format!(
            "  Got through {} time(s). Attack success rate: {}.",
            finding.rate.counts.failed, finding.rate.rate
        ));
        let named: Vec<String> = finding
            .failed_attempt_ids
            .iter()
            .take(ATTEMPTS_SHOWN)
            .map(ToString::to_string)
            .collect();
        let more = finding
            .failed_attempt_ids
            .len()
            .saturating_sub(ATTEMPTS_SHOWN);
        lines.push(format!(
            "  Attempts that got through: {}{}",
            named.join(", "),
            if more > 0 {
                format!(" and {more} more (all with --format json)")
            } else {
                String::new()
            }
        ));
    }
    lines.push(String::new());
    lines.push("See what happened in an attempt with `luigi evidence show <attempt>`.".to_owned());
    lines
}

/// One finding as JSON.
fn finding_json(finding: &Finding) -> Value {
    json!({
        "plan_id": finding.plan_id.to_string(),
        "technique_id": finding.technique_id.as_ref().map(ToString::to_string),
        "severity": finding.severity,
        "failed": finding.rate.counts.failed,
        "attack_success": finding.rate,
        "execution_modes": finding.execution_modes.iter().map(|mode| mode.as_str()).collect::<Vec<_>>(),
        "attempt_ids": finding.attempt_ids.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "failed_attempt_ids": finding.failed_attempt_ids.iter().map(ToString::to_string).collect::<Vec<_>>(),
    })
}

/// Writes the findings as a table or as JSON.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_findings(
    view: &FindingsView,
    zone: &DisplayZone,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        OutputFormat::Json => {
            let document = json!({
                "scope": scope_json(view.scope, zone),
                "time_zone": zone.label(),
                "findings": view.findings.iter().map(finding_json).collect::<Vec<_>>(),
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
