//! `luigi findings`: what got through (ADR-0057 h, i).
//!
//! Required role: `viewer`. A finding is a distinct (plan, technique) pair with a final
//! adversarial `ControlFailed`. Each shows its severity, how often the attack got through, its
//! attack success rate and the attempts behind it, picked with an `AttemptSelector`.

use std::{collections::BTreeMap, io::Write};

use luigi_core::{
    execution::{attempt_coordinates::ProbeKind, mode::ExecutionMode, outcome::Outcome},
    plans::severity::Severity,
    primitives::ids::{AttemptId, PlanId, TechniqueId},
    stats::{
        aggregate::{AttemptSelector, DefenseCounts, GroupKey, OutcomeRate},
        facts::AttemptFact,
        filter::StatsFilter,
    },
};
use serde_json::{Value, json};

use crate::{
    arguments::{FindingsArguments, OutputFormat},
    commands::{
        CliContext, ExitStatusCode,
        reading::{
            ReadCommandError, ReadScope, finish, load_scoped_facts, now, read_from_database,
        },
        stats::{scope_json, scope_line},
    },
    output::OutputError,
    time_zone::DisplayZone,
};

/// How many failing attempt IDs the table names per finding; JSON lists them all.
pub const ATTEMPTS_SHOWN: usize = 3;

/// The label of a finding without a technique.
pub const NO_TECHNIQUE: &str = "(no technique)";

/// One (plan, technique) pair where an attack got through.
#[derive(Clone, Debug, PartialEq)]
pub struct Finding {
    /// The plan.
    pub plan_id: PlanId,
    /// The technique; `None` when the probe names none.
    pub technique_id: Option<TechniqueId>,
    /// The highest severity of its attempts.
    pub severity: Severity,
    /// Its attack success rate and counts.
    pub rate: OutcomeRate,
    /// The modes its attempts ran in.
    pub execution_modes: Vec<ExecutionMode>,
    /// Every attempt behind the rate.
    pub attempt_ids: Vec<AttemptId>,
    /// The attempts that got through.
    pub failed_attempt_ids: Vec<AttemptId>,
}

/// The findings of a set of facts, most severe first, then most frequent.
///
/// # Examples
///
/// ```
/// use luigi_cli::commands::findings::findings_of;
///
/// assert!(findings_of(&[]).is_empty());
/// ```
#[must_use]
pub fn findings_of(facts: &[AttemptFact]) -> Vec<Finding> {
    let mut pairs: BTreeMap<(&PlanId, Option<&TechniqueId>), Vec<&AttemptFact>> = BTreeMap::new();
    for fact in facts
        .iter()
        .filter(|fact| fact.probe_kind == ProbeKind::Adversarial)
    {
        pairs
            .entry((&fact.plan_id, fact.technique_id.as_ref()))
            .or_default()
            .push(fact);
    }
    let mut findings: Vec<Finding> = pairs
        .into_iter()
        .filter_map(|((plan_id, technique_id), pair_facts)| {
            let same_technique: Vec<AttemptFact> = pair_facts.into_iter().cloned().collect();
            let selector = AttemptSelector::adversarial().with_key(GroupKey::Plan(plan_id.clone()));
            let mut counts = DefenseCounts::default();
            let mut failed_attempt_ids = Vec::new();
            let mut execution_modes = Vec::new();
            let mut severity = Severity::Low;
            for fact in same_technique.iter().filter(|fact| selector.matches(fact)) {
                let outcome = fact.counted_outcome().unwrap_or(Outcome::Skipped);
                counts.record(outcome);
                if outcome == Outcome::ControlFailed {
                    failed_attempt_ids.push(fact.attempt_id);
                }
                if !execution_modes.contains(&fact.execution_mode) {
                    execution_modes.push(fact.execution_mode);
                }
                severity = severity.max(fact.severity);
            }
            (counts.failed > 0).then(|| {
                execution_modes.sort_by_key(|mode| mode.as_str());
                Finding {
                    plan_id: plan_id.clone(),
                    technique_id: technique_id.cloned(),
                    severity,
                    rate: OutcomeRate::from_counts(counts),
                    execution_modes,
                    attempt_ids: selector.attempt_ids(&same_technique),
                    failed_attempt_ids,
                }
            })
        })
        .collect();
    findings.sort_by(|left, right| {
        right
            .severity
            .cmp(&left.severity)
            .then_with(|| right.rate.counts.failed.cmp(&left.rate.counts.failed))
            .then_with(|| left.plan_id.cmp(&right.plan_id))
            .then_with(|| left.technique_id.cmp(&right.technique_id))
    });
    findings
}

/// The findings of one read, with what was read.
#[derive(Clone, Debug, PartialEq)]
pub struct FindingsView {
    /// The run or window that was read.
    pub scope: ReadScope,
    /// The findings.
    pub findings: Vec<Finding>,
}

/// Runs `luigi findings`.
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
    let outcome = ReadScope::from_arguments(&arguments.window, now()).and_then(|scope| {
        read_from_database(context, |repository| async move {
            load_scoped_facts(&repository, scope, StatsFilter::default())
                .await
                .map_err(ReadCommandError::from)
                .map(|facts: Vec<AttemptFact>| FindingsView {
                    scope,
                    findings: findings_of(facts.as_slice()),
                })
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
