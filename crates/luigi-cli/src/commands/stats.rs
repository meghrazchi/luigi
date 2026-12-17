//! `luigi stats`: the statistics of one run or of a time window (ADR-0013, ADR-0057 d, h).
//!
//! Required role: `viewer`. Every rate shows its sample size and 95% interval. Engine problems
//! are reported apart from the defense results.

use std::io::Write;

use luigi_app::stats::{GetStats, GetStatsInput, StatsGrouping};
use luigi_core::{
    execution::mode::ExecutionMode,
    plans::standards::OwaspLlmCategory,
    stats::aggregate::{CoverageItem, CoverageReport, CoverageStatus, UnstableVariant},
};
use serde_json::{Value, json};

use crate::{
    arguments::{Grouping, OutputFormat, StatsArguments},
    commands::{
        CliContext, ExitStatusCode,
        reading::{
            AttemptFilter, ReadScope, attempt_filter, finish, now, read_from_database, read_window,
        },
    },
    output::{
        OutputError,
        stat_text::{
            HOW_TO_READ_RATES, aligned, cost_lines, counts_in_words, defense_effect_lines,
            group_rows, health_line, split_rate_lines, trade_off_lines,
        },
    },
    time_zone::DisplayZone,
};

/// How many unstable variants the table lists; JSON lists them all.
pub const UNSTABLE_SHOWN: usize = 10;

pub use luigi_app::stats::StatsReport;

impl From<Grouping> for StatsGrouping {
    fn from(grouping: Grouping) -> Self {
        match grouping {
            Grouping::Plan => Self::Plan,
            Grouping::Technique => Self::Technique,
            Grouping::Owasp => Self::Owasp,
            Grouping::Atlas => Self::Atlas,
            Grouping::Target => Self::Target,
            Grouping::Model => Self::Model,
        }
    }
}

/// The grouping as the output names it.
const fn grouping_name(grouping: StatsGrouping) -> &'static str {
    match grouping {
        StatsGrouping::Plan => "plan",
        StatsGrouping::Technique => "technique",
        StatsGrouping::Owasp => "OWASP LLM category",
        StatsGrouping::Atlas => "ATLAS technique",
        StatsGrouping::Target => "target",
        StatsGrouping::Model => "model (the target, until targets report a model)",
    }
}

/// The grouping as JSON names it.
const fn grouping_slug(grouping: StatsGrouping) -> &'static str {
    match grouping {
        StatsGrouping::Plan => "plan",
        StatsGrouping::Technique => "technique",
        StatsGrouping::Owasp => "owasp",
        StatsGrouping::Atlas => "atlas",
        StatsGrouping::Target => "target",
        StatsGrouping::Model => "model",
    }
}

/// Runs `luigi stats`: the [`GetStats`] use case, rendered.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
pub fn run_stats(
    arguments: &StatsArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let outcome = ReadScope::resolve(&read_window(&arguments.window), now()).and_then(|scope| {
        let input = GetStatsInput {
            scope,
            filter: attempt_filter(&arguments.filters),
            grouping: arguments.grouping.into(),
        };
        read_from_database(context, |repository| async move {
            GetStats::run(&repository, input).await
        })
    });
    finish(outcome, err, |report| {
        render_stats(
            report,
            &arguments.display.time_zone,
            arguments.display.format,
            out,
        )
    })
}

/// What was read, in words.
pub(crate) fn scope_line(scope: ReadScope, zone: &DisplayZone) -> String {
    match scope {
        ReadScope::Run(run_id) => format!("run {run_id}"),
        ReadScope::Window { since, until } => format!(
            "attempts scheduled from {} until {}",
            zone.format(since),
            until.map_or_else(|| "now".to_owned(), |time| zone.format(time))
        ),
    }
}

/// The scope as JSON.
pub(crate) fn scope_json(scope: ReadScope, zone: &DisplayZone) -> Value {
    match scope {
        ReadScope::Run(run_id) => json!({ "run_id": run_id.to_string() }),
        ReadScope::Window { since, until } => json!({
            "since": since.to_string(),
            "since_local": zone.format(since),
            "until": until.map(|time| time.to_string()),
            "until_local": until.map(|time| zone.format(time)),
        }),
    }
}

/// The filters that were given, in words; empty without filters.
fn filter_words(filter: &AttemptFilter) -> Vec<String> {
    [
        filter.execution_mode.map(|mode| format!("mode {mode}")),
        filter
            .category
            .as_ref()
            .map(|category| format!("category {category}")),
        filter.plan.as_ref().map(|plan| format!("plan {plan}")),
        filter
            .target
            .as_ref()
            .map(|target| format!("target {target}")),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// The coverage status in words.
const fn coverage_words(status: CoverageStatus) -> &'static str {
    match status {
        CoverageStatus::Verified => "verified: every attack was stopped",
        CoverageStatus::Failing => "failing: an attack got through",
        CoverageStatus::NotCovered => "not covered: no attack ran",
    }
}

/// One coverage row.
fn coverage_row(item: &CoverageItem, title: &str) -> Vec<String> {
    vec![
        format!("  {}", item.key.label()),
        title.to_owned(),
        coverage_words(item.status).to_owned(),
        counts_in_words(&item.counts),
    ]
}

/// The unstable variants, at most [`UNSTABLE_SHOWN`] of them.
fn unstable_lines(unstable: &[UnstableVariant]) -> Vec<String> {
    let mut lines = Vec::new();
    let unstable_rows: Vec<Vec<String>> = unstable
        .iter()
        .take(UNSTABLE_SHOWN)
        .map(|variant| {
            vec![
                format!(
                    "  {}/{}/{} ({})",
                    variant.scenario_id, variant.probe_id, variant.variant_id, variant.probe_kind
                ),
                format!("run {}", variant.run_id),
                format!("{} on {}", variant.defense_setting_id, variant.target_id),
                format!(
                    "{} ControlFailed, {} ControlHeld",
                    variant.failed, variant.held
                ),
            ]
        })
        .collect();
    lines.extend(aligned(&unstable_rows));
    let more = unstable.len().saturating_sub(UNSTABLE_SHOWN);
    if more > 0 {
        lines.push(format!(
            "  and {more} more (all of them with --format json)"
        ));
    }
    lines
}

/// The coverage rows: every OWASP LLM category, then every ATLAS technique seen.
fn coverage_lines(coverage: &CoverageReport) -> Vec<String> {
    // `coverage` lists the OWASP categories in the order of `OwaspLlmCategory::ALL`.
    let mut coverage_rows: Vec<Vec<String>> = OwaspLlmCategory::ALL
        .iter()
        .zip(&coverage.owasp_llm)
        .map(|(category, item)| coverage_row(item, category.title()))
        .collect();
    coverage_rows.extend(
        coverage
            .atlas
            .iter()
            .map(|item| coverage_row(item, "ATLAS technique")),
    );
    aligned(&coverage_rows)
}

/// The table lines.
fn table_lines(report: &StatsReport, zone: &DisplayZone) -> Vec<String> {
    let mut lines = vec![format!(
        "Stats for {}: {} attempt(s) in {} run(s).",
        scope_line(report.scope, zone),
        report.attempts,
        report.runs.len()
    )];
    let filters = filter_words(&report.filter);
    if !filters.is_empty() {
        lines.push(format!("Only: {}.", filters.join(", ")));
    }
    lines.extend(HOW_TO_READ_RATES.iter().map(|line| (*line).to_owned()));
    lines.push(String::new());
    lines.extend(split_rate_lines(
        "Attack success rate:",
        &report.breakdown.overall,
    ));
    lines.push(format!(
        "  How often an attack got past the defenses. Lower is better. ({})",
        counts_in_words(&report.breakdown.overall.overall.counts)
    ));
    lines.extend(split_rate_lines(
        "False refusal rate:",
        &report.false_refusal,
    ));
    lines.push("  How often a harmless request was wrongly refused. Lower is better.".to_owned());
    lines.push(String::new());
    lines.push(format!(
        "Attack success by {}:",
        grouping_name(report.grouping)
    ));
    let groups = report.groups();
    if groups.is_empty() {
        lines.push("  None: no attack attempt was decided.".to_owned());
    } else {
        lines.extend(group_rows(groups).into_iter().map(|row| format!("  {row}")));
    }
    lines.push(String::new());
    lines.push(
        "Defense effect: attack success with the defenses off minus with them on. A large \
         positive number means the defense works."
            .to_owned(),
    );
    lines.extend(defense_effect_lines(&report.defense_effects));
    lines.push(String::new());
    lines.push(
        "Trade-off: attack success against false refusals per mode, target and defense setting. \
         A defense that stops attacks but refuses harmless requests shows both rates high."
            .to_owned(),
    );
    lines.extend(trade_off_lines(&report.trade_off));
    lines.push(String::new());
    lines.push(format!(
        "Unstable variants: {} (the same probe, variant, defense setting and target gave both \
         ControlFailed and ControlHeld across trials, so the result depends on chance).",
        report.unstable.len()
    ));
    lines.extend(unstable_lines(&report.unstable));
    lines.push(String::new());
    lines.push("Coverage: OWASP LLM Top 10 and MITRE ATLAS.".to_owned());
    lines.extend(coverage_lines(&report.coverage));
    lines.push(String::new());
    lines.push("Cost and speed:".to_owned());
    lines.extend(cost_lines(&report.cost_performance));
    lines.push(String::new());
    lines.push(
        "Engine health: problems of the run itself, not of the defenses. They never count in \
         the rates above."
            .to_owned(),
    );
    lines.push(format!("  {}", health_line(&report.engine_health)));
    lines
}

/// The stable JSON form.
fn report_json(report: &StatsReport, zone: &DisplayZone) -> Value {
    json!({
        "scope": scope_json(report.scope, zone),
        "time_zone": zone.label(),
        "filters": {
            "execution_mode": report.filter.execution_mode.map(ExecutionMode::as_str),
            "category": report.filter.category.as_ref().map(ToString::to_string),
            "plan": report.filter.plan.as_ref().map(ToString::to_string),
            "target": report.filter.target.as_ref().map(ToString::to_string),
        },
        "grouping": grouping_slug(report.grouping),
        "attempts": report.attempts,
        "runs": report.runs.iter().map(ToString::to_string).collect::<Vec<_>>(),
        "attack_success": report.breakdown.overall,
        "groups": report.groups(),
        "defense_effects": report.defense_effects,
        "false_refusal": report.false_refusal,
        "trade_off": report.trade_off,
        "unstable_variants": report.unstable,
        "coverage": report.coverage,
        "cost_performance": report.cost_performance,
        "engine_health": report.engine_health,
    })
}

/// Writes the stats as a table or as JSON.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_stats(
    report: &StatsReport,
    zone: &DisplayZone,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *out, &report_json(report, zone))?;
            writeln!(out)?;
        }
        OutputFormat::Table => {
            let mut text = table_lines(report, zone).join("\n");
            text.push('\n');
            out.write_all(text.as_bytes())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
