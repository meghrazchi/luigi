//! `luigi plans`: the defensive plans of the catalog and the scenarios that verify each one.
//!
//! The list is what the MCP tool `list_plans` returns (ADR-0060 g); `luigi plans <plan-id>`
//! prints one plan's text, as `get_plan_text` returns it (ADR-0066 d).
//!
//! Required role: `viewer`. Exit codes: `0` when the plans were listed, `1` when the catalog or
//! the scenario folder cannot be read, `2` for invalid usage or output that cannot be written.

use std::io::Write;

use luigi_app::plans::{
    GetPlanInput, GetPlanText, ListPlans, ListPlansInput, PlanEntry, PlanList, StandardsMapping,
};

pub use self::plan_text::render_plan_text;
use crate::{
    arguments::{OutputFormat, PlansArguments},
    commands::{CHECK_FAILED, ExitStatusCode, SUCCESS},
    output::{OutputError, stat_text::aligned},
};

/// Runs `luigi plans`.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
pub fn run_plans(
    arguments: &PlansArguments,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let sources = arguments.sources.paths();
    let listed = match arguments.plan_id.clone() {
        Some(plan_id) => GetPlanText::run(&GetPlanInput { sources, plan_id })
            .map(|view| render_plan_text(&view, arguments.format, out)),
        None => ListPlans::run(&ListPlansInput {
            sources,
            category: arguments.category.clone(),
        })
        .map(|list| render_plans(&list, arguments.format, out)),
    };
    match listed {
        Ok(rendered) => rendered.map(|()| SUCCESS),
        Err(error) => {
            writeln!(err, "error: {error}")?;
            Ok(CHECK_FAILED)
        }
    }
}

/// The OWASP LLM codes of a plan, `unmapped` for a plan without standards codes, or `-`.
fn owasp_cell(plan: &PlanEntry) -> String {
    match plan.standards_mapping {
        StandardsMapping::Unmapped => "unmapped".to_owned(),
        StandardsMapping::Mapped => joined_or_dash(plan.owasp_llm.iter().map(ToString::to_string)),
    }
}

/// The MITRE ATLAS techniques of a plan, or `-`.
fn atlas_cell(plan: &PlanEntry) -> String {
    joined_or_dash(plan.atlas_techniques.iter().map(ToString::to_string))
}

/// The codes joined with commas, or `-` when there are none.
fn joined_or_dash(codes: impl Iterator<Item = String>) -> String {
    let joined = codes.collect::<Vec<_>>().join(",");
    if joined.is_empty() {
        "-".to_owned()
    } else {
        joined
    }
}

/// Writes the plans as a table or as JSON.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_plans(
    list: &PlanList,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *out, list)?;
            writeln!(out)?;
        }
        OutputFormat::Table => {
            let mut rows = vec![
                [
                    "Plan",
                    "Severity",
                    "Scenarios",
                    "OWASP LLM",
                    "ATLAS",
                    "Title",
                ]
                .map(str::to_owned)
                .to_vec(),
            ];
            rows.extend(list.plans.iter().map(|plan| {
                vec![
                    plan.plan_id.to_string(),
                    plan.severity.to_string(),
                    plan.scenario_ids.len().to_string(),
                    owasp_cell(plan),
                    atlas_cell(plan),
                    plan.title.clone(),
                ]
            }));
            let mut text = String::new();
            for line in aligned(&rows) {
                text.push_str(&line);
                text.push('\n');
            }
            out.write_all(text.as_bytes())?;
            let verified = list
                .plans
                .iter()
                .filter(|plan| !plan.scenario_ids.is_empty())
                .count();
            writeln!(
                out,
                "\n{} plans, {verified} with scenarios. Run a category with `luigi run --category \
                 <category>`.",
                list.plans.len()
            )?;
            if list.invalid_scenario_files > 0 {
                writeln!(
                    out,
                    "{} scenario file(s) failed to load and are not listed.",
                    list.invalid_scenario_files
                )?;
            }
        }
    }
    Ok(())
}

mod plan_text;

#[cfg(test)]
mod tests;
