//! `luigi plans`: the defensive plans of the catalog and the scenarios that verify each one, as
//! the MCP tool `list_plans` lists them (ADR-0060 g).
//!
//! Required role: `viewer`. Exit codes: `0` when the plans were listed, `1` when the catalog or
//! the scenario folder cannot be read, `2` for invalid usage or output that cannot be written.

use std::io::Write;

use luigi_app::plans::{ListPlans, ListPlansInput, PlanList};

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
    let input = ListPlansInput {
        sources: arguments.sources.paths(),
        category: arguments.category.clone(),
    };
    match ListPlans::run(&input) {
        Ok(list) => render_plans(&list, arguments.format, out).map(|()| SUCCESS),
        Err(error) => {
            writeln!(err, "error: {error}")?;
            Ok(CHECK_FAILED)
        }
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
                ["Plan", "Severity", "Scenarios", "Title"]
                    .map(str::to_owned)
                    .to_vec(),
            ];
            rows.extend(list.plans.iter().map(|plan| {
                vec![
                    plan.plan_id.to_string(),
                    plan.severity.to_string(),
                    plan.scenario_ids.len().to_string(),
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

#[cfg(test)]
mod tests;
