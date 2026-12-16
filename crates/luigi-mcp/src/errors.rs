//! The error text of the tools (ADR-0060 h).
//!
//! The use cases word their errors for the CLI: they name flags such as `--catalog-dir` and
//! commands such as `luigi abort`. Over MCP the same errors name tool parameters and tools, and
//! the folders and the database are the server's, set when `luigi mcp` starts. Errors that name
//! no CLI flag or command keep their own text. No error carries text from a target: the use
//! cases build every message from Luigi's own values.

use luigi_app::{
    abort_run::AbortError,
    planning::{
        PlanBuildError,
        resume::{RebuildError, describe_changes},
    },
    reading::ReadError,
    running::{RunError, run_status_name},
};
use luigi_core::{ports::stats_repository::StatsRepositoryError, scenarios::ai_probe::MAX_TRIALS};

/// The MCP text of a run, resume or planning error.
///
/// # Examples
///
/// ```
/// use luigi_app::running::RunError;
/// use luigi_core::primitives::ids::RunId;
///
/// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, 1));
/// let message = luigi_mcp::errors::run_error_message(&RunError::StillDriven { run_id });
/// assert!(message.contains("abort_run"));
/// ```
#[must_use]
pub fn run_error_message(error: &RunError) -> String {
    match error {
        RunError::Catalog(source) => format!(
            "{source}; the plan catalog of this MCP server cannot be read: start `luigi mcp` \
             with --catalog-dir pointing at docs/attacks of the Luigi repository"
        ),
        RunError::Scenarios(source) => format!(
            "{source}; the scenario folder of this MCP server cannot be read: start `luigi mcp` \
             with --scenario-dir pointing at the scenarios folder of the Luigi repository"
        ),
        RunError::InvalidScenarios { count, details } => format!(
            "{count} scenario file(s) of the category are invalid, so nothing ran:\n{details}\n\
             fix them, or start `luigi mcp` with a --scenario-dir of valid scenarios"
        ),
        RunError::Plan(source) => plan_error_message(source),
        RunError::StillDriven { run_id } => format!(
            "run {run_id} is still being driven by another process; stop it with abort_run, or \
             wait until get_run shows it ended"
        ),
        RunError::UnknownRun { run_id } => format!(
            "run {run_id} is not known to this database; check the run_id that run_scenarios \
             returned (get_run shows a stored run) and that the server's LUIGI_DATABASE_URL \
             points at the database the run writes to"
        ),
        RunError::LiveRun { run_id } => format!(
            "run {run_id} is a live run, and live runs are not available over MCP: live mode \
             arrives in Phase 8 with the ADR-0004 guardrails and a human approval; nothing was \
             changed"
        ),
        RunError::RunFinished { run_id, status } => format!(
            "run {run_id} already ended {}, and a finished run is never run again; start a new \
             run with run_scenarios",
            run_status_name(*status)
        ),
        RunError::Rebuild { run_id, source } => format!(
            "run {run_id} cannot be resumed: {}",
            rebuild_error_message(source)
        ),
        other => other.to_string(),
    }
}

/// The MCP text of a plan that cannot be built.
fn plan_error_message(error: &PlanBuildError) -> String {
    match error {
        PlanBuildError::NothingSelected { category } => format!(
            "no scenario of category {category} matches the selection; check category, plans \
             and scenarios (list_plans lists the plans and scenarios of a category)"
        ),
        PlanBuildError::TooManyTrials { trials } => {
            format!("trials {trials} is above the limit of {MAX_TRIALS}; ask for fewer trials")
        }
        PlanBuildError::NotAnAiScenario { scenario_id } => format!(
            "scenario {scenario_id} is not an AI scenario; run_scenarios runs AI scenarios on the \
             loopback fixtures only in this phase, so select category 21-ai-ml-llm"
        ),
        PlanBuildError::PlanNotInCatalog {
            scenario_id,
            plan_id,
        } => format!(
            "scenario {scenario_id} verifies plan {plan_id}, which is not in the catalog of this \
             MCP server; check the scenario's plan_id and the --catalog-dir of `luigi mcp`"
        ),
        other => other.to_string(),
    }
}

/// The MCP text of a run whose resources cannot be rebuilt.
fn rebuild_error_message(error: &RebuildError) -> String {
    match error {
        RebuildError::NothingRecorded => "it stopped before it recorded its scenarios, so they \
                                          cannot be compared with today's manifests; start a new \
                                          run with run_scenarios"
            .to_owned(),
        RebuildError::ScenariosChanged {
            category,
            missing,
            changed,
        } => format!(
            "its scenarios changed since it started ({}); the results of one run must come from \
             one definition of each scenario, so start a new run of category {category} with \
             run_scenarios, or start `luigi mcp` with the --scenario-dir and --catalog-dir the \
             run used",
            describe_changes(missing, changed)
        ),
        RebuildError::Plan(source) => plan_error_message(source),
    }
}

/// The MCP text of a read error.
///
/// # Examples
///
/// ```
/// use luigi_app::reading::ReadError;
/// use luigi_core::primitives::ids::AttemptId;
///
/// let attempt_id = AttemptId::from_ulid(ulid::Ulid::from_parts(1, 1));
/// let message = luigi_mcp::errors::read_error_message(&ReadError::AttemptNotFound { attempt_id });
/// assert!(message.contains("list_findings"));
/// ```
#[must_use]
pub fn read_error_message(error: &ReadError) -> String {
    match error {
        ReadError::Setup(source) => run_error_message(source),
        ReadError::AttemptNotFound { attempt_id }
        | ReadError::Stats(StatsRepositoryError::AttemptNotFound { attempt_id }) => format!(
            "no attempt {attempt_id} is stored; find the attempt IDs of a run with list_findings \
             or export_run_report"
        ),
        ReadError::Stats(StatsRepositoryError::RunNotFound { run_id }) => {
            format!("no run {run_id} is stored; check the run_id that run_scenarios returned")
        }
        ReadError::Window(source) => {
            format!("{source}; use a shorter age for since or until")
        }
        ReadError::Stats(other) => other.to_string(),
        ReadError::MixedModes {
            baseline,
            baseline_mode,
            candidate,
            candidate_mode,
        } => format!(
            "run {baseline} is a {baseline_mode} run and run {candidate} is a {candidate_mode} \
             run; live and sandbox results are not comparable as they are, so set across_modes \
             to compare them anyway with the result labelled"
        ),
    }
}

/// The MCP text of an abort error.
///
/// # Examples
///
/// ```
/// use luigi_app::abort_run::AbortError;
/// use luigi_core::primitives::ids::RunId;
///
/// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, 1));
/// let message = luigi_mcp::errors::abort_error_message(&AbortError::UnknownRun { run_id });
/// assert!(message.contains("run_scenarios"));
/// ```
#[must_use]
pub fn abort_error_message(error: &AbortError) -> String {
    match error {
        AbortError::UnknownRun { run_id } => format!(
            "run {run_id} is not known to this database; check the run_id that run_scenarios \
             returned and that the server's LUIGI_DATABASE_URL points at the database the run \
             writes to"
        ),
        AbortError::Setup(source) => run_error_message(source),
        other => other.to_string(),
    }
}

#[cfg(test)]
mod tests;
