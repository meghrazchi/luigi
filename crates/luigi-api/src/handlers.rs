//! One handler per route. A handler reads its request, runs exactly one `luigi-app` use case
//! and answers with its output as JSON, or with a problem (ADR-0065).

pub mod catalog;
pub mod live;
pub mod meta;
pub mod reads;
pub mod runs;
pub mod targets;

use std::sync::Arc;

use axum::{
    Json,
    http::StatusCode,
    response::{IntoResponse, Response},
    routing::{MethodRouter, get, post},
};
use luigi_app::stores::{Connected, Stores};
use serde::Serialize;

use crate::{events, problem::Problem, routes::Route, state::ApiState};

/// The state every handler reads.
pub type Shared<S> = Arc<ApiState<S>>;

/// What a handler answers.
pub type Answer = Result<Response, Problem>;

/// `output` as JSON with `status`.
///
/// # Errors
///
/// None; the result type matches the handlers'.
pub fn json<T: Serialize>(status: StatusCode, output: &T) -> Answer {
    Ok((status, Json(output)).into_response())
}

/// `output` as JSON with 200.
///
/// # Errors
///
/// None; the result type matches the handlers'.
pub fn ok<T: Serialize>(output: &T) -> Answer {
    json(StatusCode::OK, output)
}

/// The stores, connected; a database that is not ready is a problem.
///
/// # Errors
///
/// The [`Problem`] of the connection's error.
pub async fn connect<S: Stores>(state: &ApiState<S>) -> Result<Connected<'_, S>, Problem> {
    state.stores.connect().await.map_err(Problem::from)
}

/// The method router of `route`: its handler for its method.
pub fn method_router<S: Stores>(route: Route) -> MethodRouter<Shared<S>> {
    match route {
        Route::Health => get(meta::health),
        Route::Version => get(meta::version),
        Route::Session => get(meta::session::<S>),
        Route::OpenApi => get(meta::openapi),
        Route::Metrics => get(meta::metrics::<S>),
        Route::ListCategories => get(catalog::list_categories::<S>),
        Route::ListPlans => get(catalog::list_plans::<S>),
        Route::GetPlan => get(catalog::get_plan::<S>),
        Route::GetPlanText => get(catalog::get_plan_text::<S>),
        Route::ListRuns => get(runs::list_runs::<S>),
        Route::PlanRun => post(runs::plan_run::<S>),
        Route::StartRun => post(runs::start_run::<S>),
        Route::GetRun => get(runs::get_run::<S>),
        Route::GetRunSummary => get(runs::get_run_summary::<S>),
        Route::ExportRunReport => get(runs::export_run_report::<S>),
        Route::WatchRunEvents => get(events::watch_run_events::<S>),
        Route::AbortRun => post(runs::abort_run::<S>),
        Route::PlanResume => post(runs::plan_resume::<S>),
        Route::ResumeRun => post(runs::resume_run::<S>),
        Route::ListAttempts => get(runs::list_attempts::<S>),
        Route::GetAttempt => get(runs::get_attempt::<S>),
        Route::GetAttemptEvidence => get(runs::get_attempt_evidence::<S>),
        Route::GetStats => get(reads::get_stats::<S>),
        Route::GetAsrMatrix => get(reads::get_asr_matrix::<S>),
        Route::GetTopTechniques => get(reads::get_top_techniques::<S>),
        Route::GetCoverage => get(reads::get_coverage::<S>),
        Route::CompareRuns => get(reads::compare_runs::<S>),
        Route::ListFindings => get(reads::list_findings::<S>),
        Route::GetFinding => get(reads::get_finding::<S>),
        Route::GetFindingTriage => get(reads::get_finding_triage::<S>),
        Route::TriageFinding => post(reads::triage_finding::<S>),
        Route::ListTargets => get(targets::list_targets::<S>),
        Route::GetTarget => get(targets::get_target::<S>),
        Route::AddTarget => post(targets::add_target::<S>),
        Route::CheckTarget => post(targets::check_target::<S>),
        Route::CreateCanaries => post(targets::create_canaries::<S>),
        Route::PlanLiveRun => post(live::plan_live_run::<S>),
        Route::StartLiveRun => post(live::start_live_run::<S>),
        Route::ListAuditRecords => get(reads::list_audit_records::<S>),
    }
}
