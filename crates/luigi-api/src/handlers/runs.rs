//! Runs and their attempts: the list, planning and starting sandbox runs, a run's reads,
//! abort and resume, and the attempts with their evidence.
//!
//! A run started here is a sandbox run on the selected backend (ADR-0068 f), planned exactly as
//! `luigi run` plans it, and recorded with the trigger `ui`. It goes on in the background: the answer comes
//! once its start is stored, and `GET /runs/{run_id}/events` follows it.
#![expect(
    clippy::missing_errors_doc,
    reason = "every handler answers its errors as problem details, described in the OpenAPI document"
)]

use axum::{extract::State, http::StatusCode};
use luigi_app::{
    abort_run::{AbortError, AbortRun, AbortRunInput},
    attempts::{GetAttempt, GetAttemptInput, ListAttempts},
    background::{Launch, PreparedWork, StartOutcome},
    evidence::{GetAttemptEvidence, GetAttemptEvidenceInput},
    reading::now,
    report::{ExportRunReport, ExportRunReportInput},
    resume_run::{PlanResume, ResumeRun},
    run_category::{PlanRun, RunCategory},
    run_summary::{GetRunSummary, GetRunSummaryInput},
    running::{run_target::select_backend, session::RunAnnouncement},
    runs::{GetRun, GetRunInput, ListRuns},
    stores::Stores,
};
use luigi_core::{
    execution::{mode::ExecutionMode, sandbox_backend::SandboxBackend},
    ports::stats_repository::RunListing,
    primitives::ids::{AttemptId, RunId},
};
use luigi_sandbox::host::instance_ids::SystemIdSource;
use schemars::JsonSchema;
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use super::{Answer, Shared, connect, json, ok};
use crate::{
    extract::{ApiJson, ApiPath, ApiQuery},
    parameters::{AttemptsQuery, ResumeRequest, RunRequest, RunsQuery},
    problem::{INTERNAL_PROBLEM, Problem},
};

/// A page of runs.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct RunPage {
    /// The runs, newest first.
    pub runs: Vec<RunListing>,
    /// The `cursor` of the next page; `null` on the last page.
    pub next_cursor: Option<RunId>,
}

/// The answer of a started run or resume.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct RunStarted {
    /// The run.
    pub run_id: RunId,
    /// `started` for a new run, `resumed` for a resume.
    pub session: &'static str,
    /// Always `running`: the run goes on in the background.
    pub status: &'static str,
    /// Always `sandbox`.
    pub execution_mode: ExecutionMode,
    /// The sandbox backend the targets run on (ADR-0068 f).
    pub sandbox_backend: SandboxBackend,
    /// How targets run.
    pub isolation: &'static str,
    /// For a new run: the attempts its plan schedules.
    pub scheduled_attempts: Option<u64>,
    /// For a resume: the finished attempts that are kept.
    pub kept_attempts: Option<u64>,
    /// For a resume: the attempts that run again.
    pub requeued_attempts: Option<u64>,
    /// The run's event stream.
    pub events_url: String,
}

impl RunStarted {
    /// The answer for an announced run on `backend`.
    fn announced(announcement: RunAnnouncement, backend: SandboxBackend) -> Self {
        let run_id = announcement.run_id();
        let started = Self {
            run_id,
            session: "started",
            status: "running",
            execution_mode: ExecutionMode::Sandbox,
            sandbox_backend: backend,
            isolation: backend.isolation_label(),
            scheduled_attempts: None,
            kept_attempts: None,
            requeued_attempts: None,
            events_url: format!("{}/runs/{run_id}/events", crate::routes::API_PREFIX),
        };
        match announcement {
            RunAnnouncement::Started {
                scheduled_attempts, ..
            } => Self {
                scheduled_attempts: Some(scheduled_attempts),
                ..started
            },
            RunAnnouncement::Resumed { counts, .. } => Self {
                session: "resumed",
                kept_attempts: Some(counts.kept),
                requeued_attempts: Some(counts.requeued),
                ..started
            },
        }
    }
}

/// The answer of a start on `backend`: 202 once the start is stored, or how the run ended
/// before that.
fn start_answer(outcome: StartOutcome, backend: SandboxBackend) -> Answer {
    match outcome {
        StartOutcome::Started(announcement) => json(
            StatusCode::ACCEPTED,
            &RunStarted::announced(announcement, backend),
        ),
        StartOutcome::Ended(Some(ended)) => match *ended {
            Ok(result) => ok(&result),
            Err(error) => Err(Problem::from_run(&error)),
        },
        StartOutcome::Ended(None) => Err(Problem::new(
            INTERNAL_PROBLEM,
            "the run stopped without a result; check it with GET /api/v1/runs before you retry",
        )),
    }
}

/// Starts prepared work in the background and answers once its start is stored. When the
/// request is dropped first (the client left, or the request timed out), the run is aborted.
async fn start<S: Stores>(state: &Shared<S>, work: PreparedWork) -> Answer {
    let supervisor = &state.supervisor;
    let backend = work.sandbox_backend();
    let run_token = supervisor.run_token();
    let abort_on_drop = run_token.clone().drop_guard();
    let outcome = supervisor
        .start(Launch {
            work,
            start_target: state.start_target,
            observer: None,
            run_token,
            request_token: CancellationToken::new(),
        })
        .await;
    abort_on_drop.disarm();
    start_answer(outcome, backend)
}

/// `GET /runs`.
pub async fn list_runs<S: Stores>(
    State(state): State<Shared<S>>,
    ApiQuery(query): ApiQuery<RunsQuery>,
) -> Answer {
    let input = query.input()?;
    let limit = usize::try_from(input.limit.get()).unwrap_or(usize::MAX);
    let connected = connect(&state).await?;
    let listed = ListRuns::run(connected.stats, input)
        .await
        .map_err(Problem::from)?;
    let next_cursor = listed
        .runs
        .last()
        .filter(|_| listed.runs.len() == limit)
        .map(|last| last.run_id);
    ok(&RunPage {
        runs: listed.runs,
        next_cursor,
    })
}

/// `POST /runs/plan`.
pub async fn plan_run<S: Stores>(
    State(state): State<Shared<S>>,
    ApiJson(request): ApiJson<RunRequest>,
) -> Answer {
    PlanRun::run(
        &request.input(&state.sources),
        &*state.environment,
        &SystemIdSource,
    )
    .map_err(Problem::from)
    .and_then(|planned| ok(&planned))
}

/// `POST /runs`.
pub async fn start_run<S: Stores>(
    State(state): State<Shared<S>>,
    ApiJson(request): ApiJson<RunRequest>,
) -> Answer {
    let prepared = RunCategory::prepare(&request.input(&state.sources), &*state.environment)
        .map_err(Problem::from)?;
    start(&state, PreparedWork::Run(Box::new(prepared))).await
}

/// `GET /runs/{run_id}`.
pub async fn get_run<S: Stores>(
    State(state): State<Shared<S>>,
    ApiPath(run_id): ApiPath<RunId>,
) -> Answer {
    let connected = connect(&state).await?;
    GetRun::run(connected.runs, GetRunInput { run_id })
        .await
        .map_err(Problem::from)
        .and_then(|listing| ok(&listing))
}

/// `GET /runs/{run_id}/summary`.
pub async fn get_run_summary<S: Stores>(
    State(state): State<Shared<S>>,
    ApiPath(run_id): ApiPath<RunId>,
) -> Answer {
    let connected = connect(&state).await?;
    GetRunSummary::run(connected.stats, GetRunSummaryInput { run_id })
        .await
        .map_err(Problem::from)
        .and_then(|summary| ok(&summary))
}

/// `GET /runs/{run_id}/report`.
pub async fn export_run_report<S: Stores>(
    State(state): State<Shared<S>>,
    ApiPath(run_id): ApiPath<RunId>,
) -> Answer {
    let connected = connect(&state).await?;
    ExportRunReport::run(connected.stats, ExportRunReportInput { run_id })
        .await
        .map_err(Problem::from)
        .and_then(|report| ok(&report))
}

/// `POST /runs/{run_id}/abort`, as the local user; the request is audited.
pub async fn abort_run<S: Stores>(
    State(state): State<Shared<S>>,
    ApiPath(run_id): ApiPath<RunId>,
) -> Answer {
    let outcome = match state.stores.connect().await {
        Ok(connected) => {
            AbortRun::run(
                connected.abort,
                AbortRunInput { run_id },
                state.actor(),
                now(),
                &SystemIdSource,
            )
            .await
        }
        Err(error) => Err(AbortError::Setup(error)),
    };
    outcome
        .map_err(Problem::from)
        .and_then(|receipt| ok(&receipt))
}

/// `POST /runs/{run_id}/resume/plan`.
pub async fn plan_resume<S: Stores>(
    State(state): State<Shared<S>>,
    ApiPath(run_id): ApiPath<RunId>,
    ApiJson(request): ApiJson<ResumeRequest>,
) -> Answer {
    let input = request.input(run_id, &state.sources);
    let backend = select_backend(&*state.environment).map_err(Problem::from)?;
    let connected = connect(&state).await?;
    PlanResume::run(
        connected.runs,
        connected.locks,
        &input,
        backend,
        &SystemIdSource,
    )
    .await
    .map_err(Problem::from)
    .and_then(|planned| ok(&planned))
}

/// `POST /runs/{run_id}/resume`.
pub async fn resume_run<S: Stores>(
    State(state): State<Shared<S>>,
    ApiPath(run_id): ApiPath<RunId>,
    ApiJson(request): ApiJson<ResumeRequest>,
) -> Answer {
    let prepared = ResumeRun::prepare(request.input(run_id, &state.sources), &*state.environment)
        .map_err(Problem::from)?;
    start(&state, PreparedWork::Resume(Box::new(prepared))).await
}

/// `GET /runs/{run_id}/attempts`.
pub async fn list_attempts<S: Stores>(
    State(state): State<Shared<S>>,
    ApiPath(run_id): ApiPath<RunId>,
    ApiQuery(query): ApiQuery<AttemptsQuery>,
) -> Answer {
    let connected = connect(&state).await?;
    ListAttempts::run(connected.stats, query.input(run_id))
        .await
        .map_err(Problem::from)
        .and_then(|page| ok(&page))
}

/// `GET /attempts/{attempt_id}`.
pub async fn get_attempt<S: Stores>(
    State(state): State<Shared<S>>,
    ApiPath(attempt_id): ApiPath<AttemptId>,
) -> Answer {
    let connected = connect(&state).await?;
    GetAttempt::run(connected.stats, GetAttemptInput { attempt_id })
        .await
        .map_err(Problem::from)
        .and_then(|detail| ok(&detail))
}

/// `GET /attempts/{attempt_id}/evidence`: target text is marked untrusted, and sealed live
/// evidence opens only with the server's evidence keys.
pub async fn get_attempt_evidence<S: Stores>(
    State(state): State<Shared<S>>,
    ApiPath(attempt_id): ApiPath<AttemptId>,
) -> Answer {
    let connected = connect(&state).await?;
    GetAttemptEvidence::run(
        connected.stats,
        GetAttemptEvidenceInput { attempt_id },
        &state.live.evidence_keys,
    )
    .await
    .map_err(Problem::from)
    .and_then(|evidence| ok(&evidence))
}

#[cfg(test)]
mod tests;
