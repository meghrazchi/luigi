//! The route table: every route of `/api/v1` with its method, path, operation ID, tag and
//! required role (ADR-0027, ADR-0065).
//!
//! The router, the role check, the metrics labels and the `OpenAPI` document all read this
//! table, so a route cannot exist without a declared role. A use case's route takes the role
//! the use case declares.

use axum::http::Method;
use luigi_app::{
    abort_run::AbortRun,
    aggregates::{GetAsrMatrix, GetCoverage, GetTopTechniques},
    attempts::{GetAttempt, ListAttempts},
    audit_trail::ListAuditRecords,
    compare::CompareRuns,
    evidence::GetAttemptEvidence,
    finding_detail::GetFinding,
    findings::ListFindings,
    live::{
        onboarding::{AddTarget, CheckTarget, CreateCanaries},
        run::{PlanLiveRun, RunLive},
        targets::{GetTarget, ListTargets},
    },
    plans::{GetPlan, GetPlanText, ListCategories, ListPlans},
    report::ExportRunReport,
    resume_run::{PlanResume, ResumeRun},
    roles::{RequiredRole, UseCase},
    run_category::{PlanRun, RunCategory},
    run_feed::WatchRunEvents,
    run_summary::GetRunSummary,
    runs::{GetRun, ListRuns},
    stats::GetStats,
    triage::{GetFindingTriage, TriageFinding},
};

/// The prefix of every API path.
pub const API_PREFIX: &str = "/api/v1";

/// One route of the API.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Route {
    /// `GET /health`.
    Health,
    /// `GET /version`.
    Version,
    /// `GET /session`.
    Session,
    /// `GET /openapi.json`.
    OpenApi,
    /// `GET /metrics`.
    Metrics,
    /// `GET /catalog/categories`.
    ListCategories,
    /// `GET /catalog/plans`.
    ListPlans,
    /// `GET /catalog/plans/{category}/{plan}`.
    GetPlan,
    /// `GET /catalog/plans/{category}/{plan}/text`.
    GetPlanText,
    /// `GET /runs`.
    ListRuns,
    /// `POST /runs/plan`.
    PlanRun,
    /// `POST /runs`.
    StartRun,
    /// `GET /runs/{run_id}`.
    GetRun,
    /// `GET /runs/{run_id}/summary`.
    GetRunSummary,
    /// `GET /runs/{run_id}/report`.
    ExportRunReport,
    /// `GET /runs/{run_id}/events`.
    WatchRunEvents,
    /// `POST /runs/{run_id}/abort`.
    AbortRun,
    /// `POST /runs/{run_id}/resume/plan`.
    PlanResume,
    /// `POST /runs/{run_id}/resume`.
    ResumeRun,
    /// `GET /runs/{run_id}/attempts`.
    ListAttempts,
    /// `GET /attempts/{attempt_id}`.
    GetAttempt,
    /// `GET /attempts/{attempt_id}/evidence`.
    GetAttemptEvidence,
    /// `GET /stats`.
    GetStats,
    /// `GET /stats/asr-matrix`.
    GetAsrMatrix,
    /// `GET /stats/top-techniques`.
    GetTopTechniques,
    /// `GET /coverage`.
    GetCoverage,
    /// `GET /compare`.
    CompareRuns,
    /// `GET /findings`.
    ListFindings,
    /// `GET /findings/{finding_key}`.
    GetFinding,
    /// `GET /findings/{finding_key}/triage`.
    GetFindingTriage,
    /// `POST /findings/{finding_key}/triage`.
    TriageFinding,
    /// `GET /targets`.
    ListTargets,
    /// `GET /targets/{target_id}`.
    GetTarget,
    /// `POST /targets`.
    AddTarget,
    /// `POST /targets/{target_id}/check`.
    CheckTarget,
    /// `POST /targets/{target_id}/canaries`.
    CreateCanaries,
    /// `POST /live-runs/plan`.
    PlanLiveRun,
    /// `POST /live-runs`.
    StartLiveRun,
    /// `GET /audit`.
    ListAuditRecords,
}

/// What a route is about, for grouping in the `OpenAPI` document.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Tag {
    /// The server itself.
    Server,
    /// Plans and categories.
    Catalog,
    /// Runs and their attempts.
    Runs,
    /// Statistics, coverage and comparisons.
    Stats,
    /// Findings.
    Findings,
    /// Live targets.
    Targets,
    /// Live runs.
    Live,
    /// The audit log.
    Audit,
}

impl Tag {
    /// Every tag, in document order.
    pub const ALL: [Self; 8] = [
        Self::Server,
        Self::Catalog,
        Self::Runs,
        Self::Stats,
        Self::Findings,
        Self::Targets,
        Self::Live,
        Self::Audit,
    ];

    /// The tag's name.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Server => "server",
            Self::Catalog => "catalog",
            Self::Runs => "runs",
            Self::Stats => "stats",
            Self::Findings => "findings",
            Self::Targets => "targets",
            Self::Live => "live",
            Self::Audit => "audit",
        }
    }

    /// What it covers.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::Server => "Health, version, session, metrics and this document.",
            Self::Catalog => "The attack plans and scenarios the server reads.",
            Self::Runs => "Sandbox runs, their attempts and their event stream.",
            Self::Stats => "Statistics with sample sizes and confidence intervals.",
            Self::Findings => "Findings grouped by plan and technique, and their triage.",
            Self::Targets => "Live targets of the scope file (no secrets).",
            Self::Live => "Live dry runs; the API never confirms or starts a live run.",
            Self::Audit => "The tamper-evident audit log.",
        }
    }
}

impl Route {
    /// Every route, in document order.
    pub const ALL: [Self; 39] = [
        Self::Health,
        Self::Version,
        Self::Session,
        Self::OpenApi,
        Self::Metrics,
        Self::ListCategories,
        Self::ListPlans,
        Self::GetPlan,
        Self::GetPlanText,
        Self::ListRuns,
        Self::PlanRun,
        Self::StartRun,
        Self::GetRun,
        Self::GetRunSummary,
        Self::ExportRunReport,
        Self::WatchRunEvents,
        Self::AbortRun,
        Self::PlanResume,
        Self::ResumeRun,
        Self::ListAttempts,
        Self::GetAttempt,
        Self::GetAttemptEvidence,
        Self::GetStats,
        Self::GetAsrMatrix,
        Self::GetTopTechniques,
        Self::GetCoverage,
        Self::CompareRuns,
        Self::ListFindings,
        Self::GetFinding,
        Self::GetFindingTriage,
        Self::TriageFinding,
        Self::ListTargets,
        Self::GetTarget,
        Self::AddTarget,
        Self::CheckTarget,
        Self::CreateCanaries,
        Self::PlanLiveRun,
        Self::StartLiveRun,
        Self::ListAuditRecords,
    ];

    /// Whether the route changes state: it is a `POST`.
    #[must_use]
    pub const fn is_write(self) -> bool {
        matches!(
            self,
            Self::PlanRun
                | Self::StartRun
                | Self::AbortRun
                | Self::PlanResume
                | Self::ResumeRun
                | Self::AddTarget
                | Self::CheckTarget
                | Self::CreateCanaries
                | Self::PlanLiveRun
                | Self::StartLiveRun
                | Self::TriageFinding
        )
    }

    /// The HTTP method.
    #[must_use]
    pub const fn method(self) -> Method {
        if self.is_write() {
            Method::POST
        } else {
            Method::GET
        }
    }

    /// The path under [`API_PREFIX`], with `{name}` for each path parameter.
    #[must_use]
    pub const fn path(self) -> &'static str {
        match self {
            Self::Health => "/health",
            Self::Version => "/version",
            Self::Session => "/session",
            Self::OpenApi => "/openapi.json",
            Self::Metrics => "/metrics",
            Self::ListCategories => "/catalog/categories",
            Self::ListPlans => "/catalog/plans",
            Self::GetPlan => "/catalog/plans/{category}/{plan}",
            Self::GetPlanText => "/catalog/plans/{category}/{plan}/text",
            Self::ListRuns | Self::StartRun => "/runs",
            Self::PlanRun => "/runs/plan",
            Self::GetRun => "/runs/{run_id}",
            Self::GetRunSummary => "/runs/{run_id}/summary",
            Self::ExportRunReport => "/runs/{run_id}/report",
            Self::WatchRunEvents => "/runs/{run_id}/events",
            Self::AbortRun => "/runs/{run_id}/abort",
            Self::PlanResume => "/runs/{run_id}/resume/plan",
            Self::ResumeRun => "/runs/{run_id}/resume",
            Self::ListAttempts => "/runs/{run_id}/attempts",
            Self::GetAttempt => "/attempts/{attempt_id}",
            Self::GetAttemptEvidence => "/attempts/{attempt_id}/evidence",
            Self::GetStats => "/stats",
            Self::GetAsrMatrix => "/stats/asr-matrix",
            Self::GetTopTechniques => "/stats/top-techniques",
            Self::GetCoverage => "/coverage",
            Self::CompareRuns => "/compare",
            Self::ListFindings => "/findings",
            Self::GetFinding => "/findings/{finding_key}",
            Self::GetFindingTriage | Self::TriageFinding => "/findings/{finding_key}/triage",
            Self::ListTargets | Self::AddTarget => "/targets",
            Self::GetTarget => "/targets/{target_id}",
            Self::CheckTarget => "/targets/{target_id}/check",
            Self::CreateCanaries => "/targets/{target_id}/canaries",
            Self::PlanLiveRun => "/live-runs/plan",
            Self::StartLiveRun => "/live-runs",
            Self::ListAuditRecords => "/audit",
        }
    }

    /// The full path, with [`API_PREFIX`].
    #[must_use]
    pub fn full_path(self) -> String {
        format!("{API_PREFIX}{}", self.path())
    }

    /// The names of the path parameters, in order.
    #[must_use]
    pub fn path_parameters(self) -> Vec<&'static str> {
        self.path()
            .split('/')
            .filter_map(|segment| segment.strip_prefix('{'))
            .filter_map(|segment| segment.strip_suffix('}'))
            .collect()
    }

    /// The `OpenAPI` operation ID: the use case's name where the route runs one.
    #[must_use]
    pub const fn operation_id(self) -> &'static str {
        match self {
            Self::Health => "get_health",
            Self::Version => "get_version",
            Self::Session => "get_session",
            Self::OpenApi => "get_openapi",
            Self::Metrics => "get_metrics",
            Self::ListCategories => ListCategories::NAME,
            Self::ListPlans => ListPlans::NAME,
            Self::GetPlan => GetPlan::NAME,
            Self::GetPlanText => GetPlanText::NAME,
            Self::ListRuns => ListRuns::NAME,
            Self::PlanRun => "plan_run",
            Self::StartRun => "start_run",
            Self::GetRun => GetRun::NAME,
            Self::GetRunSummary => GetRunSummary::NAME,
            Self::ExportRunReport => ExportRunReport::NAME,
            Self::WatchRunEvents => WatchRunEvents::NAME,
            Self::AbortRun => AbortRun::NAME,
            Self::PlanResume => "plan_resume",
            Self::ResumeRun => ResumeRun::NAME,
            Self::ListAttempts => ListAttempts::NAME,
            Self::GetAttempt => GetAttempt::NAME,
            Self::GetAttemptEvidence => GetAttemptEvidence::NAME,
            Self::GetStats => GetStats::NAME,
            Self::GetAsrMatrix => GetAsrMatrix::NAME,
            Self::GetTopTechniques => GetTopTechniques::NAME,
            Self::GetCoverage => GetCoverage::NAME,
            Self::CompareRuns => CompareRuns::NAME,
            Self::ListFindings => ListFindings::NAME,
            Self::GetFinding => GetFinding::NAME,
            Self::GetFindingTriage => GetFindingTriage::NAME,
            Self::TriageFinding => TriageFinding::NAME,
            Self::ListTargets => ListTargets::NAME,
            Self::GetTarget => GetTarget::NAME,
            Self::AddTarget => AddTarget::NAME,
            Self::CheckTarget => CheckTarget::NAME,
            Self::CreateCanaries => CreateCanaries::NAME,
            Self::PlanLiveRun => "plan_live_run",
            Self::StartLiveRun => "start_live_run",
            Self::ListAuditRecords => ListAuditRecords::NAME,
        }
    }

    /// The role a caller needs: the use case's own role where the route runs one.
    #[must_use]
    pub const fn required_role(self) -> RequiredRole {
        match self {
            Self::Health | Self::Version | Self::Session | Self::OpenApi => RequiredRole::Viewer,
            Self::Metrics => RequiredRole::Admin,
            Self::ListCategories => ListCategories::REQUIRED_ROLE,
            Self::ListPlans => ListPlans::REQUIRED_ROLE,
            Self::GetPlan => GetPlan::REQUIRED_ROLE,
            Self::GetPlanText => GetPlanText::REQUIRED_ROLE,
            Self::ListRuns => ListRuns::REQUIRED_ROLE,
            Self::PlanRun => PlanRun::REQUIRED_ROLE,
            Self::StartRun => RunCategory::REQUIRED_ROLE,
            Self::GetRun => GetRun::REQUIRED_ROLE,
            Self::GetRunSummary => GetRunSummary::REQUIRED_ROLE,
            Self::ExportRunReport => ExportRunReport::REQUIRED_ROLE,
            Self::WatchRunEvents => WatchRunEvents::REQUIRED_ROLE,
            Self::AbortRun => AbortRun::REQUIRED_ROLE,
            Self::PlanResume => PlanResume::REQUIRED_ROLE,
            Self::ResumeRun => ResumeRun::REQUIRED_ROLE,
            Self::ListAttempts => ListAttempts::REQUIRED_ROLE,
            Self::GetAttempt => GetAttempt::REQUIRED_ROLE,
            Self::GetAttemptEvidence => GetAttemptEvidence::REQUIRED_ROLE,
            Self::GetStats => GetStats::REQUIRED_ROLE,
            Self::GetAsrMatrix => GetAsrMatrix::REQUIRED_ROLE,
            Self::GetTopTechniques => GetTopTechniques::REQUIRED_ROLE,
            Self::GetCoverage => GetCoverage::REQUIRED_ROLE,
            Self::CompareRuns => CompareRuns::REQUIRED_ROLE,
            Self::ListFindings => ListFindings::REQUIRED_ROLE,
            Self::GetFinding => GetFinding::REQUIRED_ROLE,
            Self::GetFindingTriage => GetFindingTriage::REQUIRED_ROLE,
            Self::TriageFinding => TriageFinding::REQUIRED_ROLE,
            Self::ListTargets => ListTargets::REQUIRED_ROLE,
            Self::GetTarget => GetTarget::REQUIRED_ROLE,
            Self::AddTarget => AddTarget::REQUIRED_ROLE,
            Self::CheckTarget => CheckTarget::REQUIRED_ROLE,
            Self::CreateCanaries => CreateCanaries::REQUIRED_ROLE,
            Self::PlanLiveRun => PlanLiveRun::REQUIRED_ROLE,
            Self::StartLiveRun => RunLive::REQUIRED_ROLE,
            Self::ListAuditRecords => ListAuditRecords::REQUIRED_ROLE,
        }
    }

    /// The group of the route.
    #[must_use]
    pub const fn tag(self) -> Tag {
        match self {
            Self::Health | Self::Version | Self::Session | Self::OpenApi | Self::Metrics => {
                Tag::Server
            }
            Self::ListCategories | Self::ListPlans | Self::GetPlan | Self::GetPlanText => {
                Tag::Catalog
            }
            Self::ListRuns
            | Self::PlanRun
            | Self::StartRun
            | Self::GetRun
            | Self::GetRunSummary
            | Self::ExportRunReport
            | Self::WatchRunEvents
            | Self::AbortRun
            | Self::PlanResume
            | Self::ResumeRun
            | Self::ListAttempts
            | Self::GetAttempt
            | Self::GetAttemptEvidence => Tag::Runs,
            Self::GetStats
            | Self::GetAsrMatrix
            | Self::GetTopTechniques
            | Self::GetCoverage
            | Self::CompareRuns => Tag::Stats,
            Self::ListFindings
            | Self::GetFinding
            | Self::GetFindingTriage
            | Self::TriageFinding => Tag::Findings,
            Self::ListTargets
            | Self::GetTarget
            | Self::AddTarget
            | Self::CheckTarget
            | Self::CreateCanaries => Tag::Targets,
            Self::PlanLiveRun | Self::StartLiveRun => Tag::Live,
            Self::ListAuditRecords => Tag::Audit,
        }
    }

    /// One line on what the route does.
    #[must_use]
    pub const fn summary(self) -> &'static str {
        match self {
            Self::Health => "Whether the server answers.",
            Self::Version => "The Luigi and API versions.",
            Self::Session => "Who the server acts for, its roles and what live mode allows.",
            Self::OpenApi => "This OpenAPI 3.1 document.",
            Self::Metrics => "Request counts and latencies as OpenMetrics text.",
            Self::ListCategories => "The categories of the catalog with plan and scenario counts.",
            Self::ListPlans => "The plans of the catalog, of one category when given.",
            Self::GetPlan => "One plan of the catalog.",
            Self::GetPlanText => "A plan's sections as structured plain text, never HTML.",
            Self::ListRuns => "Stored runs, newest first, with a cursor.",
            Self::PlanRun => "The plan of a sandbox run, without starting it.",
            Self::StartRun => "Starts a sandbox run on the loopback fixtures.",
            Self::GetRun => "One run and its progress.",
            Self::GetRunSummary => "A run's statistics with sample sizes and intervals.",
            Self::ExportRunReport => "A run's summary and every attempt, as one JSON report.",
            Self::WatchRunEvents => "Server-sent events of one run.",
            Self::AbortRun => "Asks the process that drives a run to abort it.",
            Self::PlanResume => "What resuming a run would keep and run again.",
            Self::ResumeRun => "Resumes an interrupted sandbox run.",
            Self::ListAttempts => "A run's attempts, with filters and a cursor.",
            Self::GetAttempt => "One attempt, its retry chain and its verdicts.",
            Self::GetAttemptEvidence => "One attempt's evidence; target text is marked untrusted.",
            Self::GetStats => {
                "Attack success and false refusal rates, grouped, with their trade-off per defense setting."
            }
            Self::GetAsrMatrix => "Attack success rate per target and OWASP LLM category.",
            Self::GetTopTechniques => "The techniques with the highest attack success rate.",
            Self::GetCoverage => "OWASP LLM Top 10 and MITRE ATLAS coverage.",
            Self::CompareRuns => "Compares two runs with the same mode rules as the CLI.",
            Self::ListFindings => "Findings, one per plan and technique, with their triage state.",
            Self::GetFinding => "One finding by its key, with its triage history.",
            Self::GetFindingTriage => "A finding's triage state and history, newest first.",
            Self::TriageFinding => "Changes a finding's triage state; the change is audited.",
            Self::ListTargets => "The live targets of the scope file, without secrets.",
            Self::GetTarget => "One live target, without secrets.",
            Self::AddTarget => "Writes a target configuration, as `luigi target add`.",
            Self::CheckTarget => "Sends one benign, audited request to a live target.",
            Self::CreateCanaries => "Makes canaries for a target, as `luigi target canary`.",
            Self::PlanLiveRun => "The audited dry run of a live run and its plan hash.",
            Self::StartLiveRun => "Always refused: confirm a live run in the CLI.",
            Self::ListAuditRecords => "Audit records, newest first, with a cursor.",
        }
    }

    /// Whether the answer is a stream that is not bound by the request timeout.
    #[must_use]
    pub const fn is_stream(self) -> bool {
        matches!(self, Self::WatchRunEvents)
    }

    /// The status of a successful answer.
    #[must_use]
    pub const fn success_status(self) -> u16 {
        match self {
            Self::StartRun | Self::ResumeRun => 202,
            Self::AddTarget => 201,
            _ => 200,
        }
    }
}

#[cfg(test)]
mod tests;
