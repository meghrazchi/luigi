//! Errors as problem details (RFC 9457), each with a `hint` that says what to do next
//! (ADR-0065).
//!
//! A problem's `detail` is the use case's own message, built from Luigi's values only: no
//! text from a target ever reaches it (ADR-0029). Where that message names a flag of
//! `luigi serve` (such as `--catalog-dir`), the flag is the server's, set when it started.

use axum::{
    http::{HeaderValue, StatusCode, header::CONTENT_TYPE},
    response::{IntoResponse, Response},
};
use luigi_app::{
    abort_run::AbortError, audit_trail::AuditTrailError, live::error::LiveError,
    reading::ReadError, running::RunError, triage::TriageChangeError,
};
use luigi_core::ports::stats_repository::StatsRepositoryError;
use schemars::JsonSchema;
use serde::Serialize;

/// The media type of a problem.
pub const PROBLEM_CONTENT_TYPE: &str = "application/problem+json";

/// The prefix of every problem type.
pub const PROBLEM_TYPE_PREFIX: &str = "urn:luigi:problem:";

/// What went wrong, as `application/problem+json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Problem {
    /// `urn:luigi:problem:<kind>`: the kind of problem, stable for clients.
    #[serde(rename = "type")]
    pub problem_type: String,
    /// A short, fixed title of the kind.
    pub title: &'static str,
    /// The HTTP status.
    pub status: u16,
    /// What happened, in Luigi's words.
    pub detail: String,
    /// What to do next.
    pub hint: &'static str,
}

/// A kind of problem: its status, slug, title and hint.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ProblemKind {
    /// The HTTP status.
    pub status: StatusCode,
    /// The slug of the type URN.
    pub slug: &'static str,
    /// The title.
    pub title: &'static str,
    /// What to do next.
    pub hint: &'static str,
}

/// The token is missing or wrong.
pub const UNAUTHENTICATED: ProblemKind = ProblemKind {
    status: StatusCode::UNAUTHORIZED,
    slug: "unauthenticated",
    title: "A bearer token is required",
    hint: "send `Authorization: Bearer <token>` with the token from the api-token file that \
           `luigi serve` named when it started",
};

/// A browser request from another origin.
pub const FOREIGN_ORIGIN: ProblemKind = ProblemKind {
    status: StatusCode::FORBIDDEN,
    slug: "foreign-origin",
    title: "Requests from another origin are refused",
    hint: "open the UI from the address `luigi serve` printed; other sites cannot call this API",
};

/// The caller lacks the route's role.
pub const FORBIDDEN: ProblemKind = ProblemKind {
    status: StatusCode::FORBIDDEN,
    slug: "forbidden",
    title: "The caller lacks the required role",
    hint: "ask an admin for the role the detail names (ADR-0027)",
};

/// No such route.
pub const NOT_FOUND: ProblemKind = ProblemKind {
    status: StatusCode::NOT_FOUND,
    slug: "not-found",
    title: "Not found",
    hint: "check the ID; GET /api/v1/openapi.json lists every route",
};

/// The method is not allowed on the path.
pub const METHOD_NOT_ALLOWED: ProblemKind = ProblemKind {
    status: StatusCode::METHOD_NOT_ALLOWED,
    slug: "method-not-allowed",
    title: "Method not allowed",
    hint: "GET /api/v1/openapi.json lists the methods of every route",
};

/// A query, path or body that cannot be read.
pub const INVALID_REQUEST: ProblemKind = ProblemKind {
    status: StatusCode::BAD_REQUEST,
    slug: "invalid-request",
    title: "The request is invalid",
    hint: "fix the parameter the detail names; GET /api/v1/openapi.json describes each one",
};

/// A body that is too large.
pub const BODY_TOO_LARGE: ProblemKind = ProblemKind {
    status: StatusCode::PAYLOAD_TOO_LARGE,
    slug: "body-too-large",
    title: "The request body is too large",
    hint: "send a smaller body; request bodies are limited to 64 KiB",
};

/// A body that is not JSON.
pub const UNSUPPORTED_MEDIA_TYPE: ProblemKind = ProblemKind {
    status: StatusCode::UNSUPPORTED_MEDIA_TYPE,
    slug: "unsupported-media-type",
    title: "The body must be JSON",
    hint: "send `Content-Type: application/json`",
};

/// A request that took too long.
pub const TIMEOUT: ProblemKind = ProblemKind {
    status: StatusCode::SERVICE_UNAVAILABLE,
    slug: "timeout",
    title: "The request took too long",
    hint: "retry; a long read may need a narrower scope (run_id, or a shorter since)",
};

/// Too many open event streams.
pub const TOO_MANY_STREAMS: ProblemKind = ProblemKind {
    status: StatusCode::TOO_MANY_REQUESTS,
    slug: "too-many-streams",
    title: "Too many event streams are open",
    hint: "close an event stream you no longer read, then retry",
};

/// Something that cannot be found.
const MISSING: ProblemKind = ProblemKind {
    status: StatusCode::NOT_FOUND,
    slug: "not-found",
    title: "Not found",
    hint: "check the ID; GET /api/v1/runs lists the stored runs",
};

/// A request the current state refuses.
const CONFLICT: ProblemKind = ProblemKind {
    status: StatusCode::CONFLICT,
    slug: "conflict",
    title: "The current state refuses this request",
    hint: "read the run again (GET /api/v1/runs/{run_id}) and act on its current status",
};

/// A request whose values are refused.
const UNPROCESSABLE: ProblemKind = ProblemKind {
    status: StatusCode::UNPROCESSABLE_ENTITY,
    slug: "unprocessable",
    title: "The request was refused",
    hint: "change the request as the detail says; nothing was changed",
};

/// The server cannot reach what it needs.
const UNAVAILABLE: ProblemKind = ProblemKind {
    status: StatusCode::SERVICE_UNAVAILABLE,
    slug: "unavailable",
    title: "A dependency of the server is not available",
    hint: "check the database (`luigi doctor`) and the folders `luigi serve` was started with, \
           then retry",
};

/// A live action the server's settings or the safety policy refuse.
const LIVE_REFUSED: ProblemKind = ProblemKind {
    status: StatusCode::FORBIDDEN,
    slug: "live-refused",
    title: "The live action was refused",
    hint: "nothing was sent to a live system; the detail says which guardrail refused it \
           (ADR-0004)",
};

/// Anything else.
pub const INTERNAL_PROBLEM: ProblemKind = ProblemKind {
    status: StatusCode::INTERNAL_SERVER_ERROR,
    slug: "internal",
    title: "The server failed",
    hint: "retry; if it fails again, check the server's log and report it",
};

impl Problem {
    /// A problem of `kind` with `detail`.
    #[must_use]
    pub fn new(kind: ProblemKind, detail: impl Into<String>) -> Self {
        Self {
            problem_type: format!("{PROBLEM_TYPE_PREFIX}{}", kind.slug),
            title: kind.title,
            status: kind.status.as_u16(),
            detail: detail.into(),
            hint: kind.hint,
        }
    }

    /// The problem of a read.
    #[must_use]
    pub fn from_read(error: &ReadError) -> Self {
        let kind = match error {
            ReadError::Setup(source) => return Self::from_run(source),
            ReadError::AttemptNotFound { .. }
            | ReadError::FindingNotFound { .. }
            | ReadError::Stats(
                StatsRepositoryError::RunNotFound { .. }
                | StatsRepositoryError::AttemptNotFound { .. },
            ) => MISSING,
            ReadError::Window(_)
            | ReadError::PageTooLarge { .. }
            | ReadError::InvalidFindingKey { .. }
            | ReadError::Stats(StatsRepositoryError::InvalidFilter { .. }) => INVALID_REQUEST,
            ReadError::MixedModes { .. } => UNPROCESSABLE,
            ReadError::Stats(_) | ReadError::Triage(_) => UNAVAILABLE,
        };
        Self::new(kind, error.to_string())
    }

    /// The problem of planning, starting or resuming a run.
    #[must_use]
    pub fn from_run(error: &RunError) -> Self {
        let kind = match error {
            RunError::UnknownRun { .. } | RunError::UnknownPlan { .. } => MISSING,
            RunError::StillDriven { .. }
            | RunError::LiveRun { .. }
            | RunError::RunFinished { .. }
            | RunError::BackendChanged { .. }
            | RunError::LocalModelResume { .. }
            | RunError::Rebuild { .. } => CONFLICT,
            RunError::Plan(_) | RunError::Policy(_) => UNPROCESSABLE,
            RunError::Catalog(_)
            | RunError::Scenarios(_)
            | RunError::InvalidScenarios { .. }
            | RunError::Store(_)
            | RunError::NotReady { .. }
            | RunError::Lock(_)
            | RunError::Backend(_)
            | RunError::LocalModelNeedsFirecracker { .. }
            | RunError::Repository(_) => UNAVAILABLE,
            RunError::Target(_) | RunError::TargetThread(_) | RunError::Engine(_) => {
                INTERNAL_PROBLEM
            }
        };
        Self::new(kind, error.to_string())
    }

    /// The problem of an abort.
    #[must_use]
    pub fn from_abort(error: &AbortError) -> Self {
        let kind = match error {
            AbortError::Setup(source) => return Self::from_run(source),
            AbortError::UnknownRun { .. } => MISSING,
            AbortError::AlreadyFinished { .. } => CONFLICT,
            AbortError::Store(_) | AbortError::Lock(_) | AbortError::Audit(_) => UNAVAILABLE,
        };
        Self::new(kind, error.to_string())
    }

    /// The problem of a live step.
    #[must_use]
    pub fn from_live(error: &LiveError) -> Self {
        let kind = match error {
            LiveError::Run(source) => return Self::from_run(source),
            LiveError::NotInScope { .. } => MISSING,
            LiveError::TargetExists { .. } | LiveError::CanariesTableExists { .. } => CONFLICT,
            LiveError::Scope { .. } | LiveError::FourEyesUnavailable => LIVE_REFUSED,
            LiveError::AuditUnavailable { .. } | LiveError::TargetWrite { .. } => UNAVAILABLE,
            other if other.is_usage_refusal() => UNPROCESSABLE,
            _ => INTERNAL_PROBLEM,
        };
        Self::new(kind, error.to_string())
    }

    /// The problem of an audit read.
    #[must_use]
    pub fn from_audit(error: &AuditTrailError) -> Self {
        let kind = match error {
            AuditTrailError::PageTooLarge { .. } => INVALID_REQUEST,
            AuditTrailError::Log(_) => UNAVAILABLE,
        };
        Self::new(kind, error.to_string())
    }

    /// The problem of a triage change.
    #[must_use]
    pub fn from_triage(error: &TriageChangeError) -> Self {
        let kind = match error {
            TriageChangeError::Read(source) => return Self::from_read(source),
            TriageChangeError::Rule(_) | TriageChangeError::FindingNotSeen { .. } => UNPROCESSABLE,
            TriageChangeError::Store(_) | TriageChangeError::Audit(_) => UNAVAILABLE,
        };
        Self::new(kind, error.to_string())
    }

    /// A live action the server's `[api] allow_live` setting refuses.
    #[must_use]
    pub fn live_off() -> Self {
        Self::new(
            LIVE_REFUSED,
            "live mode is off for the HTTP API: this route needs `[api] allow_live = true` in \
             the configuration file of the server (ADR-0004, ADR-0065); use the CLI instead \
             (`luigi run --mode live --dry-run`, `luigi target check`); nothing was planned or \
             sent",
        )
    }
}

impl From<ReadError> for Problem {
    fn from(error: ReadError) -> Self {
        Self::from_read(&error)
    }
}

impl From<RunError> for Problem {
    fn from(error: RunError) -> Self {
        Self::from_run(&error)
    }
}

impl From<AbortError> for Problem {
    fn from(error: AbortError) -> Self {
        Self::from_abort(&error)
    }
}

impl From<LiveError> for Problem {
    fn from(error: LiveError) -> Self {
        Self::from_live(&error)
    }
}

impl From<AuditTrailError> for Problem {
    fn from(error: AuditTrailError) -> Self {
        Self::from_audit(&error)
    }
}

impl From<TriageChangeError> for Problem {
    fn from(error: TriageChangeError) -> Self {
        Self::from_triage(&error)
    }
}

impl IntoResponse for Problem {
    fn into_response(self) -> Response {
        let status = StatusCode::from_u16(self.status).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR);
        let body = serde_json::to_vec(&self).unwrap_or_default();
        let mut response = (status, body).into_response();
        response
            .headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static(PROBLEM_CONTENT_TYPE));
        response
    }
}

#[cfg(test)]
mod tests;
