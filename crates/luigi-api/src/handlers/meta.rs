//! The server's own routes: health, version, session, the `OpenAPI` document and metrics.
#![expect(
    clippy::missing_errors_doc,
    reason = "every handler answers its errors as problem details, described in the OpenAPI document"
)]

use axum::{
    extract::State,
    http::{HeaderValue, header::CONTENT_TYPE},
    response::IntoResponse,
};
use luigi_app::{roles::RequiredRole, setup::local_user, stores::Stores};
use luigi_telemetry::metrics::exposition::OPENMETRICS_CONTENT_TYPE;
use schemars::JsonSchema;
use serde::Serialize;

use super::{Answer, Shared, ok};
use crate::openapi::{API_VERSION, document};

/// The answer of `GET /health`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Health {
    /// Always `ok`: the server answers. The database is checked by the routes that need it.
    pub status: &'static str,
}

/// The answer of `GET /version`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Version {
    /// The Luigi version.
    pub luigi_version: &'static str,
    /// The API version, the `v1` of `/api/v1`.
    pub api_version: &'static str,
}

/// What live mode allows over the API.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct LiveAllowance {
    /// Whether `[api] allow_live` lets the API plan live runs and touch live targets.
    pub allow_live: bool,
    /// Always `false`: the API never confirms or starts a live run (ADR-0065).
    pub can_start_live_runs: bool,
    /// Why, and where to start one instead.
    pub start_live_runs: &'static str,
}

/// The answer of `GET /session`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct Session {
    /// `local`: one user on 127.0.0.1 (ADR-0027).
    pub mode: &'static str,
    /// The user the server acts for.
    pub user: String,
    /// The roles the caller holds.
    pub roles: Vec<&'static str>,
    /// What live mode allows.
    pub live: LiveAllowance,
}

/// Where a live run starts instead.
pub const START_LIVE_IN_CLI: &str = "a live run needs four-eyes approval (ADR-0027), which the \
     local single-user server cannot give: plan it here, then confirm it in the CLI with the \
     plan hash";

/// `GET /health`.
pub async fn health() -> Answer {
    ok(&Health { status: "ok" })
}

/// `GET /version`.
pub async fn version() -> Answer {
    ok(&Version {
        luigi_version: env!("CARGO_PKG_VERSION"),
        api_version: API_VERSION,
    })
}

/// `GET /session`.
pub async fn session<S: Stores>(State(state): State<Shared<S>>) -> Answer {
    ok(&Session {
        mode: "local",
        user: local_user(&*state.environment),
        roles: state
            .caller
            .roles()
            .iter()
            .copied()
            .map(RequiredRole::slug)
            .collect(),
        live: LiveAllowance {
            allow_live: state.live.allows_live(),
            can_start_live_runs: false,
            start_live_runs: START_LIVE_IN_CLI,
        },
    })
}

/// `GET /openapi.json`.
pub async fn openapi() -> Answer {
    ok(&document())
}

/// `GET /metrics`.
pub async fn metrics<S: Stores>(State(state): State<Shared<S>>) -> Answer {
    // Writing metrics into a string does not fail; an empty body would show it if it did.
    let mut response = state.metrics.render().unwrap_or_default().into_response();
    response.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static(OPENMETRICS_CONTENT_TYPE),
    );
    Ok(response)
}
