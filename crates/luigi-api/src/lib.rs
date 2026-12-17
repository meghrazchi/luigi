//! The local HTTP API of Luigi: JSON over `/api/v1`, an `OpenAPI` 3.1 description and
//! server-sent events for runs (ADR-0065).
//!
//! Every route is a row of [`routes::Route`]: its method, path, operation ID and required role
//! come from there, and so do the router, the authorization check and the `OpenAPI` document.
//! Each handler calls exactly one `luigi-app` use case; there is no business logic here.
//!
//! **Local mode.** The server listens on `127.0.0.1` only and acts for the local user, who holds
//! every role (ADR-0027). Every request needs `Authorization: Bearer <token>` with the token of
//! the `api-token` file; a browser request from another origin is refused. There are no cookies,
//! so there is nothing to forge across sites.
//!
//! **Live mode.** The API can plan (dry-run) a live run, check a target and write target
//! configurations, and only with `[api] allow_live = true` in the configuration file. It never
//! confirms or starts a live run: four-eyes approval (ADR-0027) needs a second person, which the
//! local single-user server does not have, so the start route refuses, audits the refusal and
//! names the CLI command instead (ADR-0004, ADR-0065).
#![forbid(unsafe_code)]

pub mod events;
pub mod extract;
pub mod handlers;
pub mod metrics;
pub mod openapi;
pub mod parameters;
pub mod problem;
pub mod routes;
pub mod security;
pub mod server;
pub mod state;
pub mod ui;

/// The least role that may start `luigi serve`: each route then checks its own role
/// (ADR-0027, ADR-0065).
pub const SERVER_REQUIRED_ROLE: luigi_app::roles::RequiredRole =
    luigi_app::roles::RequiredRole::Viewer;
