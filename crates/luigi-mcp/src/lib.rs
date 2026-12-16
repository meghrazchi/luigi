//! The Luigi MCP server: one tool per `luigi-app` use case, over stdio and over streamable HTTP
//! on `127.0.0.1` with a bearer token (ADR-0009, ADR-0060).
//!
//! - [`tools`] lists the tools; each has the name and the role of the use case it calls.
//! - [`authorization`] holds the one check every call goes through (ADR-0027).
//! - [`parameters`] reads each tool's input; the live inputs only plan or check, and only with
//!   `[mcp] allow_live` ([`live`], ADR-0004 rule 4, ADR-0062 m).
//! - [`results`] returns each output as structured JSON with the content notice wherever text
//!   from a target appears (ADR-0029, ADR-0060 d); [`errors`] words errors for MCP.
//! - [`server`] answers `tools/list` and `tools/call`; [`background`] drives runs started with
//!   `dry_run = false`.
//! - [`stores`] connects to the database; [`transport`] and [`token`] serve the server locally.
#![forbid(unsafe_code)]

pub mod authorization;
pub mod background;
pub mod errors;
pub mod live;
pub mod parameters;
pub mod results;
pub mod server;
pub mod stores;
pub mod token;
pub mod tools;
pub mod transport;

/// The least role that may start `luigi mcp`: each tool then checks its own role (ADR-0027,
/// ADR-0060 b).
pub const SERVER_REQUIRED_ROLE: luigi_app::roles::RequiredRole =
    luigi_app::roles::RequiredRole::Viewer;
