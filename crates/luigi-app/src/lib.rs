//! The use cases every Luigi interface shares (ADR-0060 a).
//!
//! The CLI, the MCP server and the HTTP API are adapters over this crate: each use case takes a
//! typed input, declares its ADR-0027 role through [`roles::UseCase`], and returns a typed
//! output that serializes to JSON and describes itself with a JSON schema. Rendering, argument
//! parsing and transport stay in the adapters; nothing here prints.
//!
//! Text that a system under test produced reaches the outputs only as
//! [`UntrustedText`](luigi_core::primitives::untrusted_text::UntrustedText) (ADR-0029), so an
//! adapter can never mistake it for Luigi's own words.
#![forbid(unsafe_code)]

pub mod abort_run;
pub mod aggregates;
pub mod attempts;
pub mod audit_trail;
pub mod background;
pub mod compare;
pub mod evidence;
pub mod finding_detail;
pub mod findings;
pub mod live;
pub mod local_token;
pub mod planning;
pub mod plans;
pub mod progress;
pub mod reading;
pub mod report;
pub mod resume_run;
pub mod roles;
pub mod run_category;
pub mod run_feed;
pub mod run_summary;
pub mod running;
pub mod runs;
pub mod setup;
pub mod stats;
pub mod stores;
pub mod time_window;
pub mod triage;

#[cfg(test)]
pub mod test_events;
#[cfg(test)]
pub mod test_facts;
#[cfg(test)]
pub mod test_harness;
