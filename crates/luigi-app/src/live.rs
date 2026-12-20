//! Live runs against the team's own LLM apps, as every adapter uses them (ADR-0048, ADR-0061,
//! ADR-0062).
//!
//! - [`config_file`]: the config file, `[mcp] allow_live`, and the refusal of a `live` mode
//!   setting (ADR-0061 b, l).
//! - [`files`]: the scope file and the target configurations (ADR-0061 c).
//! - [`evidence_keys`]: creating, loading and rotating evidence keys (ADR-0061 j).
//! - [`dry_run`]: what a live dry run shows, with the plan hash (ADR-0061 i).
//! - [`run`]: the dry run, the confirmation, the audit records and the run itself.
//! - [`audited`]: the dry run and the approval with their audit entries, for the CLI and MCP.
//! - [`onboarding`]: `luigi target add`, `check` and `canary` (ADR-0061 n).
//! - [`rollback`]: the write-ahead record of seeded items, the rollback summary and
//!   `luigi run rollback` (ADR-0061 h, ADR-0062 n).
//! - [`error`]: every refusal, with what to fix.
//!
//! Live mode is never a default: only the CLI flag `--mode live` starts it, and only with a scope
//! entry, `--authorization`, a confirmed plan hash and the egress allowlist.

pub mod audited;
pub mod config_file;
pub mod dry_run;
pub mod error;
pub mod evidence_keys;
pub mod files;
pub mod onboarding;
pub mod rollback;
pub mod run;
pub mod targets;
