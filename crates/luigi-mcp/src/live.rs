//! What the server knows about live mode (ADR-0004 rule 4, ADR-0062 m).
//!
//! That is the configuration file (whose `[mcp] allow_live` is `false` by default), the
//! evidence keys that open sealed live evidence for `get_attempt_evidence`, and where the scope
//! file and target configurations are.
//!
//! No tool confirms or starts a live run. With `allow_live`, `run_scenarios` with
//! `mode = "live"` only plans, audits and returns the plan hash for a person to confirm in the
//! CLI, and `check_target` checks one target.

use std::sync::Arc;

use luigi_app::live::{config_file::LuigiConfig, evidence_keys::EvidenceKeyRing, files::LivePaths};
use luigi_live::{
    egress::resolver::{EgressResolver, SystemResolver},
    secret::{KeychainStore, OsKeychain},
};

use crate::stores::SharedEnvironment;

/// Why a live input is refused while `[mcp] allow_live` is off.
pub const LIVE_OFF_REFUSAL: &str = "live mode is off for MCP: a live input needs `[mcp] \
     allow_live = true` in the configuration file of the server (ADR-0004 rule 4, ADR-0062 m); \
     run `luigi run --mode live --dry-run` in the CLI instead; nothing was planned or sent";

/// Why `run_scenarios` with `mode = "live"` never starts a run.
pub const LIVE_START_REFUSAL: &str = "run_scenarios cannot start a live run: with mode live it \
     only plans (dry_run omitted or true), and a person confirms and starts the run in the CLI \
     with the plan hash (ADR-0004 rule 4); nothing ran";

/// Why `target` or `authorization` without `mode = "live"` is refused.
pub const LIVE_INPUTS_WITHOUT_LIVE_MODE: &str = "target and authorization are live inputs: set \
     mode to live to plan a live run, or leave them out for a sandbox run; nothing ran";

/// What `run_scenarios` says when `mode = "live"` comes with `model = "local"`.
pub const MODEL_WITH_LIVE_MODE: &str = "model local applies to sandbox runs only: a live run \
     sends its probes to the model of its target; leave model out; nothing ran";

/// What a person does with a live plan of `run_scenarios`.
pub const CONFIRM_IN_CLI: &str = "a person must review this plan and confirm it in the CLI: no \
     MCP tool can confirm or start a live run; run confirm_command with the authorization \
     reference of the scope entry, or run it without --confirm-live in a terminal and type the \
     confirmation_code";

/// Why a caller without `live-requester` cannot plan a live run.
pub const LIVE_ROLE_REFUSAL: &str = "run_scenarios with mode live needs the role \
     `live-requester` (ADR-0027), which this MCP client does not have; nothing was planned; ask \
     an admin for the role";

/// The live settings of one server.
#[derive(Clone)]
pub struct McpLive {
    /// The configuration file; `mcp.allow_live` gates every live tool input.
    pub config: LuigiConfig,
    /// The keys that open sealed live evidence.
    pub evidence_keys: Arc<EvidenceKeyRing>,
    /// Where credentials and evidence keys are stored.
    pub keychain: Arc<dyn KeychainStore>,
    /// How `check_target` resolves the target's host.
    pub resolver: Arc<dyn EgressResolver>,
    /// The scope file and the target configurations, from the server's environment.
    pub paths: LivePaths,
    /// The environment of live inputs: the credential references of a target can name any
    /// variable. Empty unless `allow_live` is on.
    pub environment: SharedEnvironment,
}

impl McpLive {
    /// Live mode off, no evidence keys, and the default paths.
    ///
    /// # Examples
    ///
    /// ```
    /// let live = luigi_mcp::live::McpLive::disabled();
    /// assert!(!live.config.mcp.allow_live);
    /// assert!(live.evidence_keys.keys.is_empty());
    /// ```
    #[must_use]
    pub fn disabled() -> Self {
        Self {
            config: LuigiConfig::default(),
            evidence_keys: Arc::new(EvidenceKeyRing::none()),
            keychain: Arc::new(OsKeychain::new()),
            resolver: Arc::new(SystemResolver),
            paths: LivePaths::resolve(None, None, &|_| None),
            environment: Arc::new(|_: &str| None),
        }
    }
}

impl std::fmt::Debug for McpLive {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("McpLive")
            .field("allow_live", &self.config.mcp.allow_live)
            .field("evidence_keys", &self.evidence_keys.keys.len())
            .field("paths", &self.paths)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mcp_live_when_disabled_is_debugged_without_keys() {
        // Act
        let text = format!("{:?}", McpLive::disabled());

        // Assert
        assert!(
            text.starts_with("McpLive { allow_live: false, evidence_keys: 0"),
            "{text}"
        );
    }
}
