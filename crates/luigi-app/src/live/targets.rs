//! `list_targets` and `get_target`: the live targets of the scope file and their
//! configurations, as the web UI's Targets page shows them (ADR-0048, ADR-0065).
//!
//! Required role: `viewer`. Nothing here sends a request or reads a credential: the views hold
//! the scope entry (owner, environment, provider, hosts, authorization window) and the
//! non-secret parts of the configuration (connector, endpoint, model, budget, which canary
//! locations are planted). Credential references, the authorization reference and canary values
//! are left out. A configuration that cannot be read is shown with its problem, so one broken
//! file does not hide the other targets.

use luigi_core::{
    live::scope::ScopeEntry,
    primitives::{ids::TargetId, time::UtcTimestamp},
    scenarios::ai_probe::CanaryLocation,
};
use schemars::JsonSchema;
use serde::Serialize;

use crate::{
    live::{
        error::LiveError,
        files::{LivePaths, read_scope_file, read_target_config},
    },
    roles::{RequiredRole, UseCase},
};

/// The non-secret parts of a target's configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TargetConfigView {
    /// How Luigi talks to the app.
    pub connector: &'static str,
    /// The host and port the app answers on.
    pub endpoint: String,
    /// The model the configuration names, if any.
    pub model: Option<String>,
    /// The most tokens one run may use.
    pub max_tokens_per_run: u64,
    /// How many attempts may talk to the app at once.
    pub concurrency: u32,
    /// The most output tokens of one reply.
    pub max_output_tokens: u32,
    /// The canary locations that have a canary (the values are not shown).
    pub planted_canaries: Vec<CanaryLocation>,
}

/// One live target.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TargetView {
    /// The target.
    pub target_id: TargetId,
    /// Who owns the app.
    pub owner: String,
    /// The environment the scope file names.
    pub environment: &'static str,
    /// Whether that is production.
    pub is_production: bool,
    /// Who hosts the model.
    pub model_provider: &'static str,
    /// The hosts and ports Luigi may reach for it.
    pub hosts: Vec<String>,
    /// The start of the authorization window (UTC).
    pub valid_from: UtcTimestamp,
    /// The end of the authorization window (UTC).
    pub valid_until: UtcTimestamp,
    /// Whether the window is open now.
    pub is_authorized_now: bool,
    /// The configuration, when it can be read.
    pub configuration: Option<TargetConfigView>,
    /// Why the configuration cannot be used, with what to do next.
    pub configuration_problem: Option<String>,
}

/// The live targets of the scope file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TargetList {
    /// The scope file that was read.
    pub scope_file: String,
    /// Why the scope file cannot be used, with what to do next; then no target is listed.
    pub scope_problem: Option<String>,
    /// The targets, in scope file order.
    pub targets: Vec<TargetView>,
}

/// Where the targets are, and when "now" is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListTargetsInput {
    /// The scope file and the targets folder.
    pub paths: LivePaths,
    /// Now, for the authorization window.
    pub now: UtcTimestamp,
}

/// The `list_targets` use case.
#[derive(Clone, Copy, Debug)]
pub struct ListTargets;

impl UseCase for ListTargets {
    const NAME: &'static str = "list_targets";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = ListTargetsInput;
    type Output = TargetList;
}

/// The view of one scope entry and its configuration.
fn target_view(paths: &LivePaths, entry: &ScopeEntry, now: UtcTimestamp) -> TargetView {
    let (configuration, configuration_problem) = match read_target_config(paths, &entry.target_id) {
        Ok(loaded) => {
            let config = loaded.config;
            (
                Some(TargetConfigView {
                    connector: config.connector.as_str(),
                    endpoint: config.endpoint.host_port().to_string(),
                    model: config.model,
                    max_tokens_per_run: config.budget.max_tokens_per_run(),
                    concurrency: config.budget.concurrency().get(),
                    max_output_tokens: config.max_output_tokens.get(),
                    planted_canaries: config.canaries.into_keys().collect(),
                }),
                None,
            )
        }
        Err(error) => (None, Some(error.to_string())),
    };
    TargetView {
        target_id: entry.target_id.clone(),
        owner: entry.owner.clone(),
        environment: entry.environment.as_str(),
        is_production: entry.environment.is_production(),
        model_provider: entry.model_provider.as_str(),
        hosts: entry.hosts.iter().map(ToString::to_string).collect(),
        valid_from: entry.valid_from,
        valid_until: entry.valid_until,
        is_authorized_now: entry.is_active_at(now),
        configuration,
        configuration_problem,
    }
}

impl ListTargets {
    /// Reads the scope file and each target's configuration.
    ///
    /// A scope file that cannot be read is not an error: the list is empty and says why, so
    /// the Targets page can explain how to add the first target.
    #[must_use]
    pub fn run(input: &ListTargetsInput) -> TargetList {
        let scope_file = input.paths.scope_file.display().to_string();
        match read_scope_file(&input.paths.scope_file) {
            Ok(loaded) => TargetList {
                scope_file,
                scope_problem: None,
                targets: loaded
                    .file
                    .entries()
                    .iter()
                    .map(|entry| target_view(&input.paths, entry, input.now))
                    .collect(),
            },
            Err(error) => TargetList {
                scope_file,
                scope_problem: Some(error.to_string()),
                targets: Vec::new(),
            },
        }
    }
}

/// Which target to show.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GetTargetInput {
    /// The scope file and the targets folder.
    pub paths: LivePaths,
    /// The target.
    pub target_id: TargetId,
    /// Now, for the authorization window.
    pub now: UtcTimestamp,
}

/// The `get_target` use case.
#[derive(Clone, Copy, Debug)]
pub struct GetTarget;

impl UseCase for GetTarget {
    const NAME: &'static str = "get_target";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = GetTargetInput;
    type Output = TargetView;
}

impl GetTarget {
    /// Reads the scope file and the target's configuration.
    ///
    /// # Errors
    ///
    /// The scope file's [`LiveError`], and [`LiveError::NotInScope`] for a target the scope
    /// file does not name.
    pub fn run(input: &GetTargetInput) -> Result<TargetView, LiveError> {
        let loaded = read_scope_file(&input.paths.scope_file)?;
        loaded
            .file
            .entry(&input.target_id)
            .map(|entry| target_view(&input.paths, entry, input.now))
            .ok_or_else(|| LiveError::NotInScope {
                target_id: input.target_id.clone(),
                scope_file: input.paths.scope_file.display().to_string(),
            })
    }
}

#[cfg(test)]
mod tests;
