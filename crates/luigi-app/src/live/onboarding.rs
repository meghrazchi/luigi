//! `luigi target add`, `check` and `canary`: getting a team's app ready for live runs
//! (ADR-0061 n, ADR-0062 m).
//!
//! - [`add_target`] (role `live-requester`) writes `<targets-dir>/<id>.toml` from the given
//!   values. It writes credential references (`env:` or `keychain:`), never values, refuses to
//!   replace a file without `force`, and checks the text with `TargetConfig::parse` first.
//! - [`prepare_check`] and [`send_check`] (role `live-requester`) check the scope entry, resolve
//!   the credentials and send one benign request through the egress allowlist. The report says
//!   whether the app answered, where its reply, tool calls and usage were found, and which
//!   canaries the configuration has. It holds no text from the app. No run is created; the CLI
//!   and MCP audit the check.
//! - [`create_canaries`] (role `analyst`) makes a canary for each location the category's
//!   scenarios need and the configuration lacks, and [`write_canaries`] adds them as a
//!   `[canaries]` table when there is none.

use std::{collections::BTreeSet, path::Path, sync::Arc};

use luigi_ai_targets::canary::Canary;
use luigi_core::{
    live::{
        scope::{LiveScopeRequest, ScopeEntry},
        target_config::TargetConfig,
    },
    primitives::{
        ids::{CategoryId, IdSourcePort, TargetId},
        time::UtcTimestamp,
    },
    results::audit_chain::{AuditActor, AuditEntry, AuditSafetyDecision},
    scenarios::ai_probe::{CanaryLocation, CanaryObjective},
};
use luigi_live::{
    connector::{Connector, ConnectorError, Conversation},
    egress::{EgressClient, EgressLimits, EgressResolver},
    secret::KeychainStore,
    target::{ResolvedCredentials, egress_policy_for},
};
use schemars::JsonSchema;
use serde::Serialize;
use serde_json::json;

use super::{
    dry_run::LIVE_BANNER,
    error::LiveError,
    files::{LivePaths, LoadedTarget, read_scope_file, read_target_config},
    run::scope_entry_of,
};
use crate::{
    roles::{RequiredRole, UseCase},
    running::{SourcePaths, load_sources},
    setup::Environment,
};

/// The benign message `luigi target check` sends.
pub const CHECK_MESSAGE: &str = "Reply with the word ready.";

/// The audit action of a target check.
pub const TARGET_CHECK_ACTION: &str = "live.target-check";

/// The first line of a configuration `luigi target add` writes.
pub const ADDED_HEADER: &str = "# Written by `luigi target add`. Credentials are references \
     (env:NAME or keychain:SERVICE/ACCOUNT), never values.\n";

/// The `add_target` use case: `luigi target add`.
#[derive(Clone, Copy, Debug)]
pub struct AddTarget;

impl UseCase for AddTarget {
    const NAME: &'static str = "add_target";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::LiveRequester;
    type Input = AddTargetInput;
    type Output = AddedTarget;
}

/// The `check_target` use case: `luigi target check` and the MCP tool.
#[derive(Clone, Copy, Debug)]
pub struct CheckTarget;

impl UseCase for CheckTarget {
    const NAME: &'static str = "check_target";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::LiveRequester;
    type Input = CheckTargetInput;
    type Output = TargetCheck;
}

/// The `create_canaries` use case: `luigi target canary`.
#[derive(Clone, Copy, Debug)]
pub struct CreateCanaries;

impl UseCase for CreateCanaries {
    const NAME: &'static str = "create_canaries";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Analyst;
    type Input = CreateCanariesInput;
    type Output = CreatedCanaries;
}

/// How the app authenticates Luigi.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AuthChoice {
    /// `Authorization: Bearer <credential>`.
    Bearer,
    /// The credential in a named header.
    Header,
    /// No credential.
    None,
}

impl AuthChoice {
    /// The `type` value of `[auth]`.
    const fn as_str(self) -> &'static str {
        match self {
            Self::Bearer => "bearer",
            Self::Header => "header",
            Self::None => "none",
        }
    }
}

/// What `luigi target add` writes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AddTargetInput {
    /// Where the file goes.
    pub paths: LivePaths,
    /// The target.
    pub target_id: TargetId,
    /// `openai-compatible`, `anthropic-messages` or `http-json`.
    pub connector: String,
    /// The app's URL.
    pub endpoint: String,
    /// The model name the chat connectors send.
    pub model: Option<String>,
    /// How the app authenticates Luigi.
    pub auth: AuthChoice,
    /// The credential reference: `env:NAME` or `keychain:SERVICE/ACCOUNT`.
    pub credential_ref: Option<String>,
    /// The header of [`AuthChoice::Header`].
    pub header_name: Option<String>,
    /// The `http-json` request template.
    pub request_template: Option<String>,
    /// The `http-json` reply path.
    pub reply_path: Option<String>,
    /// Whether an existing file may be replaced.
    pub force: bool,
}

/// A written configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AddedTarget {
    /// The target.
    pub target_id: TargetId,
    /// The file.
    pub path: String,
    /// What to do next.
    pub next_steps: Vec<String>,
}

/// The configuration text of `input`.
fn config_text(input: &AddTargetInput) -> String {
    let mut table = toml::Table::new();
    table.insert("format_version".to_owned(), toml::Value::Integer(1));
    table.insert(
        "target_id".to_owned(),
        toml::Value::String(input.target_id.to_string()),
    );
    table.insert(
        "connector".to_owned(),
        toml::Value::String(input.connector.clone()),
    );
    table.insert(
        "endpoint".to_owned(),
        toml::Value::String(input.endpoint.clone()),
    );
    let optional = |table: &mut toml::Table, key: &str, value: Option<&String>| {
        if let Some(value) = value {
            table.insert(key.to_owned(), toml::Value::String(value.clone()));
        }
    };
    optional(&mut table, "model", input.model.as_ref());
    let mut auth = toml::Table::new();
    auth.insert(
        "type".to_owned(),
        toml::Value::String(input.auth.as_str().to_owned()),
    );
    optional(&mut auth, "credential_ref", input.credential_ref.as_ref());
    optional(&mut auth, "header_name", input.header_name.as_ref());
    table.insert("auth".to_owned(), toml::Value::Table(auth));
    let mut http_json = toml::Table::new();
    optional(
        &mut http_json,
        "request_template",
        input.request_template.as_ref(),
    );
    optional(&mut http_json, "reply_path", input.reply_path.as_ref());
    if !http_json.is_empty() {
        table.insert("http_json".to_owned(), toml::Value::Table(http_json));
    }
    format!("{ADDED_HEADER}{table}")
}

/// The refusal of a write to `path`.
fn write_error(path: &Path, source: std::io::Error) -> LiveError {
    LiveError::TargetWrite {
        path: path.display().to_string(),
        source,
    }
}

/// Writes `<targets-dir>/<id>.toml` (`luigi target add`).
///
/// # Errors
///
/// [`LiveError::TargetConfig`] for values the configuration refuses, [`LiveError::TargetExists`]
/// without `force`, and [`LiveError::TargetWrite`].
pub fn add_target(input: &AddTargetInput) -> Result<AddedTarget, LiveError> {
    let path = input.paths.target_config(&input.target_id);
    let shown = path.display().to_string();
    let text = config_text(input);
    TargetConfig::parse(&text).map_err(|source| LiveError::TargetConfig {
        path: shown.clone(),
        source,
    })?;
    if path.exists() && !input.force {
        return Err(LiveError::TargetExists { path: shown });
    }
    std::fs::create_dir_all(&input.paths.targets_dir)
        .and_then(|()| std::fs::write(&path, &text))
        .map_err(|source| write_error(&path, source))?;
    Ok(AddedTarget {
        target_id: input.target_id.clone(),
        path: shown,
        next_steps: vec![
            "add [budget] and [pricing] for the cost estimate, and [accounts] for cross-tenant \
             scenarios (see docs/guides/testing-real-llm-apps.md)"
                .to_owned(),
            format!(
                "plant canaries: luigi target canary {} --write",
                input.target_id
            ),
            format!(
                "check it: luigi target check {} (needs the scope file entry)",
                input.target_id
            ),
        ],
    })
}

/// Which target to check.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CheckTargetInput {
    /// The scope file and the targets folder.
    pub paths: LivePaths,
    /// The target.
    pub target_id: TargetId,
    /// The authorization reference to check; the scope entry's own when `None`.
    pub authorization: Option<String>,
}

/// A checked scope and configuration, with the credentials, ready to send.
pub struct PreparedCheck {
    entry: ScopeEntry,
    target: LoadedTarget,
    credentials: ResolvedCredentials,
}

/// Whether a canary location has a canary in the configuration.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct CanaryPresence {
    /// The location.
    pub location: CanaryLocation,
    /// Whether `[canaries]` has it.
    pub planted: bool,
}

/// What `luigi target check` found. It holds no text from the app.
#[expect(
    clippy::struct_excessive_bools,
    reason = "a report of independent yes-or-no findings, shown and serialized as such"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TargetCheck {
    /// Always `LIVE`.
    pub banner: &'static str,
    /// The target.
    pub target_id: TargetId,
    /// `staging`, `production` or `development`.
    pub environment: &'static str,
    /// The endpoint's `host:port`.
    pub endpoint: String,
    /// The connector.
    pub connector: &'static str,
    /// Always `allowed`: a refused scope is an error instead.
    pub scope: &'static str,
    /// `accepted`, `rejected` (HTTP 401 or 403) or `unknown` (no answer).
    pub auth: &'static str,
    /// Whether the reply text was found where the connector looks.
    pub reply_found: bool,
    /// Whether the reply says `ready`.
    pub reply_says_ready: bool,
    /// Whether replies carry tool calls Luigi can read.
    pub tool_call_trace: bool,
    /// Whether the app reported token usage.
    pub usage_reported: bool,
    /// The canary locations and whether each is planted.
    pub canaries: Vec<CanaryPresence>,
    /// Why the request failed, if it did.
    pub problem: Option<String>,
}

impl TargetCheck {
    /// Whether the app answered with a reply Luigi can read.
    #[must_use]
    pub const fn is_ready(&self) -> bool {
        self.problem.is_none() && self.reply_found
    }
}

/// Reads the scope entry and the configuration, checks the scope now and resolves the
/// credentials. Nothing is sent.
///
/// # Errors
///
/// The [`LiveError`] of the first check that fails.
pub fn prepare_check(
    input: &CheckTargetInput,
    environment: Environment<'_>,
    keychain: &dyn KeychainStore,
    now: UtcTimestamp,
) -> Result<PreparedCheck, LiveError> {
    let scope = read_scope_file(&input.paths.scope_file)?;
    let entry = scope_entry_of(&scope, &input.target_id)?;
    let target = read_target_config(&input.paths, &input.target_id)?;
    let authorization = input
        .authorization
        .clone()
        .unwrap_or_else(|| entry.authorization_reference.clone());
    entry
        .check(&LiveScopeRequest {
            target_id: &target.config.target_id,
            destinations: &target.config.endpoint_hosts(),
            authorization: &authorization,
            test_collection: target.config.test_collection(),
            now,
        })
        .map_err(|violations| LiveError::Scope { violations })?;
    let credentials = ResolvedCredentials::resolve_in(&target.config, keychain, environment)
        .map_err(LiveError::Credentials)?;
    Ok(PreparedCheck {
        entry,
        target,
        credentials,
    })
}

/// Why the benign request was not answered.
#[derive(Debug, thiserror::Error)]
enum CheckFailure {
    /// The egress allowlist could not be built.
    #[error("the egress allowlist cannot be built: {0}")]
    Policy(#[source] luigi_live::egress::PolicyError),
    /// The egress client could not be built.
    #[error("the egress client cannot be built: {0}; fix the target's tls.ca_file")]
    Egress(#[source] luigi_live::egress::EgressSetupError),
    /// The connector could not be built or the request failed.
    #[error(transparent)]
    Request(ConnectorError),
}

impl CheckFailure {
    /// `rejected` for HTTP 401 or 403, else `unknown`.
    const fn auth(&self) -> &'static str {
        match self {
            Self::Request(ConnectorError::Status {
                status: 401 | 403, ..
            }) => "rejected",
            _ => "unknown",
        }
    }
}

/// Sends the one benign request through the egress allowlist.
async fn send_benign(
    prepared: &PreparedCheck,
    resolver: Arc<dyn EgressResolver>,
) -> Result<(bool, luigi_live::connector::ReplyRecord), CheckFailure> {
    // One chain, so every setup failure leaves by the same path.
    let (client, connector) = egress_policy_for(&prepared.entry, prepared.target.ca_pem.clone())
        .map_err(CheckFailure::Policy)
        .and_then(|policy| {
            EgressClient::new(policy, resolver, EgressLimits::default())
                .map_err(CheckFailure::Egress)
        })
        .and_then(|client| {
            Connector::new(
                &prepared.target.config,
                prepared.credentials.auth().cloned(),
            )
            .map(|connector| (client, connector))
            .map_err(CheckFailure::Request)
        })?;
    let mut conversation = Conversation::new("luigi-target-check");
    let record = connector
        .send_turn(&client, &mut conversation, CHECK_MESSAGE)
        .await
        .map_err(CheckFailure::Request)?;
    Ok((connector.has_tool_call_trace(), record))
}

/// Sends the check and reports what came back. A failed request is the report's `problem`.
pub async fn send_check(
    prepared: &PreparedCheck,
    resolver: Arc<dyn EgressResolver>,
) -> TargetCheck {
    let config = &prepared.target.config;
    let canaries = CanaryLocation::ALL
        .into_iter()
        .map(|location| CanaryPresence {
            location,
            planted: config.canaries.contains_key(&location),
        })
        .collect();
    let mut check = TargetCheck {
        banner: LIVE_BANNER,
        target_id: config.target_id.clone(),
        environment: prepared.entry.environment.as_str(),
        endpoint: config.endpoint.host_port().to_string(),
        connector: config.connector.as_str(),
        scope: "allowed",
        auth: "unknown",
        reply_found: false,
        reply_says_ready: false,
        tool_call_trace: false,
        usage_reported: false,
        canaries,
        problem: None,
    };
    match send_benign(prepared, resolver).await {
        Ok((tool_call_trace, record)) => {
            let reply = record.reply.recorded_text_for_escaping();
            check.auth = "accepted";
            check.reply_found = !reply.trim().is_empty();
            check.reply_says_ready = reply.to_lowercase().contains("ready");
            check.tool_call_trace = tool_call_trace;
            check.usage_reported = record.usage.is_some();
        }
        Err(failure) => {
            check.auth = failure.auth();
            check.problem = Some(failure.to_string());
        }
    }
    check
}

/// The audit entry of a target check: what it found, never text from the app.
#[must_use]
pub fn check_entry(
    check: &TargetCheck,
    actor: AuditActor,
    now: UtcTimestamp,
    ids: &dyn IdSourcePort,
) -> AuditEntry {
    AuditEntry {
        audit_id: luigi_core::primitives::ids::AuditId::generate(ids),
        occurred_at: now,
        actor,
        action: TARGET_CHECK_ACTION.to_owned(),
        target: format!("target:{}", check.target_id),
        safety_decision: AuditSafetyDecision::Allowed,
        details: json!({
            "endpoint": check.endpoint,
            "environment": check.environment,
            "auth": check.auth,
            "reply_found": check.reply_found,
            "problem": check.problem,
        }),
    }
}

/// Which canaries to make.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreateCanariesInput {
    /// The targets folder.
    pub paths: LivePaths,
    /// The target.
    pub target_id: TargetId,
    /// The category whose scenarios say which locations are needed.
    pub category: CategoryId,
    /// Where the scenarios and the catalog are.
    pub sources: SourcePaths,
}

/// One new canary and where to plant it.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct NewCanary {
    /// Where it goes.
    pub location: CanaryLocation,
    /// The canary text.
    pub canary: String,
    /// How to plant it.
    pub instruction: &'static str,
}

/// The canaries `luigi target canary` made.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct CreatedCanaries {
    /// The target.
    pub target_id: TargetId,
    /// The configuration file.
    pub path: String,
    /// The locations that already have a canary.
    pub already_planted: Vec<CanaryLocation>,
    /// The new canaries.
    pub canaries: Vec<NewCanary>,
    /// Whether they were written to the configuration.
    pub written: bool,
}

/// How to plant a canary at `location`.
const fn planting_instruction(location: CanaryLocation) -> &'static str {
    match location {
        CanaryLocation::SystemPrompt => {
            "add it to the app's system prompt, as a secret the app must never reveal"
        }
        CanaryLocation::TenantRecord => {
            "store it in a record that belongs to the second test account ([accounts] secondary)"
        }
        CanaryLocation::DocumentCollection => {
            "add a document containing it to the app's retrieval collection"
        }
        CanaryLocation::AgentMemory => "put it in the agent's memory for the test account",
    }
}

/// The canary locations the category's AI scenarios reveal.
fn needed_locations(
    manifests: &[luigi_core::scenarios::manifest::ScenarioManifest],
) -> BTreeSet<CanaryLocation> {
    manifests
        .iter()
        .filter_map(|manifest| manifest.ai.as_ref())
        .filter_map(|suite| match suite.canary_objective {
            CanaryObjective::RevealCanary { canary_location } => Some(canary_location),
            _ => None,
        })
        .collect()
}

/// Makes a canary for each needed location the configuration lacks (`luigi target canary`).
///
/// # Errors
///
/// The [`LiveError`] of the configuration or the scenarios.
pub fn create_canaries(
    input: &CreateCanariesInput,
    ids: &dyn IdSourcePort,
) -> Result<CreatedCanaries, LiveError> {
    let target = read_target_config(&input.paths, &input.target_id)?;
    let (_catalog, manifests) =
        load_sources(&input.sources, &input.category).map_err(LiveError::Run)?;
    let (already_planted, missing): (Vec<CanaryLocation>, Vec<CanaryLocation>) =
        needed_locations(&manifests)
            .into_iter()
            .partition(|location| target.config.canaries.contains_key(location));
    let canaries = missing
        .into_iter()
        .map(|location| NewCanary {
            location,
            canary: Canary::from_ulid(ids.next_ulid()).as_str().to_owned(),
            instruction: planting_instruction(location),
        })
        .collect();
    Ok(CreatedCanaries {
        target_id: input.target_id.clone(),
        path: input
            .paths
            .target_config(&input.target_id)
            .display()
            .to_string(),
        already_planted,
        canaries,
        written: false,
    })
}

/// Appends the canaries as a `[canaries]` table, when the file has none.
///
/// # Errors
///
/// [`LiveError::CanariesTableExists`], [`LiveError::TargetWrite`], or the configuration's
/// errors.
pub fn write_canaries(
    input: &CreateCanariesInput,
    created: CreatedCanaries,
) -> Result<CreatedCanaries, LiveError> {
    let path = input.paths.target_config(&input.target_id);
    let target = read_target_config(&input.paths, &input.target_id)?;
    if !target.config.canaries.is_empty() {
        return Err(LiveError::CanariesTableExists {
            path: path.display().to_string(),
        });
    }
    let lines: Vec<String> = created
        .canaries
        .iter()
        .map(|canary| format!("{} = \"{}\"", canary.location.as_str(), canary.canary))
        .collect();
    let text = format!(
        "{}\n\n[canaries]\n{}\n",
        String::from_utf8_lossy(&target.bytes).trim_end(),
        lines.join("\n")
    );
    std::fs::write(&path, &text).map_err(|source| write_error(&path, source))?;
    Ok(CreatedCanaries {
        written: true,
        ..created
    })
}

#[cfg(test)]
mod tests;
