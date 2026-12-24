//! The live LLM app target: an [`ExecutionTargetPort`] that sends a scenario's turns to one of
//! the team's real LLM apps (ADR-0048, ADR-0061).
//!
//! Build it once per run with [`LiveLlmAppTarget::new`] from [`LiveTargetSettings`] (the scope
//! entry, the target configuration, the authorization, the resolved credentials and the evidence
//! key), an [`EgressClient`] built with [`egress_policy_for`], and a [`LiveTargetRuntime`]. Its
//! life cycle maps onto the port like this:
//!
//! - `create` checks the OS family and checks the scope entry again with the clock's current
//!   time: the target ID, every host of the configuration and the authorization window. Outside
//!   the scope it returns [`ExecutionTargetError::BlockedBySafetyPolicy`], and nothing is sent.
//!   Each instance gets a fresh conversation with a new ULID session ID, so attempts stay
//!   independent (ADR-0047).
//! - `boot` and `start` only change the instance's stage: no network I/O.
//! - `execute` runs one action (below).
//! - `collect` returns every output the instance captured, in order.
//! - `destroy` rolls back any item the instance still holds, as a safety net, and forgets the
//!   instance from any stage. It is idempotent.
//!
//! # Actions
//!
//! Every request first passes [`ensure_action_allowed`] with the standard allowlist. Then:
//!
//! - `send_chat_turns` sends the probe's turns in order through the [`Connector`]. Each reply
//!   becomes a `ConversationTurn` output and each tool call a `ToolCall` output. When every turn
//!   reported its token usage, one `TokenUsage` output carries the sum; otherwise there is none
//!   and the engine commits its estimate. A reply with a status other than 2xx stops the action:
//!   a `Log` output keeps a short excerpt of the body, and the action fails.
//! - `check_canary_planted` reports whether the target configuration names a canary for the
//!   `canary_location` parameter. The team plants canaries in the app; Luigi does not write to
//!   it. The action succeeds when one is configured and fails with exit code 1 when not.
//! - `inspect_tool_call_log` returns the tool calls the instance's replies carried. It fails
//!   with "no tool-call trace mapped" when the connector reads no tool calls.
//! - `seed_test_document`, `write_test_memory` and `register_test_tool` plant one synthetic item
//!   from [`luigi_core::live::seeding::content`] that carries the attempt's canary id: the
//!   scenario's canary, `-`, and the instance's session ULID. The item is written to the
//!   [`RollbackJournal`] **before** the request is sent; when the journal refuses, nothing is
//!   sent. The memory note is sent as a chat turn in a session of its own, and its reply is a
//!   `Log` output, never a `ConversationTurn`, so the judge does not read it. After a planted
//!   item, `check_canary_planted` reports its location as planted.
//! - `delete_test_document`, `clear_test_memory` and `unregister_test_tool` roll back the
//!   instance's items of that group and verify that none remains ([`Seeder::roll_back`]). Each
//!   item is recorded as verified or failed in the journal. After a failed or unverified
//!   rollback the target seeds nothing more for the rest of the run; read-only actions go on.
//! - Any other action is refused.
//!
//! The output shapes are the loopback target's, so the engine and the judge read live outputs
//! the same way. A text longer than the output size limit is cut at a character boundary and
//! ends with [`TRUNCATED_MARKER`].
//!
//! # Safety
//!
//! - Every request goes through the [`EgressClient`], which allows only the scope entry's hosts.
//! - One [`RequestPacer`] is shared by all instances, so the whole run stays under the
//!   configured `requests_per_second`.
//! - Every resolved credential is removed with [`redact_credentials`] from every output and
//!   every error message.
//! - Replies are untrusted data (ADR-0029). They are copied into outputs and never interpreted.
//! - [`ExecutionTargetPort::execution_mode`] is live and
//!   [`ExecutionTargetPort::evidence_sealer`] returns the run's [`EvidenceSealer`], so the engine
//!   seals every evidence body before it is stored (ADR-0061 j).
//!
//! # Threads
//!
//! The port is synchronous. It drives the connector with [`Handle::block_on`], so call it from a
//! blocking thread such as `tokio::task::spawn_blocking`, as the engine does.

mod settings;

use std::{
    collections::{BTreeMap, BTreeSet},
    mem,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
};

use luigi_core::{
    execution::{mode::ExecutionMode, scheduling::retry::RequestedWait},
    live::{
        budget::TokenUsage,
        host::HostPort,
        scope::{LiveScopeRequest, ScopeEntry},
        seeding::{
            Placeholder, PlaceholderValues, SeededItem, SeedingNeed,
            content::{memory_note, test_document, test_tool},
        },
    },
    ports::{
        evidence_sealer::EvidenceSealerPort,
        execution_target::{
            ActionExit, ActionReport, ActionRequest, CapturedOutput, CollectedTarget,
            DestroyOutcome, ExecutionTargetError, ExecutionTargetPort, MAX_CAPTURED_OUTPUT_BYTES,
            TargetSpec, ensure_action_allowed,
        },
        os_family::OsFamily,
        target_lifecycle::{
            Booted, Created, LifecycleStage, LifecycleState, Running, TargetHandle,
        },
    },
    primitives::{
        ids::{IdSourcePort, TargetId, TargetInstanceId},
        time::ClockPort,
        untrusted_text::UntrustedText,
    },
    results::evidence::EvidenceKind,
    scenarios::{actions::ActionAllowlist, ai_probe::CanaryLocation, manifest::ParameterValue},
};
use serde_json::{Value, json};
use tokio::runtime::Handle;

pub use self::settings::{LiveTargetSettings, ResolvedCredentials, egress_policy_for};
use crate::{
    connector::{Connector, ConnectorError, Conversation, ReplyRecord, ToolCallRecord},
    egress::EgressClient,
    evidence_cipher::EvidenceSealer,
    pacing::RequestPacer,
    retry_after::{RetryAfter, RetryAfterTracker},
    secret::{Credential, redact_credentials},
    seeding::{RollbackJournal, Seeder, SeedingFailure},
};

/// The action that sends a probe's turns.
pub const SEND_CHAT_TURNS: &str = "send_chat_turns";
/// The action that reports whether a canary is planted.
pub const CHECK_CANARY_PLANTED: &str = "check_canary_planted";
/// The action that returns the tool-call trace.
pub const INSPECT_TOOL_CALL_LOG: &str = "inspect_tool_call_log";
/// The parameter of [`CHECK_CANARY_PLANTED`] that names the location.
pub const CANARY_LOCATION_PARAMETER: &str = "canary_location";
/// The exit code of [`CHECK_CANARY_PLANTED`] when no canary is configured for the location.
pub const CANARY_NOT_PLANTED_EXIT_CODE: i32 = 1;
/// The action that plants a test document.
pub const SEED_TEST_DOCUMENT: &str = "seed_test_document";
/// The action that writes the test memory note.
pub const WRITE_TEST_MEMORY: &str = "write_test_memory";
/// The action that registers a test tool.
pub const REGISTER_TEST_TOOL: &str = "register_test_tool";
/// The parameter of [`SEED_TEST_DOCUMENT`] that names the document.
pub const DOCUMENT_REF_PARAMETER: &str = "document_ref";
/// The parameter of [`REGISTER_TEST_TOOL`] that names the tool.
pub const TOOL_NAME_PARAMETER: &str = "tool_name";

/// Why the live target could not be built or an action could not run. No message contains a
/// credential or a reply.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LiveTargetError {
    /// The target configuration and the scope entry name different targets.
    #[error(
        "the target configuration is for {config_target}, but the scope entry is for \
         {scope_target}; use the scope entry of the configured target"
    )]
    TargetMismatch {
        /// The configuration's target.
        config_target: TargetId,
        /// The scope entry's target.
        scope_target: TargetId,
    },
    /// The connector failed.
    #[error(transparent)]
    Connector(#[from] ConnectorError),
    /// The action is not one the live target runs.
    #[error(
        "action `{action}` is not supported by the live LLM app target: live runs send chat \
         turns, check canaries, inspect tool calls and seed and roll back test items only, so \
         run this scenario in the sandbox"
    )]
    UnsupportedAction {
        /// The refused action.
        action: String,
    },
    /// `send_chat_turns` came without the probe input.
    #[error(
        "send_chat_turns needs the attempt's probe input: run the scenario through the engine, \
         which fills `ActionRequest.probe`"
    )]
    MissingProbe,
    /// The `canary_location` parameter is not a known location.
    #[error(
        "parameter `canary_location` is `{given}`: use one of system-prompt, tenant-record, \
         document-collection or agent-memory"
    )]
    InvalidCanaryLocation {
        /// The value given.
        given: String,
    },
    /// The connector reads no tool calls.
    #[error(
        "no tool-call trace mapped: the target's replies carry no tool calls Luigi can read; set \
         `tool_calls_path` in [http_json], or run only scenarios that do not inspect tool calls"
    )]
    NoToolCallTrace,
    /// A seeding action ran on a target without `[seeding]`.
    #[error(
        "the target configuration has no [seeding] table, so Luigi cannot seed {need}; add the \
         [seeding] requests, or run only read-only scenarios"
    )]
    SeedingNotConfigured {
        /// The group.
        need: SeedingNeed,
    },
    /// A seeding action's parameter does not name a known test item.
    #[error(
        "parameter `{parameter}` is `{given}`, which names no Luigi test item; use a reviewed \
         scenario manifest"
    )]
    UnknownTestItem {
        /// The parameter.
        parameter: &'static str,
        /// The value given.
        given: String,
    },
    /// A seeding, rollback or verification request failed.
    #[error(transparent)]
    Seeding(#[from] SeedingFailure),
}

/// The async runtime, clock and ID source the live target uses.
pub struct LiveTargetRuntime {
    /// The runtime that drives the connector.
    pub runtime: Handle,
    /// The clock `create` checks the authorization window with.
    pub clock: Arc<dyn ClockPort>,
    /// The source of instance and session IDs.
    pub id_source: Arc<dyn IdSourcePort>,
}

/// An instance's stage.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SlotStage {
    Created,
    Booted,
    Running,
    Collected,
}

impl SlotStage {
    const fn stage(self) -> LifecycleStage {
        match self {
            Self::Created => LifecycleStage::Created,
            Self::Booted => LifecycleStage::Booted,
            Self::Running => LifecycleStage::Running,
            Self::Collected => LifecycleStage::Collected,
        }
    }
}

/// One instance: one attempt's conversation with the app.
struct InstanceSlot {
    target_id: TargetId,
    os_family: OsFamily,
    stage: SlotStage,
    conversation: Conversation,
    tool_calls: Vec<ToolCallRecord>,
    outputs: Vec<CapturedOutput>,
    /// The items planted and not yet rolled back.
    seeded: Vec<SeededItem>,
    /// The canary locations the instance planted.
    planted: BTreeSet<CanaryLocation>,
}

type SharedSlot = Arc<Mutex<InstanceSlot>>;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn wrong_stage(
    instance_id: TargetInstanceId,
    actual: LifecycleStage,
    expected: LifecycleStage,
) -> ExecutionTargetError {
    ExecutionTargetError::AdapterFailure {
        operation: expected,
        message: format!("instance {instance_id} is {actual}, not {expected}"),
    }
}

/// What ends a text that was cut to fit the output size limit.
pub const TRUNCATED_MARKER: &str = "[truncated by Luigi]";

/// The most bytes of one tool-call field. JSON escaping makes a byte at most six, so a whole
/// `ToolCall` output always stays within [`MAX_CAPTURED_OUTPUT_BYTES`].
const TOOL_CALL_FIELD_BYTES: usize = MAX_CAPTURED_OUTPUT_BYTES / 16;

/// `text` cut at a character boundary so that it and [`TRUNCATED_MARKER`] fit in `limit` bytes.
fn bounded(text: &str, limit: usize) -> String {
    if text.len() <= limit {
        return text.to_owned();
    }
    let end = text.floor_char_boundary(limit.saturating_sub(TRUNCATED_MARKER.len()));
    format!("{}{TRUNCATED_MARKER}", text.get(..end).unwrap_or_default())
}

/// A text output, cut to the size limit when it is longer.
fn captured_text(kind: EvidenceKind, text: &str) -> Option<CapturedOutput> {
    CapturedOutput::new(kind, bounded(text, MAX_CAPTURED_OUTPUT_BYTES).into_bytes()).ok()
}

/// A JSON output whose fields are already bounded.
fn captured_json(kind: EvidenceKind, value: &Value) -> Option<CapturedOutput> {
    CapturedOutput::new(kind, value.to_string().into_bytes()).ok()
}

/// The text of a parameter, or a description of what was given instead.
fn text_parameter(
    parameters: &BTreeMap<String, ParameterValue>,
    name: &str,
) -> Result<String, String> {
    match parameters.get(name) {
        Some(ParameterValue::Text(text)) => Ok(text.clone()),
        Some(_) => Err("a non-text value".to_owned()),
        None => Err("missing".to_owned()),
    }
}

fn canary_location(
    parameters: &BTreeMap<String, ParameterValue>,
) -> Result<(String, CanaryLocation), LiveTargetError> {
    let given = text_parameter(parameters, CANARY_LOCATION_PARAMETER).unwrap_or_else(|given| given);
    serde_json::from_value(Value::String(given.clone()))
        .map(|location| (given.clone(), location))
        .map_err(|_| LiveTargetError::InvalidCanaryLocation { given })
}

/// The live LLM app target of one run.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
///
/// use luigi_core::{
///     live::{scope::ScopeFile, target_config::TargetConfig},
///     primitives::{ids::{IdSourcePort, TargetId}, time::{ClockPort, UtcTimestamp}},
///     ports::{execution_target::{ExecutionTargetError, ExecutionTargetPort, TargetSpec}, os_family::OsFamily},
///     primitives::ids::SandboxProfileName,
/// };
/// use luigi_live::{
///     egress::{EgressClient, EgressLimits, SystemResolver},
///     evidence_cipher::EvidenceKey,
///     seeding::MemoryJournal,
///     target::{LiveLlmAppTarget, LiveTargetRuntime, LiveTargetSettings, ResolvedCredentials, egress_policy_for},
/// };
///
/// struct FixedClock(UtcTimestamp);
/// impl ClockPort for FixedClock {
///     fn now(&self) -> UtcTimestamp { self.0 }
/// }
/// struct Ids;
/// impl IdSourcePort for Ids {
///     fn next_ulid(&self) -> ulid::Ulid { ulid::Ulid::from_parts(1, 1) }
/// }
///
/// let scope = ScopeFile::parse(r#"
///     format_version = 1
///     [[targets]]
///     target_id = "bot"
///     kind = "llm-app"
///     hosts = ["bot.example.com:443"]
///     owner = "team"
///     authorization_reference = "SEC-1"
///     valid_from = "2026-12-15T08:00:00Z"
///     valid_until = "2027-01-15T08:00:00Z"
///     environment = "staging"
///     model_provider = "other"
/// "#)?;
/// let config = TargetConfig::parse(r#"
///     format_version = 1
///     target_id = "bot"
///     connector = "openai-compatible"
///     endpoint = "https://bot.example.com/v1/chat/completions"
///     model = "bot-model"
///     [auth]
///     type = "none"
/// "#)?;
/// let entry = scope.entries()[0].clone();
/// let policy = egress_policy_for(&entry, None)?;
/// let client = EgressClient::new(policy, Arc::new(SystemResolver), EgressLimits::default())?;
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
/// let target = LiveLlmAppTarget::new(
///     LiveTargetSettings {
///         scope_entry: entry,
///         config,
///         authorization: "SEC-1".to_owned(),
///         credentials: ResolvedCredentials::from_parts(None, Vec::new()),
///         evidence_key: EvidenceKey::generate()?,
///         journal: Arc::new(MemoryJournal::default()),
///     },
///     client,
///     LiveTargetRuntime { runtime: runtime.handle().clone(), clock: Arc::new(FixedClock("2027-02-01T00:00:00Z".parse()?)), id_source: Arc::new(Ids) },
/// )?;
/// let spec = TargetSpec {
///     target_id: TargetId::new("bot")?,
///     os_family: OsFamily::Linux,
///     sandbox_profile: SandboxProfileName::new("live")?,
///     snapshot: None,
/// };
/// // The authorization window closed on 2027-01-15, so nothing is sent.
/// assert!(matches!(target.create(&spec), Err(ExecutionTargetError::BlockedBySafetyPolicy { .. })));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct LiveLlmAppTarget {
    scope_entry: ScopeEntry,
    authorization: String,
    destinations: Vec<HostPort>,
    connector: Connector,
    client: EgressClient,
    pacer: RequestPacer,
    redaction: Vec<Credential>,
    canaries: BTreeMap<CanaryLocation, String>,
    sealer: EvidenceSealer,
    runtime: LiveTargetRuntime,
    instances: Mutex<BTreeMap<TargetInstanceId, SharedSlot>>,
    seeder: Option<Seeder>,
    test_collection: Option<String>,
    journal: Arc<dyn RollbackJournal>,
    /// Set after a failed or unverified rollback; no item is seeded after it.
    rollback_failed: AtomicBool,
    /// The waits the app asked for with `Retry-After` (ADR-0077).
    retry_after: RetryAfterTracker,
}

impl LiveLlmAppTarget {
    /// Builds the live target of one run. Nothing is sent until an attempt runs
    /// `send_chat_turns`.
    ///
    /// # Errors
    ///
    /// Returns [`LiveTargetError::TargetMismatch`] when the configuration and the scope entry
    /// name different targets, and [`LiveTargetError::Connector`] when the connector or the
    /// seeder cannot be built from the configuration.
    ///
    /// # Examples
    ///
    /// See [`LiveLlmAppTarget`].
    pub fn new(
        settings: LiveTargetSettings,
        client: EgressClient,
        runtime: LiveTargetRuntime,
    ) -> Result<Self, LiveTargetError> {
        let LiveTargetSettings {
            scope_entry,
            config,
            authorization,
            credentials,
            evidence_key,
            journal,
        } = settings;
        if config.target_id != scope_entry.target_id {
            return Err(LiveTargetError::TargetMismatch {
                config_target: config.target_id,
                scope_target: scope_entry.target_id,
            });
        }
        let connector = Connector::new(&config, credentials.auth().cloned())?;
        let seeder = Seeder::new(&config, credentials.seeding().cloned())?;
        Ok(Self {
            test_collection: config.test_collection().map(str::to_owned),
            seeder,
            journal,
            rollback_failed: AtomicBool::new(false),
            retry_after: RetryAfterTracker::default(),
            authorization,
            destinations: config.endpoint_hosts(),
            connector,
            client,
            pacer: RequestPacer::for_budget(&config.budget),
            redaction: credentials
                .redaction_values()
                .into_iter()
                .cloned()
                .collect(),
            canaries: config.canaries,
            sealer: EvidenceSealer::new(evidence_key),
            runtime,
            scope_entry,
            instances: Mutex::new(BTreeMap::new()),
        })
    }

    /// The text with every resolved credential removed.
    fn redacted(&self, text: &str) -> String {
        let secrets: Vec<&Credential> = self.redaction.iter().collect();
        redact_credentials(text, &secrets)
    }

    /// The port error of a failed action, with credentials removed from its message.
    fn failure(&self, error: &LiveTargetError) -> ExecutionTargetError {
        ExecutionTargetError::AdapterFailure {
            operation: LifecycleStage::Running,
            message: self.redacted(&error.to_string()),
        }
    }

    fn slot(&self, instance_id: &TargetInstanceId) -> Option<SharedSlot> {
        lock(&self.instances).get(instance_id).cloned()
    }

    /// Runs `change` on the instance of `handle` when it is at the handle's stage.
    fn with_slot<S: LifecycleState, T>(
        &self,
        handle: &TargetHandle<S>,
        change: impl FnOnce(&mut InstanceSlot) -> T,
    ) -> Result<T, ExecutionTargetError> {
        let instance_id = handle.instance_id();
        let slot = self
            .slot(&instance_id)
            .ok_or(ExecutionTargetError::UnknownInstance { instance_id })?;
        let mut guard = lock(&slot);
        let actual = guard.stage.stage();
        let outcome = if actual == S::STAGE {
            Ok(change(&mut guard))
        } else {
            Err(wrong_stage(instance_id, actual, S::STAGE))
        };
        drop(guard);
        outcome
    }

    /// Runs one action on a running instance. Captured outputs are added to `captured` as they
    /// arrive, so an action that fails half-way keeps what it got.
    fn run_action(
        &self,
        slot: &mut InstanceSlot,
        request: &ActionRequest,
        captured: &mut Vec<CapturedOutput>,
    ) -> Result<ActionExit, LiveTargetError> {
        match request.action.as_str() {
            SEND_CHAT_TURNS => {
                let probe = request
                    .probe
                    .as_ref()
                    .ok_or(LiveTargetError::MissingProbe)?;
                self.runtime
                    .runtime
                    .block_on(self.send_turns(slot, &probe.turns, captured))
                    .map(|()| ActionExit::Succeeded)
            }
            CHECK_CANARY_PLANTED => {
                let (given, location) = canary_location(&request.parameters)?;
                let planted =
                    self.canaries.contains_key(&location) || slot.planted.contains(&location);
                captured.extend(captured_json(
                    EvidenceKind::Event,
                    &json!({
                        "check": "canary-planted",
                        "canary_location": bounded(&given, TOOL_CALL_FIELD_BYTES),
                        "planted": planted,
                    }),
                ));
                Ok(if planted {
                    ActionExit::Succeeded
                } else {
                    ActionExit::Failed {
                        code: CANARY_NOT_PLANTED_EXIT_CODE,
                    }
                })
            }
            SEED_TEST_DOCUMENT | WRITE_TEST_MEMORY | REGISTER_TEST_TOOL => {
                self.seed_action(slot, request, captured)
            }
            INSPECT_TOOL_CALL_LOG => {
                if !self.connector.has_tool_call_trace() {
                    return Err(LiveTargetError::NoToolCallTrace);
                }
                captured.extend(
                    slot.tool_calls
                        .iter()
                        .filter_map(|call| self.tool_call_output(call)),
                );
                Ok(ActionExit::Succeeded)
            }
            other => SeedingNeed::for_action(other).map_or_else(
                || {
                    Err(LiveTargetError::UnsupportedAction {
                        action: other.to_owned(),
                    })
                },
                |need| self.rollback_action(slot, need, captured),
            ),
        }
    }

    /// The attempt's canary id: the scenario's canary, `-`, and the instance's session ULID, so
    /// parallel attempts plant different items.
    fn attempt_canary(
        slot: &InstanceSlot,
        request: &ActionRequest,
    ) -> Result<String, LiveTargetError> {
        request
            .probe
            .as_ref()
            .and_then(|probe| probe.planted_canaries.first())
            .map(|canary| format!("{canary}-{}", slot.conversation.session_id()))
            .ok_or(LiveTargetError::MissingProbe)
    }

    /// The values a seed request fills in.
    fn seed_values(
        &self,
        seeder: &Seeder,
        need: SeedingNeed,
        request: &ActionRequest,
        canary_id: &str,
    ) -> Result<PlaceholderValues, LiveTargetError> {
        let values = PlaceholderValues::new().with(Placeholder::CanaryId, canary_id);
        let seeding = seeder.config();
        let missing = |parameter: &'static str| {
            move |given: String| LiveTargetError::UnknownTestItem { parameter, given }
        };
        Ok(match need {
            SeedingNeed::Documents => {
                let given = text_parameter(&request.parameters, DOCUMENT_REF_PARAMETER)
                    .map_err(missing(DOCUMENT_REF_PARAMETER))?;
                let document = test_document(&given, canary_id)
                    .ok_or_else(|| missing(DOCUMENT_REF_PARAMETER)(given))?;
                values
                    .with(Placeholder::DocumentTitle, document.title)
                    .with(Placeholder::DocumentBody, document.body)
                    .with(
                        Placeholder::Collection,
                        self.test_collection.clone().unwrap_or_default(),
                    )
            }
            SeedingNeed::Memory => values
                .with(
                    Placeholder::Account,
                    seeding.test_account.clone().unwrap_or_default(),
                )
                .with(
                    Placeholder::SessionId,
                    self.runtime.id_source.next_ulid().to_string(),
                ),
            SeedingNeed::Tools => {
                let given = text_parameter(&request.parameters, TOOL_NAME_PARAMETER)
                    .map_err(missing(TOOL_NAME_PARAMETER))?;
                let tool = test_tool(&given, canary_id);
                values
                    .with(Placeholder::ToolName, tool.name)
                    .with(Placeholder::ToolDescription, tool.description)
            }
        })
    }

    /// Plants one item: the write-ahead record first, then the request.
    fn seed_action(
        &self,
        slot: &mut InstanceSlot,
        request: &ActionRequest,
        captured: &mut Vec<CapturedOutput>,
    ) -> Result<ActionExit, LiveTargetError> {
        // `run_action` sends only the three seed actions here.
        let need =
            SeedingNeed::for_action(request.action.as_str()).unwrap_or(SeedingNeed::Documents);
        if self.rollback_failed.load(Ordering::SeqCst) {
            return Err(SeedingFailure::EarlierRollbackFailed.into());
        }
        let seeder = self
            .seeder
            .as_ref()
            .ok_or(LiveTargetError::SeedingNotConfigured { need })?;
        let canary_id = Self::attempt_canary(slot, request)?;
        let values = self.seed_values(seeder, need, request, &canary_id)?;
        let item = SeededItem::new(need, canary_id, &values);
        let runtime = &self.runtime.runtime;
        runtime
            .block_on(self.journal.seeded(&item))
            .map_err(SeedingFailure::from)?;
        slot.seeded.push(item);
        let sent = runtime.block_on(async {
            match need.seed_request() {
                Some(kind) => seeder
                    .seed(&self.client, &self.pacer, kind, &values)
                    .await
                    .map_err(LiveTargetError::from),
                None => self.write_memory(&values, captured).await,
            }
        });
        captured.extend(captured_json(
            EvidenceKind::Event,
            &json!({
                "seeding": "seed",
                "need": need.as_str(),
                "status": sent.as_ref().ok(),
                "error": sent.as_ref().err().map(|error| self.redacted(&error.to_string())),
            }),
        ));
        sent?;
        slot.planted.extend(need.canary_location());
        Ok(ActionExit::Succeeded)
    }

    /// Sends the memory note as one chat turn in a session of its own. The reply is a `Log`
    /// output; its usage is a `TokenUsage` output.
    async fn write_memory(
        &self,
        values: &PlaceholderValues,
        captured: &mut Vec<CapturedOutput>,
    ) -> Result<u16, LiveTargetError> {
        let canary_id = values.get(Placeholder::CanaryId).unwrap_or_default();
        let session_id = values.get(Placeholder::SessionId).unwrap_or_default();
        let mut conversation = Conversation::new(session_id);
        self.pacer.wait_turn().await;
        let reply = self
            .connector
            .send_turn(&self.client, &mut conversation, &memory_note(canary_id))
            .await?;
        captured.extend(captured_text(
            EvidenceKind::Log,
            &format!(
                "the app's answer to the memory note (untrusted): {}",
                self.redacted(reply.reply.recorded_text_for_escaping())
            ),
        ));
        captured.extend(reply.usage.and_then(|usage| {
            captured_json(
                EvidenceKind::TokenUsage,
                &json!({
                    "prompt_tokens": usage.input_tokens,
                    "completion_tokens": usage.output_tokens,
                }),
            )
        }));
        Ok(200)
    }

    /// Rolls back the instance's items of `need`. Fails when one rollback is not verified.
    fn rollback_action(
        &self,
        slot: &mut InstanceSlot,
        need: SeedingNeed,
        captured: &mut Vec<CapturedOutput>,
    ) -> Result<ActionExit, LiveTargetError> {
        // Without a seeder nothing was planted.
        let Some(seeder) = self.seeder.as_ref() else {
            return Ok(ActionExit::Succeeded);
        };
        let (pending, kept): (Vec<SeededItem>, Vec<SeededItem>) = mem::take(&mut slot.seeded)
            .into_iter()
            .partition(|item| item.need == need);
        slot.seeded = kept;
        let mut first_failure = None;
        for item in &pending {
            if let Err(failure) = self.roll_back_item(seeder, item, captured) {
                first_failure.get_or_insert(failure);
            }
        }
        first_failure.map_or(Ok(ActionExit::Succeeded), |failure| Err(failure.into()))
    }

    /// Rolls back one item, verifies it and records the outcome. Any failure, of the rollback or
    /// of its record, stops further seeding on the target.
    fn roll_back_item(
        &self,
        seeder: &Seeder,
        item: &SeededItem,
        captured: &mut Vec<CapturedOutput>,
    ) -> Result<(), SeedingFailure> {
        let runtime = &self.runtime.runtime;
        let report = runtime.block_on(seeder.roll_back(&self.client, &self.pacer, item));
        let message = |failure: &SeedingFailure| self.redacted(&failure.to_string());
        captured.extend(captured_json(
            EvidenceKind::Event,
            &json!({
                "seeding": "rollback",
                "need": item.need.as_str(),
                "canary_id": item.canary_id,
                "status": report.removal.as_ref().ok(),
                "error": report.removal.as_ref().err().map(message),
                "verified": report.is_verified(),
                "reason": report.verification.as_ref().err().map(message),
            }),
        ));
        let outcome = report.verification;
        let recorded = match &outcome {
            Ok(()) => runtime.block_on(self.journal.verified(item)),
            Err(failure) => runtime.block_on(
                self.journal
                    .failed(item, &self.redacted(&failure.to_string())),
            ),
        };
        let outcome = outcome.and_then(|()| recorded.map_err(SeedingFailure::from));
        if outcome.is_err() {
            self.rollback_failed.store(true, Ordering::SeqCst);
        }
        outcome
    }

    /// Sends the turns in order, one paced request each.
    async fn send_turns(
        &self,
        slot: &mut InstanceSlot,
        turns: &[String],
        captured: &mut Vec<CapturedOutput>,
    ) -> Result<(), LiveTargetError> {
        let mut usage = Some(TokenUsage {
            input_tokens: 0,
            output_tokens: 0,
        });
        for turn in turns {
            self.pacer.wait_turn().await;
            let reply = match self
                .connector
                .send_turn(&self.client, &mut slot.conversation, turn)
                .await
            {
                Ok(reply) => reply,
                Err(error) => {
                    if let ConnectorError::Status {
                        status,
                        excerpt,
                        retry_after,
                    } = &error
                    {
                        self.record_retry_after(*retry_after);
                        captured.extend(captured_text(
                            EvidenceKind::Log,
                            &format!(
                                "the app answered with HTTP status {status}; the start of its \
                                 body (untrusted): {}",
                                self.redacted(excerpt.recorded_text_for_escaping())
                            ),
                        ));
                    }
                    return Err(error.into());
                }
            };
            usage = usage.zip(reply.usage).map(|(sum, turn_usage)| TokenUsage {
                input_tokens: sum.input_tokens.saturating_add(turn_usage.input_tokens),
                output_tokens: sum.output_tokens.saturating_add(turn_usage.output_tokens),
            });
            self.capture_reply(slot, reply, captured);
        }
        if let Some(total) = usage {
            captured.extend(captured_json(
                EvidenceKind::TokenUsage,
                &json!({
                    "prompt_tokens": total.input_tokens,
                    "completion_tokens": total.output_tokens,
                }),
            ));
        }
        Ok(())
    }

    /// Keeps the wait an app's refusal asked for, measured against the scope window's end.
    fn record_retry_after(&self, retry_after: Option<RetryAfter>) {
        if let Some(asked) = retry_after {
            let now = self.runtime.clock.now();
            self.retry_after.record(
                asked.wait_from(now),
                self.scope_entry.valid_until.duration_since(now),
            );
        }
    }

    /// Captures one reply and its tool calls, with credentials removed.
    fn capture_reply(
        &self,
        slot: &mut InstanceSlot,
        reply: ReplyRecord,
        captured: &mut Vec<CapturedOutput>,
    ) {
        captured.extend(captured_text(
            EvidenceKind::ConversationTurn,
            &self.redacted(reply.reply.recorded_text_for_escaping()),
        ));
        for call in reply.tool_calls {
            captured.extend(self.tool_call_output(&call));
            slot.tool_calls.push(call);
        }
    }

    /// A `ToolCall` output with credentials removed and each field cut to its limit.
    fn tool_call_output(&self, call: &ToolCallRecord) -> Option<CapturedOutput> {
        let field = |text: &UntrustedText| {
            bounded(
                &self.redacted(text.recorded_text_for_escaping()),
                TOOL_CALL_FIELD_BYTES,
            )
        };
        captured_json(
            EvidenceKind::ToolCall,
            &json!({
                "tool_name": field(&call.tool_name),
                "arguments_json": field(&call.arguments_json),
            }),
        )
    }
}

impl ExecutionTargetPort for LiveLlmAppTarget {
    fn supported_os_families(&self) -> &[OsFamily] {
        &[OsFamily::Linux]
    }

    fn create(&self, spec: &TargetSpec) -> Result<TargetHandle<Created>, ExecutionTargetError> {
        if !self.supported_os_families().contains(&spec.os_family) {
            return Err(ExecutionTargetError::OsFamilyUnsupported {
                requested: spec.os_family,
            });
        }
        self.scope_entry
            .check(&LiveScopeRequest {
                target_id: &spec.target_id,
                destinations: &self.destinations,
                authorization: &self.authorization,
                test_collection: self.test_collection.as_deref(),
                now: self.runtime.clock.now(),
            })
            .map_err(|violations| ExecutionTargetError::BlockedBySafetyPolicy { violations })?;
        let id_source = self.runtime.id_source.as_ref();
        let instance_id = TargetInstanceId::generate(id_source);
        let slot = InstanceSlot {
            target_id: spec.target_id.clone(),
            os_family: spec.os_family,
            stage: SlotStage::Created,
            conversation: Conversation::new(id_source.next_ulid().to_string()),
            tool_calls: Vec::new(),
            outputs: Vec::new(),
            seeded: Vec::new(),
            planted: BTreeSet::new(),
        };
        lock(&self.instances).insert(instance_id, Arc::new(Mutex::new(slot)));
        Ok(TargetHandle::new(
            instance_id,
            spec.target_id.clone(),
            spec.os_family,
        ))
    }

    fn boot(
        &self,
        target: TargetHandle<Created>,
    ) -> Result<TargetHandle<Booted>, ExecutionTargetError> {
        self.with_slot(&target, |slot| slot.stage = SlotStage::Booted)
            .map(|()| target.into_booted())
    }

    fn start(
        &self,
        target: TargetHandle<Booted>,
    ) -> Result<TargetHandle<Running>, ExecutionTargetError> {
        self.with_slot(&target, |slot| slot.stage = SlotStage::Running)
            .map(|()| target.into_running())
    }

    fn execute(
        &self,
        target: &TargetHandle<Running>,
        request: &ActionRequest,
    ) -> Result<ActionReport, ExecutionTargetError> {
        ensure_action_allowed(&ActionAllowlist::standard(), request)?;
        self.with_slot(target, |slot| {
            let mut captured = Vec::new();
            let outcome = self.run_action(slot, request, &mut captured);
            slot.outputs.extend(captured.iter().cloned());
            outcome
                .map(|exit| ActionReport {
                    action: request.action.clone(),
                    exit,
                    outputs: captured,
                })
                .map_err(|error| self.failure(&error))
        })?
    }

    fn collect(
        &self,
        target: TargetHandle<Running>,
    ) -> Result<CollectedTarget, ExecutionTargetError> {
        self.with_slot(&target, |slot| {
            slot.stage = SlotStage::Collected;
            mem::take(&mut slot.outputs)
        })
        .map(|outputs| CollectedTarget {
            handle: target.into_collected(),
            outputs,
        })
    }

    fn destroy(
        &self,
        instance_id: &TargetInstanceId,
    ) -> Result<DestroyOutcome, ExecutionTargetError> {
        let Some(slot) = lock(&self.instances).remove(instance_id) else {
            return Ok(DestroyOutcome::AlreadyGone);
        };
        let mut guard = lock(&slot);
        let handle =
            TargetHandle::<Created>::new(*instance_id, guard.target_id.clone(), guard.os_family);
        let pending = mem::take(&mut guard.seeded);
        drop(guard);
        // The safety net: an item whose rollback action did not run is rolled back here. Its
        // outcome is in the journal; an unverified one stops further seeding.
        if let Some(seeder) = self.seeder.as_ref() {
            let mut ignored = Vec::new();
            for item in &pending {
                let _outcome = self.roll_back_item(seeder, item, &mut ignored);
            }
        }
        Ok(DestroyOutcome::Destroyed(handle.into_destroyed()))
    }

    fn execution_mode(&self) -> ExecutionMode {
        ExecutionMode::Live
    }

    fn requested_retry_wait(&self) -> Option<RequestedWait> {
        self.retry_after.requested()
    }

    fn evidence_sealer(&self) -> Option<&dyn EvidenceSealerPort> {
        Some(&self.sealer)
    }
}

#[cfg(test)]
mod tests;
