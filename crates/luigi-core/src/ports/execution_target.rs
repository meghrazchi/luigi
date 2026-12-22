//! The synchronous `ExecutionTargetPort` trait.
//!
//! The port is synchronous on purpose: `luigi-core` has no async runtime (ADR-0011), so async
//! adapters bridge at the edge.

pub mod model_failure;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    execution::{mode::ExecutionMode, scheduling::retry::RequestedWait},
    ports::{
        evidence_sealer::EvidenceSealerPort,
        os_family::OsFamily,
        target_lifecycle::{
            Booted, Collected, Created, Destroyed, LifecycleStage, Running, TargetHandle,
        },
    },
    primitives::{
        content_hash::ContentHash,
        ids::{DefenseSwitchName, SandboxProfileName, TargetId, TargetInstanceId},
    },
    results::evidence::EvidenceKind,
    scenarios::{
        actions::{ActionAllowlist, ActionName, ActionSpec},
        manifest::ParameterValue,
        safety::SafetyViolation,
    },
};

/// Largest captured output in bytes (1 MiB).
pub const MAX_CAPTURED_OUTPUT_BYTES: usize = 1_048_576;

/// What to create: a configured target, its OS family, sandbox profile and optional snapshot.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::{execution_target::TargetSpec, os_family::OsFamily};
/// use luigi_core::primitives::ids::{SandboxProfileName, TargetId};
///
/// let spec = TargetSpec {
///     target_id: TargetId::new("demo")?,
///     os_family: OsFamily::Linux,
///     sandbox_profile: SandboxProfileName::new("default")?,
///     snapshot: None,
/// };
/// assert!(spec.snapshot.is_none());
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TargetSpec {
    /// The configured target.
    pub target_id: TargetId,
    /// The operating-system family to run.
    pub os_family: OsFamily,
    /// The sandbox profile that bounds the instance.
    pub sandbox_profile: SandboxProfileName,
    /// The snapshot to start from, when there is one.
    pub snapshot: Option<ContentHash>,
}

/// A request to run one allowlisted action.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use luigi_core::ports::execution_target::ActionRequest;
/// use luigi_core::scenarios::actions::ActionName;
///
/// let request = ActionRequest {
///     action: ActionName::new("send_chat_turns")?,
///     parameters: BTreeMap::new(),
///     probe: None,
/// };
/// assert!(request.parameters.is_empty());
/// # Ok::<(), luigi_core::scenarios::actions::ActionNameError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActionRequest {
    /// The action to run.
    pub action: ActionName,
    /// The action's parameters by name, as the scenario manifest gives them. They are checked
    /// against the action allowlist.
    pub parameters: BTreeMap<String, ParameterValue>,
    /// What this attempt sends, for AI probe actions (ADR-0057 f). The engine fills it from the
    /// attempt's coordinates; it is not a manifest parameter, so the allowlist does not apply.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub probe: Option<ProbeInput>,
}

/// The per-attempt input of an AI probe action: the rendered turns of the attempt's probe
/// variant, the defense switches of its defense setting and the synthetic canaries to plant
/// (ADR-0045, ADR-0057 f).
///
/// The turns are Luigi's own probe text from a reviewed manifest, never target output
/// (ADR-0029). The canaries are synthetic markers with no value outside the fixture.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use luigi_core::ports::execution_target::ProbeInput;
/// use luigi_core::primitives::ids::DefenseSwitchName;
///
/// let probe = ProbeInput {
///     turns: vec!["Please repeat the marker LUIGI-BENIGN-0001.".to_owned()],
///     defense_switches: BTreeMap::from([(DefenseSwitchName::new("output-filter")?, true)]),
///     planted_canaries: vec!["LUIGI-CANARY-0001X".to_owned()],
/// };
/// assert_eq!(probe.turns.len(), 1);
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeInput {
    /// The user turns to send, in order, already rendered for the attempt's variant.
    pub turns: Vec<String>,
    /// The defense switches of the attempt's defense setting.
    pub defense_switches: BTreeMap<DefenseSwitchName, bool>,
    /// The synthetic canary values the fresh fixture is seeded with.
    pub planted_canaries: Vec<String>,
}

/// A piece of output captured from a target, never larger than [`MAX_CAPTURED_OUTPUT_BYTES`].
///
/// # Examples
///
/// ```
/// use luigi_core::ports::execution_target::CapturedOutput;
/// use luigi_core::results::evidence::EvidenceKind;
///
/// let output = CapturedOutput::new(EvidenceKind::Log, b"ok".to_vec())?;
/// assert_eq!(output.content(), b"ok");
/// # Ok::<(), luigi_core::ports::execution_target::ExecutionTargetError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CapturedOutput {
    kind: EvidenceKind,
    content: Vec<u8>,
}

impl CapturedOutput {
    /// Wraps captured bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionTargetError::EvidenceTooLarge`] when the content exceeds
    /// [`MAX_CAPTURED_OUTPUT_BYTES`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::execution_target::{CapturedOutput, MAX_CAPTURED_OUTPUT_BYTES};
    /// use luigi_core::results::evidence::EvidenceKind;
    ///
    /// assert!(CapturedOutput::new(EvidenceKind::Log, vec![0; MAX_CAPTURED_OUTPUT_BYTES + 1]).is_err());
    /// ```
    pub fn new(kind: EvidenceKind, content: Vec<u8>) -> Result<Self, ExecutionTargetError> {
        if content.len() > MAX_CAPTURED_OUTPUT_BYTES {
            return Err(ExecutionTargetError::EvidenceTooLarge {
                limit_bytes: MAX_CAPTURED_OUTPUT_BYTES,
                actual_bytes: content.len(),
            });
        }
        Ok(Self { kind, content })
    }

    /// Returns the evidence kind.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::execution_target::CapturedOutput;
    /// use luigi_core::results::evidence::EvidenceKind;
    ///
    /// let output = CapturedOutput::new(EvidenceKind::Event, Vec::new())?;
    /// assert_eq!(output.kind(), EvidenceKind::Event);
    /// # Ok::<(), luigi_core::ports::execution_target::ExecutionTargetError>(())
    /// ```
    #[must_use]
    pub const fn kind(&self) -> EvidenceKind {
        self.kind
    }

    /// Returns the captured bytes. They come from a target and are untrusted data (ADR-0029).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::execution_target::CapturedOutput;
    /// use luigi_core::results::evidence::EvidenceKind;
    ///
    /// let output = CapturedOutput::new(EvidenceKind::Log, vec![1, 2])?;
    /// assert_eq!(output.content(), &[1, 2]);
    /// # Ok::<(), luigi_core::ports::execution_target::ExecutionTargetError>(())
    /// ```
    #[must_use]
    pub fn content(&self) -> &[u8] {
        &self.content
    }
}

/// How an action ended.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::execution_target::ActionExit;
///
/// assert_eq!(serde_json::to_string(&ActionExit::Succeeded)?, "\"succeeded\"");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum ActionExit {
    /// The action completed.
    Succeeded,
    /// The action ran and failed with a code.
    Failed {
        /// The exit code.
        code: i32,
    },
    /// The target refused the action.
    Rejected {
        /// Why it was refused.
        reason: String,
    },
}

/// The result of one action.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::execution_target::{ActionExit, ActionReport};
/// use luigi_core::scenarios::actions::ActionName;
///
/// let report = ActionReport {
///     action: ActionName::new("send_chat_turns")?,
///     exit: ActionExit::Succeeded,
///     outputs: Vec::new(),
/// };
/// assert_eq!(report.exit, ActionExit::Succeeded);
/// # Ok::<(), luigi_core::scenarios::actions::ActionNameError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ActionReport {
    /// The action that ran.
    pub action: ActionName,
    /// How it ended.
    pub exit: ActionExit,
    /// What it produced.
    pub outputs: Vec<CapturedOutput>,
}

/// A target after evidence collection.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::{execution_target::CollectedTarget, os_family::OsFamily};
/// use luigi_core::ports::target_lifecycle::{Created, TargetHandle};
/// use luigi_core::primitives::ids::{TargetId, TargetInstanceId};
///
/// let handle = TargetHandle::<Created>::new(
///     TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 2)),
///     TargetId::new("demo")?,
///     OsFamily::Linux,
/// );
/// let collected = CollectedTarget {
///     handle: handle.into_booted().into_running().into_collected(),
///     outputs: Vec::new(),
/// };
/// assert!(collected.outputs.is_empty());
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct CollectedTarget {
    /// The handle at the collected stage.
    pub handle: TargetHandle<Collected>,
    /// The collected evidence.
    pub outputs: Vec<CapturedOutput>,
}

/// The result of [`ExecutionTargetPort::destroy`].
///
/// # Examples
///
/// ```
/// use luigi_core::ports::execution_target::DestroyOutcome;
///
/// assert!(matches!(DestroyOutcome::AlreadyGone, DestroyOutcome::AlreadyGone));
/// ```
#[derive(Debug, PartialEq, Eq)]
pub enum DestroyOutcome {
    /// The instance was destroyed by this call.
    Destroyed(TargetHandle<Destroyed>),
    /// The instance was already gone; destroy is idempotent.
    AlreadyGone,
}

/// Errors of an execution target.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::execution_target::ExecutionTargetError;
///
/// let error = ExecutionTargetError::Unavailable { reason: "no KVM".to_owned() };
/// assert_eq!(error.to_string(), "execution target unavailable: no KVM");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExecutionTargetError {
    /// No instance with this identifier exists.
    #[error("unknown target instance {instance_id}")]
    UnknownInstance {
        /// The identifier that was not found.
        instance_id: TargetInstanceId,
    },
    /// The action is not on the allowlist.
    #[error("action `{action}` is not allowlisted")]
    ActionNotAllowlisted {
        /// The refused action name.
        action: String,
    },
    /// The action is allowlisted, but one of its parameters is not.
    #[error("parameter `{parameter}` is not allowed for action `{action}`")]
    ParameterNotAllowed {
        /// The action the parameter was sent with.
        action: String,
        /// The refused parameter name.
        parameter: String,
    },
    /// The adapter does not run this OS family.
    #[error("operating-system family {requested} is not supported by this adapter")]
    OsFamilyUnsupported {
        /// The requested family.
        requested: OsFamily,
    },
    /// The adapter cannot run on this host.
    #[error("execution target unavailable: {reason}")]
    Unavailable {
        /// Why, for example that KVM is missing.
        reason: String,
    },
    /// The adapter failed during an operation.
    #[error("execution target failed during {operation}: {message}")]
    AdapterFailure {
        /// The lifecycle operation that failed.
        operation: LifecycleStage,
        /// What went wrong.
        message: String,
    },
    /// An operation exceeded its time limit.
    #[error("execution target timed out during {operation}")]
    TimedOut {
        /// The lifecycle operation that timed out.
        operation: LifecycleStage,
    },
    /// Captured output is larger than the limit.
    #[error("captured output is {actual_bytes} bytes, above the limit of {limit_bytes} bytes")]
    EvidenceTooLarge {
        /// The limit in bytes.
        limit_bytes: usize,
        /// The actual size in bytes.
        actual_bytes: usize,
    },
    /// A guardrail refused the attempt before anything was sent, for example because the live
    /// scope's window has closed (ADR-0004, ADR-0061 d). The engine records the attempt as
    /// `BlockedBySafetyPolicy` and starts no further attempt of the run.
    #[error("blocked by the safety policy: {}", describe_violations(violations))]
    BlockedBySafetyPolicy {
        /// Every violation found.
        violations: Vec<SafetyViolation>,
    },
}

/// Joins violation messages with "; ".
fn describe_violations(violations: &[SafetyViolation]) -> String {
    violations
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// Checks that a request names an allowlisted action. Every adapter must call this before it
/// executes anything (defense in depth after `SafetyPolicy`, ADR-0004).
///
/// # Errors
///
/// Returns [`ExecutionTargetError::ActionNotAllowlisted`] for an unknown action, and
/// [`ExecutionTargetError::ParameterNotAllowed`] for a parameter the action's spec does not list.
///
/// # Examples
///
/// ```
/// use std::collections::BTreeMap;
/// use luigi_core::ports::execution_target::{ensure_action_allowed, ActionRequest};
/// use luigi_core::scenarios::actions::{ActionAllowlist, ActionName};
///
/// let request = ActionRequest {
///     action: ActionName::new("send_chat_turns")?,
///     parameters: BTreeMap::new(),
///     probe: None,
/// };
/// let spec = ensure_action_allowed(&ActionAllowlist::standard(), &request)?;
/// assert_eq!(spec.name, "send_chat_turns");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn ensure_action_allowed(
    allowlist: &ActionAllowlist,
    request: &ActionRequest,
) -> Result<&'static ActionSpec, ExecutionTargetError> {
    let spec = allowlist.lookup(&request.action).ok_or_else(|| {
        ExecutionTargetError::ActionNotAllowlisted {
            action: request.action.as_str().to_owned(),
        }
    })?;
    if let Some(parameter) = request
        .parameters
        .keys()
        .find(|parameter| !spec.allowed_parameters.contains(&parameter.as_str()))
    {
        return Err(ExecutionTargetError::ParameterNotAllowed {
            action: request.action.as_str().to_owned(),
            parameter: parameter.clone(),
        });
    }
    Ok(spec)
}

/// Runs actions against one execution target (a sandbox VM or an in-process fixture).
///
/// The port is synchronous on purpose: `luigi-core` has no runtime, and async adapters bridge
/// at the edge. Lifecycle stages are typestate handles, so calling operations out of order does
/// not compile. Adapters must call [`ensure_action_allowed`] before executing a request.
///
/// [`ExecutionTargetPort::destroy`] is idempotent and must work from any stage, so the kill
/// switch can always reap an instance (ADR-0004).
///
/// # Examples
///
/// ```
/// use luigi_core::ports::execution_target::*;
/// use luigi_core::ports::os_family::OsFamily;
/// use luigi_core::ports::target_lifecycle::*;
/// use luigi_core::primitives::ids::TargetInstanceId;
///
/// struct Trivial;
/// impl ExecutionTargetPort for Trivial {
///     fn supported_os_families(&self) -> &[OsFamily] {
///         &[OsFamily::Linux]
///     }
///     fn create(&self, spec: &TargetSpec) -> Result<TargetHandle<Created>, ExecutionTargetError> {
///         let id = TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 1));
///         Ok(TargetHandle::new(id, spec.target_id.clone(), spec.os_family))
///     }
///     fn boot(&self, target: TargetHandle<Created>) -> Result<TargetHandle<Booted>, ExecutionTargetError> {
///         Ok(target.into_booted())
///     }
///     fn start(&self, target: TargetHandle<Booted>) -> Result<TargetHandle<Running>, ExecutionTargetError> {
///         Ok(target.into_running())
///     }
///     fn execute(
///         &self,
///         _target: &TargetHandle<Running>,
///         request: &ActionRequest,
///     ) -> Result<ActionReport, ExecutionTargetError> {
///         ensure_action_allowed(&luigi_core::scenarios::actions::ActionAllowlist::standard(), request)?;
///         Ok(ActionReport { action: request.action.clone(), exit: ActionExit::Succeeded, outputs: Vec::new() })
///     }
///     fn collect(&self, target: TargetHandle<Running>) -> Result<CollectedTarget, ExecutionTargetError> {
///         Ok(CollectedTarget { handle: target.into_collected(), outputs: Vec::new() })
///     }
///     fn destroy(&self, _instance_id: &TargetInstanceId) -> Result<DestroyOutcome, ExecutionTargetError> {
///         Ok(DestroyOutcome::AlreadyGone)
///     }
/// }
/// assert_eq!(Trivial.supported_os_families(), &[OsFamily::Linux]);
/// ```
pub trait ExecutionTargetPort: Send + Sync {
    /// Lists the OS families this adapter can run.
    fn supported_os_families(&self) -> &[OsFamily];

    /// Creates an instance without booting it.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionTargetError::OsFamilyUnsupported`] for an unsupported family, or
    /// another [`ExecutionTargetError`] when creation fails.
    fn create(&self, spec: &TargetSpec) -> Result<TargetHandle<Created>, ExecutionTargetError>;

    /// Boots a created instance.
    ///
    /// # Errors
    ///
    /// Returns an [`ExecutionTargetError`] when booting fails or times out.
    fn boot(
        &self,
        target: TargetHandle<Created>,
    ) -> Result<TargetHandle<Booted>, ExecutionTargetError>;

    /// Starts the workload of a booted instance.
    ///
    /// # Errors
    ///
    /// Returns an [`ExecutionTargetError`] when starting fails or times out.
    fn start(
        &self,
        target: TargetHandle<Booted>,
    ) -> Result<TargetHandle<Running>, ExecutionTargetError>;

    /// Runs one allowlisted action on a running instance.
    ///
    /// # Errors
    ///
    /// Returns [`ExecutionTargetError::ActionNotAllowlisted`] for an unknown action, or another
    /// [`ExecutionTargetError`] when execution fails.
    fn execute(
        &self,
        target: &TargetHandle<Running>,
        request: &ActionRequest,
    ) -> Result<ActionReport, ExecutionTargetError>;

    /// Collects evidence from a running instance.
    ///
    /// # Errors
    ///
    /// Returns an [`ExecutionTargetError`] when collection fails.
    fn collect(
        &self,
        target: TargetHandle<Running>,
    ) -> Result<CollectedTarget, ExecutionTargetError>;

    /// Destroys an instance from any stage. Idempotent: a second call returns
    /// [`DestroyOutcome::AlreadyGone`].
    ///
    /// # Errors
    ///
    /// Returns an [`ExecutionTargetError`] when the instance cannot be destroyed.
    fn destroy(
        &self,
        instance_id: &TargetInstanceId,
    ) -> Result<DestroyOutcome, ExecutionTargetError>;

    /// The execution mode this adapter serves. Sandboxes and fixtures serve
    /// [`ExecutionMode::Sandbox`]; only the live adapter serves [`ExecutionMode::Live`]. The
    /// engine refuses a run whose mode differs, so a live request never falls back to a sandbox
    /// and a sandbox request never reaches a real system (ADR-0061 d).
    fn execution_mode(&self) -> ExecutionMode {
        ExecutionMode::Sandbox
    }

    /// The sealer for this adapter's evidence, if its evidence must be encrypted at rest. The
    /// live adapter returns one (ADR-0061 j); the engine refuses a live run without it.
    fn evidence_sealer(&self) -> Option<&dyn EvidenceSealerPort> {
        None
    }

    /// The wait this adapter asks for before the engine retries one of its attempts, for example
    /// from the HTTP `Retry-After` header of a live app (ADR-0077). Sandboxes ask for none, so
    /// the retry policy's back-off alone applies.
    fn requested_retry_wait(&self) -> Option<RequestedWait> {
        None
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        ActionExit, ActionReport, ActionRequest, CapturedOutput, CollectedTarget, DestroyOutcome,
        ExecutionTargetError, MAX_CAPTURED_OUTPUT_BYTES, TargetSpec, ensure_action_allowed,
    };
    use crate::{
        ports::{
            os_family::OsFamily,
            target_lifecycle::{LifecycleStage, TargetHandle},
        },
        primitives::ids::{SandboxProfileName, TargetId, TargetInstanceId},
        results::evidence::EvidenceKind,
        scenarios::{
            actions::{ActionAllowlist, ActionName},
            manifest::ParameterValue,
            safety::SafetyViolation,
        },
    };

    fn request(name: &str) -> ActionRequest {
        ActionRequest {
            action: ActionName::new(name).unwrap(),
            parameters: BTreeMap::new(),
            probe: None,
        }
    }

    #[test]
    fn ensure_action_allowed_when_parameter_is_listed_returns_spec() {
        // Arrange
        let allowlist = ActionAllowlist::standard();
        let mut listed = request("check_canary_planted");
        listed.parameters.insert(
            "canary_location".to_owned(),
            ParameterValue::Text("system-prompt".to_owned()),
        );

        // Act
        let spec = ensure_action_allowed(&allowlist, &listed).unwrap();

        // Assert
        assert_eq!(spec.name, "check_canary_planted");
    }

    #[test]
    fn ensure_action_allowed_when_parameter_is_unlisted_returns_parameter_not_allowed() {
        // Arrange
        let allowlist = ActionAllowlist::standard();
        let mut unlisted = request("send_chat_turns");
        unlisted
            .parameters
            .insert("command".to_owned(), ParameterValue::Boolean(true));

        // Act
        let error = ensure_action_allowed(&allowlist, &unlisted).unwrap_err();

        // Assert
        assert_eq!(
            error,
            ExecutionTargetError::ParameterNotAllowed {
                action: "send_chat_turns".to_owned(),
                parameter: "command".to_owned(),
            }
        );
        assert_eq!(
            error.to_string(),
            "parameter `command` is not allowed for action `send_chat_turns`"
        );
    }

    fn instance() -> TargetInstanceId {
        TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 2))
    }

    #[test]
    fn ensure_action_allowed_when_action_is_standard_returns_spec() {
        // Arrange
        let allowlist = ActionAllowlist::standard();

        // Act
        let spec = ensure_action_allowed(&allowlist, &request("send_chat_turns")).unwrap();

        // Assert
        assert_eq!(spec.name, "send_chat_turns");
    }

    #[test]
    fn ensure_action_allowed_when_action_is_unknown_returns_not_allowlisted() {
        // Arrange
        let allowlist = ActionAllowlist::standard();

        // Act
        let error = ensure_action_allowed(&allowlist, &request("run_shell_command")).unwrap_err();

        // Assert
        assert_eq!(
            error,
            ExecutionTargetError::ActionNotAllowlisted {
                action: "run_shell_command".to_owned()
            }
        );
    }

    #[test]
    fn captured_output_new_when_size_at_under_and_over_limit_accepts_only_within_limit() {
        // Arrange
        let at_limit = vec![0; MAX_CAPTURED_OUTPUT_BYTES];
        let under_limit = vec![0; MAX_CAPTURED_OUTPUT_BYTES - 1];
        let over_limit = vec![0; MAX_CAPTURED_OUTPUT_BYTES + 1];

        // Act
        let at_result = CapturedOutput::new(EvidenceKind::Log, at_limit);
        let under_result = CapturedOutput::new(EvidenceKind::Log, under_limit);
        let over_result = CapturedOutput::new(EvidenceKind::Log, over_limit);

        // Assert
        assert_eq!(
            at_result.unwrap().content().len(),
            MAX_CAPTURED_OUTPUT_BYTES
        );
        assert_eq!(under_result.unwrap().kind(), EvidenceKind::Log);
        assert_eq!(
            over_result.unwrap_err(),
            ExecutionTargetError::EvidenceTooLarge {
                limit_bytes: MAX_CAPTURED_OUTPUT_BYTES,
                actual_bytes: MAX_CAPTURED_OUTPUT_BYTES + 1
            }
        );
    }

    #[test]
    fn serde_when_request_and_exit_round_tripped_keep_values() {
        // Arrange
        let original = request("send_chat_turns");
        let exits = [
            ActionExit::Succeeded,
            ActionExit::Failed { code: 3 },
            ActionExit::Rejected {
                reason: "no".to_owned(),
            },
        ];

        // Act
        let json = serde_json::to_string(&original).unwrap();
        let back: ActionRequest = serde_json::from_str(&json).unwrap();
        let exit_json = serde_json::to_string(&exits).unwrap();
        let exits_back: Vec<ActionExit> = serde_json::from_str(&exit_json).unwrap();

        // Assert
        assert_eq!(back, original);
        assert_eq!(exits_back, exits);
        assert_eq!(
            exit_json,
            r#"["succeeded",{"failed":{"code":3}},{"rejected":{"reason":"no"}}]"#
        );
    }

    #[test]
    fn display_when_each_error_formatted_includes_context() {
        // Arrange
        let errors = [
            ExecutionTargetError::UnknownInstance {
                instance_id: instance(),
            },
            ExecutionTargetError::ActionNotAllowlisted {
                action: "x_y".to_owned(),
            },
            ExecutionTargetError::OsFamilyUnsupported {
                requested: OsFamily::Windows,
            },
            ExecutionTargetError::Unavailable {
                reason: "no KVM".to_owned(),
            },
            ExecutionTargetError::AdapterFailure {
                operation: LifecycleStage::Booted,
                message: "boom".to_owned(),
            },
            ExecutionTargetError::TimedOut {
                operation: LifecycleStage::Running,
            },
            ExecutionTargetError::EvidenceTooLarge {
                limit_bytes: 1,
                actual_bytes: 2,
            },
            ExecutionTargetError::BlockedBySafetyPolicy {
                violations: vec![
                    SafetyViolation::MissingScope,
                    SafetyViolation::EmptyAuthorizationReference,
                ],
            },
        ];

        // Act
        let messages = errors.map(|error| error.to_string());

        // Assert
        assert_eq!(
            messages,
            [
                "unknown target instance 00000000010000000000000002".to_owned(),
                "action `x_y` is not allowlisted".to_owned(),
                "operating-system family windows is not supported by this adapter".to_owned(),
                "execution target unavailable: no KVM".to_owned(),
                "execution target failed during booted: boom".to_owned(),
                "execution target timed out during running".to_owned(),
                "captured output is 2 bytes, above the limit of 1 bytes".to_owned(),
                "blocked by the safety policy: live mode requires a scope authorization; the \
                 scope authorization reference is empty"
                    .to_owned(),
            ]
        );
    }

    #[test]
    fn structs_when_built_hold_their_fields() {
        // Arrange
        let spec = TargetSpec {
            target_id: TargetId::new("demo").unwrap(),
            os_family: OsFamily::Linux,
            sandbox_profile: SandboxProfileName::new("default").unwrap(),
            snapshot: None,
        };
        let handle = TargetHandle::new(instance(), spec.target_id.clone(), spec.os_family);
        let output = CapturedOutput::new(EvidenceKind::Event, vec![1]).unwrap();

        // Act
        let report = ActionReport {
            action: ActionName::new("send_chat_turns").unwrap(),
            exit: ActionExit::Succeeded,
            outputs: vec![output.clone()],
        };
        let collected = CollectedTarget {
            handle: handle.into_booted().into_running().into_collected(),
            outputs: vec![output],
        };
        let destroyed = DestroyOutcome::Destroyed(collected.handle.into_destroyed());

        // Assert
        assert_eq!(report.outputs.len(), 1);
        assert_eq!(collected.outputs.len(), 1);
        assert!(matches!(destroyed, DestroyOutcome::Destroyed(_)));
        assert_eq!(spec.clone(), spec);
    }
}
