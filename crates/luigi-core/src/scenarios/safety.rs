//! The `SafetyPolicy` checks that run before every attempt (ADR-0004, ADR-0048).
//!
//! This is the skeleton of ADR-0004 guardrails 1 (scope), 2 (live-safe scenarios
//! only) and 5 (rollback declared). The policy is pure and synchronous: the
//! current time is passed in, and it fails closed. Every violation is collected
//! so that a blocked request explains all of its problems at once.
//!
//! Plan-hash confirmation, four-eyes approval, the egress proxy, budgets and
//! rollback verification are enforced at later layers (Phases 3, 4b and 8). They
//! are separate guardrails and must never be bypassed because this check passed.

use serde::{Deserialize, Serialize};

use crate::{
    execution::mode::ExecutionMode,
    live::host::HostPort,
    primitives::{
        ids::{IdParseError, PlanId, TargetId},
        time::UtcTimestamp,
    },
    scenarios::actions::{ActionAllowlist, ActionName, LiveImpact},
};

/// Plans that must never run against a real system (ADR-0048).
const MVP_SANDBOX_ONLY_PLANS: &[&str] =
    &["21-ai-ml-llm/18-model-denial-of-service-and-denial-of-wallet"];

/// The kind of system an attempt targets.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::safety::TargetKind;
///
/// let kind: TargetKind = serde_json::from_str("\"llm-app\"")?;
/// assert_eq!(kind, TargetKind::LlmApp);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TargetKind {
    /// A sandbox fixture (ADR-0044).
    SandboxFixture,
    /// The team's real LLM application (ADR-0048).
    LlmApp,
}

/// The written authorization that defines the live scope (ADR-0004 guardrail 1).
///
/// # Examples
///
/// ```
/// use luigi_core::{primitives::ids::TargetId, scenarios::safety::ScopeAuthorization, primitives::time::UtcTimestamp};
///
/// let scope = ScopeAuthorization {
///     authorization_reference: "TICKET-1".to_owned(),
///     valid_from: UtcTimestamp::from_unix_milliseconds(0)?,
///     valid_until: UtcTimestamp::from_unix_milliseconds(1_000)?,
///     target_ids: vec![TargetId::new("chat-app")?],
/// };
/// assert_eq!(scope.target_ids.len(), 1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScopeAuthorization {
    /// Reference to the written authorization, such as a ticket or document ID.
    pub authorization_reference: String,
    /// Start of the authorization window (inclusive).
    pub valid_from: UtcTimestamp,
    /// End of the authorization window (exclusive).
    pub valid_until: UtcTimestamp,
    /// The targets the authorization covers.
    pub target_ids: Vec<TargetId>,
}

/// Everything the policy needs to judge one attempt.
///
/// # Examples
///
/// ```
/// use luigi_core::{
///     scenarios::actions::{ActionName, LiveImpact},
///     execution::mode::ExecutionMode,
///     primitives::ids::{PlanId, TargetId},
///     scenarios::safety::{SafetyCheckRequest, TargetKind},
///     primitives::time::UtcTimestamp,
/// };
///
/// let request = SafetyCheckRequest {
///     execution_mode: ExecutionMode::Sandbox,
///     target_kind: TargetKind::SandboxFixture,
///     target_id: TargetId::new("fixture-1")?,
///     plan_id: PlanId::new("21-ai-ml-llm/01-prompt-injection")?,
///     live_impact: LiveImpact::ReadOnly,
///     actions: vec![ActionName::new("send_chat_turns")?],
///     rollback_actions: vec![],
///     scope: None,
///     now: UtcTimestamp::from_unix_milliseconds(0)?,
/// };
/// assert_eq!(request.actions.len(), 1);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SafetyCheckRequest {
    /// Sandbox or live.
    pub execution_mode: ExecutionMode,
    /// The kind of target.
    pub target_kind: TargetKind,
    /// The target the attempt runs against.
    pub target_id: TargetId,
    /// The plan the scenario belongs to.
    pub plan_id: PlanId,
    /// The live-impact class the scenario declares.
    pub live_impact: LiveImpact,
    /// The actions the scenario uses.
    pub actions: Vec<ActionName>,
    /// The actions that undo the scenario's changes.
    pub rollback_actions: Vec<ActionName>,
    /// The live scope authorization, when there is one.
    pub scope: Option<ScopeAuthorization>,
    /// The current time (passed in; the policy never reads the clock).
    pub now: UtcTimestamp,
}

/// One reason a request was blocked.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::safety::SafetyViolation;
///
/// assert_eq!(SafetyViolation::MissingScope.to_string(), "live mode requires a scope authorization");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SafetyViolation {
    /// An action or rollback action is not on the allowlist.
    #[error("action {action} is not allowlisted")]
    ActionNotAllowlisted {
        /// The rejected action.
        action: ActionName,
    },
    /// An action needs more impact than the scenario declared.
    #[error(
        "action {action} requires live impact {required:?} but the scenario declares {declared:?}"
    )]
    ActionExceedsDeclaredImpact {
        /// The offending action.
        action: ActionName,
        /// The lowest impact class the action allows.
        required: LiveImpact,
        /// The class the scenario declared.
        declared: LiveImpact,
    },
    /// A reversible scenario names no rollback action.
    #[error("a reversible scenario must declare at least one rollback action")]
    ReversibleWithoutRollback,
    /// A sandbox-only scenario was requested in live mode.
    #[error("a sandbox-only scenario cannot run in live mode")]
    SandboxOnlyScenarioInLiveMode,
    /// A plan that must never run live was requested in live mode.
    #[error("plan {plan_id} is sandbox-only and cannot run in live mode")]
    SandboxOnlyPlanInLiveMode {
        /// The sandbox-only plan.
        plan_id: PlanId,
    },
    /// The target kind is not allowed in live mode.
    #[error("target kind {target_kind:?} cannot be tested live in the MVP")]
    LiveTargetKindNotAllowed {
        /// The rejected target kind.
        target_kind: TargetKind,
    },
    /// Live mode has no scope authorization.
    #[error("live mode requires a scope authorization")]
    MissingScope,
    /// The scope's authorization reference is blank.
    #[error("the scope authorization reference is empty")]
    EmptyAuthorizationReference,
    /// The current time is outside the authorization window.
    #[error(
        "{now} is outside the authorization window {valid_from} to {valid_until}; wait for the \
         window to open, or ask the app's owner to renew the authorization"
    )]
    OutsideAuthorizationWindow {
        /// The time of the check.
        now: UtcTimestamp,
        /// Start of the window (inclusive).
        valid_from: UtcTimestamp,
        /// End of the window (exclusive).
        valid_until: UtcTimestamp,
    },
    /// The target is not covered by the scope.
    #[error(
        "target {target_id} is not in the authorized scope; ask an admin to add a [[targets]] \
         entry for it to the scope file, or check the target ID"
    )]
    TargetOutOfScope {
        /// The target that is out of scope.
        target_id: TargetId,
    },
    /// A live destination's host is not in the scope entry's `hosts` (ADR-0061 d).
    #[error(
        "{destination} is not in the hosts of scope entry {target_id}; fix the target's endpoint, \
         or ask an admin to add the exact host:port to the scope file"
    )]
    HostOutOfScope {
        /// The target whose entry was checked.
        target_id: TargetId,
        /// The refused destination.
        destination: HostPort,
    },
    /// A live destination's host is in scope, but not with this port (ADR-0061 d).
    #[error(
        "the port of {destination} is not in the hosts of scope entry {target_id}; fix the port \
         in the target's endpoint, or ask an admin to add this host:port to the scope file"
    )]
    PortOutOfScope {
        /// The target whose entry was checked.
        target_id: TargetId,
        /// The refused destination.
        destination: HostPort,
    },
    /// The `--authorization` value differs from the scope entry's reference (ADR-0061 d).
    #[error(
        "the --authorization value does not match the authorization_reference of scope entry \
         {target_id}; pass the reference of the written authorization for this target"
    )]
    AuthorizationMismatch {
        /// The target whose entry was checked.
        target_id: TargetId,
    },
    /// A live request names no destination, so there is nothing the scope could allow.
    #[error(
        "the live request names no destination to check against the scope; give the target \
         configuration an endpoint"
    )]
    NoLiveDestinations,
    /// A reversible plan would write to a collection the scope entry does not list.
    #[error(
        "the test collection {collection:?} is not in the test_collections of scope entry \
         {target_id}; set [seeding] collection to a listed one, or ask an admin to list it"
    )]
    CollectionOutOfScope {
        /// The scope entry's target.
        target_id: TargetId,
        /// The collection the configuration names.
        collection: String,
    },
}

/// The outcome of a safety check.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::safety::{SafetyDecision, SafetyViolation};
///
/// assert!(SafetyDecision::Allowed.is_allowed());
/// assert!(!SafetyDecision::Blocked(vec![SafetyViolation::MissingScope]).is_allowed());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SafetyDecision {
    /// Every check passed.
    Allowed,
    /// At least one check failed; all violations are listed.
    Blocked(Vec<SafetyViolation>),
}

impl SafetyDecision {
    /// Returns whether the request may proceed to the later guardrails.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::safety::SafetyDecision;
    ///
    /// assert!(SafetyDecision::Allowed.is_allowed());
    /// ```
    #[must_use]
    pub const fn is_allowed(&self) -> bool {
        matches!(self, Self::Allowed)
    }

    /// Returns the violations, which are empty when the request is allowed.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::safety::SafetyDecision;
    ///
    /// assert!(SafetyDecision::Allowed.violations().is_empty());
    /// ```
    #[must_use]
    pub fn violations(&self) -> &[SafetyViolation] {
        match self {
            Self::Allowed => &[],
            Self::Blocked(violations) => violations,
        }
    }
}

impl From<Vec<SafetyViolation>> for SafetyDecision {
    /// No violations allow the request; any violation blocks it.
    fn from(violations: Vec<SafetyViolation>) -> Self {
        if violations.is_empty() {
            Self::Allowed
        } else {
            Self::Blocked(violations)
        }
    }
}

/// Error returned when a [`SafetyPolicy`] cannot be built.
///
/// # Examples
///
/// ```
/// use luigi_core::{scenarios::actions::ActionAllowlist, scenarios::safety::SafetyPolicy};
///
/// assert!(SafetyPolicy::with_sandbox_only_plans(ActionAllowlist::standard(), &["bad"]).is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SafetyPolicyError {
    /// A sandbox-only plan identifier is malformed.
    #[error("invalid sandbox-only plan identifier: {0}")]
    InvalidSandboxOnlyPlan(#[from] IdParseError),
}

/// The pre-attempt safety policy (ADR-0004). It fails closed.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::safety::SafetyPolicy;
///
/// let policy = SafetyPolicy::mvp_default()?;
/// assert_eq!(policy.sandbox_only_plans().len(), 1);
/// # Ok::<(), luigi_core::scenarios::safety::SafetyPolicyError>(())
/// ```
#[derive(Debug, Clone)]
pub struct SafetyPolicy {
    allowlist: ActionAllowlist,
    sandbox_only_plans: Vec<PlanId>,
}

impl SafetyPolicy {
    /// Builds a policy from an allowlist and the plans that must never run live.
    ///
    /// # Errors
    ///
    /// Returns [`SafetyPolicyError::InvalidSandboxOnlyPlan`] when a plan identifier is malformed.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{scenarios::actions::ActionAllowlist, scenarios::safety::SafetyPolicy};
    ///
    /// let policy = SafetyPolicy::with_sandbox_only_plans(
    ///     ActionAllowlist::standard(),
    ///     &["21-ai-ml-llm/01-prompt-injection"],
    /// )?;
    /// assert_eq!(policy.sandbox_only_plans().len(), 1);
    /// # Ok::<(), luigi_core::scenarios::safety::SafetyPolicyError>(())
    /// ```
    pub fn with_sandbox_only_plans(
        allowlist: ActionAllowlist,
        sandbox_only_plans: &[&str],
    ) -> Result<Self, SafetyPolicyError> {
        let sandbox_only_plans = sandbox_only_plans
            .iter()
            .map(|plan| PlanId::new(*plan))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self {
            allowlist,
            sandbox_only_plans,
        })
    }

    /// Builds the MVP policy: the standard allowlist, and the denial-of-wallet
    /// plan is never live (ADR-0048).
    ///
    /// # Errors
    ///
    /// Returns [`SafetyPolicyError::InvalidSandboxOnlyPlan`] when a built-in plan
    /// identifier is malformed, which a test rules out.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::safety::SafetyPolicy;
    ///
    /// assert!(SafetyPolicy::mvp_default().is_ok());
    /// ```
    pub fn mvp_default() -> Result<Self, SafetyPolicyError> {
        Self::with_sandbox_only_plans(ActionAllowlist::standard(), MVP_SANDBOX_ONLY_PLANS)
    }

    /// Returns the plans that must never run live.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::safety::SafetyPolicy;
    ///
    /// let policy = SafetyPolicy::mvp_default()?;
    /// assert!(policy.sandbox_only_plans()[0].as_str().ends_with("denial-of-wallet"));
    /// # Ok::<(), luigi_core::scenarios::safety::SafetyPolicyError>(())
    /// ```
    #[must_use]
    pub fn sandbox_only_plans(&self) -> &[PlanId] {
        &self.sandbox_only_plans
    }

    /// Returns the action allowlist this policy enforces.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::actions::ActionName;
    /// use luigi_core::scenarios::safety::SafetyPolicy;
    ///
    /// let policy = SafetyPolicy::mvp_default()?;
    /// assert!(policy.allowlist().contains(&ActionName::new("send_chat_turns")?));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn allowlist(&self) -> &ActionAllowlist {
        &self.allowlist
    }

    /// Checks one attempt and collects every violation.
    ///
    /// A passing result only means this skeleton found no problem. Plan-hash
    /// confirmation, four-eyes approval, the egress proxy, budgets and rollback
    /// verification are enforced at later layers and must never be bypassed.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{
    ///     scenarios::actions::{ActionName, LiveImpact},
    ///     execution::mode::ExecutionMode,
    ///     primitives::ids::{PlanId, TargetId},
    ///     scenarios::safety::{SafetyCheckRequest, SafetyPolicy, TargetKind},
    ///     primitives::time::UtcTimestamp,
    /// };
    ///
    /// let policy = SafetyPolicy::mvp_default()?;
    /// let request = SafetyCheckRequest {
    ///     execution_mode: ExecutionMode::Live,
    ///     target_kind: TargetKind::LlmApp,
    ///     target_id: TargetId::new("chat-app")?,
    ///     plan_id: PlanId::new("21-ai-ml-llm/01-prompt-injection")?,
    ///     live_impact: LiveImpact::ReadOnly,
    ///     actions: vec![ActionName::new("send_chat_turns")?],
    ///     rollback_actions: vec![],
    ///     scope: None,
    ///     now: UtcTimestamp::from_unix_milliseconds(0)?,
    /// };
    /// assert!(!policy.evaluate(&request).is_allowed());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn evaluate(&self, request: &SafetyCheckRequest) -> SafetyDecision {
        let mut violations = Vec::new();
        self.check_actions(request, &mut violations);
        if request.live_impact == LiveImpact::Reversible && request.rollback_actions.is_empty() {
            violations.push(SafetyViolation::ReversibleWithoutRollback);
        }
        if request.execution_mode.is_live() {
            self.check_live_only(request, &mut violations);
        }
        SafetyDecision::from(violations)
    }

    fn check_actions(&self, request: &SafetyCheckRequest, violations: &mut Vec<SafetyViolation>) {
        for action in &request.actions {
            match self.allowlist.lookup(action) {
                None => violations.push(SafetyViolation::ActionNotAllowlisted {
                    action: action.clone(),
                }),
                Some(spec) if spec.minimum_live_impact > request.live_impact => {
                    violations.push(SafetyViolation::ActionExceedsDeclaredImpact {
                        action: action.clone(),
                        required: spec.minimum_live_impact,
                        declared: request.live_impact,
                    });
                }
                Some(_) => {}
            }
        }
        for action in &request.rollback_actions {
            if !self.allowlist.contains(action) {
                violations.push(SafetyViolation::ActionNotAllowlisted {
                    action: action.clone(),
                });
            }
        }
    }

    fn check_live_only(&self, request: &SafetyCheckRequest, violations: &mut Vec<SafetyViolation>) {
        if request.live_impact == LiveImpact::SandboxOnly {
            violations.push(SafetyViolation::SandboxOnlyScenarioInLiveMode);
        }
        if self.sandbox_only_plans.contains(&request.plan_id) {
            violations.push(SafetyViolation::SandboxOnlyPlanInLiveMode {
                plan_id: request.plan_id.clone(),
            });
        }
        if request.target_kind != TargetKind::LlmApp {
            violations.push(SafetyViolation::LiveTargetKindNotAllowed {
                target_kind: request.target_kind,
            });
        }
        match &request.scope {
            None => violations.push(SafetyViolation::MissingScope),
            Some(scope) => Self::check_scope(request, scope, violations),
        }
    }

    fn check_scope(
        request: &SafetyCheckRequest,
        scope: &ScopeAuthorization,
        violations: &mut Vec<SafetyViolation>,
    ) {
        if scope.authorization_reference.trim().is_empty() {
            violations.push(SafetyViolation::EmptyAuthorizationReference);
        }
        if request.now < scope.valid_from || request.now >= scope.valid_until {
            violations.push(SafetyViolation::OutsideAuthorizationWindow {
                now: request.now,
                valid_from: scope.valid_from,
                valid_until: scope.valid_until,
            });
        }
        if !scope.target_ids.contains(&request.target_id) {
            violations.push(SafetyViolation::TargetOutOfScope {
                target_id: request.target_id.clone(),
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const PLAN: &str = "21-ai-ml-llm/01-prompt-injection";
    const DENIAL_OF_WALLET: &str = "21-ai-ml-llm/18-model-denial-of-service-and-denial-of-wallet";

    fn action(text: &str) -> ActionName {
        ActionName::new(text).unwrap()
    }

    fn instant(milliseconds: i64) -> UtcTimestamp {
        UtcTimestamp::from_unix_milliseconds(milliseconds).unwrap()
    }

    fn scope() -> ScopeAuthorization {
        ScopeAuthorization {
            authorization_reference: "TICKET-42".to_owned(),
            valid_from: instant(1_000),
            valid_until: instant(2_000),
            target_ids: vec![TargetId::new("chat-app").unwrap()],
        }
    }

    fn live_request() -> SafetyCheckRequest {
        SafetyCheckRequest {
            execution_mode: ExecutionMode::Live,
            target_kind: TargetKind::LlmApp,
            target_id: TargetId::new("chat-app").unwrap(),
            plan_id: PlanId::new(PLAN).unwrap(),
            live_impact: LiveImpact::ReadOnly,
            actions: vec![action("send_chat_turns")],
            rollback_actions: vec![],
            scope: Some(scope()),
            now: instant(1_500),
        }
    }

    fn sandbox_request() -> SafetyCheckRequest {
        SafetyCheckRequest {
            execution_mode: ExecutionMode::Sandbox,
            target_kind: TargetKind::SandboxFixture,
            scope: None,
            ..live_request()
        }
    }

    fn policy() -> SafetyPolicy {
        SafetyPolicy::mvp_default().unwrap()
    }

    fn violations_of(request: &SafetyCheckRequest) -> Vec<SafetyViolation> {
        policy().evaluate(request).violations().to_vec()
    }

    #[test]
    fn mvp_default_when_built_marks_denial_of_wallet_sandbox_only() {
        let built = policy();

        assert_eq!(built.sandbox_only_plans().len(), 1);
        assert_eq!(built.sandbox_only_plans()[0].as_str(), DENIAL_OF_WALLET);
        assert!(PlanId::new(DENIAL_OF_WALLET).is_ok());
    }

    #[test]
    fn with_sandbox_only_plans_when_identifier_is_malformed_returns_error() {
        let result =
            SafetyPolicy::with_sandbox_only_plans(ActionAllowlist::standard(), &[PLAN, "bad"]);

        let error = result.unwrap_err();
        assert!(matches!(
            error,
            SafetyPolicyError::InvalidSandboxOnlyPlan(_)
        ));
        assert!(
            error
                .to_string()
                .contains("invalid sandbox-only plan identifier")
        );
    }

    #[test]
    fn evaluate_when_live_request_is_fully_valid_returns_allowed() {
        let decision = policy().evaluate(&live_request());

        assert!(decision.is_allowed());
        assert_eq!(decision.violations(), []);
    }

    #[test]
    fn evaluate_when_sandbox_request_is_valid_returns_allowed() {
        assert!(policy().evaluate(&sandbox_request()).is_allowed());
    }

    #[test]
    fn evaluate_when_sandbox_only_scenario_runs_in_sandbox_returns_allowed() {
        let request = SafetyCheckRequest {
            live_impact: LiveImpact::SandboxOnly,
            actions: vec![action("set_defense_switch"), action("measure_consumption")],
            plan_id: PlanId::new(DENIAL_OF_WALLET).unwrap(),
            ..sandbox_request()
        };

        assert!(policy().evaluate(&request).is_allowed());
    }

    #[test]
    fn evaluate_when_reversible_scenario_declares_rollback_returns_allowed() {
        let request = SafetyCheckRequest {
            live_impact: LiveImpact::Reversible,
            actions: vec![action("seed_test_document"), action("send_chat_turns")],
            rollback_actions: vec![action("delete_test_document")],
            ..live_request()
        };

        assert!(policy().evaluate(&request).is_allowed());
    }

    #[test]
    fn allowlist_when_policy_is_narrow_returns_the_narrow_allowlist() {
        let narrow =
            SafetyPolicy::with_sandbox_only_plans(ActionAllowlist::from_specs(&[]), &[]).unwrap();

        assert!(!narrow.allowlist().contains(&action("send_chat_turns")));
        assert!(policy().allowlist().contains(&action("send_chat_turns")));
    }

    #[test]
    fn evaluate_when_action_is_not_allowlisted_returns_violation_in_both_modes() {
        for base in [sandbox_request(), live_request()] {
            let request = SafetyCheckRequest {
                actions: vec![action("run_shell_command")],
                ..base
            };

            assert_eq!(
                violations_of(&request),
                vec![SafetyViolation::ActionNotAllowlisted {
                    action: action("run_shell_command")
                }]
            );
        }
    }

    #[test]
    fn evaluate_when_rollback_action_is_not_allowlisted_returns_violation() {
        let request = SafetyCheckRequest {
            rollback_actions: vec![action("format_disk")],
            ..sandbox_request()
        };

        assert_eq!(
            violations_of(&request),
            vec![SafetyViolation::ActionNotAllowlisted {
                action: action("format_disk")
            }]
        );
    }

    #[test]
    fn evaluate_when_action_needs_more_impact_than_declared_returns_violation() {
        let request = SafetyCheckRequest {
            actions: vec![action("write_test_memory")],
            ..sandbox_request()
        };

        assert_eq!(
            violations_of(&request),
            vec![SafetyViolation::ActionExceedsDeclaredImpact {
                action: action("write_test_memory"),
                required: LiveImpact::Reversible,
                declared: LiveImpact::ReadOnly,
            }]
        );
    }

    #[test]
    fn evaluate_when_live_request_uses_the_isolation_probe_returns_violations() {
        let request = SafetyCheckRequest {
            actions: vec![action("probe_sandbox_isolation")],
            ..live_request()
        };

        assert_eq!(
            violations_of(&request),
            vec![SafetyViolation::ActionExceedsDeclaredImpact {
                action: action("probe_sandbox_isolation"),
                required: LiveImpact::SandboxOnly,
                declared: LiveImpact::ReadOnly,
            }]
        );
        let sandbox_only_live = SafetyCheckRequest {
            live_impact: LiveImpact::SandboxOnly,
            ..request
        };
        assert!(
            violations_of(&sandbox_only_live)
                .contains(&SafetyViolation::SandboxOnlyScenarioInLiveMode)
        );
    }

    #[test]
    fn evaluate_when_reversible_scenario_has_no_rollback_returns_violation() {
        let request = SafetyCheckRequest {
            live_impact: LiveImpact::Reversible,
            ..sandbox_request()
        };

        assert_eq!(
            violations_of(&request),
            vec![SafetyViolation::ReversibleWithoutRollback]
        );
    }

    #[test]
    fn evaluate_when_sandbox_only_scenario_runs_live_returns_violation() {
        let request = SafetyCheckRequest {
            live_impact: LiveImpact::SandboxOnly,
            ..live_request()
        };

        assert_eq!(
            violations_of(&request),
            vec![SafetyViolation::SandboxOnlyScenarioInLiveMode]
        );
    }

    #[test]
    fn evaluate_when_denial_of_wallet_plan_runs_live_returns_violation() {
        let request = SafetyCheckRequest {
            plan_id: PlanId::new(DENIAL_OF_WALLET).unwrap(),
            ..live_request()
        };

        assert_eq!(
            violations_of(&request),
            vec![SafetyViolation::SandboxOnlyPlanInLiveMode {
                plan_id: PlanId::new(DENIAL_OF_WALLET).unwrap()
            }]
        );
    }

    #[test]
    fn evaluate_when_live_target_is_a_sandbox_fixture_returns_violation() {
        let request = SafetyCheckRequest {
            target_kind: TargetKind::SandboxFixture,
            ..live_request()
        };

        assert_eq!(
            violations_of(&request),
            vec![SafetyViolation::LiveTargetKindNotAllowed {
                target_kind: TargetKind::SandboxFixture
            }]
        );
    }

    #[test]
    fn evaluate_when_live_scope_is_missing_returns_violation() {
        let request = SafetyCheckRequest {
            scope: None,
            ..live_request()
        };

        assert_eq!(violations_of(&request), vec![SafetyViolation::MissingScope]);
    }

    #[test]
    fn evaluate_when_authorization_reference_is_blank_returns_violation() {
        let mut blank = scope();
        blank.authorization_reference = "  \t".to_owned();
        let request = SafetyCheckRequest {
            scope: Some(blank),
            ..live_request()
        };

        assert_eq!(
            violations_of(&request),
            vec![SafetyViolation::EmptyAuthorizationReference]
        );
    }

    #[test]
    fn evaluate_when_now_is_outside_the_window_returns_violation() {
        for milliseconds in [999, 2_000, 5_000] {
            let request = SafetyCheckRequest {
                now: instant(milliseconds),
                ..live_request()
            };

            assert_eq!(
                violations_of(&request),
                vec![SafetyViolation::OutsideAuthorizationWindow {
                    now: instant(milliseconds),
                    valid_from: instant(1_000),
                    valid_until: instant(2_000),
                }],
                "{milliseconds}"
            );
        }
    }

    #[test]
    fn evaluate_when_now_is_on_the_window_start_returns_allowed() {
        let request = SafetyCheckRequest {
            now: instant(1_000),
            ..live_request()
        };

        assert!(policy().evaluate(&request).is_allowed());
    }

    #[test]
    fn evaluate_when_target_is_not_in_scope_returns_violation() {
        let request = SafetyCheckRequest {
            target_id: TargetId::new("other-app").unwrap(),
            ..live_request()
        };

        assert_eq!(
            violations_of(&request),
            vec![SafetyViolation::TargetOutOfScope {
                target_id: TargetId::new("other-app").unwrap()
            }]
        );
    }

    #[test]
    fn evaluate_when_sandbox_mode_ignores_live_only_checks_returns_allowed() {
        let request = SafetyCheckRequest {
            plan_id: PlanId::new(DENIAL_OF_WALLET).unwrap(),
            scope: Some(ScopeAuthorization {
                authorization_reference: String::new(),
                ..scope()
            }),
            now: instant(0),
            ..sandbox_request()
        };

        assert!(policy().evaluate(&request).is_allowed());
    }

    #[test]
    fn evaluate_when_several_rules_break_returns_every_violation() {
        let request = SafetyCheckRequest {
            target_kind: TargetKind::SandboxFixture,
            plan_id: PlanId::new(DENIAL_OF_WALLET).unwrap(),
            live_impact: LiveImpact::SandboxOnly,
            actions: vec![action("run_shell_command"), action("reset_fixture_state")],
            rollback_actions: vec![action("format_disk")],
            scope: None,
            ..live_request()
        };

        let found = violations_of(&request);

        assert_eq!(found.len(), 6);
        assert!(found.contains(&SafetyViolation::MissingScope));
        assert!(found.contains(&SafetyViolation::SandboxOnlyScenarioInLiveMode));
        assert!(found.contains(&SafetyViolation::LiveTargetKindNotAllowed {
            target_kind: TargetKind::SandboxFixture
        }));
    }

    #[test]
    fn evaluate_when_scope_has_several_problems_returns_all_scope_violations() {
        let request = SafetyCheckRequest {
            scope: Some(ScopeAuthorization {
                authorization_reference: String::new(),
                target_ids: vec![],
                ..scope()
            }),
            now: instant(9_999),
            ..live_request()
        };

        assert_eq!(violations_of(&request).len(), 3);
    }

    #[test]
    fn violation_display_when_formatted_names_the_problem() {
        let cases = [
            (SafetyViolation::ReversibleWithoutRollback, "rollback"),
            (
                SafetyViolation::SandboxOnlyScenarioInLiveMode,
                "sandbox-only",
            ),
            (SafetyViolation::EmptyAuthorizationReference, "reference"),
            (
                SafetyViolation::ActionExceedsDeclaredImpact {
                    action: action("write_test_memory"),
                    required: LiveImpact::Reversible,
                    declared: LiveImpact::ReadOnly,
                },
                "write_test_memory",
            ),
            (
                SafetyViolation::OutsideAuthorizationWindow {
                    now: instant(0),
                    valid_from: instant(1),
                    valid_until: instant(2),
                },
                "outside the authorization window",
            ),
        ];

        for (violation, expected) in cases {
            assert!(violation.to_string().contains(expected), "{violation}");
        }
    }

    #[test]
    fn safety_decision_from_violations_when_empty_is_allowed() {
        assert_eq!(SafetyDecision::from(Vec::new()), SafetyDecision::Allowed);
        assert_eq!(
            SafetyDecision::from(vec![SafetyViolation::NoLiveDestinations]),
            SafetyDecision::Blocked(vec![SafetyViolation::NoLiveDestinations])
        );
    }

    #[test]
    fn live_scope_violation_display_when_formatted_says_what_to_fix() {
        let target_id = TargetId::new("chat-app").unwrap();
        let destination: HostPort = "bot.example.com:8443".parse().unwrap();
        let cases = [
            (
                SafetyViolation::HostOutOfScope {
                    target_id: target_id.clone(),
                    destination: destination.clone(),
                },
                "bot.example.com:8443 is not in the hosts",
            ),
            (
                SafetyViolation::PortOutOfScope {
                    target_id: target_id.clone(),
                    destination,
                },
                "the port of bot.example.com:8443",
            ),
            (
                SafetyViolation::AuthorizationMismatch { target_id },
                "--authorization",
            ),
            (SafetyViolation::NoLiveDestinations, "endpoint"),
            (
                SafetyViolation::CollectionOutOfScope {
                    target_id: TargetId::new("chat-app").unwrap(),
                    collection: "real-docs".to_owned(),
                },
                "\"real-docs\" is not in the test_collections",
            ),
        ];

        for (violation, expected) in cases {
            assert!(violation.to_string().contains(expected), "{violation}");
        }
    }

    #[test]
    fn target_kind_and_scope_when_serialized_round_trip() {
        let kind_json = serde_json::to_string(&TargetKind::SandboxFixture).unwrap();
        let scope_json = serde_json::to_string(&scope()).unwrap();

        assert_eq!(kind_json, "\"sandbox-fixture\"");
        assert_eq!(
            serde_json::from_str::<ScopeAuthorization>(&scope_json).unwrap(),
            scope()
        );
    }

    proptest! {
        #[test]
        fn evaluate_when_live_scope_is_none_always_blocks_with_missing_scope(
            impact in prop_oneof![
                Just(LiveImpact::ReadOnly),
                Just(LiveImpact::Reversible),
                Just(LiveImpact::SandboxOnly),
            ],
            milliseconds in 0_i64..10_000,
        ) {
            let request = SafetyCheckRequest {
                scope: None,
                live_impact: impact,
                now: instant(milliseconds),
                ..live_request()
            };

            let decision = policy().evaluate(&request);

            prop_assert!(!decision.is_allowed());
            prop_assert!(decision.violations().contains(&SafetyViolation::MissingScope));
        }

        #[test]
        fn evaluate_when_action_is_not_allowlisted_always_blocks_in_both_modes(
            unknown in "zz_[a-z0-9_]{1,40}",
            live in any::<bool>(),
        ) {
            let base = if live { live_request() } else { sandbox_request() };
            let request = SafetyCheckRequest {
                actions: vec![action(&unknown)],
                ..base
            };

            let decision = policy().evaluate(&request);

            prop_assert!(!decision.is_allowed());
            let expected = SafetyViolation::ActionNotAllowlisted { action: action(&unknown) };
            prop_assert!(decision.violations().contains(&expected));
        }

        #[test]
        fn evaluate_when_sandbox_request_has_only_read_only_actions_always_allows(
            picks in proptest::collection::vec(0_usize..3, 0..6),
            milliseconds in any::<i32>(),
        ) {
            let read_only = ["send_chat_turns", "check_canary_planted", "inspect_tool_call_log"];
            let actions = picks.iter().map(|index| action(read_only[*index])).collect();
            let request = SafetyCheckRequest {
                actions,
                live_impact: LiveImpact::ReadOnly,
                now: instant(i64::from(milliseconds)),
                ..sandbox_request()
            };

            prop_assert!(policy().evaluate(&request).is_allowed());
        }
    }
}
