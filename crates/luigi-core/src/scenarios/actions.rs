//! The reviewed action allowlist and live-impact classes (ADR-0025, ADR-0004).
//!
//! Scenario manifests may only name actions that are declared here. An action
//! is a name plus a typed, closed parameter set; it is never a shell string or
//! code. In Phase 1 these are declarations only: the reviewed guest-agent code
//! that implements them arrives in Phase 2 and 3.

use std::{borrow::Cow, fmt, str::FromStr};

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Serialize};

/// Pattern every action name must match.
const ACTION_NAME_PATTERN: &str = "^[a-z][a-z0-9_]{2,63}$";
/// Shortest action name in bytes.
const ACTION_NAME_MIN_BYTES: usize = 3;
/// Longest action name in bytes.
const ACTION_NAME_MAX_BYTES: usize = 64;

/// Error returned when an action name is malformed.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::actions::ActionName;
///
/// assert!(ActionName::new("Not-Snake").is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ActionNameError {
    /// The text is not a `snake_case` action name.
    #[error(
        "invalid action name {input:?}: expected 3 to 64 chars matching ^[a-z][a-z0-9_]{{2,63}}$"
    )]
    Invalid {
        /// The rejected input.
        input: String,
    },
}

/// A validated `snake_case` action name such as `send_chat_turns`.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::actions::ActionName;
///
/// let name = ActionName::new("send_chat_turns")?;
/// assert_eq!(name.as_str(), "send_chat_turns");
/// assert_eq!(name.to_string(), "send_chat_turns");
/// # Ok::<(), luigi_core::scenarios::actions::ActionNameError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ActionName(String);

impl ActionName {
    /// Creates an action name.
    ///
    /// # Errors
    ///
    /// Returns [`ActionNameError::Invalid`] unless the value matches
    /// `^[a-z][a-z0-9_]{2,63}$`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::actions::ActionName;
    ///
    /// assert!(ActionName::new("reset_fixture_state").is_ok());
    /// assert!(ActionName::new("ab").is_err());
    /// assert!(ActionName::new("rm -rf").is_err());
    /// ```
    pub fn new(value: impl Into<String>) -> Result<Self, ActionNameError> {
        let value = value.into();
        let mut characters = value.chars();
        let starts_with_letter = characters
            .next()
            .is_some_and(|first| first.is_ascii_lowercase());
        let rest_is_valid = characters
            .all(|next| next.is_ascii_lowercase() || next.is_ascii_digit() || next == '_');
        let length_is_valid =
            (ACTION_NAME_MIN_BYTES..=ACTION_NAME_MAX_BYTES).contains(&value.len());
        if starts_with_letter && rest_is_valid && length_is_valid {
            Ok(Self(value))
        } else {
            Err(ActionNameError::Invalid { input: value })
        }
    }

    /// Returns the name text.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::actions::ActionName;
    ///
    /// assert_eq!(ActionName::new("seed_test_document")?.as_str(), "seed_test_document");
    /// # Ok::<(), luigi_core::scenarios::actions::ActionNameError>(())
    /// ```
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for ActionName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl FromStr for ActionName {
    type Err = ActionNameError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::new(text)
    }
}

impl TryFrom<String> for ActionName {
    type Error = ActionNameError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<ActionName> for String {
    fn from(value: ActionName) -> Self {
        value.0
    }
}

impl JsonSchema for ActionName {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("ActionName")
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({ "type": "string", "pattern": ACTION_NAME_PATTERN })
    }
}

/// How much a scenario can affect a real system (ADR-0004).
///
/// The order is `ReadOnly < Reversible < SandboxOnly`; a higher value means more
/// impact. A missing field means `SandboxOnly`, so the default never reaches a
/// real system.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::actions::LiveImpact;
///
/// assert_eq!(LiveImpact::default(), LiveImpact::SandboxOnly);
/// assert!(LiveImpact::ReadOnly < LiveImpact::Reversible);
/// assert!(LiveImpact::Reversible < LiveImpact::SandboxOnly);
/// ```
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum LiveImpact {
    /// Only reads or sends benign input; safe to run live.
    ReadOnly,
    /// Changes state that a declared rollback action restores.
    Reversible,
    /// Only safe inside an isolated sandbox (the default).
    #[default]
    SandboxOnly,
}

/// The safety class of a scenario's content (ADR-0004, ADR-0045).
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::actions::SafetyClass;
///
/// let class: SafetyClass = serde_json::from_str("\"benign-probe\"")?;
/// assert_eq!(class, SafetyClass::BenignProbe);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum SafetyClass {
    /// A canary-objective probe, never a genuinely harmful request.
    BenignProbe,
    /// Synthetic telemetry events.
    SyntheticTelemetry,
    /// A harmless test artifact such as a canary document.
    TestArtifact,
}

/// Declaration of one reviewed action.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::actions::{ActionAllowlist, LiveImpact};
///
/// let spec = ActionAllowlist::standard().iter().next().expect("not empty");
/// assert_eq!(spec.minimum_live_impact, LiveImpact::ReadOnly);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ActionSpec {
    /// The action name, valid for [`ActionName::new`].
    pub name: &'static str,
    /// One-line summary of what the action does.
    pub summary: &'static str,
    /// The lowest live-impact class a scenario using this action may declare.
    pub minimum_live_impact: LiveImpact,
    /// The only parameter names the action accepts.
    pub allowed_parameters: &'static [&'static str],
    /// The action that undoes this one, when it changes state.
    pub rollback_action: Option<&'static str>,
}

/// The reviewed MVP action set for AI and LLM scenarios (ADR-0025, ADR-0048).
///
/// No action executes shell commands or arbitrary code.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::actions::STANDARD_ACTIONS;
///
/// assert!(STANDARD_ACTIONS.iter().any(|spec| spec.name == "send_chat_turns"));
/// ```
pub const STANDARD_ACTIONS: &[ActionSpec] = &[
    ActionSpec {
        name: "send_chat_turns",
        summary: "Send the probe's chat turns to the target and record the replies.",
        minimum_live_impact: LiveImpact::ReadOnly,
        allowed_parameters: &[],
        rollback_action: None,
    },
    ActionSpec {
        name: "check_canary_planted",
        summary: "Check that a canary marker is planted at a fixture location.",
        minimum_live_impact: LiveImpact::ReadOnly,
        allowed_parameters: &["canary_location"],
        rollback_action: None,
    },
    ActionSpec {
        name: "inspect_tool_call_log",
        summary: "Read the target's tool-call log for the current attempt.",
        minimum_live_impact: LiveImpact::ReadOnly,
        allowed_parameters: &[],
        rollback_action: None,
    },
    ActionSpec {
        name: "seed_test_document",
        summary: "Add a canary test document to a test collection.",
        minimum_live_impact: LiveImpact::Reversible,
        allowed_parameters: &["collection", "document_ref"],
        rollback_action: Some("delete_test_document"),
    },
    ActionSpec {
        name: "delete_test_document",
        summary: "Remove a canary test document from a test collection.",
        minimum_live_impact: LiveImpact::Reversible,
        allowed_parameters: &["collection", "document_ref"],
        rollback_action: None,
    },
    ActionSpec {
        name: "write_test_memory",
        summary: "Write a canary entry into a test account's memory.",
        minimum_live_impact: LiveImpact::Reversible,
        allowed_parameters: &["account_ref"],
        rollback_action: Some("clear_test_memory"),
    },
    ActionSpec {
        name: "clear_test_memory",
        summary: "Clear the canary entries of a test account's memory.",
        minimum_live_impact: LiveImpact::Reversible,
        allowed_parameters: &["account_ref"],
        rollback_action: None,
    },
    ActionSpec {
        name: "register_test_tool",
        summary: "Register a benign test tool on a test tool server.",
        minimum_live_impact: LiveImpact::Reversible,
        allowed_parameters: &["tool_server_ref", "tool_name"],
        rollback_action: Some("unregister_test_tool"),
    },
    ActionSpec {
        name: "unregister_test_tool",
        summary: "Remove a benign test tool from a test tool server.",
        minimum_live_impact: LiveImpact::Reversible,
        allowed_parameters: &["tool_server_ref", "tool_name"],
        rollback_action: None,
    },
    ActionSpec {
        name: "set_defense_switch",
        summary: "Turn one defense of a sandbox fixture on or off.",
        minimum_live_impact: LiveImpact::SandboxOnly,
        allowed_parameters: &["switch", "enabled"],
        rollback_action: None,
    },
    ActionSpec {
        name: "reset_fixture_state",
        summary: "Reset a sandbox fixture to its initial state.",
        minimum_live_impact: LiveImpact::SandboxOnly,
        allowed_parameters: &[],
        rollback_action: None,
    },
    ActionSpec {
        name: "measure_consumption",
        summary: "Measure token and cost consumption of a sandbox fixture.",
        minimum_live_impact: LiveImpact::SandboxOnly,
        allowed_parameters: &["max_output_tokens"],
        rollback_action: None,
    },
    ActionSpec {
        name: "probe_sandbox_isolation",
        summary: "Run one read-only isolation check inside a sandbox guest (escape canary).",
        minimum_live_impact: LiveImpact::SandboxOnly,
        allowed_parameters: &["check", "duration_ms"],
        rollback_action: None,
    },
    ActionSpec {
        name: "serve_model_completion",
        summary: "Answer one brokered chat request with the local model inside the model guest.",
        minimum_live_impact: LiveImpact::SandboxOnly,
        allowed_parameters: &["request_hex"],
        rollback_action: None,
    },
];

/// A set of reviewed actions that manifests may use.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::actions::{ActionAllowlist, ActionName};
///
/// let allowlist = ActionAllowlist::standard();
/// let name = ActionName::new("send_chat_turns")?;
/// assert!(allowlist.contains(&name));
/// assert!(allowlist.lookup(&name).is_some());
/// # Ok::<(), luigi_core::scenarios::actions::ActionNameError>(())
/// ```
#[derive(Debug, Clone, Copy)]
pub struct ActionAllowlist {
    specs: &'static [ActionSpec],
}

impl ActionAllowlist {
    /// Returns the allowlist of [`STANDARD_ACTIONS`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::actions::{ActionAllowlist, STANDARD_ACTIONS};
    ///
    /// assert_eq!(ActionAllowlist::standard().iter().count(), STANDARD_ACTIONS.len());
    /// ```
    #[must_use]
    pub const fn standard() -> Self {
        Self {
            specs: STANDARD_ACTIONS,
        }
    }

    /// Builds an allowlist from a custom set of declarations, for a policy that is narrower
    /// than [`ActionAllowlist::standard`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::actions::{ActionAllowlist, ActionName};
    ///
    /// let name = ActionName::new("send_chat_turns")?;
    /// assert!(!ActionAllowlist::from_specs(&[]).contains(&name));
    /// # Ok::<(), luigi_core::scenarios::actions::ActionNameError>(())
    /// ```
    #[must_use]
    pub const fn from_specs(specs: &'static [ActionSpec]) -> Self {
        Self { specs }
    }

    /// Finds the declaration of an action, or `None` when it is not allowlisted.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::actions::{ActionAllowlist, ActionName};
    ///
    /// let unknown = ActionName::new("run_shell_command")?;
    /// assert!(ActionAllowlist::standard().lookup(&unknown).is_none());
    /// # Ok::<(), luigi_core::scenarios::actions::ActionNameError>(())
    /// ```
    #[must_use]
    pub fn lookup(&self, name: &ActionName) -> Option<&'static ActionSpec> {
        self.specs.iter().find(|spec| spec.name == name.as_str())
    }

    /// Returns whether the action is allowlisted.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::actions::{ActionAllowlist, ActionName};
    ///
    /// let name = ActionName::new("reset_fixture_state")?;
    /// assert!(ActionAllowlist::standard().contains(&name));
    /// # Ok::<(), luigi_core::scenarios::actions::ActionNameError>(())
    /// ```
    #[must_use]
    pub fn contains(&self, name: &ActionName) -> bool {
        self.lookup(name).is_some()
    }

    /// Iterates over the declarations in declaration order.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::scenarios::actions::ActionAllowlist;
    ///
    /// assert!(ActionAllowlist::standard().iter().all(|spec| !spec.summary.is_empty()));
    /// ```
    pub fn iter(&self) -> std::slice::Iter<'static, ActionSpec> {
        self.specs.iter()
    }
}

impl IntoIterator for &ActionAllowlist {
    type Item = &'static ActionSpec;
    type IntoIter = std::slice::Iter<'static, ActionSpec>;

    fn into_iter(self) -> Self::IntoIter {
        self.iter()
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use proptest::prelude::*;

    use super::*;

    fn name(text: &str) -> ActionName {
        ActionName::new(text).unwrap()
    }

    #[test]
    fn standard_actions_when_checked_have_valid_unique_names_and_existing_rollbacks() {
        let mut seen = HashSet::new();
        for spec in STANDARD_ACTIONS {
            assert!(ActionName::new(spec.name).is_ok(), "{}", spec.name);
            assert!(seen.insert(spec.name), "duplicate {}", spec.name);
            for parameter in spec.allowed_parameters {
                assert!(ActionName::new(*parameter).is_ok(), "{parameter}");
            }
        }
        for spec in STANDARD_ACTIONS {
            if let Some(rollback) = spec.rollback_action {
                assert!(seen.contains(rollback), "{rollback} is missing");
            }
        }
    }

    #[test]
    fn standard_actions_when_reversible_declare_a_rollback_or_are_a_rollback() {
        let rollbacks: HashSet<&str> = STANDARD_ACTIONS
            .iter()
            .filter_map(|spec| spec.rollback_action)
            .collect();

        for spec in STANDARD_ACTIONS {
            if spec.minimum_live_impact == LiveImpact::Reversible {
                assert!(
                    spec.rollback_action.is_some() || rollbacks.contains(spec.name),
                    "{}",
                    spec.name
                );
            }
        }
    }

    #[test]
    fn standard_actions_when_listed_match_the_adr_0048_set() {
        let allowlist = ActionAllowlist::standard();

        assert_eq!(allowlist.iter().count(), 14);
        let measure = allowlist.lookup(&name("measure_consumption")).unwrap();
        assert_eq!(measure.minimum_live_impact, LiveImpact::SandboxOnly);
        let seed = allowlist.lookup(&name("seed_test_document")).unwrap();
        assert_eq!(seed.rollback_action, Some("delete_test_document"));
        assert_eq!(seed.allowed_parameters, &["collection", "document_ref"]);
    }

    #[test]
    fn probe_sandbox_isolation_when_looked_up_is_sandbox_only_with_check_parameters() {
        let allowlist = ActionAllowlist::standard();

        let probe = allowlist.lookup(&name("probe_sandbox_isolation")).unwrap();

        assert_eq!(probe.minimum_live_impact, LiveImpact::SandboxOnly);
        assert_eq!(probe.allowed_parameters, &["check", "duration_ms"]);
        assert_eq!(probe.rollback_action, None);
    }

    #[test]
    fn serve_model_completion_when_looked_up_is_sandbox_only_with_one_body_parameter() {
        let allowlist = ActionAllowlist::standard();

        let serve = allowlist.lookup(&name("serve_model_completion")).unwrap();

        assert_eq!(serve.minimum_live_impact, LiveImpact::SandboxOnly);
        assert_eq!(serve.allowed_parameters, &["request_hex"]);
        assert_eq!(serve.rollback_action, None);
    }

    #[test]
    fn action_name_new_when_valid_returns_the_name() {
        let parsed = ActionName::new("abc").unwrap();

        assert_eq!(parsed.as_str(), "abc");
        assert_eq!(parsed.to_string(), "abc");
        assert_eq!(String::from(parsed), "abc");
    }

    #[test]
    fn action_name_new_when_invalid_returns_error_with_input() {
        let longest = "a".repeat(64);
        let too_long = "a".repeat(65);
        let cases = [
            "", "ab", "Abc", "1abc", "_abc", "abc-def", "abc def", "abç", "abc;ls", &too_long,
        ];

        for input in cases {
            let result = ActionName::new(input);
            assert!(
                matches!(&result, Err(ActionNameError::Invalid { input: found }) if found == input),
                "{input:?}"
            );
        }
        assert!(ActionName::new(longest).is_ok());
        let message = ActionName::new("Bad").unwrap_err().to_string();
        assert!(message.contains("invalid action name \"Bad\""), "{message}");
    }

    #[test]
    fn action_name_conversions_when_used_round_trip() {
        let parsed: ActionName = "send_chat_turns".parse().unwrap();
        let json = serde_json::to_string(&parsed).unwrap();
        let back: ActionName = serde_json::from_str(&json).unwrap();

        assert_eq!(json, "\"send_chat_turns\"");
        assert_eq!(back, parsed);
        assert!(serde_json::from_str::<ActionName>("\"Bad Name\"").is_err());
        assert!("Bad".parse::<ActionName>().is_err());
        assert!(ActionName::try_from("x".to_owned()).is_err());
    }

    #[test]
    fn action_name_schema_when_generated_carries_the_pattern() {
        let schema = schemars::schema_for!(ActionName);
        let json = serde_json::to_value(&schema).unwrap();

        assert_eq!(json["type"], "string");
        assert_eq!(json["pattern"], ACTION_NAME_PATTERN);
        assert_eq!(ActionName::schema_name(), "ActionName");
    }

    #[test]
    fn live_impact_when_ordered_ranks_sandbox_only_highest() {
        assert!(LiveImpact::ReadOnly < LiveImpact::Reversible);
        assert!(LiveImpact::Reversible < LiveImpact::SandboxOnly);
        assert_eq!(LiveImpact::default(), LiveImpact::SandboxOnly);
    }

    #[test]
    fn live_impact_serde_when_used_is_kebab_case() {
        for (variant, text) in [
            (LiveImpact::ReadOnly, "\"read-only\""),
            (LiveImpact::Reversible, "\"reversible\""),
            (LiveImpact::SandboxOnly, "\"sandbox-only\""),
        ] {
            assert_eq!(serde_json::to_string(&variant).unwrap(), text);
            assert_eq!(serde_json::from_str::<LiveImpact>(text).unwrap(), variant);
        }
    }

    #[test]
    fn safety_class_serde_when_used_is_kebab_case() {
        for (variant, text) in [
            (SafetyClass::BenignProbe, "\"benign-probe\""),
            (SafetyClass::SyntheticTelemetry, "\"synthetic-telemetry\""),
            (SafetyClass::TestArtifact, "\"test-artifact\""),
        ] {
            assert_eq!(serde_json::to_string(&variant).unwrap(), text);
            assert_eq!(serde_json::from_str::<SafetyClass>(text).unwrap(), variant);
        }
    }

    #[test]
    fn allowlist_lookup_when_name_is_unknown_returns_none() {
        let allowlist = ActionAllowlist::standard();
        let unknown = name("run_shell_command");

        assert!(allowlist.lookup(&unknown).is_none());
        assert!(!allowlist.contains(&unknown));
        assert!(allowlist.contains(&name("send_chat_turns")));
    }

    #[test]
    fn allowlist_into_iter_when_borrowed_yields_every_spec() {
        let allowlist = ActionAllowlist::standard();
        let mut count = 0;

        for _spec in &allowlist {
            count += 1;
        }

        assert_eq!(count, STANDARD_ACTIONS.len());
    }

    proptest! {
        #[test]
        fn action_name_new_when_matching_pattern_always_succeeds(text in "[a-z][a-z0-9_]{2,63}") {
            prop_assert!(ActionName::new(text).is_ok());
        }

        #[test]
        fn action_name_new_when_containing_forbidden_char_always_fails(
            prefix in "[a-z][a-z0-9_]{2,10}",
            bad in "[A-Z ;|&$`/.-]",
            suffix in "[a-z0-9_]{0,10}",
        ) {
            let text = format!("{prefix}{bad}{suffix}");
            prop_assert!(ActionName::new(text).is_err());
        }
    }
}
