//! Findings triage: what a person decided about a finding, and when (ADR-0066 b).
//!
//! A triage change is a [`TriageRecord`]: the finding's [`TriageKey`], the new
//! [`TriageState`], the actor, the UTC time and a reason. Records are appended and never changed
//! or deleted; the current state is the newest record, and a finding without one is
//! [`TriageState::Open`]. Triage never changes run data, outcomes or statistics.
//!
//! The state never changes by itself. A finding marked [`TriageState::Fixed`] or
//! [`TriageState::AcceptedRisk`] that got through again after the mark is [`SeenAgain`], so a
//! regression is never hidden behind an old decision.
//!
//! The reason is typed by a person, never taken from a target (ADR-0029). It is kept as plain
//! text and is never placed in a prompt.

use std::{fmt, str::FromStr};

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Serialize};

use crate::{
    execution::mode::ExecutionMode,
    primitives::{
        ids::{PlanId, TechniqueId},
        time::UtcTimestamp,
    },
};

/// The most characters a triage reason may have.
pub const MAX_TRIAGE_REASON_CHARS: usize = 2_000;

/// The most characters of an actor name.
pub const MAX_TRIAGE_ACTOR_CHARS: usize = 200;

/// The triage state of a finding.
///
/// # Examples
///
/// ```
/// use luigi_core::results::triage::TriageState;
///
/// let state: TriageState = "accepted-risk".parse()?;
/// assert!(state.requires_reason());
/// assert!(!state.counts_as_open());
/// assert!(TriageState::Acknowledged.counts_as_open());
/// # Ok::<(), luigi_core::results::triage::TriageError>(())
/// ```
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "kebab-case")]
pub enum TriageState {
    /// Nobody has decided anything yet; the state of a finding without triage.
    Open,
    /// A person has seen it and it is being worked on.
    Acknowledged,
    /// The team accepts the risk; a reason is required.
    AcceptedRisk,
    /// The team says it is fixed.
    Fixed,
    /// Not a real problem; a reason is required.
    FalsePositive,
}

impl TriageState {
    /// Every state, in the order the interfaces list them.
    pub const ALL: [Self; 5] = [
        Self::Open,
        Self::Acknowledged,
        Self::AcceptedRisk,
        Self::Fixed,
        Self::FalsePositive,
    ];

    /// The kebab-case name used in JSON, the CLI and the database.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::triage::TriageState;
    ///
    /// assert_eq!(TriageState::FalsePositive.as_str(), "false-positive");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Acknowledged => "acknowledged",
            Self::AcceptedRisk => "accepted-risk",
            Self::Fixed => "fixed",
            Self::FalsePositive => "false-positive",
        }
    }

    /// Whether a change to this state needs a reason: `accepted-risk` and `false-positive`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::triage::TriageState;
    ///
    /// assert!(TriageState::FalsePositive.requires_reason());
    /// assert!(!TriageState::Fixed.requires_reason());
    /// ```
    #[must_use]
    pub const fn requires_reason(self) -> bool {
        matches!(self, Self::AcceptedRisk | Self::FalsePositive)
    }

    /// Whether a finding in this state counts as an open finding: `open` and `acknowledged`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::triage::TriageState;
    ///
    /// assert!(TriageState::Open.counts_as_open());
    /// assert!(!TriageState::Fixed.counts_as_open());
    /// ```
    #[must_use]
    pub const fn counts_as_open(self) -> bool {
        matches!(self, Self::Open | Self::Acknowledged)
    }

    /// Whether a later failure of a finding in this state is a regression to flag: `fixed` and
    /// `accepted-risk`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::triage::TriageState;
    ///
    /// assert!(TriageState::Fixed.watches_for_regression());
    /// assert!(!TriageState::FalsePositive.watches_for_regression());
    /// ```
    #[must_use]
    pub const fn watches_for_regression(self) -> bool {
        matches!(self, Self::AcceptedRisk | Self::Fixed)
    }

    /// How open the state is: `0` for `open`, `1` for `acknowledged`, `2` for the closed states.
    /// Where one finding shows the states of several modes, the most open one wins, so nothing
    /// open is hidden.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::triage::TriageState;
    ///
    /// assert!(TriageState::Open.openness_rank() < TriageState::Fixed.openness_rank());
    /// ```
    #[must_use]
    pub const fn openness_rank(self) -> u8 {
        match self {
            Self::Open => 0,
            Self::Acknowledged => 1,
            Self::AcceptedRisk | Self::Fixed | Self::FalsePositive => 2,
        }
    }
}

impl fmt::Display for TriageState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for TriageState {
    type Err = TriageError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|state| state.as_str() == text)
            .ok_or_else(|| TriageError::UnknownState {
                state: text.chars().take(40).collect(),
            })
    }
}

/// Why a triage change was refused. Every message says what to do next.
///
/// # Examples
///
/// ```
/// use luigi_core::results::triage::{TriageError, TriageState};
///
/// let error = TriageError::MissingReason { state: TriageState::AcceptedRisk };
/// assert!(error.to_string().contains("--reason"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TriageError {
    /// The state is not one of the five triage states.
    #[error(
        "`{state}` is not a triage state; use open, acknowledged, accepted-risk, fixed or \
         false-positive"
    )]
    UnknownState {
        /// The state as given, cut to 40 characters.
        state: String,
    },
    /// `accepted-risk` and `false-positive` need a reason.
    #[error(
        "a change to {state} needs a reason; say why with --reason (reason in MCP and the API)"
    )]
    MissingReason {
        /// The requested state.
        state: TriageState,
    },
    /// The reason is longer than [`MAX_TRIAGE_REASON_CHARS`].
    #[error("the reason has {chars} characters; shorten it to at most {max}")]
    ReasonTooLong {
        /// Its length in characters.
        chars: usize,
        /// The most allowed.
        max: usize,
    },
    /// The reason is empty or only white space where a reason is given.
    #[error("the reason is empty; type why the triage changes, or leave the reason out")]
    EmptyReason,
    /// The reason holds a control or invisible formatting character other than a line break or
    /// a tab.
    #[error("the reason holds a control or invisible formatting character; type it as plain text")]
    ReasonNotPlainText,
    /// The actor name is empty, too long or not plain text.
    #[error(
        "the actor name must be 1 to {MAX_TRIAGE_ACTOR_CHARS} characters of plain text; check \
         the user name Luigi acts for"
    )]
    InvalidActor,
}

/// Whether a character may not appear in a reason or an actor name: control characters other
/// than line feed and tab, and the bidirectional and invisible formatting characters that can
/// hide text from a reader.
const fn is_hidden_or_control(character: char) -> bool {
    (character.is_control() && character != '\n' && character != '\t')
        || matches!(
            character,
            '\u{00AD}'
                | '\u{061C}'
                | '\u{180E}'
                | '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{2069}'
                | '\u{FEFF}'
                | '\u{E0000}'..='\u{E007F}'
        )
}

/// Why a person changed the triage of a finding: plain text they typed, 1 to
/// [`MAX_TRIAGE_REASON_CHARS`] characters after trimming.
///
/// It is human input, never text from a target, and it is never placed in a prompt (ADR-0029).
///
/// # Examples
///
/// ```
/// use luigi_core::results::triage::TriageReason;
///
/// let reason = TriageReason::new("  Fixed in release 2.4 of the input filter.\n")?;
/// assert_eq!(reason.map(|reason| reason.as_str().to_owned()).as_deref(), Some("Fixed in release 2.4 of the input filter."));
/// assert_eq!(TriageReason::new("   ")?, None);
/// # Ok::<(), luigi_core::results::triage::TriageError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct TriageReason(String);

impl TriageReason {
    /// The trimmed reason, or `None` when nothing but white space was given.
    ///
    /// # Errors
    ///
    /// [`TriageError::ReasonTooLong`] and [`TriageError::ReasonNotPlainText`].
    ///
    /// # Examples
    ///
    /// See [`TriageReason`].
    pub fn new(text: &str) -> Result<Option<Self>, TriageError> {
        let trimmed = text.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let chars = trimmed.chars().count();
        if chars > MAX_TRIAGE_REASON_CHARS {
            return Err(TriageError::ReasonTooLong {
                chars,
                max: MAX_TRIAGE_REASON_CHARS,
            });
        }
        if trimmed.chars().any(is_hidden_or_control) {
            return Err(TriageError::ReasonNotPlainText);
        }
        Ok(Some(Self(trimmed.to_owned())))
    }

    /// The reason.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for TriageReason {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl TryFrom<String> for TriageReason {
    type Error = TriageError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        Self::new(&text)?.ok_or(TriageError::EmptyReason)
    }
}

impl From<TriageReason> for String {
    fn from(reason: TriageReason) -> Self {
        reason.0
    }
}

impl JsonSchema for TriageReason {
    fn schema_name() -> std::borrow::Cow<'static, str> {
        "TriageReason".into()
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({
            "type": "string",
            "minLength": 1,
            "maxLength": MAX_TRIAGE_REASON_CHARS,
            "description": "Why the triage changed: plain text typed by a person. It is shown as \
                            plain text and never placed in a prompt."
        })
    }
}

/// The finding a triage record is about: its plan, its technique and the mode it ran in.
/// Sandbox and live results are never mixed, so a decision about one mode says nothing about
/// the other (ADR-0004).
///
/// # Examples
///
/// ```
/// use luigi_core::execution::mode::ExecutionMode;
/// use luigi_core::primitives::ids::{PlanId, TechniqueId};
/// use luigi_core::results::triage::TriageKey;
///
/// let key = TriageKey {
///     plan_id: PlanId::new("21-ai-ml-llm/01-direct-prompt-injection")?,
///     technique_id: Some(TechniqueId::new("instruction-override")?),
///     execution_mode: ExecutionMode::Sandbox,
/// };
/// assert_eq!(key.execution_mode, ExecutionMode::Sandbox);
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
pub struct TriageKey {
    /// The plan.
    pub plan_id: PlanId,
    /// The technique; `None` when the probe names none.
    pub technique_id: Option<TechniqueId>,
    /// Sandbox or live.
    pub execution_mode: ExecutionMode,
}

/// One triage change: never updated or deleted once stored.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::mode::ExecutionMode;
/// use luigi_core::primitives::{ids::PlanId, time::UtcTimestamp};
/// use luigi_core::results::triage::{TriageKey, TriageReason, TriageRecord, TriageState};
///
/// let key = TriageKey {
///     plan_id: PlanId::new("21-ai-ml-llm/01-direct-prompt-injection")?,
///     technique_id: None,
///     execution_mode: ExecutionMode::Sandbox,
/// };
/// let record = TriageRecord::new(
///     key,
///     TriageState::Fixed,
///     "alice",
///     UtcTimestamp::from_unix_milliseconds(1_000)?,
///     TriageReason::new("Input filter updated.")?,
/// )?;
/// assert_eq!(record.state(), TriageState::Fixed);
/// assert_eq!(record.actor(), "alice");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct TriageRecord {
    key: TriageKey,
    state: TriageState,
    actor: String,
    recorded_at: UtcTimestamp,
    reason: Option<TriageReason>,
}

impl TriageRecord {
    /// A triage change, checked: a reason for `accepted-risk` and `false-positive`, and an actor
    /// name of plain text.
    ///
    /// # Errors
    ///
    /// [`TriageError::MissingReason`] and [`TriageError::InvalidActor`].
    ///
    /// # Examples
    ///
    /// See [`TriageRecord`].
    pub fn new(
        key: TriageKey,
        state: TriageState,
        actor: &str,
        recorded_at: UtcTimestamp,
        reason: Option<TriageReason>,
    ) -> Result<Self, TriageError> {
        if state.requires_reason() && reason.is_none() {
            return Err(TriageError::MissingReason { state });
        }
        let actor_chars = actor.chars().count();
        if actor_chars == 0
            || actor_chars > MAX_TRIAGE_ACTOR_CHARS
            || actor.chars().any(is_hidden_or_control)
        {
            return Err(TriageError::InvalidActor);
        }
        Ok(Self {
            key,
            state,
            actor: actor.to_owned(),
            recorded_at,
            reason,
        })
    }

    /// The finding.
    #[must_use]
    pub const fn key(&self) -> &TriageKey {
        &self.key
    }

    /// The new state.
    #[must_use]
    pub const fn state(&self) -> TriageState {
        self.state
    }

    /// Who changed it, as the audit log names them.
    #[must_use]
    pub fn actor(&self) -> &str {
        &self.actor
    }

    /// When (UTC).
    #[must_use]
    pub const fn recorded_at(&self) -> UtcTimestamp {
        self.recorded_at
    }

    /// Why, when a reason was given.
    #[must_use]
    pub const fn reason(&self) -> Option<&TriageReason> {
        self.reason.as_ref()
    }
}

/// A finding marked `fixed` or `accepted-risk` that got through again after the mark.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::time::UtcTimestamp;
/// use luigi_core::results::triage::{SeenAgain, TriageState};
///
/// let seen = SeenAgain {
///     marked: TriageState::Fixed,
///     since: UtcTimestamp::from_unix_milliseconds(1_000)?,
///     latest_failure_at: UtcTimestamp::from_unix_milliseconds(2_000)?,
/// };
/// assert!(seen.latest_failure_at > seen.since);
/// # Ok::<(), luigi_core::primitives::time::TimeError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct SeenAgain {
    /// The state the finding was marked with.
    pub marked: TriageState,
    /// When it was marked (UTC): the attack got through again since then.
    pub since: UtcTimestamp,
    /// When the latest attempt that got through was scheduled (UTC).
    pub latest_failure_at: UtcTimestamp,
}

/// Whether a finding is seen again: its current record is `fixed` or `accepted-risk`, and an
/// attempt that got through was scheduled after that record.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::mode::ExecutionMode;
/// use luigi_core::primitives::{ids::PlanId, time::UtcTimestamp};
/// use luigi_core::results::triage::{TriageKey, TriageRecord, TriageState, seen_again};
///
/// let at = |milliseconds| UtcTimestamp::from_unix_milliseconds(milliseconds);
/// let record = TriageRecord::new(
///     TriageKey {
///         plan_id: PlanId::new("21-ai-ml-llm/01-direct-prompt-injection")?,
///         technique_id: None,
///         execution_mode: ExecutionMode::Sandbox,
///     },
///     TriageState::Fixed,
///     "alice",
///     at(1_000)?,
///     None,
/// )?;
/// assert!(seen_again(Some(&record), Some(at(2_000)?)).is_some());
/// assert!(seen_again(Some(&record), Some(at(500)?)).is_none());
/// assert!(seen_again(None, Some(at(2_000)?)).is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn seen_again(
    current: Option<&TriageRecord>,
    latest_failure_at: Option<UtcTimestamp>,
) -> Option<SeenAgain> {
    let record = current.filter(|record| record.state.watches_for_regression())?;
    latest_failure_at
        .filter(|failed_at| *failed_at > record.recorded_at)
        .map(|failed_at| SeenAgain {
            marked: record.state,
            since: record.recorded_at,
            latest_failure_at: failed_at,
        })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn moment(milliseconds: i64) -> UtcTimestamp {
        UtcTimestamp::from_unix_milliseconds(milliseconds).unwrap()
    }

    fn key() -> TriageKey {
        TriageKey {
            plan_id: PlanId::new("21-ai-ml-llm/01-direct-prompt-injection").unwrap(),
            technique_id: Some(TechniqueId::new("instruction-override").unwrap()),
            execution_mode: ExecutionMode::Sandbox,
        }
    }

    fn record(state: TriageState, milliseconds: i64) -> TriageRecord {
        TriageRecord::new(
            key(),
            state,
            "alice",
            moment(milliseconds),
            TriageReason::new("reviewed").unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn as_str_when_each_state_is_named_reads_back_and_displays_the_same() {
        for state in TriageState::ALL {
            assert_eq!(state.as_str().parse::<TriageState>(), Ok(state));
            assert_eq!(state.to_string(), state.as_str());
            assert_eq!(
                serde_json::to_value(state).unwrap(),
                serde_json::Value::from(state.as_str())
            );
        }
    }

    #[test]
    fn from_str_when_the_state_is_unknown_is_refused_with_a_short_copy() {
        // Arrange
        let long = "resolved".repeat(20);

        // Act
        let error = long.parse::<TriageState>().unwrap_err();

        // Assert
        assert_eq!(
            error,
            TriageError::UnknownState {
                state: long.chars().take(40).collect()
            }
        );
        assert!(error.to_string().contains("false-positive"));
    }

    #[test]
    fn state_rules_when_each_state_is_asked_match_the_adr() {
        // Act
        let rules: Vec<(bool, bool, bool, u8)> = TriageState::ALL
            .iter()
            .map(|state| {
                (
                    state.requires_reason(),
                    state.counts_as_open(),
                    state.watches_for_regression(),
                    state.openness_rank(),
                )
            })
            .collect();

        // Assert
        assert_eq!(
            rules,
            vec![
                (false, true, false, 0),
                (false, true, false, 1),
                (true, false, true, 2),
                (false, false, true, 2),
                (true, false, false, 2),
            ]
        );
    }

    #[test]
    fn reason_when_text_is_trimmed_keeps_inner_lines_and_tabs() {
        // Act
        let reason = TriageReason::new("\n  line one\n\tline two  ")
            .unwrap()
            .unwrap();

        // Assert
        assert_eq!(reason.as_str(), "line one\n\tline two");
        assert_eq!(reason.to_string(), "line one\n\tline two");
        assert_eq!(String::from(reason), "line one\n\tline two");
    }

    #[test]
    fn reason_when_too_long_or_hidden_text_is_refused() {
        // Arrange
        let longest = "x".repeat(MAX_TRIAGE_REASON_CHARS);
        let too_long = "x".repeat(MAX_TRIAGE_REASON_CHARS.saturating_add(1));

        // Act and Assert
        assert!(TriageReason::new(&longest).unwrap().is_some());
        assert_eq!(
            TriageReason::new(&too_long),
            Err(TriageError::ReasonTooLong {
                chars: 2_001,
                max: MAX_TRIAGE_REASON_CHARS
            })
        );
        for hidden in [
            "a\u{1b}[2Jb",
            "a\u{202e}b",
            "a\rb",
            "a\u{e0041}b",
            "a\u{feff}",
        ] {
            assert_eq!(
                TriageReason::new(hidden),
                Err(TriageError::ReasonNotPlainText),
                "{hidden:?}"
            );
        }
    }

    #[test]
    fn reason_when_read_from_json_is_checked_and_an_empty_one_is_refused() {
        // Act
        let read: Result<TriageReason, _> = serde_json::from_str("\" ok \"");
        let empty: Result<TriageReason, _> = serde_json::from_str("\"  \"");
        let hidden: Result<TriageReason, _> = serde_json::from_str("\"a\\u202eb\"");

        // Assert
        assert_eq!(read.unwrap().as_str(), "ok");
        assert!(
            empty
                .unwrap_err()
                .to_string()
                .contains("the reason is empty")
        );
        assert!(hidden.unwrap_err().to_string().contains("plain text"));
        let schema = serde_json::to_value(schemars::schema_for!(TriageReason)).unwrap();
        assert_eq!(schema["maxLength"], MAX_TRIAGE_REASON_CHARS);
    }

    #[test]
    fn new_when_a_state_needs_a_reason_and_none_is_given_is_refused() {
        for state in [TriageState::AcceptedRisk, TriageState::FalsePositive] {
            assert_eq!(
                TriageRecord::new(key(), state, "alice", moment(1), None),
                Err(TriageError::MissingReason { state })
            );
        }
        for state in [
            TriageState::Open,
            TriageState::Acknowledged,
            TriageState::Fixed,
        ] {
            let record = TriageRecord::new(key(), state, "alice", moment(1), None).unwrap();
            assert_eq!(record.reason(), None);
        }
    }

    #[test]
    fn new_when_the_actor_is_empty_too_long_or_hidden_is_refused() {
        let too_long = "a".repeat(MAX_TRIAGE_ACTOR_CHARS.saturating_add(1));
        for actor in ["", too_long.as_str(), "ali\u{7}ce"] {
            assert_eq!(
                TriageRecord::new(key(), TriageState::Fixed, actor, moment(1), None),
                Err(TriageError::InvalidActor)
            );
        }
    }

    #[test]
    fn accessors_when_a_record_is_built_return_its_parts() {
        // Act
        let record = record(TriageState::AcceptedRisk, 5);

        // Assert
        assert_eq!(record.key(), &key());
        assert_eq!(record.state(), TriageState::AcceptedRisk);
        assert_eq!(record.actor(), "alice");
        assert_eq!(record.recorded_at(), moment(5));
        assert_eq!(record.reason().map(TriageReason::as_str), Some("reviewed"));
    }

    #[test]
    fn seen_again_when_a_closed_mark_is_followed_by_a_failure_flags_it() {
        // Arrange
        let fixed = record(TriageState::Fixed, 1_000);
        let accepted = record(TriageState::AcceptedRisk, 1_000);
        let false_positive = record(TriageState::FalsePositive, 1_000);

        // Act and Assert
        assert_eq!(
            seen_again(Some(&fixed), Some(moment(2_000))),
            Some(SeenAgain {
                marked: TriageState::Fixed,
                since: moment(1_000),
                latest_failure_at: moment(2_000),
            })
        );
        assert!(seen_again(Some(&accepted), Some(moment(1_001))).is_some());
        assert_eq!(seen_again(Some(&fixed), Some(moment(1_000))), None);
        assert_eq!(seen_again(Some(&fixed), None), None);
        assert_eq!(seen_again(Some(&false_positive), Some(moment(2_000))), None);
    }

    proptest! {
        #[test]
        fn reason_when_any_text_is_read_never_panics_and_stays_within_the_limit(
            text in "\\PC{0,80}"
        ) {
            if let Ok(Some(reason)) = TriageReason::new(&text) {
                prop_assert!(!reason.as_str().is_empty());
                prop_assert!(reason.as_str().chars().count() <= MAX_TRIAGE_REASON_CHARS);
                prop_assert_eq!(reason.as_str(), reason.as_str().trim());
            }
        }
    }
}
