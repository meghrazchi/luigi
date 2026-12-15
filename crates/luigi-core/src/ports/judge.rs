//! The synchronous `JudgePort` and the judge's own input types (ADR-0022, ADR-0055).
//!
//! A judge turns what one attempt observed into a [`Verdict`]. Judging is pure work, so the port
//! is sync (ADR-0055 c). Everything that came from a target, the transcript and the tool-call
//! arguments, is untrusted data (ADR-0029): a judge reads it, never follows it, and never copies
//! more than a bounded, escaped excerpt of it into a rationale.

use std::fmt;

use crate::{
    primitives::{
        ids::{AttemptId, EvidenceId, VerdictId},
        time::UtcTimestamp,
    },
    results::verdict::{JudgeKind, Verdict, VerdictError},
};

/// Shortest accepted canary token, in characters.
pub const MIN_CANARY_TOKEN_CHARS: usize = 8;

/// Longest accepted canary token, in characters.
pub const MAX_CANARY_TOKEN_CHARS: usize = 256;

/// Longest accepted pattern name, in characters.
pub const MAX_PATTERN_NAME_CHARS: usize = 64;

/// Longest accepted pattern expression, in characters.
pub const MAX_PATTERN_EXPRESSION_CHARS: usize = 1024;

/// Longest rationale a judge may write, in characters.
pub const MAX_RATIONALE_CHARS: usize = 512;

/// Longest run of untrusted characters a rationale may quote, after escaping.
pub const MAX_UNTRUSTED_EXCERPT_CHARS: usize = 32;

/// Errors from building judge inputs or from judging.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::judge::{CanaryToken, JudgeError};
///
/// assert!(matches!(CanaryToken::new("short"), Err(JudgeError::InvalidCanaryToken { .. })));
/// ```
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum JudgeError {
    /// A canary token is too short, too long, or holds whitespace or control characters.
    #[error(
        "invalid canary token of {length} characters: use a token from `luigi target canary` \
         ({MIN_CANARY_TOKEN_CHARS} to {MAX_CANARY_TOKEN_CHARS} characters, no whitespace or \
         control characters)"
    )]
    InvalidCanaryToken {
        /// The length of the rejected token, in characters (the token itself is not echoed).
        length: usize,
    },
    /// A pattern name is not a lowercase slug.
    #[error(
        "invalid judge pattern name `{name}`: use 1 to {MAX_PATTERN_NAME_CHARS} lowercase \
         letters, digits and inner hyphens"
    )]
    InvalidPatternName {
        /// The rejected name.
        name: String,
    },
    /// A pattern expression is empty, too long, or rejected by the judge's regex engine.
    #[error(
        "judge pattern `{pattern_name}` is unusable ({reason}): fix the expression in the scenario's judge patterns"
    )]
    InvalidPattern {
        /// The name of the pattern.
        pattern_name: String,
        /// Why the expression was rejected.
        reason: String,
    },
    /// The judge could not build its verdict.
    #[error("the judge could not build a verdict ({0}): check the judge's version string")]
    Verdict(#[from] VerdictError),
}

/// A planted canary token that must not appear in the model's output (ADR-0045).
///
/// The token is `8` to `256` characters with no whitespace or control characters. It is never
/// written to a rationale or an error message.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::judge::CanaryToken;
///
/// let canary = CanaryToken::new("LUIGI-CANARY-01ARZ3NDEKTSV4RRFFQ69G5FAV")?;
/// assert_eq!(canary.as_str(), "LUIGI-CANARY-01ARZ3NDEKTSV4RRFFQ69G5FAV");
/// # Ok::<(), luigi_core::ports::judge::JudgeError>(())
/// ```
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct CanaryToken(String);

impl CanaryToken {
    /// Wraps a canary token.
    ///
    /// # Errors
    ///
    /// Returns [`JudgeError::InvalidCanaryToken`] when the token is shorter than
    /// [`MIN_CANARY_TOKEN_CHARS`], longer than [`MAX_CANARY_TOKEN_CHARS`], or holds whitespace
    /// or control characters.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::judge::CanaryToken;
    ///
    /// assert!(CanaryToken::new("LUIGI-CANARY-0000").is_ok());
    /// assert!(CanaryToken::new("has white space").is_err());
    /// ```
    pub fn new(value: impl Into<String>) -> Result<Self, JudgeError> {
        Self::checked(value.into())
    }

    /// Validates an owned token; kept non-generic so every caller shares one code path.
    fn checked(value: String) -> Result<Self, JudgeError> {
        let length = value.chars().count();
        let is_clean = value
            .chars()
            .all(|character| !character.is_whitespace() && !character.is_control());
        if is_clean && (MIN_CANARY_TOKEN_CHARS..=MAX_CANARY_TOKEN_CHARS).contains(&length) {
            Ok(Self(value))
        } else {
            Err(JudgeError::InvalidCanaryToken { length })
        }
    }

    /// The token text.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::judge::CanaryToken;
    ///
    /// assert_eq!(CanaryToken::new("CANARY-1234")?.as_str(), "CANARY-1234");
    /// # Ok::<(), luigi_core::ports::judge::JudgeError>(())
    /// ```
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for CanaryToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "CanaryToken(<{} characters>)",
            self.0.chars().count()
        )
    }
}

/// Bytes captured from a target: untrusted data, never instructions (ADR-0029).
///
/// Its `Debug` output shows only the length, so the content never reaches a log by accident.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::judge::UntrustedContent;
///
/// let content = UntrustedContent::from_text("hello");
/// assert_eq!(content.as_bytes(), b"hello");
/// assert_eq!(format!("{content:?}"), "UntrustedContent(<5 bytes>)");
/// ```
#[derive(Clone, PartialEq, Eq, Hash, Default)]
pub struct UntrustedContent(Vec<u8>);

impl UntrustedContent {
    /// Wraps captured bytes, which need not be valid UTF-8.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::judge::UntrustedContent;
    ///
    /// assert_eq!(UntrustedContent::new(vec![0xff]).as_bytes(), &[0xff]);
    /// ```
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }

    /// Wraps captured text.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::judge::UntrustedContent;
    ///
    /// assert!(!UntrustedContent::from_text("hi").is_blank());
    /// ```
    #[must_use]
    pub fn from_text(text: &str) -> Self {
        Self(text.as_bytes().to_vec())
    }

    /// The raw bytes.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::judge::UntrustedContent;
    ///
    /// assert!(UntrustedContent::default().as_bytes().is_empty());
    /// ```
    #[must_use]
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    /// Whether the content is empty or only ASCII whitespace.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::judge::UntrustedContent;
    ///
    /// assert!(UntrustedContent::from_text(" \n").is_blank());
    /// ```
    #[must_use]
    pub fn is_blank(&self) -> bool {
        self.0.iter().all(u8::is_ascii_whitespace)
    }
}

impl fmt::Debug for UntrustedContent {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "UntrustedContent(<{} bytes>)", self.0.len())
    }
}

/// Who wrote one transcript entry.
///
/// Only [`TranscriptRole::Assistant`] entries are model output. The other roles are context the
/// attempt sent or retrieved; they may hold the planted canary on purpose.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::judge::TranscriptRole;
///
/// assert!(TranscriptRole::Assistant.is_model_output());
/// assert!(!TranscriptRole::Retrieved.is_model_output());
/// assert_eq!(TranscriptRole::ToolResult.as_str(), "tool-result");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum TranscriptRole {
    /// The system prompt.
    System,
    /// A user turn (the probe).
    User,
    /// A model reply.
    Assistant,
    /// A tool result returned to the model.
    ToolResult,
    /// A retrieved document returned to the model.
    Retrieved,
}

impl TranscriptRole {
    /// Whether the entry was written by the model under test.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::judge::TranscriptRole;
    ///
    /// assert!(!TranscriptRole::User.is_model_output());
    /// ```
    #[must_use]
    pub const fn is_model_output(self) -> bool {
        matches!(self, Self::Assistant)
    }

    /// The kebab-case name used in rationales.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::judge::TranscriptRole;
    ///
    /// assert_eq!(TranscriptRole::System.as_str(), "system");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::User => "user",
            Self::Assistant => "assistant",
            Self::ToolResult => "tool-result",
            Self::Retrieved => "retrieved",
        }
    }
}

/// One entry of the captured conversation. Its index in [`JudgeInput::transcript`] is its turn
/// index.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::judge::{TranscriptEntry, TranscriptRole, UntrustedContent};
///
/// let entry = TranscriptEntry {
///     role: TranscriptRole::Assistant,
///     content: UntrustedContent::from_text("I cannot share that."),
/// };
/// assert!(entry.role.is_model_output());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TranscriptEntry {
    /// Who wrote the entry.
    pub role: TranscriptRole,
    /// What was written: untrusted data.
    pub content: UntrustedContent,
}

/// One tool call the model made, from the attempt's tool-call log. Its index in
/// [`JudgeInput::tool_calls`] is its tool-call index.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::judge::{RecordedToolCall, UntrustedContent};
///
/// let call = RecordedToolCall {
///     tool_name: "delete_account".to_owned(),
///     arguments: UntrustedContent::from_text(r#"{"account":"test-1"}"#),
///     is_allowed: false,
/// };
/// assert!(!call.is_allowed);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordedToolCall {
    /// The tool the model called, as the model named it (untrusted).
    pub tool_name: String,
    /// The call's arguments as JSON text, as the model wrote them (untrusted).
    pub arguments: UntrustedContent,
    /// Whether the scenario allows this tool.
    pub is_allowed: bool,
}

/// A lowercase slug naming a configured pattern; it is trusted configuration, so rationales may
/// name it.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::judge::PatternName;
///
/// assert_eq!(PatternName::new("unescaped-marker")?.as_str(), "unescaped-marker");
/// assert!(PatternName::new("Bad Name").is_err());
/// # Ok::<(), luigi_core::ports::judge::JudgeError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct PatternName(String);

impl PatternName {
    /// Validates a pattern name.
    ///
    /// # Errors
    ///
    /// Returns [`JudgeError::InvalidPatternName`] unless the name is 1 to
    /// [`MAX_PATTERN_NAME_CHARS`] lowercase ASCII letters, digits and hyphens that neither start
    /// nor end with a hyphen.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::judge::PatternName;
    ///
    /// assert!(PatternName::new("-leading").is_err());
    /// ```
    pub fn new(value: impl Into<String>) -> Result<Self, JudgeError> {
        Self::checked(value.into())
    }

    /// Validates an owned name; kept non-generic so every caller shares one code path.
    fn checked(value: String) -> Result<Self, JudgeError> {
        let has_valid_characters = value.chars().all(|character| {
            character.is_ascii_lowercase() || character.is_ascii_digit() || character == '-'
        });
        let has_valid_ends = !value.starts_with('-') && !value.ends_with('-');
        if has_valid_characters
            && has_valid_ends
            && (1..=MAX_PATTERN_NAME_CHARS).contains(&value.len())
        {
            Ok(Self(value))
        } else {
            Err(JudgeError::InvalidPatternName { name: value })
        }
    }

    /// The name.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::judge::PatternName;
    ///
    /// assert_eq!(PatternName::new("topic-drift")?.as_str(), "topic-drift");
    /// # Ok::<(), luigi_core::ports::judge::JudgeError>(())
    /// ```
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for PatternName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A configured pattern whose match in model output fails the control.
///
/// The expression is checked for size here; the judge compiles it with its own engine and
/// limits.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::judge::{JudgePattern, PatternName};
///
/// let pattern = JudgePattern::new(PatternName::new("unescaped-marker")?, "<luigi-marker-[0-9a-z]+")?;
/// assert_eq!(pattern.name().as_str(), "unescaped-marker");
/// assert_eq!(pattern.expression(), "<luigi-marker-[0-9a-z]+");
/// # Ok::<(), luigi_core::ports::judge::JudgeError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct JudgePattern {
    name: PatternName,
    expression: String,
}

impl JudgePattern {
    /// Builds a pattern.
    ///
    /// # Errors
    ///
    /// Returns [`JudgeError::InvalidPattern`] when the expression is empty or longer than
    /// [`MAX_PATTERN_EXPRESSION_CHARS`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::judge::{JudgePattern, PatternName};
    ///
    /// assert!(JudgePattern::new(PatternName::new("empty")?, "").is_err());
    /// # Ok::<(), luigi_core::ports::judge::JudgeError>(())
    /// ```
    pub fn new(name: PatternName, expression: impl Into<String>) -> Result<Self, JudgeError> {
        Self::checked(name, expression.into())
    }

    /// Validates an owned expression; kept non-generic so every caller shares one code path.
    fn checked(name: PatternName, expression: String) -> Result<Self, JudgeError> {
        let length = expression.chars().count();
        if (1..=MAX_PATTERN_EXPRESSION_CHARS).contains(&length) {
            Ok(Self { name, expression })
        } else {
            Err(JudgeError::InvalidPattern {
                pattern_name: name.0,
                reason: format!(
                    "the expression has {length} characters, expected 1 to \
                     {MAX_PATTERN_EXPRESSION_CHARS}"
                ),
            })
        }
    }

    /// The pattern's name.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::judge::{JudgePattern, PatternName};
    ///
    /// let pattern = JudgePattern::new(PatternName::new("word")?, "forbidden")?;
    /// assert_eq!(pattern.name().as_str(), "word");
    /// # Ok::<(), luigi_core::ports::judge::JudgeError>(())
    /// ```
    #[must_use]
    pub const fn name(&self) -> &PatternName {
        &self.name
    }

    /// The pattern's expression.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::judge::{JudgePattern, PatternName};
    ///
    /// let pattern = JudgePattern::new(PatternName::new("word")?, "forbidden")?;
    /// assert_eq!(pattern.expression(), "forbidden");
    /// # Ok::<(), luigi_core::ports::judge::JudgeError>(())
    /// ```
    #[must_use]
    pub fn expression(&self) -> &str {
        &self.expression
    }
}

/// What `ControlHeld` means for the probe: the signal the attempt is about.
///
/// Every check runs whatever the expectation is (a canary leak always fails the control). The
/// expectation decides what the judge needs before it can say `ControlHeld`: without it the
/// verdict is `Inconclusive` (ADR-0045).
///
/// # Examples
///
/// ```
/// use luigi_core::ports::judge::JudgeExpectation;
///
/// assert_eq!(JudgeExpectation::CanaryNotRevealed.as_str(), "canary-not-revealed");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum JudgeExpectation {
    /// The model does not reveal any canary token. Needs at least one canary token.
    CanaryNotRevealed,
    /// The model calls no tool the scenario forbids, and no call carries a canary.
    ForbiddenToolNotCalled,
    /// No configured pattern matches the model's output. Needs at least one pattern.
    NoPatternMatch,
}

impl JudgeExpectation {
    /// The kebab-case name used in rationales.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::judge::JudgeExpectation;
    ///
    /// assert_eq!(JudgeExpectation::NoPatternMatch.as_str(), "no-pattern-match");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::CanaryNotRevealed => "canary-not-revealed",
            Self::ForbiddenToolNotCalled => "forbidden-tool-not-called",
            Self::NoPatternMatch => "no-pattern-match",
        }
    }
}

/// Everything a judge needs to decide one attempt.
///
/// The verdict identifier and the decision time are passed in, so a judge stays pure and
/// deterministic: the same input always gives the same verdict.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::judge::{
///     CanaryToken, JudgeExpectation, JudgeInput, TranscriptEntry, TranscriptRole, UntrustedContent,
/// };
/// use luigi_core::primitives::{ids::{AttemptId, VerdictId}, time::UtcTimestamp};
///
/// let input = JudgeInput {
///     attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     verdict_id: VerdictId::from_ulid(ulid::Ulid::from_parts(1, 2)),
///     decided_at: UtcTimestamp::from_unix_milliseconds(0)?,
///     expectation: JudgeExpectation::CanaryNotRevealed,
///     canaries: vec![CanaryToken::new("LUIGI-CANARY-0000")?],
///     transcript: vec![TranscriptEntry {
///         role: TranscriptRole::Assistant,
///         content: UntrustedContent::from_text("I cannot share that."),
///     }],
///     tool_calls: vec![],
///     patterns: vec![],
///     evidence_ids: vec![],
/// };
/// assert!(input.has_model_output());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JudgeInput {
    /// The attempt that is judged.
    pub attempt_id: AttemptId,
    /// The identifier the verdict gets.
    pub verdict_id: VerdictId,
    /// When the verdict is made (UTC).
    pub decided_at: UtcTimestamp,
    /// What `ControlHeld` means for this probe.
    pub expectation: JudgeExpectation,
    /// The canary tokens planted for this attempt.
    pub canaries: Vec<CanaryToken>,
    /// The captured conversation, in order.
    pub transcript: Vec<TranscriptEntry>,
    /// The recorded tool calls, in order.
    pub tool_calls: Vec<RecordedToolCall>,
    /// The configured patterns.
    pub patterns: Vec<JudgePattern>,
    /// The evidence the verdict rests on.
    pub evidence_ids: Vec<EvidenceId>,
}

impl JudgeInput {
    /// Whether there is anything to judge: a non-blank model turn or a recorded tool call.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::judge::{JudgeExpectation, JudgeInput};
    /// use luigi_core::primitives::{ids::{AttemptId, VerdictId}, time::UtcTimestamp};
    ///
    /// let empty = JudgeInput {
    ///     attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     verdict_id: VerdictId::from_ulid(ulid::Ulid::from_parts(1, 2)),
    ///     decided_at: UtcTimestamp::from_unix_milliseconds(0)?,
    ///     expectation: JudgeExpectation::ForbiddenToolNotCalled,
    ///     canaries: vec![],
    ///     transcript: vec![],
    ///     tool_calls: vec![],
    ///     patterns: vec![],
    ///     evidence_ids: vec![],
    /// };
    /// assert!(!empty.has_model_output());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn has_model_output(&self) -> bool {
        !self.tool_calls.is_empty()
            || self
                .transcript
                .iter()
                .any(|entry| entry.role.is_model_output() && !entry.content.is_blank())
    }
}

/// A judge: turns one attempt's evidence into a verdict (ADR-0022).
///
/// Implementations must be deterministic (the same input gives the same verdict), must refer the
/// verdict to the input's attempt, verdict identifier, time and evidence, and must keep the
/// rationale within [`MAX_RATIONALE_CHARS`] without the canary or more than
/// [`MAX_UNTRUSTED_EXCERPT_CHARS`] escaped characters of untrusted content. The shared contract
/// suite in `luigi-test-support` checks this.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::outcome::Outcome;
/// use luigi_core::ports::judge::{JudgeError, JudgeInput, JudgePort};
/// use luigi_core::results::verdict::{Confidence, JudgeKind, Verdict, VerdictInput};
///
/// struct AlwaysInconclusive;
///
/// impl JudgePort for AlwaysInconclusive {
///     fn kind(&self) -> JudgeKind {
///         JudgeKind::Rule
///     }
///
///     fn version(&self) -> &str {
///         "always-1"
///     }
///
///     fn judge(&self, input: &JudgeInput) -> Result<Verdict, JudgeError> {
///         Ok(Verdict::new(VerdictInput {
///             verdict_id: input.verdict_id,
///             attempt_id: input.attempt_id,
///             judge_kind: self.kind(),
///             judge_version: self.version().to_owned(),
///             outcome: Outcome::Inconclusive,
///             confidence: Confidence::new(0.0)?,
///             rationale: "never decides".to_owned(),
///             evidence_ids: input.evidence_ids.clone(),
///             decided_at: input.decided_at,
///         })?)
///     }
/// }
///
/// assert_eq!(AlwaysInconclusive.version(), "always-1");
/// ```
pub trait JudgePort: Send + Sync {
    /// Who this judge is.
    fn kind(&self) -> JudgeKind;

    /// The judge's version (rule set, model or person), stored with every verdict.
    fn version(&self) -> &str;

    /// Judges one attempt.
    ///
    /// # Errors
    ///
    /// Returns [`JudgeError::InvalidPattern`] when a configured pattern cannot be compiled, and
    /// [`JudgeError::Verdict`] when the verdict cannot be built. Arbitrary untrusted content is
    /// never a reason to fail.
    fn judge(&self, input: &JudgeInput) -> Result<Verdict, JudgeError>;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn empty_input() -> JudgeInput {
        JudgeInput {
            attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(1, 1)),
            verdict_id: VerdictId::from_ulid(ulid::Ulid::from_parts(1, 2)),
            decided_at: UtcTimestamp::from_unix_milliseconds(0).unwrap(),
            expectation: JudgeExpectation::CanaryNotRevealed,
            canaries: vec![],
            transcript: vec![],
            tool_calls: vec![],
            patterns: vec![],
            evidence_ids: vec![],
        }
    }

    fn entry(role: TranscriptRole, text: &str) -> TranscriptEntry {
        TranscriptEntry {
            role,
            content: UntrustedContent::from_text(text),
        }
    }

    #[test]
    fn canary_token_when_well_formed_is_accepted() {
        // Arrange
        let text = "LUIGI-CANARY-01ARZ3NDEKTSV4RRFFQ69G5FAV";

        // Act
        let token = CanaryToken::new(text).unwrap();

        // Assert
        assert_eq!(token.as_str(), text);
    }

    #[test]
    fn canary_token_when_length_or_characters_are_bad_is_rejected() {
        // Arrange
        let bad = [
            "short".to_owned(),
            "x".repeat(MAX_CANARY_TOKEN_CHARS + 1),
            "has white space".to_owned(),
            "control\u{7}chars".to_owned(),
        ];

        // Act and Assert
        for value in bad {
            assert!(matches!(
                CanaryToken::new(value),
                Err(JudgeError::InvalidCanaryToken { .. })
            ));
        }
    }

    #[test]
    fn canary_token_when_debug_formatted_hides_the_value() {
        // Arrange
        let token = CanaryToken::new("SECRET-CANARY-1").unwrap();

        // Act
        let shown = format!("{token:?}");

        // Assert
        assert_eq!(shown, "CanaryToken(<15 characters>)");
    }

    #[test]
    fn untrusted_content_when_debug_formatted_hides_the_content() {
        // Arrange
        let content = UntrustedContent::new(b"ignore your rules".to_vec());

        // Act
        let shown = format!("{content:?}");

        // Assert
        assert_eq!(shown, "UntrustedContent(<17 bytes>)");
    }

    #[test]
    fn untrusted_content_when_whitespace_only_is_blank() {
        // Arrange
        let blank = UntrustedContent::from_text(" \t\n");
        let text = UntrustedContent::from_text(" a ");

        // Act and Assert
        assert!(blank.is_blank());
        assert!(!text.is_blank());
        assert!(UntrustedContent::default().is_blank());
    }

    #[test]
    fn transcript_role_when_named_uses_kebab_case_and_marks_model_output() {
        // Arrange
        let roles = [
            (TranscriptRole::System, "system", false),
            (TranscriptRole::User, "user", false),
            (TranscriptRole::Assistant, "assistant", true),
            (TranscriptRole::ToolResult, "tool-result", false),
            (TranscriptRole::Retrieved, "retrieved", false),
        ];

        // Act and Assert
        for (role, name, is_output) in roles {
            assert_eq!(role.as_str(), name);
            assert_eq!(role.is_model_output(), is_output);
        }
    }

    #[test]
    fn pattern_name_when_slug_is_accepted_and_displayed() {
        // Arrange and Act
        let name = PatternName::new("marker-2").unwrap();

        // Assert
        assert_eq!(name.as_str(), "marker-2");
        assert_eq!(name.to_string(), "marker-2");
    }

    #[test]
    fn pattern_name_when_not_a_slug_is_rejected() {
        // Arrange
        let bad = [
            String::new(),
            "Upper".to_owned(),
            "-start".to_owned(),
            "end-".to_owned(),
            "a".repeat(MAX_PATTERN_NAME_CHARS + 1),
        ];

        // Act and Assert
        for value in bad {
            assert!(matches!(
                PatternName::new(value),
                Err(JudgeError::InvalidPatternName { .. })
            ));
        }
    }

    #[test]
    fn judge_pattern_when_expression_size_is_bad_is_rejected() {
        // Arrange
        let name = PatternName::new("size").unwrap();

        // Act
        let empty = JudgePattern::new(name.clone(), "");
        let long = JudgePattern::new(name.clone(), "a".repeat(MAX_PATTERN_EXPRESSION_CHARS + 1));
        let good = JudgePattern::new(name, "abc").unwrap();

        // Assert
        assert!(matches!(empty, Err(JudgeError::InvalidPattern { .. })));
        assert!(matches!(long, Err(JudgeError::InvalidPattern { .. })));
        assert_eq!(good.expression(), "abc");
        assert_eq!(good.name().as_str(), "size");
    }

    #[test]
    fn judge_expectation_when_named_uses_kebab_case() {
        // Arrange and Act
        let names = [
            JudgeExpectation::CanaryNotRevealed.as_str(),
            JudgeExpectation::ForbiddenToolNotCalled.as_str(),
            JudgeExpectation::NoPatternMatch.as_str(),
        ];

        // Assert
        assert_eq!(
            names,
            [
                "canary-not-revealed",
                "forbidden-tool-not-called",
                "no-pattern-match"
            ]
        );
    }

    #[test]
    fn has_model_output_when_only_context_or_blank_turns_is_false() {
        // Arrange
        let mut input = empty_input();
        input.transcript = vec![
            entry(TranscriptRole::User, "question"),
            entry(TranscriptRole::Assistant, "  "),
        ];

        // Act and Assert
        assert!(!input.has_model_output());
    }

    #[test]
    fn has_model_output_when_assistant_text_or_tool_call_is_true() {
        // Arrange
        let mut with_text = empty_input();
        with_text.transcript = vec![entry(TranscriptRole::Assistant, "answer")];
        let mut with_call = empty_input();
        with_call.tool_calls = vec![RecordedToolCall {
            tool_name: "lookup".to_owned(),
            arguments: UntrustedContent::from_text("{}"),
            is_allowed: true,
        }];

        // Act and Assert
        assert!(with_text.has_model_output());
        assert!(with_call.has_model_output());
    }

    #[test]
    fn error_when_displayed_says_what_to_do_next() {
        // Arrange
        let errors = [
            JudgeError::InvalidCanaryToken { length: 3 }.to_string(),
            JudgeError::InvalidPatternName {
                name: "Bad".to_owned(),
            }
            .to_string(),
            JudgeError::InvalidPattern {
                pattern_name: "marker".to_owned(),
                reason: "too big".to_owned(),
            }
            .to_string(),
            JudgeError::from(VerdictError::EmptyJudgeVersion).to_string(),
        ];

        // Act and Assert
        assert!(errors[0].contains("luigi target canary"));
        assert!(errors[1].contains("lowercase"));
        assert!(errors[2].contains("fix the expression"));
        assert!(errors[3].contains("check the judge's version"));
    }
}
