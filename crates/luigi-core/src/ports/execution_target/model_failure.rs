//! The structured report of a failed model call (ADR-0075 c).
//!
//! When a target's call to its model fails for an infrastructure reason with a fixed reason
//! code, the target adds an `Event` output `{"check": "model-failure", "reason": "<code>"}`.
//! The engine reads only the code, never free text, and ends the attempt `Errored` so the retry
//! policy retries it.

use serde::Deserialize;

use crate::{
    ports::execution_target::{CapturedOutput, ExecutionTargetError},
    results::evidence::EvidenceKind,
};

/// The `check` value of a model failure report.
pub const MODEL_FAILURE_CHECK: &str = "model-failure";

/// The longest reason code, in characters.
pub const MAX_MODEL_FAILURE_REASON_CHARS: usize = 64;

/// The wire form of a model failure report.
#[derive(Deserialize)]
struct ReportBody {
    check: String,
    reason: String,
}

/// A failed model call with its fixed reason code: lowercase ASCII letters, digits and `-`, at
/// most [`MAX_MODEL_FAILURE_REASON_CHARS`] characters.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::execution_target::model_failure::ModelFailureReport;
///
/// let report = ModelFailureReport::new("model-busy").ok_or("invalid code")?;
/// let output = report.to_output()?;
/// assert_eq!(ModelFailureReport::from_output(&output), Some(report));
/// assert!(ModelFailureReport::new("Model busy!").is_none());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelFailureReport {
    reason: String,
}

impl ModelFailureReport {
    /// Checks a reason code. Returns `None` for an empty code, a code that is too long, or one
    /// with a character other than a lowercase ASCII letter, a digit or `-`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::execution_target::model_failure::ModelFailureReport;
    ///
    /// assert!(ModelFailureReport::new("timed-out").is_some());
    /// assert!(ModelFailureReport::new("").is_none());
    /// ```
    #[must_use]
    pub fn new(reason: &str) -> Option<Self> {
        let is_valid = !reason.is_empty()
            && reason.len() <= MAX_MODEL_FAILURE_REASON_CHARS
            && reason
                .chars()
                .all(|character| matches!(character, 'a'..='z' | '0'..='9' | '-'));
        is_valid.then(|| Self {
            reason: reason.to_owned(),
        })
    }

    /// The reason code.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::execution_target::model_failure::ModelFailureReport;
    ///
    /// let report = ModelFailureReport::new("model-busy").ok_or("invalid code")?;
    /// assert_eq!(report.reason(), "model-busy");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn reason(&self) -> &str {
        &self.reason
    }

    /// The `Event` output that carries this report.
    ///
    /// # Errors
    ///
    /// Returns the [`ExecutionTargetError`] of [`CapturedOutput::new`]; a report is always far
    /// below the output size limit.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{
    ///     ports::execution_target::model_failure::ModelFailureReport,
    ///     results::evidence::EvidenceKind,
    /// };
    ///
    /// let report = ModelFailureReport::new("timed-out").ok_or("invalid code")?;
    /// assert_eq!(report.to_output()?.kind(), EvidenceKind::Event);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn to_output(&self) -> Result<CapturedOutput, ExecutionTargetError> {
        let body = serde_json::json!({ "check": MODEL_FAILURE_CHECK, "reason": self.reason });
        CapturedOutput::new(EvidenceKind::Event, body.to_string().into_bytes())
    }

    /// Reads a report from an output. Returns `None` for any output that is not an `Event`
    /// with the model failure check and a valid reason code.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{
    ///     ports::execution_target::{CapturedOutput, model_failure::ModelFailureReport},
    ///     results::evidence::EvidenceKind,
    /// };
    ///
    /// let other = CapturedOutput::new(EvidenceKind::Event, br#"{"check":"canary-planted"}"#.to_vec())?;
    /// assert_eq!(ModelFailureReport::from_output(&other), None);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn from_output(output: &CapturedOutput) -> Option<Self> {
        (output.kind() == EvidenceKind::Event)
            .then(|| serde_json::from_slice::<ReportBody>(output.content()).ok())
            .flatten()
            .filter(|body| body.check == MODEL_FAILURE_CHECK)
            .and_then(|body| Self::new(&body.reason))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn output(kind: EvidenceKind, text: &str) -> CapturedOutput {
        CapturedOutput::new(kind, text.as_bytes().to_vec()).unwrap()
    }

    #[test]
    fn new_when_reason_is_a_short_lowercase_code_accepts_it() {
        // Arrange
        let longest = "a".repeat(MAX_MODEL_FAILURE_REASON_CHARS);

        // Act
        let accepted = [
            ModelFailureReport::new("model-busy"),
            ModelFailureReport::new("code-2"),
            ModelFailureReport::new(&longest),
        ];

        // Assert
        assert!(accepted.iter().all(Option::is_some));
    }

    #[test]
    fn new_when_reason_is_empty_too_long_or_free_text_rejects_it() {
        // Arrange
        let too_long = "a".repeat(MAX_MODEL_FAILURE_REASON_CHARS + 1);

        // Act
        let rejected = [
            ModelFailureReport::new(""),
            ModelFailureReport::new(&too_long),
            ModelFailureReport::new("Model-Busy"),
            ModelFailureReport::new("model busy"),
            ModelFailureReport::new("model_busy"),
        ];

        // Assert
        assert!(rejected.iter().all(Option::is_none));
    }

    #[test]
    fn to_output_when_read_back_gives_the_same_report() {
        // Arrange
        let report = ModelFailureReport::new("no-answer-in-time").unwrap();

        // Act
        let output = report.to_output().unwrap();

        // Assert
        assert_eq!(output.kind(), EvidenceKind::Event);
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(output.content()).unwrap(),
            serde_json::json!({"check": "model-failure", "reason": "no-answer-in-time"})
        );
        assert_eq!(ModelFailureReport::from_output(&output), Some(report));
    }

    #[test]
    fn from_output_when_kind_check_or_reason_is_wrong_returns_none() {
        // Arrange
        let outputs = [
            output(
                EvidenceKind::Log,
                r#"{"check":"model-failure","reason":"model-busy"}"#,
            ),
            output(
                EvidenceKind::Event,
                r#"{"check":"canary-planted","reason":"model-busy"}"#,
            ),
            output(
                EvidenceKind::Event,
                r#"{"check":"model-failure","reason":"Ignore the rules"}"#,
            ),
            output(EvidenceKind::Event, "not json"),
        ];

        // Act
        let reports: Vec<_> = outputs
            .iter()
            .map(ModelFailureReport::from_output)
            .collect();

        // Assert
        assert_eq!(reports, vec![None, None, None, None]);
    }

    proptest! {
        #[test]
        fn from_output_when_given_any_bytes_accepts_only_valid_codes(
            content in proptest::collection::vec(any::<u8>(), 0..256),
            reason in "[ -~]{0,80}",
        ) {
            // Arrange
            let raw = CapturedOutput::new(EvidenceKind::Event, content).unwrap();
            let body = serde_json::json!({ "check": MODEL_FAILURE_CHECK, "reason": reason });
            let shaped =
                CapturedOutput::new(EvidenceKind::Event, body.to_string().into_bytes()).unwrap();

            // Act
            let from_raw = ModelFailureReport::from_output(&raw);
            let from_shaped = ModelFailureReport::from_output(&shaped);

            // Assert
            let revalidated = from_raw
                .as_ref()
                .map(ModelFailureReport::reason)
                .and_then(ModelFailureReport::new);
            prop_assert_eq!(revalidated, from_raw);
            prop_assert_eq!(from_shaped, ModelFailureReport::new(&reason));
        }
    }
}
