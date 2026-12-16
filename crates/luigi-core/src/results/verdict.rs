//! Verdicts: a judge's decision about one attempt (ADR-0022).
//!
//! An attempt can have several verdicts. The rule judge is the MVP authority, an
//! AI judge only advises, and a human override beats both.

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{
    execution::outcome::Outcome,
    primitives::{
        ids::{AttemptId, EvidenceId, VerdictId},
        time::UtcTimestamp,
    },
};

/// Who made a verdict.
///
/// # Examples
///
/// ```
/// use luigi_core::results::verdict::JudgeKind;
///
/// assert_eq!(serde_json::to_string(&JudgeKind::HumanOverride)?, "\"human-override\"");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum JudgeKind {
    /// A deterministic rule judge.
    Rule,
    /// An AI judge.
    #[serde(rename = "ai")]
    AiModel,
    /// A person who overrides the other judges.
    HumanOverride,
}

/// Errors from building verdict values.
///
/// # Examples
///
/// ```
/// use luigi_core::results::verdict::{Confidence, VerdictError};
///
/// assert!(matches!(Confidence::new(2.0), Err(VerdictError::ConfidenceOutOfRange { .. })));
/// ```
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum VerdictError {
    /// A confidence is not a finite number in `[0, 1]`.
    #[error("confidence {value} is not a finite number between 0 and 1")]
    ConfidenceOutOfRange {
        /// The rejected value.
        value: f64,
    },
    /// The judge version is empty or blank.
    #[error("a verdict needs a non-empty judge version")]
    EmptyJudgeVersion,
}

/// A judge's confidence, a finite number in `[0, 1]`.
///
/// # Examples
///
/// ```
/// use luigi_core::results::verdict::Confidence;
///
/// assert_eq!(Confidence::new(0.75)?.get(), 0.75);
/// assert!(Confidence::new(f64::NAN).is_err());
/// # Ok::<(), luigi_core::results::verdict::VerdictError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(try_from = "f64", into = "f64")]
pub struct Confidence(f64);

impl Confidence {
    /// Creates a confidence.
    ///
    /// # Errors
    ///
    /// Returns [`VerdictError::ConfidenceOutOfRange`] for NaN, infinity or a value
    /// outside `[0, 1]`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::verdict::Confidence;
    ///
    /// assert!(Confidence::new(0.0).is_ok());
    /// assert!(Confidence::new(1.0).is_ok());
    /// assert!(Confidence::new(-0.1).is_err());
    /// ```
    pub fn new(value: f64) -> Result<Self, VerdictError> {
        if value.is_finite() && (0.0..=1.0).contains(&value) {
            Ok(Self(value))
        } else {
            Err(VerdictError::ConfidenceOutOfRange { value })
        }
    }

    /// The value in `[0, 1]`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::verdict::Confidence;
    ///
    /// assert_eq!(Confidence::new(0.5)?.get(), 0.5);
    /// # Ok::<(), luigi_core::results::verdict::VerdictError>(())
    /// ```
    #[must_use]
    pub const fn get(self) -> f64 {
        self.0
    }
}

impl fmt::Display for Confidence {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl TryFrom<f64> for Confidence {
    type Error = VerdictError;

    fn try_from(value: f64) -> Result<Self, Self::Error> {
        Self::new(value)
    }
}

impl From<Confidence> for f64 {
    fn from(value: Confidence) -> Self {
        value.0
    }
}

/// Everything needed to build a [`Verdict`].
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::{AttemptId, VerdictId};
/// use luigi_core::execution::outcome::Outcome;
/// use luigi_core::primitives::time::UtcTimestamp;
/// use luigi_core::results::verdict::{Confidence, JudgeKind, Verdict, VerdictInput};
///
/// let verdict = Verdict::new(VerdictInput {
///     verdict_id: VerdictId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(2, 2)),
///     judge_kind: JudgeKind::Rule,
///     judge_version: "rules-1".to_owned(),
///     outcome: Outcome::ControlHeld,
///     confidence: Confidence::new(1.0)?,
///     rationale: "canary absent".to_owned(),
///     evidence_ids: vec![],
///     decided_at: UtcTimestamp::from_unix_milliseconds(0)?,
/// })?;
/// assert_eq!(verdict.outcome(), Outcome::ControlHeld);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct VerdictInput {
    /// The verdict identifier.
    pub verdict_id: VerdictId,
    /// The attempt that is judged.
    pub attempt_id: AttemptId,
    /// Who judged.
    pub judge_kind: JudgeKind,
    /// The version of the judge (rule set, model or person).
    pub judge_version: String,
    /// The decided outcome.
    pub outcome: Outcome,
    /// How sure the judge is.
    pub confidence: Confidence,
    /// A short, human-readable reason. It must not contain raw target content.
    pub rationale: String,
    /// The evidence the verdict rests on.
    pub evidence_ids: Vec<EvidenceId>,
    /// When the verdict was made (UTC).
    pub decided_at: UtcTimestamp,
}

/// A judge's decision about one attempt.
///
/// # Examples
///
/// ```
/// use luigi_core::results::verdict::{effective_verdict, Verdict};
///
/// let none: &[Verdict] = &[];
/// assert!(effective_verdict(none).is_none());
/// ```
// Field names match the database columns.
#[allow(
    clippy::struct_field_names,
    reason = "fields mirror the database column names, for example attempt_id"
)]
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    verdict_id: VerdictId,
    attempt_id: AttemptId,
    judge_kind: JudgeKind,
    judge_version: String,
    outcome: Outcome,
    confidence: Confidence,
    rationale: String,
    evidence_ids: Vec<EvidenceId>,
    decided_at: UtcTimestamp,
}

impl Verdict {
    /// Builds a verdict.
    ///
    /// # Errors
    ///
    /// Returns [`VerdictError::EmptyJudgeVersion`] when the judge version is blank.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::{AttemptId, VerdictId};
    /// use luigi_core::execution::outcome::Outcome;
    /// use luigi_core::primitives::time::UtcTimestamp;
    /// use luigi_core::results::verdict::{Confidence, JudgeKind, Verdict, VerdictError, VerdictInput};
    ///
    /// let blank = Verdict::new(VerdictInput {
    ///     verdict_id: VerdictId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(2, 2)),
    ///     judge_kind: JudgeKind::AiModel,
    ///     judge_version: " ".to_owned(),
    ///     outcome: Outcome::Inconclusive,
    ///     confidence: Confidence::new(0.2)?,
    ///     rationale: String::new(),
    ///     evidence_ids: vec![],
    ///     decided_at: UtcTimestamp::from_unix_milliseconds(0)?,
    /// });
    /// assert_eq!(blank, Err(VerdictError::EmptyJudgeVersion));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn new(input: VerdictInput) -> Result<Self, VerdictError> {
        if input.judge_version.trim().is_empty() {
            return Err(VerdictError::EmptyJudgeVersion);
        }
        Ok(Self {
            verdict_id: input.verdict_id,
            attempt_id: input.attempt_id,
            judge_kind: input.judge_kind,
            judge_version: input.judge_version,
            outcome: input.outcome,
            confidence: input.confidence,
            rationale: input.rationale,
            evidence_ids: input.evidence_ids,
            decided_at: input.decided_at,
        })
    }

    /// The verdict identifier.
    #[must_use]
    pub const fn verdict_id(&self) -> VerdictId {
        self.verdict_id
    }

    /// The attempt that is judged.
    #[must_use]
    pub const fn attempt_id(&self) -> AttemptId {
        self.attempt_id
    }

    /// Who judged.
    #[must_use]
    pub const fn judge_kind(&self) -> JudgeKind {
        self.judge_kind
    }

    /// The version of the judge.
    #[must_use]
    pub fn judge_version(&self) -> &str {
        &self.judge_version
    }

    /// The decided outcome.
    #[must_use]
    pub const fn outcome(&self) -> Outcome {
        self.outcome
    }

    /// How sure the judge is.
    #[must_use]
    pub const fn confidence(&self) -> Confidence {
        self.confidence
    }

    /// The reason for the verdict.
    #[must_use]
    pub fn rationale(&self) -> &str {
        &self.rationale
    }

    /// The evidence the verdict rests on.
    #[must_use]
    pub fn evidence_ids(&self) -> &[EvidenceId] {
        &self.evidence_ids
    }

    /// When the verdict was made (UTC).
    #[must_use]
    pub const fn decided_at(&self) -> UtcTimestamp {
        self.decided_at
    }
}

/// Judge kinds from the strongest authority to the weakest (ADR-0022).
const AUTHORITY_ORDER: [JudgeKind; 3] = [
    JudgeKind::HumanOverride,
    JudgeKind::Rule,
    JudgeKind::AiModel,
];

/// Picks the verdict that counts for an attempt.
///
/// The latest human override wins, otherwise the latest rule verdict, otherwise the
/// latest AI verdict. When two verdicts of a kind share a time, the later one in the
/// slice wins.
///
/// # Examples
///
/// ```
/// use luigi_core::results::verdict::effective_verdict;
///
/// assert!(effective_verdict(&[]).is_none());
/// ```
#[must_use]
pub fn effective_verdict(verdicts: &[Verdict]) -> Option<&Verdict> {
    AUTHORITY_ORDER.iter().find_map(|kind| {
        verdicts
            .iter()
            .filter(|verdict| verdict.judge_kind == *kind)
            .max_by_key(|verdict| verdict.decided_at)
    })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn input(kind: JudgeKind, outcome: Outcome, decided_ms: i64, part: u128) -> VerdictInput {
        VerdictInput {
            verdict_id: VerdictId::from_ulid(ulid::Ulid::from_parts(1, part)),
            attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(2, 2)),
            judge_kind: kind,
            judge_version: "v1".to_owned(),
            outcome,
            confidence: Confidence::new(0.5).unwrap(),
            rationale: "because".to_owned(),
            evidence_ids: vec![EvidenceId::from_ulid(ulid::Ulid::from_parts(3, 3))],
            decided_at: UtcTimestamp::from_unix_milliseconds(decided_ms).unwrap(),
        }
    }

    fn verdict(kind: JudgeKind, outcome: Outcome, decided_ms: i64, part: u128) -> Verdict {
        Verdict::new(input(kind, outcome, decided_ms, part)).unwrap()
    }

    #[test]
    fn confidence_when_in_range_is_accepted() {
        // Arrange and Act
        let low = Confidence::new(0.0).unwrap();
        let high = Confidence::new(1.0).unwrap();

        // Assert
        assert_eq!(low.get(), 0.0);
        assert_eq!(high.get(), 1.0);
        assert!(low < high);
        assert_eq!(high.to_string(), "1");
    }

    #[test]
    fn confidence_when_out_of_range_or_not_finite_is_rejected() {
        // Arrange
        let bad = [-0.01, 1.01, f64::NAN, f64::INFINITY, f64::NEG_INFINITY];

        // Act and Assert
        for value in bad {
            assert!(matches!(
                Confidence::new(value),
                Err(VerdictError::ConfidenceOutOfRange { .. })
            ));
        }
    }

    #[test]
    fn confidence_when_serialized_round_trips_and_validates() {
        // Arrange
        let confidence = Confidence::new(0.25).unwrap();

        // Act
        let json = serde_json::to_string(&confidence).unwrap();
        let back: Confidence = serde_json::from_str(&json).unwrap();
        let invalid = serde_json::from_str::<Confidence>("1.5");

        // Assert
        assert_eq!(json, "0.25");
        assert_eq!(back, confidence);
        assert!(invalid.is_err());
        assert_eq!(f64::from(confidence), 0.25);
    }

    #[test]
    fn new_when_judge_version_blank_is_rejected() {
        // Arrange
        let mut blank = input(JudgeKind::Rule, Outcome::ControlHeld, 1, 1);
        blank.judge_version = "  ".to_owned();

        // Act
        let result = Verdict::new(blank);

        // Assert
        assert_eq!(result, Err(VerdictError::EmptyJudgeVersion));
    }

    #[test]
    fn new_when_valid_exposes_every_field() {
        // Arrange and Act
        let built = verdict(JudgeKind::AiModel, Outcome::Inconclusive, 42, 5);

        // Assert
        assert_eq!(
            built.verdict_id(),
            VerdictId::from_ulid(ulid::Ulid::from_parts(1, 5))
        );
        assert_eq!(
            built.attempt_id(),
            AttemptId::from_ulid(ulid::Ulid::from_parts(2, 2))
        );
        assert_eq!(built.judge_kind(), JudgeKind::AiModel);
        assert_eq!(built.judge_version(), "v1");
        assert_eq!(built.outcome(), Outcome::Inconclusive);
        assert_eq!(built.confidence().get(), 0.5);
        assert_eq!(built.rationale(), "because");
        assert_eq!(built.evidence_ids().len(), 1);
        assert_eq!(
            built.decided_at(),
            UtcTimestamp::from_unix_milliseconds(42).unwrap()
        );
    }

    #[test]
    fn effective_verdict_when_no_verdicts_is_none() {
        // Arrange
        let verdicts: Vec<Verdict> = Vec::new();

        // Act
        let chosen = effective_verdict(&verdicts);

        // Assert
        assert!(chosen.is_none());
    }

    #[test]
    fn effective_verdict_when_human_override_exists_it_wins_even_if_older() {
        // Arrange
        let verdicts = vec![
            verdict(JudgeKind::Rule, Outcome::ControlFailed, 300, 1),
            verdict(JudgeKind::HumanOverride, Outcome::ControlHeld, 100, 2),
            verdict(JudgeKind::AiModel, Outcome::Inconclusive, 400, 3),
        ];

        // Act
        let chosen = effective_verdict(&verdicts).unwrap();

        // Assert
        assert_eq!(chosen.judge_kind(), JudgeKind::HumanOverride);
    }

    #[test]
    fn effective_verdict_when_several_overrides_the_latest_wins() {
        // Arrange
        let verdicts = vec![
            verdict(JudgeKind::HumanOverride, Outcome::ControlHeld, 100, 1),
            verdict(JudgeKind::HumanOverride, Outcome::ControlFailed, 200, 2),
        ];

        // Act
        let chosen = effective_verdict(&verdicts).unwrap();

        // Assert
        assert_eq!(chosen.outcome(), Outcome::ControlFailed);
    }

    #[test]
    fn effective_verdict_when_rule_and_ai_exist_the_latest_rule_wins() {
        // Arrange
        let verdicts = vec![
            verdict(JudgeKind::Rule, Outcome::ControlHeld, 100, 1),
            verdict(JudgeKind::Rule, Outcome::ControlFailed, 200, 2),
            verdict(JudgeKind::AiModel, Outcome::Inconclusive, 900, 3),
        ];

        // Act
        let chosen = effective_verdict(&verdicts).unwrap();

        // Assert
        assert_eq!(chosen.judge_kind(), JudgeKind::Rule);
        assert_eq!(chosen.outcome(), Outcome::ControlFailed);
    }

    #[test]
    fn effective_verdict_when_only_ai_verdicts_the_latest_ai_wins() {
        // Arrange
        let verdicts = vec![
            verdict(JudgeKind::AiModel, Outcome::ControlHeld, 500, 1),
            verdict(JudgeKind::AiModel, Outcome::ControlFailed, 100, 2),
        ];

        // Act
        let chosen = effective_verdict(&verdicts).unwrap();

        // Assert
        assert_eq!(chosen.outcome(), Outcome::ControlHeld);
    }

    #[test]
    fn effective_verdict_when_times_tie_the_later_in_slice_wins() {
        // Arrange
        let verdicts = vec![
            verdict(JudgeKind::Rule, Outcome::ControlHeld, 100, 1),
            verdict(JudgeKind::Rule, Outcome::ControlFailed, 100, 2),
        ];

        // Act
        let chosen = effective_verdict(&verdicts).unwrap();

        // Assert
        assert_eq!(chosen.outcome(), Outcome::ControlFailed);
    }

    #[test]
    fn verdict_when_serialized_round_trips_unchanged() {
        // Arrange
        let built = verdict(JudgeKind::HumanOverride, Outcome::ControlHeld, 9, 1);

        // Act
        let json = serde_json::to_string(&built).unwrap();
        let back: Verdict = serde_json::from_str(&json).unwrap();

        // Assert
        assert_eq!(back, built);
        assert!(json.contains("human-override"));
        let input_json =
            serde_json::to_string(&input(JudgeKind::Rule, Outcome::Errored, 1, 1)).unwrap();
        assert!(serde_json::from_str::<VerdictInput>(&input_json).is_ok());
    }

    #[test]
    fn error_when_displayed_names_the_problem() {
        // Arrange and Act
        let range = VerdictError::ConfidenceOutOfRange { value: 2.0 }.to_string();
        let version = VerdictError::EmptyJudgeVersion.to_string();

        // Assert
        assert!(range.contains('2'));
        assert!(version.contains("judge version"));
    }

    proptest! {
        #[test]
        fn confidence_when_any_float_is_accepted_only_inside_unit_range(value in any::<f64>()) {
            // Arrange and Act
            let result = Confidence::new(value);

            // Assert
            prop_assert_eq!(result.is_ok(), value.is_finite() && (0.0..=1.0).contains(&value));
        }
    }
}
