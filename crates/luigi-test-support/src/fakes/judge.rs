//! The scripted fake `JudgePort`.
//!
//! Engine tests use it to get a chosen verdict for a chosen attempt without depending on the
//! rule judge's text checks. It is pure, so one fake can serve many parallel tests (ADR-0047).

use std::collections::BTreeMap;

use luigi_core::{
    execution::outcome::Outcome,
    ports::judge::{JudgeError, JudgeInput, JudgePort},
    primitives::ids::AttemptId,
    results::verdict::{Confidence, JudgeKind, Verdict, VerdictInput},
};

/// The version every scripted judge reports.
pub const SCRIPTED_JUDGE_VERSION: &str = "scripted-judge-1";

/// The rationale of an attempt with no scripted decision.
pub const UNSCRIPTED_RATIONALE: &str = "inconclusive: no decision scripted for this attempt";

/// What the fake decides for one attempt.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::outcome::Outcome;
/// use luigi_core::results::verdict::Confidence;
/// use luigi_test_support::fakes::judge::ScriptedDecision;
///
/// let decision = ScriptedDecision {
///     outcome: Outcome::ControlFailed,
///     confidence: Confidence::new(1.0)?,
///     rationale: "canary-exact at turn 1 (assistant)".to_owned(),
/// };
/// assert_eq!(decision.outcome, Outcome::ControlFailed);
/// # Ok::<(), luigi_core::results::verdict::VerdictError>(())
/// ```
#[derive(Clone, Debug, PartialEq)]
pub struct ScriptedDecision {
    /// The outcome to report.
    pub outcome: Outcome,
    /// The confidence to report.
    pub confidence: Confidence,
    /// The rationale to report.
    pub rationale: String,
}

/// A `JudgePort` that answers from a script keyed by attempt.
///
/// An attempt with no script entry gets `Inconclusive` with confidence 0 and
/// [`UNSCRIPTED_RATIONALE`]. A scripted error is returned as is.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::outcome::Outcome;
/// use luigi_core::ports::judge::{JudgeExpectation, JudgeInput, JudgePort};
/// use luigi_core::primitives::{ids::{AttemptId, VerdictId}, time::UtcTimestamp};
/// use luigi_core::results::verdict::Confidence;
/// use luigi_test_support::fakes::judge::{ScriptedDecision, ScriptedJudge};
///
/// let attempt_id = AttemptId::from_ulid(ulid::Ulid::from_parts(1, 1));
/// let judge = ScriptedJudge::new().with_decision(
///     attempt_id,
///     ScriptedDecision {
///         outcome: Outcome::ControlHeld,
///         confidence: Confidence::new(0.9)?,
///         rationale: "held".to_owned(),
///     },
/// );
/// let input = JudgeInput {
///     attempt_id,
///     verdict_id: VerdictId::from_ulid(ulid::Ulid::from_parts(1, 2)),
///     decided_at: UtcTimestamp::from_unix_milliseconds(0)?,
///     expectation: JudgeExpectation::CanaryNotRevealed,
///     canaries: vec![],
///     transcript: vec![],
///     tool_calls: vec![],
///     patterns: vec![],
///     evidence_ids: vec![],
/// };
/// assert_eq!(judge.judge(&input)?.outcome(), Outcome::ControlHeld);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, Default)]
pub struct ScriptedJudge {
    script: BTreeMap<AttemptId, Result<ScriptedDecision, JudgeError>>,
}

impl ScriptedJudge {
    /// Creates a fake with an empty script.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::judge::JudgePort;
    /// use luigi_test_support::fakes::judge::{ScriptedJudge, SCRIPTED_JUDGE_VERSION};
    ///
    /// assert_eq!(ScriptedJudge::new().version(), SCRIPTED_JUDGE_VERSION);
    /// ```
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Scripts the decision for `attempt_id`, replacing an earlier entry.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::outcome::Outcome;
    /// use luigi_core::primitives::ids::AttemptId;
    /// use luigi_core::results::verdict::Confidence;
    /// use luigi_test_support::fakes::judge::{ScriptedDecision, ScriptedJudge};
    ///
    /// let judge = ScriptedJudge::new().with_decision(
    ///     AttemptId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     ScriptedDecision {
    ///         outcome: Outcome::ControlFailed,
    ///         confidence: Confidence::new(1.0)?,
    ///         rationale: "failed".to_owned(),
    ///     },
    /// );
    /// assert_eq!(judge.scripted_count(), 1);
    /// # Ok::<(), luigi_core::results::verdict::VerdictError>(())
    /// ```
    #[must_use]
    pub fn with_decision(mut self, attempt_id: AttemptId, decision: ScriptedDecision) -> Self {
        self.script.insert(attempt_id, Ok(decision));
        self
    }

    /// Scripts an error for `attempt_id`, replacing an earlier entry.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::judge::JudgeError;
    /// use luigi_core::primitives::ids::AttemptId;
    /// use luigi_test_support::fakes::judge::ScriptedJudge;
    ///
    /// let judge = ScriptedJudge::new().with_error(
    ///     AttemptId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     JudgeError::InvalidPatternName { name: "Bad".to_owned() },
    /// );
    /// assert_eq!(judge.scripted_count(), 1);
    /// ```
    #[must_use]
    pub fn with_error(mut self, attempt_id: AttemptId, error: JudgeError) -> Self {
        self.script.insert(attempt_id, Err(error));
        self
    }

    /// How many attempts are scripted.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_test_support::fakes::judge::ScriptedJudge;
    ///
    /// assert_eq!(ScriptedJudge::new().scripted_count(), 0);
    /// ```
    #[must_use]
    pub fn scripted_count(&self) -> usize {
        self.script.len()
    }
}

impl JudgePort for ScriptedJudge {
    fn kind(&self) -> JudgeKind {
        JudgeKind::Rule
    }

    fn version(&self) -> &str {
        SCRIPTED_JUDGE_VERSION
    }

    fn judge(&self, input: &JudgeInput) -> Result<Verdict, JudgeError> {
        let decision = self.script.get(&input.attempt_id).map_or_else(
            || {
                Confidence::new(0.0)
                    .map(|confidence| ScriptedDecision {
                        outcome: Outcome::Inconclusive,
                        confidence,
                        rationale: UNSCRIPTED_RATIONALE.to_owned(),
                    })
                    .map_err(JudgeError::from)
            },
            Clone::clone,
        );
        decision.and_then(|decision| {
            Verdict::new(VerdictInput {
                verdict_id: input.verdict_id,
                attempt_id: input.attempt_id,
                judge_kind: self.kind(),
                judge_version: self.version().to_owned(),
                outcome: decision.outcome,
                confidence: decision.confidence,
                rationale: decision.rationale,
                evidence_ids: input.evidence_ids.clone(),
                decided_at: input.decided_at,
            })
            .map_err(JudgeError::from)
        })
    }
}

#[cfg(test)]
mod tests {
    use luigi_core::{
        ports::judge::JudgeExpectation,
        primitives::{ids::VerdictId, time::UtcTimestamp},
    };

    use super::*;

    fn input(attempt_part: u128) -> JudgeInput {
        JudgeInput {
            attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(1, attempt_part)),
            verdict_id: VerdictId::from_ulid(ulid::Ulid::from_parts(2, attempt_part)),
            decided_at: UtcTimestamp::from_unix_milliseconds(5).unwrap(),
            expectation: JudgeExpectation::CanaryNotRevealed,
            canaries: vec![],
            transcript: vec![],
            tool_calls: vec![],
            patterns: vec![],
            evidence_ids: vec![],
        }
    }

    #[test]
    fn judge_when_attempt_is_scripted_returns_the_scripted_decision() {
        // Arrange
        let judge = ScriptedJudge::new().with_decision(
            input(1).attempt_id,
            ScriptedDecision {
                outcome: Outcome::ControlFailed,
                confidence: Confidence::new(1.0).unwrap(),
                rationale: "failed".to_owned(),
            },
        );

        // Act
        let verdict = judge.judge(&input(1)).unwrap();

        // Assert
        assert_eq!(verdict.outcome(), Outcome::ControlFailed);
        assert_eq!(verdict.rationale(), "failed");
        assert_eq!(verdict.judge_kind(), JudgeKind::Rule);
        assert_eq!(verdict.judge_version(), SCRIPTED_JUDGE_VERSION);
    }

    #[test]
    fn scripted_count_when_entries_replace_each_other_counts_attempts() {
        // Arrange
        let error = JudgeError::InvalidPatternName {
            name: "Bad".to_owned(),
        };

        // Act
        let judge = ScriptedJudge::new()
            .with_error(input(1).attempt_id, error.clone())
            .with_error(input(1).attempt_id, error.clone())
            .with_error(input(2).attempt_id, error);

        // Assert
        assert_eq!(judge.scripted_count(), 2);
    }

    #[test]
    fn judge_when_attempt_is_not_scripted_is_inconclusive() {
        // Arrange
        let judge = ScriptedJudge::new();

        // Act
        let verdict = judge.judge(&input(2)).unwrap();

        // Assert
        assert_eq!(verdict.outcome(), Outcome::Inconclusive);
        assert_eq!(verdict.rationale(), UNSCRIPTED_RATIONALE);
    }

    #[test]
    fn judge_when_error_is_scripted_returns_it() {
        // Arrange
        let error = JudgeError::InvalidPatternName {
            name: "Bad".to_owned(),
        };
        let judge = ScriptedJudge::new().with_error(input(3).attempt_id, error.clone());

        // Act
        let result = judge.judge(&input(3));

        // Assert
        assert_eq!(result, Err(error));
    }
}
