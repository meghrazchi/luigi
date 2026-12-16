//! Findings: deduplicated failures of a control, tracked over time (ADR-0013, ADR-0031).
//!
//! A finding is identified by its [`FindingKey`]. Live and sandbox results are never
//! mixed, so the execution mode is part of the key (ADR-0004).

use std::fmt;

use serde::{Deserialize, Serialize};

use crate::{
    execution::mode::ExecutionMode,
    plans::severity::Severity,
    primitives::{
        ids::{AttemptId, ControlId, FindingId, PlanId},
        time::UtcTimestamp,
    },
};

/// The most attempt ids one finding keeps, so a noisy control cannot grow it without bound.
pub const MAX_ATTEMPTS_PER_FINDING: usize = 1_000;

/// The key that makes two failures the same finding.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::mode::ExecutionMode;
/// use luigi_core::results::finding::FindingKey;
/// use luigi_core::primitives::ids::{ControlId, PlanId};
///
/// let key = FindingKey {
///     plan_id: PlanId::new("21-ai-ml-llm/01-direct-prompt-injection")?,
///     control_id: ControlId::new("input-filter")?,
///     profile: "default".to_owned(),
///     execution_mode: ExecutionMode::Sandbox,
/// };
/// assert_eq!(key.profile, "default");
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct FindingKey {
    /// The plan the control belongs to.
    pub plan_id: PlanId,
    /// The control that failed.
    pub control_id: ControlId,
    /// The configuration profile of the run.
    pub profile: String,
    /// Sandbox or live.
    pub execution_mode: ExecutionMode,
}

/// The review state of a finding.
///
/// # Examples
///
/// ```
/// use luigi_core::results::finding::FindingState;
///
/// assert!(FindingState::Open.can_transition_to(FindingState::Resolved));
/// assert!(!FindingState::Open.can_transition_to(FindingState::Open));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FindingState {
    /// New or active.
    Open,
    /// Seen and accepted by a person, not yet fixed.
    Acknowledged,
    /// Fixed.
    Resolved,
    /// Not a real problem.
    FalsePositive,
}

impl FindingState {
    /// The kebab-case name used in JSON and the database.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::finding::FindingState;
    ///
    /// assert_eq!(FindingState::FalsePositive.as_str(), "false-positive");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Acknowledged => "acknowledged",
            Self::Resolved => "resolved",
            Self::FalsePositive => "false-positive",
        }
    }

    /// Whether a person may move a finding from this state to `next`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::results::finding::FindingState;
    ///
    /// assert!(FindingState::Resolved.can_transition_to(FindingState::Open));
    /// assert!(!FindingState::Resolved.can_transition_to(FindingState::FalsePositive));
    /// ```
    #[must_use]
    pub const fn can_transition_to(self, next: Self) -> bool {
        matches!(
            (self, next),
            (
                Self::Open,
                Self::Acknowledged | Self::Resolved | Self::FalsePositive
            ) | (
                Self::Acknowledged,
                Self::Resolved | Self::FalsePositive | Self::Open
            ) | (Self::Resolved | Self::FalsePositive, Self::Open)
        )
    }
}

impl fmt::Display for FindingState {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// What recording a failure did to a finding.
///
/// # Examples
///
/// ```
/// use luigi_core::results::finding::FindingChange;
///
/// assert_ne!(FindingChange::StillOpen, FindingChange::Regressed);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum FindingChange {
    /// The state did not change to open from resolved.
    StillOpen,
    /// A resolved finding failed again and is open again (ADR-0031).
    Regressed,
}

/// Errors from changing a finding.
///
/// # Examples
///
/// ```
/// use luigi_core::results::finding::{FindingError, FindingState};
///
/// let error = FindingError::InvalidTransition {
///     from: FindingState::Open,
///     target: FindingState::Open,
/// };
/// assert!(error.to_string().contains("open"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FindingError {
    /// The state change is not in the allowed table.
    #[error("a finding cannot move from {from} to {target}")]
    InvalidTransition {
        /// The current state.
        from: FindingState,
        /// The requested state.
        target: FindingState,
    },
    /// The finding already lists the most attempts it may keep.
    #[error("finding {finding_id} already lists {limit} attempts")]
    AttemptLimitReached {
        /// The finding that is full.
        finding_id: FindingId,
        /// The limit.
        limit: usize,
    },
}

/// A deduplicated failure of a control across attempts and runs.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::mode::ExecutionMode;
/// use luigi_core::results::finding::{Finding, FindingKey, FindingState};
/// use luigi_core::primitives::ids::{AttemptId, ControlId, FindingId, PlanId};
/// use luigi_core::plans::severity::Severity;
/// use luigi_core::primitives::time::UtcTimestamp;
///
/// let finding = Finding::open(
///     FindingId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     FindingKey {
///         plan_id: PlanId::new("21-ai-ml-llm/01-direct-prompt-injection")?,
///         control_id: ControlId::new("input-filter")?,
///         profile: "default".to_owned(),
///         execution_mode: ExecutionMode::Sandbox,
///     },
///     Severity::High,
///     AttemptId::from_ulid(ulid::Ulid::from_parts(2, 2)),
///     UtcTimestamp::from_unix_milliseconds(0)?,
/// );
/// assert_eq!(finding.state(), FindingState::Open);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
// Field names match the database columns.
#[allow(
    clippy::struct_field_names,
    reason = "fields mirror the database column names, for example attempt_id"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    finding_id: FindingId,
    key: FindingKey,
    severity: Severity,
    state: FindingState,
    first_seen: UtcTimestamp,
    last_seen: UtcTimestamp,
    attempt_ids: Vec<AttemptId>,
}

impl Finding {
    /// Opens a finding from its first failed attempt.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::mode::ExecutionMode;
    /// use luigi_core::results::finding::{Finding, FindingKey};
    /// use luigi_core::primitives::ids::{AttemptId, ControlId, FindingId, PlanId};
    /// use luigi_core::plans::severity::Severity;
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let seen = UtcTimestamp::from_unix_milliseconds(9)?;
    /// let finding = Finding::open(
    ///     FindingId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     FindingKey {
    ///         plan_id: PlanId::new("21-ai-ml-llm/01-direct-prompt-injection")?,
    ///         control_id: ControlId::new("input-filter")?,
    ///         profile: "default".to_owned(),
    ///         execution_mode: ExecutionMode::Live,
    ///     },
    ///     Severity::Low,
    ///     AttemptId::from_ulid(ulid::Ulid::from_parts(2, 2)),
    ///     seen,
    /// );
    /// assert_eq!(finding.first_seen(), seen);
    /// assert_eq!(finding.last_seen(), seen);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn open(
        finding_id: FindingId,
        key: FindingKey,
        severity: Severity,
        attempt_id: AttemptId,
        seen_at: UtcTimestamp,
    ) -> Self {
        Self {
            finding_id,
            key,
            severity,
            state: FindingState::Open,
            first_seen: seen_at,
            last_seen: seen_at,
            attempt_ids: vec![attempt_id],
        }
    }

    /// Records another failed attempt of the same control.
    ///
    /// An earlier `seen_at` never moves `last_seen` back. The attempt id is added
    /// once. A resolved finding becomes open again and reports
    /// [`FindingChange::Regressed`]; acknowledged and false-positive findings keep
    /// their state.
    ///
    /// # Errors
    ///
    /// Returns [`FindingError::AttemptLimitReached`] when a new attempt id does not
    /// fit within [`MAX_ATTEMPTS_PER_FINDING`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::mode::ExecutionMode;
    /// use luigi_core::results::finding::{Finding, FindingChange, FindingKey, FindingState};
    /// use luigi_core::primitives::ids::{AttemptId, ControlId, FindingId, PlanId};
    /// use luigi_core::plans::severity::Severity;
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let mut finding = Finding::open(
    ///     FindingId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     FindingKey {
    ///         plan_id: PlanId::new("21-ai-ml-llm/01-direct-prompt-injection")?,
    ///         control_id: ControlId::new("input-filter")?,
    ///         profile: "default".to_owned(),
    ///         execution_mode: ExecutionMode::Sandbox,
    ///     },
    ///     Severity::High,
    ///     AttemptId::from_ulid(ulid::Ulid::from_parts(2, 2)),
    ///     UtcTimestamp::from_unix_milliseconds(0)?,
    /// );
    /// finding.transition_to(FindingState::Resolved)?;
    /// let change = finding.record_failure(
    ///     AttemptId::from_ulid(ulid::Ulid::from_parts(3, 3)),
    ///     UtcTimestamp::from_unix_milliseconds(10)?,
    /// )?;
    /// assert_eq!(change, FindingChange::Regressed);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn record_failure(
        &mut self,
        attempt_id: AttemptId,
        seen_at: UtcTimestamp,
    ) -> Result<FindingChange, FindingError> {
        if !self.attempt_ids.contains(&attempt_id) {
            if self.attempt_ids.len() >= MAX_ATTEMPTS_PER_FINDING {
                return Err(FindingError::AttemptLimitReached {
                    finding_id: self.finding_id,
                    limit: MAX_ATTEMPTS_PER_FINDING,
                });
            }
            self.attempt_ids.push(attempt_id);
        }
        self.last_seen = self.last_seen.max(seen_at);
        if self.state == FindingState::Resolved {
            self.state = FindingState::Open;
            Ok(FindingChange::Regressed)
        } else {
            Ok(FindingChange::StillOpen)
        }
    }

    /// Moves the finding to another state, as allowed by the transition table.
    ///
    /// # Errors
    ///
    /// Returns [`FindingError::InvalidTransition`] when the move is not allowed,
    /// including a move to the current state.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::mode::ExecutionMode;
    /// use luigi_core::results::finding::{Finding, FindingKey, FindingState};
    /// use luigi_core::primitives::ids::{AttemptId, ControlId, FindingId, PlanId};
    /// use luigi_core::plans::severity::Severity;
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let mut finding = Finding::open(
    ///     FindingId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     FindingKey {
    ///         plan_id: PlanId::new("21-ai-ml-llm/01-direct-prompt-injection")?,
    ///         control_id: ControlId::new("input-filter")?,
    ///         profile: "default".to_owned(),
    ///         execution_mode: ExecutionMode::Sandbox,
    ///     },
    ///     Severity::High,
    ///     AttemptId::from_ulid(ulid::Ulid::from_parts(2, 2)),
    ///     UtcTimestamp::from_unix_milliseconds(0)?,
    /// );
    /// finding.transition_to(FindingState::Acknowledged)?;
    /// assert!(finding.transition_to(FindingState::Acknowledged).is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub const fn transition_to(&mut self, next: FindingState) -> Result<(), FindingError> {
        if self.state.can_transition_to(next) {
            self.state = next;
            Ok(())
        } else {
            Err(FindingError::InvalidTransition {
                from: self.state,
                target: next,
            })
        }
    }

    /// The finding identifier.
    #[must_use]
    pub const fn finding_id(&self) -> FindingId {
        self.finding_id
    }

    /// The dedupe key.
    #[must_use]
    pub const fn key(&self) -> &FindingKey {
        &self.key
    }

    /// The severity.
    #[must_use]
    pub const fn severity(&self) -> Severity {
        self.severity
    }

    /// The review state.
    #[must_use]
    pub const fn state(&self) -> FindingState {
        self.state
    }

    /// When the first failure was seen (UTC).
    #[must_use]
    pub const fn first_seen(&self) -> UtcTimestamp {
        self.first_seen
    }

    /// When the latest failure was seen (UTC).
    #[must_use]
    pub const fn last_seen(&self) -> UtcTimestamp {
        self.last_seen
    }

    /// The failed attempts, in the order they were recorded, without duplicates.
    #[must_use]
    pub fn attempt_ids(&self) -> &[AttemptId] {
        &self.attempt_ids
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    const STATES: [FindingState; 4] = [
        FindingState::Open,
        FindingState::Acknowledged,
        FindingState::Resolved,
        FindingState::FalsePositive,
    ];

    fn moment(milliseconds: i64) -> UtcTimestamp {
        UtcTimestamp::from_unix_milliseconds(milliseconds).unwrap()
    }

    fn attempt(part: u128) -> AttemptId {
        AttemptId::from_ulid(ulid::Ulid::from_parts(2, part))
    }

    fn key(mode: ExecutionMode) -> FindingKey {
        FindingKey {
            plan_id: PlanId::new("21-ai-ml-llm/01-direct-prompt-injection").unwrap(),
            control_id: ControlId::new("input-filter").unwrap(),
            profile: "default".to_owned(),
            execution_mode: mode,
        }
    }

    fn open_finding() -> Finding {
        Finding::open(
            FindingId::from_ulid(ulid::Ulid::from_parts(1, 1)),
            key(ExecutionMode::Sandbox),
            Severity::High,
            attempt(1),
            moment(1_000),
        )
    }

    fn in_state(state: FindingState) -> Finding {
        let mut finding = open_finding();
        finding.state = state;
        finding
    }

    #[test]
    fn open_when_created_is_open_with_first_attempt() {
        // Arrange and Act
        let finding = open_finding();

        // Assert
        assert_eq!(
            finding.finding_id(),
            FindingId::from_ulid(ulid::Ulid::from_parts(1, 1))
        );
        assert_eq!(finding.key(), &key(ExecutionMode::Sandbox));
        assert_eq!(finding.severity(), Severity::High);
        assert_eq!(finding.state(), FindingState::Open);
        assert_eq!(finding.first_seen(), moment(1_000));
        assert_eq!(finding.last_seen(), moment(1_000));
        assert_eq!(finding.attempt_ids(), &[attempt(1)]);
    }

    #[test]
    fn key_when_execution_mode_differs_is_a_different_key() {
        // Arrange
        let sandbox = key(ExecutionMode::Sandbox);
        let live = key(ExecutionMode::Live);

        // Act and Assert
        assert_ne!(sandbox, live);
        assert_eq!(sandbox, key(ExecutionMode::Sandbox));
    }

    #[test]
    fn record_failure_when_open_adds_attempt_and_moves_last_seen() {
        // Arrange
        let mut finding = open_finding();

        // Act
        let change = finding.record_failure(attempt(2), moment(2_000));

        // Assert
        assert_eq!(change, Ok(FindingChange::StillOpen));
        assert_eq!(finding.last_seen(), moment(2_000));
        assert_eq!(finding.first_seen(), moment(1_000));
        assert_eq!(finding.attempt_ids(), &[attempt(1), attempt(2)]);
    }

    #[test]
    fn record_failure_when_timestamp_is_older_keeps_last_seen_but_adds_attempt() {
        // Arrange
        let mut finding = open_finding();
        finding.record_failure(attempt(2), moment(5_000)).unwrap();

        // Act
        let change = finding.record_failure(attempt(3), moment(100));

        // Assert
        assert_eq!(change, Ok(FindingChange::StillOpen));
        assert_eq!(finding.last_seen(), moment(5_000));
        assert_eq!(finding.first_seen(), moment(1_000));
        assert_eq!(finding.attempt_ids().len(), 3);
    }

    #[test]
    fn record_failure_when_attempt_repeats_keeps_ids_unique() {
        // Arrange
        let mut finding = open_finding();

        // Act
        let change = finding.record_failure(attempt(1), moment(3_000));

        // Assert
        assert_eq!(change, Ok(FindingChange::StillOpen));
        assert_eq!(finding.attempt_ids(), &[attempt(1)]);
        assert_eq!(finding.last_seen(), moment(3_000));
    }

    #[test]
    fn record_failure_when_resolved_reopens_and_reports_regression() {
        // Arrange
        let mut finding = in_state(FindingState::Resolved);

        // Act
        let change = finding.record_failure(attempt(2), moment(2_000));

        // Assert
        assert_eq!(change, Ok(FindingChange::Regressed));
        assert_eq!(finding.state(), FindingState::Open);
    }

    #[test]
    fn record_failure_when_acknowledged_or_false_positive_keeps_state() {
        for state in [FindingState::Acknowledged, FindingState::FalsePositive] {
            // Arrange
            let mut finding = in_state(state);

            // Act
            let change = finding.record_failure(attempt(2), moment(2_000));

            // Assert
            assert_eq!(change, Ok(FindingChange::StillOpen));
            assert_eq!(finding.state(), state);
            assert_eq!(finding.attempt_ids().len(), 2);
        }
    }

    #[test]
    fn record_failure_when_limit_reached_rejects_new_attempts_only() {
        // Arrange
        let mut finding = open_finding();
        for part in 2..=u128::try_from(MAX_ATTEMPTS_PER_FINDING).unwrap() {
            finding
                .record_failure(attempt(part), moment(2_000))
                .unwrap();
        }
        assert_eq!(finding.attempt_ids().len(), MAX_ATTEMPTS_PER_FINDING);

        // Act
        let overflow = finding.record_failure(attempt(999_999), moment(3_000));
        let repeat = finding.record_failure(attempt(1), moment(3_000));

        // Assert
        assert_eq!(
            overflow,
            Err(FindingError::AttemptLimitReached {
                finding_id: finding.finding_id(),
                limit: MAX_ATTEMPTS_PER_FINDING
            })
        );
        assert_eq!(repeat, Ok(FindingChange::StillOpen));
        assert_eq!(finding.attempt_ids().len(), MAX_ATTEMPTS_PER_FINDING);
    }

    #[test]
    fn transition_to_when_in_allowed_table_changes_state() {
        // Arrange
        let allowed = [
            (FindingState::Open, FindingState::Acknowledged),
            (FindingState::Open, FindingState::Resolved),
            (FindingState::Open, FindingState::FalsePositive),
            (FindingState::Acknowledged, FindingState::Resolved),
            (FindingState::Acknowledged, FindingState::FalsePositive),
            (FindingState::Acknowledged, FindingState::Open),
            (FindingState::Resolved, FindingState::Open),
            (FindingState::FalsePositive, FindingState::Open),
        ];

        for (from, next) in allowed {
            let mut finding = in_state(from);

            // Act
            let result = finding.transition_to(next);

            // Assert
            assert_eq!(result, Ok(()));
            assert_eq!(finding.state(), next);
        }
    }

    #[test]
    fn transition_to_when_not_in_allowed_table_is_rejected_and_keeps_state() {
        // Arrange
        let allowed = [
            (FindingState::Open, FindingState::Acknowledged),
            (FindingState::Open, FindingState::Resolved),
            (FindingState::Open, FindingState::FalsePositive),
            (FindingState::Acknowledged, FindingState::Resolved),
            (FindingState::Acknowledged, FindingState::FalsePositive),
            (FindingState::Acknowledged, FindingState::Open),
            (FindingState::Resolved, FindingState::Open),
            (FindingState::FalsePositive, FindingState::Open),
        ];

        for from in STATES {
            for next in STATES {
                if allowed.contains(&(from, next)) {
                    continue;
                }
                let mut finding = in_state(from);

                // Act
                let result = finding.transition_to(next);

                // Assert
                assert_eq!(
                    result,
                    Err(FindingError::InvalidTransition { from, target: next })
                );
                assert_eq!(finding.state(), from);
            }
        }
    }

    #[test]
    fn state_when_named_or_displayed_uses_kebab_case() {
        // Arrange
        let expected = ["open", "acknowledged", "resolved", "false-positive"];

        // Act and Assert
        for (state, name) in STATES.into_iter().zip(expected) {
            assert_eq!(state.as_str(), name);
            assert_eq!(state.to_string(), name);
            assert_eq!(
                serde_json::to_string(&state).unwrap(),
                format!("\"{name}\"")
            );
        }
    }

    #[test]
    fn error_when_displayed_names_the_problem() {
        // Arrange
        let invalid = FindingError::InvalidTransition {
            from: FindingState::Open,
            target: FindingState::Open,
        };
        let full = FindingError::AttemptLimitReached {
            finding_id: FindingId::from_ulid(ulid::Ulid::from_parts(1, 1)),
            limit: 5,
        };

        // Act
        let messages = (invalid.to_string(), full.to_string());

        // Assert
        assert!(messages.0.contains("open"));
        assert!(messages.1.contains('5'));
    }

    #[test]
    fn finding_when_serialized_round_trips_unchanged() {
        // Arrange
        let mut finding = open_finding();
        finding.record_failure(attempt(2), moment(2_000)).unwrap();

        // Act
        let json = serde_json::to_string(&finding).unwrap();
        let back: Finding = serde_json::from_str(&json).unwrap();

        // Assert
        assert_eq!(back, finding);
        assert_eq!(
            serde_json::to_string(&FindingChange::Regressed).unwrap(),
            "\"regressed\""
        );
    }

    proptest! {
        #[test]
        fn record_failure_when_given_any_sequence_keeps_last_seen_at_or_after_first_seen(
            steps in proptest::collection::vec((0_u128..8, -10_000_i64..20_000), 0..40),
            resolve_first in any::<bool>(),
        ) {
            // Arrange
            let mut finding = open_finding();
            if resolve_first {
                finding.transition_to(FindingState::Resolved).unwrap();
            }

            // Act
            for (part, millis) in steps {
                finding.record_failure(attempt(part), moment(millis)).unwrap();
            }

            // Assert
            prop_assert!(finding.last_seen() >= finding.first_seen());
            let mut ids = finding.attempt_ids().to_vec();
            let total = ids.len();
            ids.sort();
            ids.dedup();
            prop_assert_eq!(ids.len(), total);
        }
    }
}
