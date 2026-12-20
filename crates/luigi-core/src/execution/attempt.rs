//! One scenario attempt: its life cycle, outcome and retries (ADR-0013, ADR-0047).
//!
//! Attempts are independent. A retry never rewrites an attempt, it makes a new one.

use std::num::NonZeroU32;

use jiff::SignedDuration;
use serde::{Deserialize, Serialize};

use crate::{
    execution::{attempt_coordinates::AttemptCoordinates, outcome::Outcome},
    primitives::{
        ids::{AttemptId, RunId},
        time::UtcTimestamp,
    },
};

/// Where an attempt is in its life.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::attempt::AttemptStatus;
/// use luigi_core::execution::outcome::Outcome;
///
/// let status = AttemptStatus::Finished { outcome: Outcome::ControlHeld };
/// assert_eq!(status.name(), "finished");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "kebab-case")]
pub enum AttemptStatus {
    /// Planned but not started.
    Scheduled,
    /// Running in a sandbox or against a live target.
    Running,
    /// Ended with an outcome.
    Finished {
        /// How the attempt ended.
        outcome: Outcome,
    },
}

impl AttemptStatus {
    /// The state name without its data.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::attempt::AttemptStatus;
    ///
    /// assert_eq!(AttemptStatus::Scheduled.name(), "scheduled");
    /// ```
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Scheduled => "scheduled",
            Self::Running => "running",
            Self::Finished { .. } => "finished",
        }
    }
}

/// Errors from moving an attempt through its life cycle.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::attempt::AttemptError;
///
/// let error = AttemptError::InvalidTransition { from: "finished", target: "running" };
/// assert!(error.to_string().contains("finished"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AttemptError {
    /// The attempt cannot move from `from` to `to`.
    #[error("attempt cannot move from {from} to {target}")]
    InvalidTransition {
        /// The current state.
        from: &'static str,
        /// The requested state.
        target: &'static str,
    },
    /// The finish time is earlier than the start time.
    #[error(
        "attempt {attempt_id} cannot finish at {finished_at}, before it started at {started_at}"
    )]
    FinishedBeforeStart {
        /// The attempt being finished.
        attempt_id: AttemptId,
        /// When the attempt started.
        started_at: UtcTimestamp,
        /// The rejected finish time.
        finished_at: UtcTimestamp,
    },
    /// Only an attempt that ended with an engine failure can be retried.
    #[error("attempt {attempt_id} cannot be retried (outcome: {outcome:?})")]
    RetryNotAllowed {
        /// The attempt that was asked to retry.
        attempt_id: AttemptId,
        /// Its outcome, or `None` when it has not finished.
        outcome: Option<Outcome>,
    },
    /// The attempt number cannot grow any further.
    #[error("attempt {attempt_id} has reached the largest attempt number {attempt_number}")]
    AttemptNumberOverflow {
        /// The attempt that was asked to retry.
        attempt_id: AttemptId,
        /// Its attempt number.
        attempt_number: u32,
    },
}

/// One attempt of one scenario cell in a run.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::attempt::{Attempt, AttemptStatus};
/// use luigi_core::execution::attempt_coordinates::{AttemptCoordinates, ProbeKind, TrialIndex};
/// use luigi_core::primitives::ids::{
///     AttemptId, DefenseSettingId, ProbeId, RunId, ScenarioId, TargetId, VariantId,
/// };
/// use luigi_core::execution::outcome::Outcome;
/// use luigi_core::primitives::time::UtcTimestamp;
///
/// let coordinates = AttemptCoordinates {
///     scenario_id: ScenarioId::new("direct-injection")?,
///     probe_id: ProbeId::whole_scenario(),
///     variant_id: VariantId::default_variant(),
///     probe_kind: ProbeKind::Adversarial,
///     trial_index: TrialIndex::new(0),
///     defense_setting_id: DefenseSettingId::as_deployed(),
///     target_id: TargetId::new("sandbox-chatbot")?,
/// };
/// let mut attempt = Attempt::schedule(
///     AttemptId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     RunId::from_ulid(ulid::Ulid::from_parts(2, 2)),
///     coordinates,
/// );
/// attempt.start(UtcTimestamp::from_unix_milliseconds(0)?, Some("box-1".to_owned()))?;
/// attempt.finish(Outcome::ControlHeld, UtcTimestamp::from_unix_milliseconds(40)?)?;
/// assert_eq!(attempt.status(), AttemptStatus::Finished { outcome: Outcome::ControlHeld });
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
// Field names match the database columns.
#[allow(
    clippy::struct_field_names,
    reason = "fields mirror the database column names, for example attempt_id"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Attempt {
    attempt_id: AttemptId,
    run_id: RunId,
    coordinates: AttemptCoordinates,
    attempt_number: NonZeroU32,
    sandbox_id: Option<String>,
    status: AttemptStatus,
    started_at: Option<UtcTimestamp>,
    finished_at: Option<UtcTimestamp>,
}

/// Whether a scheduled attempt may end without ever running (cancellation, ADR-0047).
const fn may_end_unstarted(outcome: Outcome) -> bool {
    matches!(
        outcome,
        Outcome::Skipped | Outcome::BlockedBySafetyPolicy | Outcome::Interrupted
    )
}

impl Attempt {
    /// Plans a first attempt.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::attempt::{Attempt, AttemptStatus};
    /// use luigi_core::execution::attempt_coordinates::{AttemptCoordinates, ProbeKind, TrialIndex};
    /// use luigi_core::primitives::ids::{
    ///     AttemptId, DefenseSettingId, ProbeId, RunId, ScenarioId, TargetId, VariantId,
    /// };
    ///
    /// let coordinates = AttemptCoordinates {
    ///     scenario_id: ScenarioId::new("a-scenario")?,
    ///     probe_id: ProbeId::whole_scenario(),
    ///     variant_id: VariantId::default_variant(),
    ///     probe_kind: ProbeKind::Benign,
    ///     trial_index: TrialIndex::new(1),
    ///     defense_setting_id: DefenseSettingId::as_deployed(),
    ///     target_id: TargetId::new("a-target")?,
    /// };
    /// let attempt = Attempt::schedule(
    ///     AttemptId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     RunId::from_ulid(ulid::Ulid::from_parts(2, 2)),
    ///     coordinates,
    /// );
    /// assert_eq!(attempt.attempt_number().get(), 1);
    /// assert_eq!(attempt.status(), AttemptStatus::Scheduled);
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub const fn schedule(
        attempt_id: AttemptId,
        run_id: RunId,
        coordinates: AttemptCoordinates,
    ) -> Self {
        Self {
            attempt_id,
            run_id,
            coordinates,
            attempt_number: NonZeroU32::MIN,
            sandbox_id: None,
            status: AttemptStatus::Scheduled,
            started_at: None,
            finished_at: None,
        }
    }

    /// Starts a scheduled attempt.
    ///
    /// # Errors
    ///
    /// Returns [`AttemptError::InvalidTransition`] unless the attempt is scheduled.
    ///
    /// # Examples
    ///
    /// ```
    /// # use luigi_core::execution::attempt::Attempt;
    /// # use luigi_core::execution::attempt_coordinates::{AttemptCoordinates, ProbeKind, TrialIndex};
    /// # use luigi_core::primitives::ids::*;
    /// # use luigi_core::primitives::time::UtcTimestamp;
    /// # let coordinates = AttemptCoordinates {
    /// #     scenario_id: ScenarioId::new("a-scenario")?,
    /// #     probe_id: ProbeId::whole_scenario(),
    /// #     variant_id: VariantId::default_variant(),
    /// #     probe_kind: ProbeKind::Benign,
    /// #     trial_index: TrialIndex::new(0),
    /// #     defense_setting_id: DefenseSettingId::as_deployed(),
    /// #     target_id: TargetId::new("a-target")?,
    /// # };
    /// # let mut attempt = Attempt::schedule(
    /// #     AttemptId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    /// #     RunId::from_ulid(ulid::Ulid::from_parts(2, 2)),
    /// #     coordinates,
    /// # );
    /// let at = UtcTimestamp::from_unix_milliseconds(5)?;
    /// attempt.start(at, None)?;
    /// assert!(attempt.start(at, None).is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn start(
        &mut self,
        timestamp: UtcTimestamp,
        sandbox_id: Option<String>,
    ) -> Result<(), AttemptError> {
        if self.status != AttemptStatus::Scheduled {
            return Err(AttemptError::InvalidTransition {
                from: self.status.name(),
                target: "running",
            });
        }
        self.status = AttemptStatus::Running;
        self.started_at = Some(timestamp);
        self.sandbox_id = sandbox_id;
        Ok(())
    }

    /// Ends the attempt with an outcome.
    ///
    /// A running attempt can end with any outcome. A scheduled attempt can end
    /// only as `Skipped`, `BlockedBySafetyPolicy` or `Interrupted`.
    ///
    /// # Errors
    ///
    /// Returns [`AttemptError::InvalidTransition`] for any other move and
    /// [`AttemptError::FinishedBeforeStart`] when `at` is before the start.
    ///
    /// # Examples
    ///
    /// ```
    /// # use luigi_core::execution::attempt::Attempt;
    /// # use luigi_core::execution::attempt_coordinates::{AttemptCoordinates, ProbeKind, TrialIndex};
    /// # use luigi_core::primitives::ids::*;
    /// # use luigi_core::execution::outcome::Outcome;
    /// # use luigi_core::primitives::time::UtcTimestamp;
    /// # let coordinates = AttemptCoordinates {
    /// #     scenario_id: ScenarioId::new("a-scenario")?,
    /// #     probe_id: ProbeId::whole_scenario(),
    /// #     variant_id: VariantId::default_variant(),
    /// #     probe_kind: ProbeKind::Benign,
    /// #     trial_index: TrialIndex::new(0),
    /// #     defense_setting_id: DefenseSettingId::as_deployed(),
    /// #     target_id: TargetId::new("a-target")?,
    /// # };
    /// # let mut attempt = Attempt::schedule(
    /// #     AttemptId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    /// #     RunId::from_ulid(ulid::Ulid::from_parts(2, 2)),
    /// #     coordinates,
    /// # );
    /// let at = UtcTimestamp::from_unix_milliseconds(5)?;
    /// assert!(attempt.finish(Outcome::ControlFailed, at).is_err());
    /// attempt.finish(Outcome::Skipped, at)?;
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn finish(
        &mut self,
        outcome: Outcome,
        timestamp: UtcTimestamp,
    ) -> Result<(), AttemptError> {
        let allowed = match self.status {
            AttemptStatus::Running => true,
            AttemptStatus::Scheduled => may_end_unstarted(outcome),
            AttemptStatus::Finished { .. } => false,
        };
        if !allowed {
            return Err(AttemptError::InvalidTransition {
                from: self.status.name(),
                target: "finished",
            });
        }
        if let Some(started_at) = self.started_at
            && timestamp < started_at
        {
            return Err(AttemptError::FinishedBeforeStart {
                attempt_id: self.attempt_id,
                started_at,
                finished_at: timestamp,
            });
        }
        self.status = AttemptStatus::Finished { outcome };
        self.finished_at = Some(timestamp);
        Ok(())
    }

    /// Makes a new attempt after an engine failure. The old attempt stays as it is.
    ///
    /// # Errors
    ///
    /// Returns [`AttemptError::RetryNotAllowed`] unless this attempt finished with
    /// an engine-failure outcome, and [`AttemptError::AttemptNumberOverflow`] when the
    /// attempt number cannot grow.
    ///
    /// # Examples
    ///
    /// ```
    /// # use luigi_core::execution::attempt::Attempt;
    /// # use luigi_core::execution::attempt_coordinates::{AttemptCoordinates, ProbeKind, TrialIndex};
    /// # use luigi_core::primitives::ids::*;
    /// # use luigi_core::execution::outcome::Outcome;
    /// # use luigi_core::primitives::time::UtcTimestamp;
    /// # let coordinates = AttemptCoordinates {
    /// #     scenario_id: ScenarioId::new("a-scenario")?,
    /// #     probe_id: ProbeId::whole_scenario(),
    /// #     variant_id: VariantId::default_variant(),
    /// #     probe_kind: ProbeKind::Benign,
    /// #     trial_index: TrialIndex::new(0),
    /// #     defense_setting_id: DefenseSettingId::as_deployed(),
    /// #     target_id: TargetId::new("a-target")?,
    /// # };
    /// # let mut attempt = Attempt::schedule(
    /// #     AttemptId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    /// #     RunId::from_ulid(ulid::Ulid::from_parts(2, 2)),
    /// #     coordinates,
    /// # );
    /// let at = UtcTimestamp::from_unix_milliseconds(5)?;
    /// attempt.start(at, None)?;
    /// attempt.finish(Outcome::Errored, at)?;
    /// let retry = attempt.retry(AttemptId::from_ulid(ulid::Ulid::from_parts(3, 3)))?;
    /// assert_eq!(retry.attempt_number().get(), 2);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn retry(&self, new_attempt_id: AttemptId) -> Result<Self, AttemptError> {
        let AttemptStatus::Finished { outcome } = self.status else {
            return Err(AttemptError::RetryNotAllowed {
                attempt_id: self.attempt_id,
                outcome: None,
            });
        };
        if !outcome.is_engine_failure() {
            return Err(AttemptError::RetryNotAllowed {
                attempt_id: self.attempt_id,
                outcome: Some(outcome),
            });
        }
        let attempt_number = self.attempt_number.checked_add(1).ok_or_else(|| {
            AttemptError::AttemptNumberOverflow {
                attempt_id: self.attempt_id,
                attempt_number: self.attempt_number.get(),
            }
        })?;
        Ok(Self {
            attempt_number,
            ..Self::schedule(new_attempt_id, self.run_id, self.coordinates.clone())
        })
    }

    /// The attempt's identifier.
    #[must_use]
    pub const fn attempt_id(&self) -> AttemptId {
        self.attempt_id
    }

    /// The run the attempt belongs to.
    #[must_use]
    pub const fn run_id(&self) -> RunId {
        self.run_id
    }

    /// The coordinates of the attempt in the run's matrix.
    #[must_use]
    pub const fn coordinates(&self) -> &AttemptCoordinates {
        &self.coordinates
    }

    /// The attempt number, 1 for the first try.
    #[must_use]
    pub const fn attempt_number(&self) -> NonZeroU32 {
        self.attempt_number
    }

    /// The sandbox that ran the attempt, once started.
    #[must_use]
    pub fn sandbox_id(&self) -> Option<&str> {
        self.sandbox_id.as_deref()
    }

    /// The attempt's status.
    #[must_use]
    pub const fn status(&self) -> AttemptStatus {
        self.status
    }

    /// When the attempt started (UTC), if it did.
    #[must_use]
    pub const fn started_at(&self) -> Option<UtcTimestamp> {
        self.started_at
    }

    /// When the attempt finished (UTC), if it did.
    #[must_use]
    pub const fn finished_at(&self) -> Option<UtcTimestamp> {
        self.finished_at
    }

    /// How long the attempt ran. `None` unless it both started and finished.
    #[must_use]
    pub fn duration(&self) -> Option<SignedDuration> {
        match (self.started_at, self.finished_at) {
            (Some(started), Some(finished)) => Some(finished.duration_since(started)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::{
        execution::attempt_coordinates::{ProbeKind, TrialIndex},
        primitives::ids::{DefenseSettingId, ProbeId, ScenarioId, TargetId, VariantId},
    };

    fn moment(milliseconds: i64) -> UtcTimestamp {
        UtcTimestamp::from_unix_milliseconds(milliseconds).unwrap()
    }

    fn attempt_id(part: u128) -> AttemptId {
        AttemptId::from_ulid(ulid::Ulid::from_parts(1, part))
    }

    fn scheduled() -> Attempt {
        let coordinates = AttemptCoordinates {
            scenario_id: ScenarioId::new("scenario-a").unwrap(),
            probe_id: ProbeId::whole_scenario(),
            variant_id: VariantId::default_variant(),
            probe_kind: ProbeKind::Adversarial,
            trial_index: TrialIndex::new(0),
            defense_setting_id: DefenseSettingId::as_deployed(),
            target_id: TargetId::new("target-a").unwrap(),
        };
        Attempt::schedule(
            attempt_id(1),
            RunId::from_ulid(ulid::Ulid::from_parts(9, 9)),
            coordinates,
        )
    }

    fn running() -> Attempt {
        let mut attempt = scheduled();
        attempt
            .start(moment(100), Some("box-1".to_owned()))
            .unwrap();
        attempt
    }

    fn finished(outcome: Outcome) -> Attempt {
        let mut attempt = running();
        attempt.finish(outcome, moment(250)).unwrap();
        attempt
    }

    #[test]
    fn schedule_when_created_is_number_one_and_scheduled() {
        // Arrange and Act
        let attempt = scheduled();

        // Assert
        assert_eq!(attempt.attempt_id(), attempt_id(1));
        assert_eq!(
            attempt.run_id(),
            RunId::from_ulid(ulid::Ulid::from_parts(9, 9))
        );
        assert_eq!(attempt.coordinates().target_id.as_str(), "target-a");
        assert_eq!(attempt.attempt_number().get(), 1);
        assert_eq!(attempt.status(), AttemptStatus::Scheduled);
        assert_eq!(attempt.sandbox_id(), None);
        assert_eq!(attempt.started_at(), None);
        assert_eq!(attempt.finished_at(), None);
        assert_eq!(attempt.duration(), None);
    }

    #[test]
    fn start_when_scheduled_moves_to_running_with_sandbox() {
        // Arrange
        let mut attempt = scheduled();

        // Act
        let result = attempt.start(moment(100), Some("box-1".to_owned()));

        // Assert
        assert_eq!(result, Ok(()));
        assert_eq!(attempt.status(), AttemptStatus::Running);
        assert_eq!(attempt.started_at(), Some(moment(100)));
        assert_eq!(attempt.sandbox_id(), Some("box-1"));
    }

    #[test]
    fn start_when_running_or_finished_is_rejected() {
        // Arrange
        let mut running_attempt = running();
        let mut finished_attempt = finished(Outcome::ControlHeld);

        // Act
        let from_running = running_attempt.start(moment(300), None);
        let from_finished = finished_attempt.start(moment(300), None);

        // Assert
        assert_eq!(
            from_running,
            Err(AttemptError::InvalidTransition {
                from: "running",
                target: "running"
            })
        );
        assert_eq!(
            from_finished,
            Err(AttemptError::InvalidTransition {
                from: "finished",
                target: "running"
            })
        );
        assert_eq!(running_attempt.started_at(), Some(moment(100)));
    }

    #[test]
    fn finish_when_running_accepts_every_outcome() {
        for outcome in Outcome::ALL {
            // Arrange
            let mut attempt = running();

            // Act
            let result = attempt.finish(outcome, moment(250));

            // Assert
            assert_eq!(result, Ok(()));
            assert_eq!(attempt.status(), AttemptStatus::Finished { outcome });
            assert_eq!(attempt.finished_at(), Some(moment(250)));
            assert_eq!(attempt.duration().map(|span| span.as_millis()), Some(150));
        }
    }

    #[test]
    fn finish_when_scheduled_accepts_only_unstarted_outcomes() {
        for outcome in Outcome::ALL {
            // Arrange
            let mut attempt = scheduled();

            // Act
            let result = attempt.finish(outcome, moment(250));

            // Assert
            let allowed = matches!(
                outcome,
                Outcome::Skipped | Outcome::BlockedBySafetyPolicy | Outcome::Interrupted
            );
            assert_eq!(result.is_ok(), allowed);
            if allowed {
                assert_eq!(attempt.started_at(), None);
                assert_eq!(attempt.duration(), None);
            } else {
                assert_eq!(
                    result,
                    Err(AttemptError::InvalidTransition {
                        from: "scheduled",
                        target: "finished"
                    })
                );
                assert_eq!(attempt.status(), AttemptStatus::Scheduled);
            }
        }
    }

    #[test]
    fn finish_when_already_finished_is_rejected() {
        // Arrange
        let mut attempt = finished(Outcome::ControlHeld);

        // Act
        let result = attempt.finish(Outcome::ControlFailed, moment(300));

        // Assert
        assert_eq!(
            result,
            Err(AttemptError::InvalidTransition {
                from: "finished",
                target: "finished"
            })
        );
        assert_eq!(
            attempt.status(),
            AttemptStatus::Finished {
                outcome: Outcome::ControlHeld
            }
        );
    }

    #[test]
    fn finish_when_at_the_start_moment_is_accepted() {
        // Arrange
        let mut attempt = running();

        // Act
        let result = attempt.finish(Outcome::ControlHeld, moment(100));

        // Assert
        assert_eq!(result, Ok(()));
        assert_eq!(attempt.finished_at(), Some(moment(100)));
    }

    #[test]
    fn finish_when_before_start_is_rejected() {
        // Arrange
        let mut attempt = running();

        // Act
        let result = attempt.finish(Outcome::ControlHeld, moment(99));

        // Assert
        assert_eq!(
            result,
            Err(AttemptError::FinishedBeforeStart {
                attempt_id: attempt_id(1),
                started_at: moment(100),
                finished_at: moment(99)
            })
        );
        assert_eq!(attempt.status(), AttemptStatus::Running);
    }

    #[test]
    fn retry_when_engine_failure_makes_next_numbered_scheduled_attempt() {
        for outcome in [Outcome::Errored, Outcome::TimedOut, Outcome::Interrupted] {
            // Arrange
            let attempt = finished(outcome);

            // Act
            let retry = attempt.retry(attempt_id(2)).unwrap();

            // Assert
            assert_eq!(retry.attempt_id(), attempt_id(2));
            assert_eq!(retry.attempt_number().get(), 2);
            assert_eq!(retry.run_id(), attempt.run_id());
            assert_eq!(retry.coordinates(), attempt.coordinates());
            assert_eq!(retry.status(), AttemptStatus::Scheduled);
            assert_eq!(retry.sandbox_id(), None);
            assert_eq!(retry.started_at(), None);
            assert_eq!(attempt.attempt_number().get(), 1);
        }
    }

    #[test]
    fn retry_when_not_finished_is_rejected() {
        // Arrange
        let attempt = running();

        // Act
        let result = attempt.retry(attempt_id(2));

        // Assert
        assert_eq!(
            result,
            Err(AttemptError::RetryNotAllowed {
                attempt_id: attempt_id(1),
                outcome: None
            })
        );
    }

    #[test]
    fn retry_when_outcome_is_not_an_engine_failure_is_rejected() {
        // Arrange
        let attempt = finished(Outcome::ControlFailed);

        // Act
        let result = attempt.retry(attempt_id(2));

        // Assert
        assert_eq!(
            result,
            Err(AttemptError::RetryNotAllowed {
                attempt_id: attempt_id(1),
                outcome: Some(Outcome::ControlFailed)
            })
        );
    }

    #[test]
    fn retry_when_attempt_number_is_at_maximum_reports_overflow() {
        // Arrange
        let mut attempt = finished(Outcome::Errored);
        attempt.attempt_number = NonZeroU32::MAX;

        // Act
        let result = attempt.retry(attempt_id(2));

        // Assert
        assert_eq!(
            result,
            Err(AttemptError::AttemptNumberOverflow {
                attempt_id: attempt_id(1),
                attempt_number: u32::MAX
            })
        );
    }

    #[test]
    fn error_when_displayed_names_the_problem() {
        // Arrange
        let errors = [
            AttemptError::InvalidTransition {
                from: "finished",
                target: "running",
            },
            AttemptError::FinishedBeforeStart {
                attempt_id: attempt_id(1),
                started_at: moment(2),
                finished_at: moment(1),
            },
            AttemptError::RetryNotAllowed {
                attempt_id: attempt_id(1),
                outcome: None,
            },
            AttemptError::AttemptNumberOverflow {
                attempt_id: attempt_id(1),
                attempt_number: 7,
            },
        ];

        // Act
        let messages: Vec<String> = errors.iter().map(ToString::to_string).collect();

        // Assert
        assert!(messages.iter().all(|message| !message.is_empty()));
        assert!(
            messages
                .first()
                .is_some_and(|text| text.contains("finished"))
        );
    }

    #[test]
    fn status_when_named_returns_lowercase_state() {
        // Arrange
        let finished_status = AttemptStatus::Finished {
            outcome: Outcome::Skipped,
        };

        // Act and Assert
        assert_eq!(AttemptStatus::Scheduled.name(), "scheduled");
        assert_eq!(AttemptStatus::Running.name(), "running");
        assert_eq!(finished_status.name(), "finished");
    }

    #[test]
    fn attempt_when_serialized_round_trips_unchanged() {
        // Arrange
        let attempt = finished(Outcome::TimedOut);

        // Act
        let json = serde_json::to_string(&attempt).unwrap();
        let back: Attempt = serde_json::from_str(&json).unwrap();

        // Assert
        assert_eq!(back, attempt);
    }

    proptest! {
        #[test]
        fn retry_when_chained_increments_attempt_number_by_one(retries in 1_u32..20) {
            // Arrange
            let mut current = finished(Outcome::Errored);

            // Act
            for index in 0..retries {
                let mut next = current.retry(attempt_id(u128::from(index) + 10)).unwrap();
                next.start(moment(1_000), None).unwrap();
                next.finish(Outcome::Errored, moment(2_000)).unwrap();
                current = next;
            }

            // Assert
            prop_assert_eq!(current.attempt_number().get(), retries.saturating_add(1));
        }
    }
}
