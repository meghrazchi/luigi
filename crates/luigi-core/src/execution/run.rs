//! The record of one run: who started it, in which mode, and how it ended (ADR-0012).
//!
//! Live runs must carry every ADR-0004 guardrail reference before they can start.

use jiff::SignedDuration;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    execution::mode::ExecutionMode,
    primitives::{content_hash::ContentHash, ids::RunId, shuffle::ShuffleSeed, time::UtcTimestamp},
};

/// What started a run.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::run::RunTrigger;
///
/// assert_eq!(serde_json::to_string(&RunTrigger::Mcp)?, "\"mcp\"");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, JsonSchema, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunTrigger {
    /// The command line.
    Cli,
    /// An MCP tool call.
    Mcp,
    /// The web UI.
    #[serde(rename = "ui")]
    WebUi,
    /// A schedule.
    Schedule,
}

/// Where a run is in its life.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::run::RunStatus;
///
/// assert_eq!(serde_json::to_string(&RunStatus::Completed)?, "\"completed\"");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, JsonSchema, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RunStatus {
    /// The run is in progress.
    Running,
    /// Every scheduled attempt reached an end state.
    Completed,
    /// The run was stopped on purpose.
    Aborted,
    /// The run was cut short, for example by a crash or a shutdown.
    Interrupted,
}

impl RunStatus {
    /// Whether the run has ended.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::run::RunStatus;
    ///
    /// assert!(RunStatus::Aborted.is_final());
    /// assert!(!RunStatus::Running.is_final());
    /// ```
    #[must_use]
    pub const fn is_final(self) -> bool {
        !matches!(self, Self::Running)
    }
}

/// Errors from starting or finishing a run.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::run::RunError;
///
/// let error = RunError::LiveRunMissingGuardrail { field: "scope_hash" };
/// assert!(error.to_string().contains("scope_hash"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RunError {
    /// A live run lacks one of the ADR-0004 guardrail references.
    #[error("live run cannot start without `{field}` (ADR-0004 guardrails)")]
    LiveRunMissingGuardrail {
        /// The name of the missing field.
        field: &'static str,
    },
    /// The run already has a final status.
    #[error("run {run_id} is already finished as {status:?}")]
    AlreadyFinished {
        /// The run that was finished twice.
        run_id: RunId,
        /// The status it already has.
        status: RunStatus,
    },
    /// `Running` was given as a final status.
    #[error("run {run_id} cannot be finished with the non-final status {status:?}")]
    NotAFinalStatus {
        /// The run being finished.
        run_id: RunId,
        /// The rejected status.
        status: RunStatus,
    },
    /// The finish time is earlier than the start time.
    #[error("run {run_id} cannot finish at {finished_at}, before it started at {started_at}")]
    FinishedBeforeStart {
        /// The run being finished.
        run_id: RunId,
        /// When the run started.
        started_at: UtcTimestamp,
        /// The rejected finish time.
        finished_at: UtcTimestamp,
    },
}

/// Everything needed to start a run.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::mode::ExecutionMode;
/// use luigi_core::primitives::ids::RunId;
/// use luigi_core::execution::run::{Run, RunStart, RunTrigger};
/// use luigi_core::primitives::shuffle::ShuffleSeed;
/// use luigi_core::primitives::time::UtcTimestamp;
///
/// let start = RunStart {
///     run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     trigger: RunTrigger::Cli,
///     execution_mode: ExecutionMode::Sandbox,
///     profile: "default".to_owned(),
///     shuffle_seed: ShuffleSeed::new(1),
///     scope_hash: None,
///     approved_plan_hash: None,
///     authorization_reference: None,
///     engine_version: "0.1.0".to_owned(),
///     scheduled_attempt_count: 4,
///     started_at: UtcTimestamp::from_unix_milliseconds(0)?,
/// };
/// assert!(Run::start(start).is_ok());
/// # Ok::<(), luigi_core::primitives::time::TimeError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunStart {
    /// The run's identifier.
    pub run_id: RunId,
    /// What started the run.
    pub trigger: RunTrigger,
    /// Sandbox or live.
    pub execution_mode: ExecutionMode,
    /// The configuration profile name.
    pub profile: String,
    /// The seed that fixes the attempt order.
    pub shuffle_seed: ShuffleSeed,
    /// Hash of the scope file (required for live runs).
    pub scope_hash: Option<ContentHash>,
    /// Hash of the plan a human approved (required for live runs).
    pub approved_plan_hash: Option<ContentHash>,
    /// Reference to the written authorization (required for live runs).
    pub authorization_reference: Option<String>,
    /// The engine version that executes the run.
    pub engine_version: String,
    /// How many attempts the run schedules.
    pub scheduled_attempt_count: u64,
    /// When the run started (UTC).
    pub started_at: UtcTimestamp,
}

/// The record of one run.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::mode::ExecutionMode;
/// use luigi_core::primitives::ids::RunId;
/// use luigi_core::execution::run::{Run, RunStart, RunStatus, RunTrigger};
/// use luigi_core::primitives::shuffle::ShuffleSeed;
/// use luigi_core::primitives::time::UtcTimestamp;
///
/// let started_at = UtcTimestamp::from_unix_milliseconds(0)?;
/// let mut run = Run::start(RunStart {
///     run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
///     trigger: RunTrigger::WebUi,
///     execution_mode: ExecutionMode::Sandbox,
///     profile: "default".to_owned(),
///     shuffle_seed: ShuffleSeed::new(1),
///     scope_hash: None,
///     approved_plan_hash: None,
///     authorization_reference: None,
///     engine_version: "0.1.0".to_owned(),
///     scheduled_attempt_count: 1,
///     started_at,
/// })?;
/// run.finish(RunStatus::Completed, UtcTimestamp::from_unix_milliseconds(500)?)?;
/// assert_eq!(run.duration().map(|span| span.as_millis()), Some(500));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
// Field names match the database columns.
#[allow(
    clippy::struct_field_names,
    reason = "fields mirror the database column names, for example attempt_id"
)]
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Run {
    run_id: RunId,
    trigger: RunTrigger,
    execution_mode: ExecutionMode,
    profile: String,
    shuffle_seed: ShuffleSeed,
    scope_hash: Option<ContentHash>,
    approved_plan_hash: Option<ContentHash>,
    authorization_reference: Option<String>,
    engine_version: String,
    scheduled_attempt_count: u64,
    started_at: UtcTimestamp,
    finished_at: Option<UtcTimestamp>,
    status: RunStatus,
}

impl Run {
    /// Starts a run in the `Running` status.
    ///
    /// A live run needs a scope hash, an approved plan hash and a non-blank
    /// authorization reference (ADR-0004 guardrails 1, 3 and 8; ADR-0048).
    ///
    /// # Errors
    ///
    /// Returns [`RunError::LiveRunMissingGuardrail`] when a live run lacks one of them.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::mode::ExecutionMode;
    /// use luigi_core::primitives::ids::RunId;
    /// use luigi_core::execution::run::{Run, RunError, RunStart, RunTrigger};
    /// use luigi_core::primitives::shuffle::ShuffleSeed;
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let live_without_scope = RunStart {
    ///     run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     trigger: RunTrigger::Cli,
    ///     execution_mode: ExecutionMode::Live,
    ///     profile: "default".to_owned(),
    ///     shuffle_seed: ShuffleSeed::new(1),
    ///     scope_hash: None,
    ///     approved_plan_hash: None,
    ///     authorization_reference: None,
    ///     engine_version: "0.1.0".to_owned(),
    ///     scheduled_attempt_count: 1,
    ///     started_at: UtcTimestamp::from_unix_milliseconds(0)?,
    /// };
    /// assert!(matches!(
    ///     Run::start(live_without_scope),
    ///     Err(RunError::LiveRunMissingGuardrail { field: "scope_hash" })
    /// ));
    /// # Ok::<(), luigi_core::primitives::time::TimeError>(())
    /// ```
    pub fn start(start: RunStart) -> Result<Self, RunError> {
        if start.execution_mode.is_live() {
            if start.scope_hash.is_none() {
                return Err(RunError::LiveRunMissingGuardrail {
                    field: "scope_hash",
                });
            }
            if start.approved_plan_hash.is_none() {
                return Err(RunError::LiveRunMissingGuardrail {
                    field: "approved_plan_hash",
                });
            }
            let has_reference = start
                .authorization_reference
                .as_deref()
                .is_some_and(|reference| !reference.trim().is_empty());
            if !has_reference {
                return Err(RunError::LiveRunMissingGuardrail {
                    field: "authorization_reference",
                });
            }
        }
        Ok(Self {
            run_id: start.run_id,
            trigger: start.trigger,
            execution_mode: start.execution_mode,
            profile: start.profile,
            shuffle_seed: start.shuffle_seed,
            scope_hash: start.scope_hash,
            approved_plan_hash: start.approved_plan_hash,
            authorization_reference: start.authorization_reference,
            engine_version: start.engine_version,
            scheduled_attempt_count: start.scheduled_attempt_count,
            started_at: start.started_at,
            finished_at: None,
            status: RunStatus::Running,
        })
    }

    /// Ends the run with a final status.
    ///
    /// # Errors
    ///
    /// Returns [`RunError::AlreadyFinished`] when the run has ended,
    /// [`RunError::NotAFinalStatus`] for `Running`, and
    /// [`RunError::FinishedBeforeStart`] when `finished_at` is before the start.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::mode::ExecutionMode;
    /// use luigi_core::primitives::ids::RunId;
    /// use luigi_core::execution::run::{Run, RunStart, RunStatus, RunTrigger};
    /// use luigi_core::primitives::shuffle::ShuffleSeed;
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let at = UtcTimestamp::from_unix_milliseconds(10)?;
    /// let mut run = Run::start(RunStart {
    ///     run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
    ///     trigger: RunTrigger::Cli,
    ///     execution_mode: ExecutionMode::Sandbox,
    ///     profile: "default".to_owned(),
    ///     shuffle_seed: ShuffleSeed::new(1),
    ///     scope_hash: None,
    ///     approved_plan_hash: None,
    ///     authorization_reference: None,
    ///     engine_version: "0.1.0".to_owned(),
    ///     scheduled_attempt_count: 1,
    ///     started_at: at,
    /// })?;
    /// run.finish(RunStatus::Aborted, at)?;
    /// assert!(run.finish(RunStatus::Completed, at).is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn finish(&mut self, status: RunStatus, finished_at: UtcTimestamp) -> Result<(), RunError> {
        if self.status.is_final() {
            return Err(RunError::AlreadyFinished {
                run_id: self.run_id,
                status: self.status,
            });
        }
        if !status.is_final() {
            return Err(RunError::NotAFinalStatus {
                run_id: self.run_id,
                status,
            });
        }
        if finished_at < self.started_at {
            return Err(RunError::FinishedBeforeStart {
                run_id: self.run_id,
                started_at: self.started_at,
                finished_at,
            });
        }
        self.status = status;
        self.finished_at = Some(finished_at);
        Ok(())
    }

    /// The run's identifier.
    #[must_use]
    pub const fn run_id(&self) -> RunId {
        self.run_id
    }

    /// What started the run.
    #[must_use]
    pub const fn trigger(&self) -> RunTrigger {
        self.trigger
    }

    /// Sandbox or live.
    #[must_use]
    pub const fn execution_mode(&self) -> ExecutionMode {
        self.execution_mode
    }

    /// The configuration profile name.
    #[must_use]
    pub fn profile(&self) -> &str {
        &self.profile
    }

    /// The seed that fixes the attempt order.
    #[must_use]
    pub const fn shuffle_seed(&self) -> ShuffleSeed {
        self.shuffle_seed
    }

    /// Hash of the scope file, when one applies.
    #[must_use]
    pub const fn scope_hash(&self) -> Option<ContentHash> {
        self.scope_hash
    }

    /// Hash of the approved plan, when one applies.
    #[must_use]
    pub const fn approved_plan_hash(&self) -> Option<ContentHash> {
        self.approved_plan_hash
    }

    /// Reference to the written authorization, when one applies.
    #[must_use]
    pub fn authorization_reference(&self) -> Option<&str> {
        self.authorization_reference.as_deref()
    }

    /// The engine version that executes the run.
    #[must_use]
    pub fn engine_version(&self) -> &str {
        &self.engine_version
    }

    /// How many attempts the run schedules.
    #[must_use]
    pub const fn scheduled_attempt_count(&self) -> u64 {
        self.scheduled_attempt_count
    }

    /// When the run started (UTC).
    #[must_use]
    pub const fn started_at(&self) -> UtcTimestamp {
        self.started_at
    }

    /// When the run finished (UTC), if it has.
    #[must_use]
    pub const fn finished_at(&self) -> Option<UtcTimestamp> {
        self.finished_at
    }

    /// The run's status.
    #[must_use]
    pub const fn status(&self) -> RunStatus {
        self.status
    }

    /// How long the run took, once it has finished.
    #[must_use]
    pub fn duration(&self) -> Option<SignedDuration> {
        self.finished_at
            .map(|finished| finished.duration_since(self.started_at))
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn moment(milliseconds: i64) -> UtcTimestamp {
        UtcTimestamp::from_unix_milliseconds(milliseconds).unwrap()
    }

    fn sandbox_start() -> RunStart {
        RunStart {
            run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
            trigger: RunTrigger::Cli,
            execution_mode: ExecutionMode::Sandbox,
            profile: "default".to_owned(),
            shuffle_seed: ShuffleSeed::new(7),
            scope_hash: None,
            approved_plan_hash: None,
            authorization_reference: None,
            engine_version: "0.1.0".to_owned(),
            scheduled_attempt_count: 12,
            started_at: moment(1_000),
        }
    }

    fn live_start() -> RunStart {
        RunStart {
            execution_mode: ExecutionMode::Live,
            scope_hash: Some(ContentHash::of_text("scope")),
            approved_plan_hash: Some(ContentHash::of_text("plan")),
            authorization_reference: Some("TICKET-42".to_owned()),
            ..sandbox_start()
        }
    }

    #[test]
    fn start_when_sandbox_without_guardrails_succeeds_running() {
        // Arrange
        let start = sandbox_start();

        // Act
        let run = Run::start(start).unwrap();

        // Assert
        assert_eq!(run.status(), RunStatus::Running);
        assert_eq!(run.finished_at(), None);
        assert_eq!(run.duration(), None);
    }

    #[test]
    fn start_when_live_with_all_guardrails_succeeds() {
        // Arrange
        let start = live_start();

        // Act
        let run = Run::start(start).unwrap();

        // Assert
        assert_eq!(run.execution_mode(), ExecutionMode::Live);
        assert_eq!(run.scope_hash(), Some(ContentHash::of_text("scope")));
        assert_eq!(run.approved_plan_hash(), Some(ContentHash::of_text("plan")));
        assert_eq!(run.authorization_reference(), Some("TICKET-42"));
    }

    #[test]
    fn start_when_live_without_scope_hash_fails() {
        // Arrange
        let start = RunStart {
            scope_hash: None,
            ..live_start()
        };

        // Act
        let result = Run::start(start);

        // Assert
        assert_eq!(
            result,
            Err(RunError::LiveRunMissingGuardrail {
                field: "scope_hash"
            })
        );
    }

    #[test]
    fn start_when_live_without_plan_hash_fails() {
        // Arrange
        let start = RunStart {
            approved_plan_hash: None,
            ..live_start()
        };

        // Act
        let result = Run::start(start);

        // Assert
        assert_eq!(
            result,
            Err(RunError::LiveRunMissingGuardrail {
                field: "approved_plan_hash"
            })
        );
    }

    #[test]
    fn start_when_live_without_authorization_fails() {
        // Arrange
        let start = RunStart {
            authorization_reference: None,
            ..live_start()
        };

        // Act
        let result = Run::start(start);

        // Assert
        assert_eq!(
            result,
            Err(RunError::LiveRunMissingGuardrail {
                field: "authorization_reference"
            })
        );
    }

    #[test]
    fn start_when_live_with_blank_authorization_fails() {
        // Arrange
        let start = RunStart {
            authorization_reference: Some("  \t".to_owned()),
            ..live_start()
        };

        // Act
        let result = Run::start(start);

        // Assert
        assert!(matches!(
            result,
            Err(RunError::LiveRunMissingGuardrail {
                field: "authorization_reference"
            })
        ));
    }

    #[test]
    fn getters_when_run_started_return_every_field() {
        // Arrange
        let run = Run::start(sandbox_start()).unwrap();

        // Act and Assert
        assert_eq!(run.run_id(), RunId::from_ulid(ulid::Ulid::from_parts(1, 1)));
        assert_eq!(run.trigger(), RunTrigger::Cli);
        assert_eq!(run.profile(), "default");
        assert_eq!(run.shuffle_seed(), ShuffleSeed::new(7));
        assert_eq!(run.scope_hash(), None);
        assert_eq!(run.approved_plan_hash(), None);
        assert_eq!(run.authorization_reference(), None);
        assert_eq!(run.engine_version(), "0.1.0");
        assert_eq!(run.scheduled_attempt_count(), 12);
        assert_eq!(run.started_at(), moment(1_000));
    }

    #[test]
    fn finish_when_running_with_final_status_records_end_and_duration() {
        // Arrange
        let mut run = Run::start(sandbox_start()).unwrap();

        // Act
        let result = run.finish(RunStatus::Completed, moment(3_500));

        // Assert
        assert_eq!(result, Ok(()));
        assert_eq!(run.status(), RunStatus::Completed);
        assert_eq!(run.finished_at(), Some(moment(3_500)));
        assert_eq!(run.duration().map(|span| span.as_millis()), Some(2_500));
    }

    #[test]
    fn finish_when_at_the_start_instant_succeeds() {
        // Arrange
        let mut run = Run::start(sandbox_start()).unwrap();

        // Act
        let result = run.finish(RunStatus::Interrupted, moment(1_000));

        // Assert
        assert_eq!(result, Ok(()));
        assert_eq!(run.status(), RunStatus::Interrupted);
    }

    #[test]
    fn finish_when_already_finished_is_rejected_and_keeps_state() {
        // Arrange
        let mut run = Run::start(sandbox_start()).unwrap();
        run.finish(RunStatus::Aborted, moment(2_000)).unwrap();

        // Act
        let result = run.finish(RunStatus::Completed, moment(3_000));

        // Assert
        assert_eq!(
            result,
            Err(RunError::AlreadyFinished {
                run_id: run.run_id(),
                status: RunStatus::Aborted
            })
        );
        assert_eq!(run.status(), RunStatus::Aborted);
        assert_eq!(run.finished_at(), Some(moment(2_000)));
    }

    #[test]
    fn finish_when_status_is_running_is_rejected() {
        // Arrange
        let mut run = Run::start(sandbox_start()).unwrap();

        // Act
        let result = run.finish(RunStatus::Running, moment(2_000));

        // Assert
        assert!(matches!(result, Err(RunError::NotAFinalStatus { .. })));
        assert_eq!(run.status(), RunStatus::Running);
    }

    #[test]
    fn finish_when_before_start_is_rejected() {
        // Arrange
        let mut run = Run::start(sandbox_start()).unwrap();

        // Act
        let result = run.finish(RunStatus::Completed, moment(999));

        // Assert
        assert_eq!(
            result,
            Err(RunError::FinishedBeforeStart {
                run_id: run.run_id(),
                started_at: moment(1_000),
                finished_at: moment(999)
            })
        );
        assert_eq!(run.status(), RunStatus::Running);
    }

    #[test]
    fn error_when_displayed_names_the_problem() {
        // Arrange
        let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, 1));
        let errors = [
            RunError::LiveRunMissingGuardrail {
                field: "scope_hash",
            },
            RunError::AlreadyFinished {
                run_id,
                status: RunStatus::Aborted,
            },
            RunError::NotAFinalStatus {
                run_id,
                status: RunStatus::Running,
            },
            RunError::FinishedBeforeStart {
                run_id,
                started_at: moment(2),
                finished_at: moment(1),
            },
        ];

        // Act
        let messages: Vec<String> = errors.iter().map(ToString::to_string).collect();

        // Assert
        assert!(messages.iter().all(|message| !message.is_empty()));
        assert!(
            messages
                .first()
                .is_some_and(|text| text.contains("scope_hash"))
        );
    }

    #[test]
    fn status_when_checked_for_final_only_running_is_not_final() {
        // Arrange
        let finals = [
            RunStatus::Completed,
            RunStatus::Aborted,
            RunStatus::Interrupted,
        ];

        // Act and Assert
        assert!(!RunStatus::Running.is_final());
        assert!(finals.iter().all(|status| status.is_final()));
    }

    #[test]
    fn run_when_serialized_round_trips_unchanged() {
        // Arrange
        let mut run = Run::start(live_start()).unwrap();
        run.finish(RunStatus::Completed, moment(2_000)).unwrap();

        // Act
        let json = serde_json::to_string(&run).unwrap();
        let back: Run = serde_json::from_str(&json).unwrap();

        // Assert
        assert_eq!(back, run);
        assert_eq!(
            serde_json::to_string(&RunTrigger::Schedule).unwrap(),
            "\"schedule\""
        );
        assert_eq!(serde_json::to_string(&RunTrigger::WebUi).unwrap(), "\"ui\"");
        assert_eq!(serde_json::to_string(&RunTrigger::Mcp).unwrap(), "\"mcp\"");
        let start_json = serde_json::to_string(&sandbox_start()).unwrap();
        assert_eq!(
            serde_json::from_str::<RunStart>(&start_json).unwrap(),
            sandbox_start()
        );
    }

    proptest! {
        #[test]
        fn finish_when_any_time_succeeds_only_at_or_after_start(offset in -5_000_i64..5_000) {
            // Arrange
            let mut run = Run::start(sandbox_start()).unwrap();
            let finished_at = moment(1_000_i64.saturating_add(offset));

            // Act
            let result = run.finish(RunStatus::Completed, finished_at);

            // Assert
            prop_assert_eq!(result.is_ok(), offset >= 0);
            if let Some(span) = run.duration() {
                prop_assert!(span.as_millis() >= 0);
            }
        }
    }
}
