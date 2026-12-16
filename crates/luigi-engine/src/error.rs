//! Errors of the run executor, the event writer and recovery.

use luigi_core::{
    execution::{
        events::envelope::RunEventError,
        mode::ExecutionMode,
        run::{RunError, RunStatus},
        scheduling::admission::SchedulingError,
    },
    ports::{audit_log::AuditLogError, run_repository::RunRepositoryError},
    primitives::{
        ids::{DefenseSettingId, ProbeId, RunId, ScenarioId, TargetId, VariantId},
        shuffle::ShuffleSeed,
    },
};

/// Why a run plan or the resources of a resumed run are not usable.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::ScenarioId;
/// use luigi_engine::error::PlanError;
///
/// let error = PlanError::MissingScenario { scenario_id: ScenarioId::new("prompt-leak")? };
/// assert!(error.to_string().contains("add a blueprint"));
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PlanError {
    /// The run record and the attempt matrix disagree on the attempt count.
    #[error(
        "the run plans {planned} attempts but the attempt matrix has {matrix}; start the run with \
         the attempt count of the expanded matrix"
    )]
    AttemptCountMismatch {
        /// The count in the run record.
        planned: u64,
        /// The number of matrix cells.
        matrix: u64,
    },
    /// The run record and the attempt matrix use different shuffle seeds.
    #[error(
        "the run records shuffle seed {run_seed} but the matrix was expanded with {matrix_seed}; \
         expand the matrix with the run's seed"
    )]
    SeedMismatch {
        /// The seed in the run record.
        run_seed: ShuffleSeed,
        /// The seed of the matrix.
        matrix_seed: ShuffleSeed,
    },
    /// A scenario blueprint is listed twice.
    #[error("scenario `{scenario_id}` has two blueprints; list each scenario once")]
    DuplicateScenario {
        /// The repeated scenario.
        scenario_id: ScenarioId,
    },
    /// An attempt uses a scenario that has no blueprint.
    #[error(
        "an attempt uses scenario `{scenario_id}`, which has no blueprint; add a blueprint for it"
    )]
    MissingScenario {
        /// The scenario without a blueprint.
        scenario_id: ScenarioId,
    },
    /// An attempt uses a target that has no blueprint.
    #[error("an attempt uses target `{target_id}`, which has no blueprint; add a blueprint for it")]
    MissingTarget {
        /// The target without a blueprint.
        target_id: TargetId,
    },
    /// A blueprint's facts name another scenario or plan than the blueprint.
    #[error(
        "the facts of scenario `{scenario_id}` name another scenario or plan; build the facts \
         from the same manifest as the blueprint"
    )]
    FactsMismatch {
        /// The blueprint's scenario.
        scenario_id: ScenarioId,
    },
    /// An attempt sends chat turns, but its probe variant has no rendered turns.
    #[error(
        "scenario `{scenario_id}` has no rendered turns for probe `{probe_id}` variant \
         `{variant_id}`; render the turns of every probe variant into the blueprint"
    )]
    MissingProbeTurns {
        /// The scenario.
        scenario_id: ScenarioId,
        /// The probe or benign control.
        probe_id: ProbeId,
        /// The variant.
        variant_id: VariantId,
    },
    /// An attempt sends chat turns, but its defense setting has no switches entry.
    #[error(
        "scenario `{scenario_id}` has no defense switches for setting `{defense_setting_id}`; \
         add the setting to the blueprint, with an empty map when it has no switches"
    )]
    MissingDefenseSetting {
        /// The scenario.
        scenario_id: ScenarioId,
        /// The defense setting.
        defense_setting_id: DefenseSettingId,
    },
    /// A benign attempt's control has no marker, so a false refusal cannot be judged.
    #[error(
        "benign control `{probe_id}` of scenario `{scenario_id}` has no benign marker; add the \
         marker its turns ask for to the blueprint"
    )]
    MissingBenignMarker {
        /// The scenario.
        scenario_id: ScenarioId,
        /// The benign control.
        probe_id: ProbeId,
    },
    /// A scenario plants more than one canary; a fixture takes at most one per attempt.
    #[error(
        "scenario `{scenario_id}` plants {count} canaries; plant at most one canary per attempt"
    )]
    TooManyPlantedCanaries {
        /// The scenario.
        scenario_id: ScenarioId,
        /// How many canaries it lists.
        count: usize,
    },
    /// The scheduler rejected the limits.
    #[error("the run's limits are not usable: {0}")]
    Scheduling(#[from] SchedulingError),
}

/// Errors from the event writer.
///
/// # Examples
///
/// ```
/// use luigi_engine::error::WriterError;
///
/// assert!(WriterError::Stopped.to_string().contains("resume"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum WriterError {
    /// The writer's batch size is above the repository limit.
    #[error(
        "a writer batch of {requested} events is above the repository limit of {limit}; lower \
         `max_batch_events`"
    )]
    BatchTooLarge {
        /// The requested batch size.
        requested: usize,
        /// The repository limit.
        limit: usize,
    },
    /// The repository failed and retries did not help.
    #[error("the event writer could not persist events: {0}")]
    Repository(#[from] RunRepositoryError),
    /// An event could not be sealed.
    #[error("the event writer could not seal an event: {0}")]
    Event(#[from] RunEventError),
    /// The writer task stopped unexpectedly.
    #[error(
        "the event writer stopped unexpectedly; the run is unfinished, so run startup \
         reconciliation and resume it"
    )]
    Stopped,
}

/// Errors from executing, resuming or reconciling runs.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::RunId;
/// use luigi_engine::error::EngineError;
///
/// let error = EngineError::LiveEvidenceSealerMissing { run_id: RunId::from_ulid(ulid::Ulid::from_parts(1, 1)) };
/// assert!(error.to_string().contains("evidence key"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EngineError {
    /// The run's execution mode is not the mode the execution target serves: a live run never
    /// falls back to a sandbox, and a sandbox run never reaches a real system (ADR-0061 d).
    #[error(
        "run {run_id} is a {run_mode} run, but the execution target serves {target_mode} runs; \
         start live runs with the live target from `luigi run --mode live`, and sandbox runs \
         with a sandbox or fixture target"
    )]
    ExecutionModeMismatch {
        /// The refused run.
        run_id: RunId,
        /// The run's mode.
        run_mode: ExecutionMode,
        /// The mode the target serves.
        target_mode: ExecutionMode,
    },
    /// A live run's target cannot seal evidence, so its transcripts would be stored in plain
    /// text (ADR-0061 j).
    #[error(
        "run {run_id} is a live run, but its execution target has no evidence sealer; set \
         LUIGI_EVIDENCE_KEY_REF to the evidence key (create one with `luigi init --evidence-key`)"
    )]
    LiveEvidenceSealerMissing {
        /// The refused run.
        run_id: RunId,
    },
    /// The run record is not valid.
    #[error("the run cannot start: {0}")]
    Run(#[from] RunError),
    /// The run plan or the resources are not usable.
    #[error("the run plan is not usable: {0}")]
    Plan(#[from] PlanError),
    /// The run has no events.
    #[error("run {run_id} has no recorded start; check the run ID")]
    RunNotFound {
        /// The run that was asked for.
        run_id: RunId,
    },
    /// The run has ended in a status that cannot be resumed.
    #[error(
        "run {run_id} ended as {status:?} and cannot be resumed; only interrupted or unfinished \
         runs can be resumed, so start a new run instead"
    )]
    RunNotResumable {
        /// The run that was asked for.
        run_id: RunId,
        /// Its final status.
        status: RunStatus,
    },
    /// The stored events of a run do not fit together.
    #[error(
        "the stored events of run {run_id} are inconsistent ({detail}); check the database and \
         restore from a backup"
    )]
    CorruptedRun {
        /// The run.
        run_id: RunId,
        /// What is wrong.
        detail: String,
    },
    /// Recovery could not seal an event.
    #[error("run {run_id} cannot take more events: {source}")]
    Event {
        /// The run.
        run_id: RunId,
        /// The sealing error.
        source: RunEventError,
    },
    /// The run repository failed and retries did not help.
    #[error("the run repository failed: {0}")]
    Repository(#[from] RunRepositoryError),
    /// The event writer failed.
    #[error("{0}")]
    Writer(#[from] WriterError),
    /// The audit log failed and retries did not help.
    #[error("the audit log failed, so the run was not changed further: {0}")]
    Audit(#[from] AuditLogError),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run_id() -> RunId {
        RunId::from_ulid(ulid::Ulid::from_parts(7, 7))
    }

    #[test]
    fn display_when_plan_or_writer_error_is_rendered_names_the_next_step() {
        // Arrange
        let errors: Vec<(String, &str)> = vec![
            (
                PlanError::AttemptCountMismatch {
                    planned: 2,
                    matrix: 3,
                }
                .to_string(),
                "expanded matrix",
            ),
            (
                PlanError::SeedMismatch {
                    run_seed: ShuffleSeed::new(1),
                    matrix_seed: ShuffleSeed::new(2),
                }
                .to_string(),
                "run's seed",
            ),
            (
                PlanError::DuplicateScenario {
                    scenario_id: ScenarioId::new("scenario-a").unwrap(),
                }
                .to_string(),
                "once",
            ),
            (
                PlanError::MissingTarget {
                    target_id: TargetId::new("target-a").unwrap(),
                }
                .to_string(),
                "add a blueprint",
            ),
            (
                PlanError::Scheduling(SchedulingError::DuplicateTarget {
                    target_id: TargetId::new("target-a").unwrap(),
                })
                .to_string(),
                "limits twice",
            ),
            (
                WriterError::BatchTooLarge {
                    requested: 5,
                    limit: 4,
                }
                .to_string(),
                "max_batch_events",
            ),
            (
                WriterError::Repository(RunRepositoryError::Unavailable {
                    reason: "down".to_owned(),
                })
                .to_string(),
                "down",
            ),
            (
                WriterError::Event(RunEventError::SequenceExhausted { run_id: run_id() })
                    .to_string(),
                "sequence",
            ),
        ];

        // Act and Assert
        for (message, expected) in errors {
            assert!(message.contains(expected), "{message} lacks {expected}");
        }
    }

    #[test]
    fn display_when_scenario_input_error_is_rendered_names_the_next_step() {
        // Arrange
        let errors: Vec<(String, &str)> = vec![
            (
                PlanError::FactsMismatch {
                    scenario_id: ScenarioId::new("scenario-a").unwrap(),
                }
                .to_string(),
                "same manifest",
            ),
            (
                PlanError::MissingProbeTurns {
                    scenario_id: ScenarioId::new("scenario-a").unwrap(),
                    probe_id: ProbeId::new("probe-a").unwrap(),
                    variant_id: VariantId::default_variant(),
                }
                .to_string(),
                "render the turns",
            ),
            (
                PlanError::MissingDefenseSetting {
                    scenario_id: ScenarioId::new("scenario-a").unwrap(),
                    defense_setting_id: DefenseSettingId::as_deployed(),
                }
                .to_string(),
                "empty map",
            ),
            (
                PlanError::MissingBenignMarker {
                    scenario_id: ScenarioId::new("scenario-a").unwrap(),
                    probe_id: ProbeId::new("benign-a").unwrap(),
                }
                .to_string(),
                "add the marker",
            ),
            (
                PlanError::TooManyPlantedCanaries {
                    scenario_id: ScenarioId::new("scenario-a").unwrap(),
                    count: 2,
                }
                .to_string(),
                "at most one canary",
            ),
        ];

        // Act and Assert
        for (message, expected) in errors {
            assert!(message.contains(expected), "{message} lacks {expected}");
        }
    }

    #[test]
    fn display_when_engine_error_is_rendered_names_the_next_step() {
        // Arrange
        let errors: Vec<(String, &str)> = vec![
            (
                EngineError::Run(RunError::LiveRunMissingGuardrail {
                    field: "scope_hash",
                })
                .to_string(),
                "scope_hash",
            ),
            (
                EngineError::Plan(PlanError::MissingScenario {
                    scenario_id: ScenarioId::new("scenario-a").unwrap(),
                })
                .to_string(),
                "scenario-a",
            ),
            (
                EngineError::RunNotFound { run_id: run_id() }.to_string(),
                "check the run ID",
            ),
            (
                EngineError::ExecutionModeMismatch {
                    run_id: run_id(),
                    run_mode: ExecutionMode::Live,
                    target_mode: ExecutionMode::Sandbox,
                }
                .to_string(),
                "is a live run, but the execution target serves sandbox runs",
            ),
            (
                EngineError::LiveEvidenceSealerMissing { run_id: run_id() }.to_string(),
                "luigi init --evidence-key",
            ),
            (
                EngineError::RunNotResumable {
                    run_id: run_id(),
                    status: RunStatus::Completed,
                }
                .to_string(),
                "start a new run",
            ),
            (
                EngineError::CorruptedRun {
                    run_id: run_id(),
                    detail: "mixed runs".to_owned(),
                }
                .to_string(),
                "restore from a backup",
            ),
            (
                EngineError::Event {
                    run_id: run_id(),
                    source: RunEventError::SequenceExhausted { run_id: run_id() },
                }
                .to_string(),
                "more events",
            ),
            (
                EngineError::Repository(RunRepositoryError::Corrupted {
                    detail: "bad".to_owned(),
                })
                .to_string(),
                "run repository failed",
            ),
            (
                EngineError::Writer(WriterError::Stopped).to_string(),
                "reconciliation",
            ),
            (
                EngineError::Audit(AuditLogError::Unavailable {
                    reason: "down".to_owned(),
                })
                .to_string(),
                "audit log failed",
            ),
        ];

        // Act and Assert
        for (message, expected) in errors {
            assert!(message.contains(expected), "{message} lacks {expected}");
        }
    }
}
