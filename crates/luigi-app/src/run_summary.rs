//! `get_run_summary`: the summary of one run, compared with its previous comparable run
//! (ADR-0013, ADR-0057 e, ADR-0060 b).
//!
//! Required role: `viewer`. Every rate carries its sample size and 95% interval; engine problems
//! are reported apart from the defense results.

use luigi_core::{
    ports::stats_repository::{StatsRepositoryError, StatsRepositoryPort},
    primitives::ids::RunId,
    stats::summary::RunSummary,
};
use schemars::JsonSchema;
use serde::Serialize;

use crate::{
    reading::ReadError,
    roles::{RequiredRole, UseCase},
};

/// A run summary and the run it was compared with.
///
/// # Examples
///
/// ```
/// use luigi_app::run_summary::SummaryView;
/// use luigi_core::stats::summary::RunSummary;
///
/// let view = SummaryView { summary: RunSummary::from_facts(&[], None), previous_run_id: None };
/// assert_eq!(serde_json::to_value(&view)?["previous_run_id"], serde_json::Value::Null);
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct SummaryView {
    /// The summary.
    #[serde(flatten)]
    pub summary: RunSummary,
    /// The previous comparable run, when there is one.
    pub previous_run_id: Option<RunId>,
}

/// Loads a run's facts and those of its previous comparable run, and summarizes them.
///
/// # Errors
///
/// Returns the repository's error, such as [`StatsRepositoryError::RunNotFound`].
pub async fn load_summary<S: StatsRepositoryPort>(
    repository: &S,
    run_id: RunId,
) -> Result<SummaryView, StatsRepositoryError> {
    let current = repository.load_attempt_facts(run_id).await?;
    let previous_run_id = repository.previous_comparable_run(run_id).await?;
    let previous = match previous_run_id {
        Some(previous_id) => Some(repository.load_attempt_facts(previous_id).await?),
        None => None,
    };
    Ok(SummaryView {
        summary: RunSummary::from_facts(&current, previous.as_deref()),
        previous_run_id,
    })
}

/// The `get_run_summary` use case.
#[derive(Clone, Copy, Debug)]
pub struct GetRunSummary;

/// Which run to summarize.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GetRunSummaryInput {
    /// The run.
    pub run_id: RunId,
}

impl UseCase for GetRunSummary {
    const NAME: &'static str = "get_run_summary";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = GetRunSummaryInput;
    type Output = SummaryView;
}

impl GetRunSummary {
    /// Summarizes the run.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError::Stats`] when the run is not stored or the read fails.
    pub async fn run<S: StatsRepositoryPort>(
        repository: &S,
        input: GetRunSummaryInput,
    ) -> Result<SummaryView, ReadError> {
        Ok(load_summary(repository, input.run_id).await?)
    }
}

#[cfg(test)]
pub mod tests;
