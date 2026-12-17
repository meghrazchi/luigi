//! `list_runs` and `get_run`: the stored runs, newest first, and one run (ADR-0057 h,
//! ADR-0060 b).
//!
//! Required role: `viewer`. A run's listing shows its status, mode, profile, trigger, times and
//! attempt counts, as the `runs` projection keeps them.

use std::num::NonZeroU32;

use luigi_core::{
    execution::{mode::ExecutionMode, run::RunStatus},
    ports::{
        run_repository::{RunRepositoryError, RunRepositoryPort},
        stats_repository::{
            DEFAULT_RUN_LIST_LIMIT, RunListFilter, RunListing, StatsRepositoryError,
            StatsRepositoryPort,
        },
    },
    primitives::ids::RunId,
};
use schemars::JsonSchema;
use serde::Serialize;

use crate::{
    reading::ReadError,
    roles::{RequiredRole, UseCase},
};

/// Which runs to list.
///
/// # Examples
///
/// ```
/// use luigi_app::runs::ListRunsInput;
///
/// assert_eq!(ListRunsInput::default().limit.get(), 20);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ListRunsInput {
    /// The most runs to return, at most 1000.
    pub limit: NonZeroU32,
    /// Only runs in this mode.
    pub execution_mode: Option<ExecutionMode>,
    /// Only runs with this status.
    pub status: Option<RunStatus>,
    /// Only runs listed after this one (the cursor of the previous page).
    pub after_run: Option<RunId>,
}

impl Default for ListRunsInput {
    fn default() -> Self {
        Self {
            limit: DEFAULT_RUN_LIST_LIMIT,
            execution_mode: None,
            status: None,
            after_run: None,
        }
    }
}

/// The stored runs, newest first.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, JsonSchema)]
pub struct RunList {
    /// The runs.
    pub runs: Vec<RunListing>,
}

/// The `list_runs` use case.
#[derive(Clone, Copy, Debug)]
pub struct ListRuns;

impl UseCase for ListRuns {
    const NAME: &'static str = "list_runs";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = ListRunsInput;
    type Output = RunList;
}

impl ListRuns {
    /// Lists the runs.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError::Stats`] when the limit is above 1000 or the read fails.
    pub async fn run<S: StatsRepositoryPort>(
        repository: &S,
        input: ListRunsInput,
    ) -> Result<RunList, ReadError> {
        let filter = RunListFilter {
            limit: input.limit,
            execution_mode: input.execution_mode,
            status: input.status,
            after_run: input.after_run,
        };
        Ok(RunList {
            runs: repository.list_runs(&filter).await?,
        })
    }
}

/// Which run to show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GetRunInput {
    /// The run.
    pub run_id: RunId,
}

/// The `get_run` use case.
#[derive(Clone, Copy, Debug)]
pub struct GetRun;

impl UseCase for GetRun {
    const NAME: &'static str = "get_run";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = GetRunInput;
    type Output = RunListing;
}

impl GetRun {
    /// Reads one run's listing from its events, as the `runs` projection keeps it.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError::Stats`] with [`StatsRepositoryError::RunNotFound`] for a run that was
    /// never started, or [`StatsRepositoryError::Unavailable`] when the read fails.
    pub async fn run<R: RunRepositoryPort>(
        repository: &R,
        input: GetRunInput,
    ) -> Result<RunListing, ReadError> {
        let events = repository.load_run_events(input.run_id).await.map_err(
            |error: RunRepositoryError| {
                ReadError::Stats(StatsRepositoryError::Unavailable {
                    reason: error.to_string(),
                })
            },
        )?;
        RunListing::from_events(&events).ok_or(ReadError::Stats(
            StatsRepositoryError::RunNotFound {
                run_id: input.run_id,
            },
        ))
    }
}

#[cfg(test)]
mod tests;
