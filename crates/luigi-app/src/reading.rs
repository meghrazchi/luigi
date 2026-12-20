//! What the read use cases share: the database connection, the window of attempts they read and
//! their errors (ADR-0057 h, ADR-0058 k).
//!
//! `list_runs`, `get_run`, `get_run_summary`, `get_stats`, `compare_runs`, `list_findings`,
//! `get_attempt_evidence` and the run report read through `StatsRepositoryPort` (and
//! `RunRepositoryPort` for one run), with the PostgreSQL adapters in production. They never write.

use luigi_core::{
    execution::mode::ExecutionMode,
    ports::{
        finding_triage::FindingTriageError,
        stats_repository::{StatsRepositoryError, StatsRepositoryPort},
    },
    primitives::{
        ids::{AttemptId, CategoryId, PlanId, RunId, TargetId},
        time::{TimeError, UtcTimestamp},
    },
    stats::{facts::AttemptFact, filter::StatsFilter},
};
use luigi_store::{config::StoreConfig, pool::StorePool};
use schemars::JsonSchema;
use serde::Serialize;

use crate::{
    running::RunError,
    setup::{Environment, ready_pool, store_config},
    time_window::{DEFAULT_WINDOW, TimeBound, whole_microseconds},
};

/// Why a read could not read. Every message says what to do next.
#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    /// The database settings, connection or schema failed.
    #[error(transparent)]
    Setup(RunError),
    /// No event names the attempt.
    #[error(
        "no attempt {attempt_id} is stored; find the attempt IDs of a run with `luigi findings \
         --run <run-id>` or `luigi report --run <run-id>`"
    )]
    AttemptNotFound {
        /// The requested attempt.
        attempt_id: AttemptId,
    },
    /// The stats repository failed or refused the read.
    #[error(transparent)]
    Stats(StatsRepositoryError),
    /// A `--since` or `--until` age reaches before the earliest time Luigi can represent.
    #[error("{0}; use a shorter age for --since or --until")]
    Window(#[source] TimeError),
    /// A page larger than the use case allows was asked for.
    #[error("a page of {limit} items is above the maximum of {max}; ask for a smaller page")]
    PageTooLarge {
        /// The requested page size.
        limit: u32,
        /// The largest page.
        max: u32,
    },
    /// A finding key that does not name a plan and technique.
    #[error(
        "`{key}` is not a finding key: a finding key is the plan ID with `~` for `/`, then `~` \
         and the technique ID or `-`, such as `21-ai-ml-llm~01-direct-prompt-injection~\
         instruction-override`; list the findings to get the keys"
    )]
    InvalidFindingKey {
        /// The key as given.
        key: String,
    },
    /// No finding matches the key in the scope that was read.
    #[error(
        "no finding {key} in the runs that were read: the attacks of this plan and technique \
         were all held, or never ran; list the findings of the same run or window to see what \
         got through"
    )]
    FindingNotFound {
        /// The key.
        key: String,
    },
    /// The triage store failed (ADR-0066 b).
    #[error(transparent)]
    Triage(FindingTriageError),
    /// The compared runs ran in different modes (ADR-0061 k).
    #[error(
        "run {baseline} is a {baseline_mode} run and run {candidate} is a {candidate_mode} run; \
         live and sandbox results are not comparable as they are, so pass --across-modes \
         (across_modes in MCP) to compare them anyway with the output labelled"
    )]
    MixedModes {
        /// Run A.
        baseline: RunId,
        /// Its mode.
        baseline_mode: ExecutionMode,
        /// Run B.
        candidate: RunId,
        /// Its mode.
        candidate_mode: ExecutionMode,
    },
}

impl From<StatsRepositoryError> for ReadError {
    fn from(error: StatsRepositoryError) -> Self {
        match error {
            StatsRepositoryError::AttemptNotFound { attempt_id } => {
                Self::AttemptNotFound { attempt_id }
            }
            other => Self::Stats(other),
        }
    }
}

/// Which attempts a read covers, as the caller gives it: one run, or a window of ages or times.
///
/// # Examples
///
/// ```
/// use luigi_app::reading::ReadWindow;
///
/// let window = ReadWindow::default();
/// assert!(window.run.is_none() && window.since.is_none());
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReadWindow {
    /// Every attempt of this run; the window is then not used.
    pub run: Option<RunId>,
    /// The start of the window; [`DEFAULT_WINDOW`] ago when `None`.
    pub since: Option<TimeBound>,
    /// The end of the window; now when `None`.
    pub until: Option<TimeBound>,
}

/// Which attempts a read covers, resolved against a time.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum ReadScope {
    /// Every attempt of one run.
    Run(RunId),
    /// Every attempt scheduled at or after `since` and, when set, before `until`.
    Window {
        /// The start, inclusive.
        since: UtcTimestamp,
        /// The end, exclusive; `None` for now.
        until: Option<UtcTimestamp>,
    },
}

impl ReadScope {
    /// The scope of a window, with ages counted back from `now`.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError::Window`] when an age reaches too far back.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_app::reading::{ReadScope, ReadWindow};
    ///
    /// let window = ReadWindow { run: None, since: None, until: Some("1h".parse()?) };
    /// let now = "2026-12-15T10:00:00Z".parse()?;
    /// let ReadScope::Window { since, until } = ReadScope::resolve(&window, now)? else {
    ///     return Ok(());
    /// };
    /// assert_eq!(since.to_string(), "2026-11-15T10:00:00Z");
    /// assert_eq!(until.map(|time| time.to_string()).as_deref(), Some("2026-12-15T09:00:00Z"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn resolve(window: &ReadWindow, now: UtcTimestamp) -> Result<Self, ReadError> {
        if let Some(run_id) = window.run {
            return Ok(Self::Run(run_id));
        }
        let since = window
            .since
            .unwrap_or(DEFAULT_WINDOW)
            .resolve(now)
            .map_err(ReadError::Window)?;
        let until = window
            .until
            .map(|bound| bound.resolve(now))
            .transpose()
            .map_err(ReadError::Window)?;
        Ok(Self::Window { since, until })
    }
}

/// Which attempts a read keeps: by mode, category, plan and target.
///
/// # Examples
///
/// ```
/// use luigi_app::reading::AttemptFilter;
///
/// assert_eq!(AttemptFilter::default().stats_filter(), luigi_core::stats::filter::StatsFilter::default());
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, JsonSchema)]
pub struct AttemptFilter {
    /// Only attempts in this mode.
    pub execution_mode: Option<ExecutionMode>,
    /// Only attempts of this category.
    pub category: Option<CategoryId>,
    /// Only attempts of this plan.
    pub plan: Option<PlanId>,
    /// Only attempts on this target.
    pub target: Option<TargetId>,
}

impl AttemptFilter {
    /// The filter a read uses (ADR-0061 k): a window without a mode reads sandbox attempts
    /// only, so live and sandbox results never mix by accident; one run is read in its own
    /// mode.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_app::reading::{AttemptFilter, ReadScope};
    /// use luigi_core::execution::mode::ExecutionMode;
    ///
    /// let window = ReadScope::Window { since: "2026-12-01T00:00:00Z".parse()?, until: None };
    /// let filter = AttemptFilter::default().with_default_mode(window);
    /// assert_eq!(filter.execution_mode, Some(ExecutionMode::Sandbox));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn with_default_mode(self, scope: ReadScope) -> Self {
        match (scope, self.execution_mode) {
            (ReadScope::Window { .. }, None) => Self {
                execution_mode: Some(ExecutionMode::Sandbox),
                ..self
            },
            _ => self,
        }
    }

    /// The stats filter, without a time window.
    ///
    /// # Examples
    ///
    /// See [`AttemptFilter`].
    #[must_use]
    pub fn stats_filter(&self) -> StatsFilter {
        StatsFilter {
            execution_mode: self.execution_mode,
            category: self.category.clone(),
            plan: self.plan.clone(),
            target: self.target.clone(),
            ..StatsFilter::default()
        }
    }
}

/// Loads the facts of a scope that `filter` lets through. For a run, the filter's time window
/// is not used.
///
/// # Errors
///
/// Returns the repository's error, such as [`StatsRepositoryError::RunNotFound`].
pub async fn load_scoped_facts<S: StatsRepositoryPort>(
    repository: &S,
    scope: ReadScope,
    filter: StatsFilter,
) -> Result<Vec<AttemptFact>, StatsRepositoryError> {
    match scope {
        ReadScope::Run(run_id) => repository.load_attempt_facts(run_id).await.map(|facts| {
            facts
                .into_iter()
                .filter(|fact| filter.matches(fact))
                .collect()
        }),
        ReadScope::Window { since, until } => {
            repository
                .load_facts_matching(&StatsFilter {
                    since: Some(since),
                    until,
                    ..filter
                })
                .await
        }
    }
}

/// Now, in UTC, to the microsecond.
///
/// # Examples
///
/// ```
/// assert!(luigi_app::reading::now() > "2026-01-01T00:00:00Z".parse()?);
/// # Ok::<(), luigi_core::primitives::time::TimeError>(())
/// ```
#[must_use]
pub fn now() -> UtcTimestamp {
    whole_microseconds(UtcTimestamp::from_jiff(jiff::Timestamp::now()))
}

/// The database settings of `LUIGI_DATABASE_URL`, for a read.
///
/// # Errors
///
/// [`ReadError::Setup`] when no database is configured.
///
/// # Examples
///
/// ```
/// let error = luigi_app::reading::read_config(&|_| None).unwrap_err();
/// assert!(error.to_string().contains("LUIGI_DATABASE_URL"));
/// ```
pub fn read_config(environment: Environment<'_>) -> Result<StoreConfig, ReadError> {
    store_config(environment).map_err(|error| ReadError::Setup(RunError::Store(error)))
}

/// Connects and checks the schema as `luigi doctor` does, for a read.
///
/// # Errors
///
/// [`ReadError::Setup`] when the database cannot be reached or is not ready.
pub async fn connect_for_reading(config: &StoreConfig) -> Result<StorePool, ReadError> {
    ready_pool(config).await.map_err(ReadError::Setup)
}

#[cfg(test)]
mod tests;
