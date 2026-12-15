//! What the read commands share: the database connection, the window of attempts they read,
//! their errors and their exit codes (ADR-0057 h, ADR-0058 k).
//!
//! `runs`, `stats`, `compare`, `findings`, `evidence show` and `report` read through
//! `StatsRepositoryPort`, with `PgStatsRepository` in production. Each needs the role `viewer`.
//! Exit codes: `0` when the read worked, `1` when it could not (no database, an unknown run or
//! attempt, a bad window), `2` for invalid usage or output that cannot be written.

use std::{future::Future, io::Write};

use luigi_core::{
    ports::stats_repository::{StatsRepositoryError, StatsRepositoryPort},
    primitives::{
        ids::{AttemptId, RunId},
        time::{TimeError, UtcTimestamp},
    },
    stats::{facts::AttemptFact, filter::StatsFilter},
};
use luigi_store::stats::PgStatsRepository;

use crate::{
    arguments::{StatsFilterArguments, WindowArguments},
    commands::{
        CHECK_FAILED, CliContext, ExitStatusCode, SUCCESS,
        database::store_config,
        run::{RunCommandError, ready_pool},
    },
    output::OutputError,
    time_window::{DEFAULT_WINDOW, whole_microseconds},
};

/// Why a read command could not read. Every message says what to do next.
#[derive(Debug, thiserror::Error)]
pub enum ReadCommandError {
    /// The database settings, connection or schema failed.
    #[error(transparent)]
    Setup(RunCommandError),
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
}

impl From<StatsRepositoryError> for ReadCommandError {
    fn from(error: StatsRepositoryError) -> Self {
        match error {
            StatsRepositoryError::AttemptNotFound { attempt_id } => {
                Self::AttemptNotFound { attempt_id }
            }
            other => Self::Stats(other),
        }
    }
}

/// Which attempts a read covers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
    /// The scope of `--run`, `--since` and `--until`, with ages counted back from `now`.
    /// Without `--run` and `--since`, the window starts [`DEFAULT_WINDOW`] ago.
    ///
    /// # Errors
    ///
    /// Returns [`ReadCommandError::Window`] when an age reaches too far back.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_cli::{arguments::WindowArguments, commands::reading::ReadScope};
    ///
    /// let window = WindowArguments { run: None, since: None, until: Some("1h".parse()?) };
    /// let now = "2026-12-15T10:00:00Z".parse()?;
    /// let ReadScope::Window { since, until } = ReadScope::from_arguments(&window, now)? else {
    ///     return Ok(());
    /// };
    /// assert_eq!(since.to_string(), "2026-11-15T10:00:00Z");
    /// assert_eq!(until.map(|time| time.to_string()).as_deref(), Some("2026-12-15T09:00:00Z"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn from_arguments(
        window: &WindowArguments,
        now: UtcTimestamp,
    ) -> Result<Self, ReadCommandError> {
        if let Some(run_id) = window.run {
            return Ok(Self::Run(run_id));
        }
        let since = window
            .since
            .unwrap_or(DEFAULT_WINDOW)
            .resolve(now)
            .map_err(ReadCommandError::Window)?;
        let until = window
            .until
            .map(|bound| bound.resolve(now))
            .transpose()
            .map_err(ReadCommandError::Window)?;
        Ok(Self::Window { since, until })
    }
}

/// The filter of `--mode`, `--category`, `--plan` and `--target`.
///
/// # Examples
///
/// ```
/// use luigi_cli::{arguments::StatsFilterArguments, commands::reading::stats_filter};
///
/// let filters = StatsFilterArguments { mode: None, category: None, plan: None, target: None };
/// assert_eq!(stats_filter(&filters), luigi_core::stats::filter::StatsFilter::default());
/// ```
#[must_use]
pub fn stats_filter(filters: &StatsFilterArguments) -> StatsFilter {
    StatsFilter {
        execution_mode: filters
            .mode
            .map(crate::arguments::ModeFilter::execution_mode),
        category: filters.category.clone(),
        plan: filters.plan.clone(),
        target: filters.target.clone(),
        ..StatsFilter::default()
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
pub(crate) fn now() -> UtcTimestamp {
    whole_microseconds(UtcTimestamp::from_jiff(jiff::Timestamp::now()))
}

/// Connects with `LUIGI_DATABASE_URL`, checks the schema as `luigi doctor` does, and runs `read`
/// on the PostgreSQL stats repository.
///
/// # Errors
///
/// [`ReadCommandError::Setup`] when no database is configured or it is not ready, or the error
/// of `read`.
pub(crate) fn read_from_database<T, Read, Reading>(
    context: &CliContext<'_>,
    read: Read,
) -> Result<T, ReadCommandError>
where
    Read: FnOnce(PgStatsRepository) -> Reading,
    Reading: Future<Output = Result<T, ReadCommandError>>,
{
    connect(context).and_then(|repository| context.runtime.block_on(read(repository)))
}

/// Connects to the configured database and checks that it is ready, as `luigi run` does.
fn connect(context: &CliContext<'_>) -> Result<PgStatsRepository, ReadCommandError> {
    store_config(context.environment)
        .map_err(|error| ReadCommandError::Setup(RunCommandError::Store(error)))
        .and_then(|config| {
            context
                .runtime
                .block_on(ready_pool(&config))
                .map(PgStatsRepository::new)
                .map_err(ReadCommandError::Setup)
        })
}

/// Renders a successful read and returns `0`, or writes the error and returns `1`.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or the error cannot be written.
pub(crate) fn finish<T>(
    outcome: Result<T, ReadCommandError>,
    err: &mut dyn Write,
    render: impl FnOnce(&T) -> Result<(), OutputError>,
) -> Result<ExitStatusCode, OutputError> {
    match outcome {
        Ok(value) => render(&value).map(|()| SUCCESS),
        Err(error) => report_failure(&error, err),
    }
}

/// Writes a read error and returns `1`.
fn report_failure(
    error: &ReadCommandError,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    writeln!(err, "error: {error}")?;
    Ok(CHECK_FAILED)
}

#[cfg(test)]
mod tests {
    use luigi_core::{
        execution::mode::ExecutionMode, ports::stats_repository::InvalidFilterReason,
    };

    use super::*;
    use crate::{
        arguments::ModeFilter,
        test_events::{FIRST_RUN, SECOND_RUN, stored_runs},
        test_facts::run_id,
    };

    fn window(since: Option<&str>, until: Option<&str>) -> WindowArguments {
        WindowArguments {
            run: None,
            since: since.map(|text| text.parse().unwrap()),
            until: until.map(|text| text.parse().unwrap()),
        }
    }

    fn block_on<T>(future: impl Future<Output = T>) -> T {
        tokio::runtime::Builder::new_current_thread()
            .build()
            .unwrap()
            .block_on(future)
    }

    #[test]
    fn from_arguments_when_a_run_is_given_reads_the_run() {
        // Arrange
        let arguments = WindowArguments {
            run: Some(run_id(4)),
            ..window(None, None)
        };

        // Act
        let scope = ReadScope::from_arguments(&arguments, now()).unwrap();

        // Assert
        assert_eq!(scope, ReadScope::Run(run_id(4)));
    }

    #[test]
    fn from_arguments_when_an_age_reaches_too_far_back_says_to_shorten_it() {
        // Arrange
        let since_too_early = window(Some("99999999d"), None);
        let until_too_early = window(Some("1d"), Some("99999999d"));

        // Act
        let errors = [
            ReadScope::from_arguments(&since_too_early, now()).unwrap_err(),
            ReadScope::from_arguments(&until_too_early, now()).unwrap_err(),
        ];

        // Assert
        for error in errors {
            assert!(
                error
                    .to_string()
                    .ends_with("use a shorter age for --since or --until")
            );
        }
    }

    #[test]
    fn load_scoped_facts_when_a_run_is_filtered_keeps_only_matching_attempts() {
        // Arrange
        let repository = stored_runs();
        let live_only = StatsFilter {
            execution_mode: Some(ExecutionMode::Live),
            ..StatsFilter::default()
        };

        // Act
        let all = block_on(load_scoped_facts(
            &repository,
            ReadScope::Run(run_id(SECOND_RUN)),
            StatsFilter::default(),
        ))
        .unwrap();
        let none = block_on(load_scoped_facts(
            &repository,
            ReadScope::Run(run_id(SECOND_RUN)),
            live_only,
        ))
        .unwrap();

        // Assert
        assert_eq!(all.len(), 6);
        assert_eq!(none.len(), 0);
    }

    #[test]
    fn load_scoped_facts_when_a_window_is_given_reads_across_runs() {
        // Arrange
        let repository = stored_runs();
        let scope = ReadScope::Window {
            since: "2026-12-15T00:00:00Z".parse().unwrap(),
            until: None,
        };
        let filters = StatsFilterArguments {
            mode: Some(ModeFilter::Sandbox),
            category: None,
            plan: None,
            target: None,
        };

        // Act
        let facts = block_on(load_scoped_facts(
            &repository,
            scope,
            stats_filter(&filters),
        ))
        .unwrap();

        // Assert
        let runs: std::collections::BTreeSet<RunId> =
            facts.iter().map(|fact| fact.run_id).collect();
        assert_eq!(
            runs.into_iter().collect::<Vec<_>>(),
            [run_id(FIRST_RUN), run_id(SECOND_RUN)]
        );
    }

    #[test]
    fn from_when_the_repository_fails_keeps_the_hint() {
        // Arrange
        let missing_attempt = StatsRepositoryError::AttemptNotFound {
            attempt_id: crate::test_facts::attempt_id(1, 1),
        };
        let empty_window = StatsRepositoryError::InvalidFilter {
            reason: InvalidFilterReason::EmptyWindow {
                since: now(),
                until: now(),
            },
        };

        // Act
        let errors = [
            ReadCommandError::from(missing_attempt),
            ReadCommandError::from(empty_window),
        ];

        // Assert
        assert!(
            errors[0]
                .to_string()
                .contains("luigi findings --run <run-id>")
        );
        assert!(
            errors[1]
                .to_string()
                .contains("change the filter and try again")
        );
    }

    #[test]
    fn finish_when_the_error_cannot_be_written_returns_the_output_error() {
        // Arrange
        let outcome: Result<(), ReadCommandError> =
            Err(ReadCommandError::Stats(StatsRepositoryError::Unavailable {
                reason: "down".to_owned(),
            }));

        let render_nothing = |_nothing: &()| -> Result<(), OutputError> { Ok(()) };
        assert!(render_nothing(&()).is_ok());

        // Act
        let result = finish(
            outcome,
            &mut crate::test_harness::FailAfter { remaining: 0 },
            render_nothing,
        );

        // Assert
        assert!(result.is_err());
    }
}
