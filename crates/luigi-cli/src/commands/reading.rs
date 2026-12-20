//! What the read commands share: the database connection, the window of attempts they read,
//! their errors and their exit codes (ADR-0057 h, ADR-0058 k).
//!
//! `runs`, `stats`, `compare`, `findings`, `evidence show` and `report` read through
//! `StatsRepositoryPort`, with `PgStatsRepository` in production. Each needs the role `viewer`.
//! Exit codes: `0` when the read worked, `1` when it could not (no database, an unknown run or
//! attempt, a bad window), `2` for invalid usage or output that cannot be written.
//!
//! The reads themselves are use cases of `luigi_app`; this module turns the window and filter
//! flags into their inputs and connects them to the configured database.

use std::{future::Future, io::Write};

pub use luigi_app::reading::{
    AttemptFilter, ReadError as ReadCommandError, ReadScope, ReadWindow, load_scoped_facts, now,
};
use luigi_app::reading::{connect_for_reading, read_config};
use luigi_core::stats::filter::StatsFilter;
use luigi_store::{
    pool::StorePool, repository::PgRunRepository, stats::PgStatsRepository, triage::PgFindingTriage,
};

use crate::{
    arguments::{StatsFilterArguments, WindowArguments},
    commands::{CHECK_FAILED, CliContext, ExitStatusCode, SUCCESS},
    output::OutputError,
};

/// The window of `--run`, `--since` and `--until`.
///
/// # Examples
///
/// ```
/// use luigi_cli::{arguments::WindowArguments, commands::reading::read_window};
///
/// let window = WindowArguments { run: None, since: None, until: Some("1h".parse()?) };
/// assert_eq!(read_window(&window).until, window.until);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub const fn read_window(window: &WindowArguments) -> ReadWindow {
    ReadWindow {
        run: window.run,
        since: window.since,
        until: window.until,
    }
}

/// The filter of `--mode`, `--category`, `--plan` and `--target`.
///
/// # Examples
///
/// ```
/// use luigi_cli::{arguments::StatsFilterArguments, commands::reading::attempt_filter};
///
/// let filters = StatsFilterArguments { mode: None, category: None, plan: None, target: None };
/// assert_eq!(attempt_filter(&filters), luigi_app::reading::AttemptFilter::default());
/// ```
#[must_use]
pub fn attempt_filter(filters: &StatsFilterArguments) -> AttemptFilter {
    AttemptFilter {
        execution_mode: filters
            .mode
            .map(crate::arguments::ModeFilter::execution_mode),
        category: filters.category.clone(),
        plan: filters.plan.clone(),
        target: filters.target.clone(),
    }
}

/// The repository filter of `--mode`, `--category`, `--plan` and `--target`.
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
    attempt_filter(filters).stats_filter()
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

/// Connects with `LUIGI_DATABASE_URL`, checks the schema as `luigi doctor` does, and runs `read`
/// on the PostgreSQL event log.
///
/// # Errors
///
/// [`ReadCommandError::Setup`] when no database is configured or it is not ready, or the error
/// of `read`.
pub(crate) fn read_events_from_database<T, Read, Reading>(
    context: &CliContext<'_>,
    read: Read,
) -> Result<T, ReadCommandError>
where
    Read: FnOnce(PgRunRepository) -> Reading,
    Reading: Future<Output = Result<T, ReadCommandError>>,
{
    ready_pool(context)
        .map(PgRunRepository::new)
        .and_then(|repository| context.runtime.block_on(read(repository)))
}

/// Connects with `LUIGI_DATABASE_URL`, checks the schema as `luigi doctor` does, and runs `read`
/// on the PostgreSQL stats repository and triage store (ADR-0066 b).
///
/// # Errors
///
/// [`ReadCommandError::Setup`] when no database is configured or it is not ready, or the error
/// of `read`.
pub(crate) fn read_with_triage<T, Read, Reading>(
    context: &CliContext<'_>,
    read: Read,
) -> Result<T, ReadCommandError>
where
    Read: FnOnce(PgStatsRepository, PgFindingTriage) -> Reading,
    Reading: Future<Output = Result<T, ReadCommandError>>,
{
    ready_pool(context).and_then(|pool| {
        context.runtime.block_on(read(
            PgStatsRepository::new(pool.clone()),
            PgFindingTriage::new(pool),
        ))
    })
}

/// Connects to the configured database and checks that it is ready, as `luigi run` does.
fn connect(context: &CliContext<'_>) -> Result<PgStatsRepository, ReadCommandError> {
    ready_pool(context).map(PgStatsRepository::new)
}

/// The pool of the configured database, checked as `luigi doctor` checks it.
pub(crate) fn ready_pool(context: &CliContext<'_>) -> Result<StorePool, ReadCommandError> {
    read_config(context.environment)
        .and_then(|config| context.runtime.block_on(connect_for_reading(&config)))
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
    use luigi_core::ports::stats_repository::StatsRepositoryError;

    use super::*;
    use crate::arguments::ModeFilter;

    #[test]
    fn read_window_and_attempt_filter_when_flags_are_given_keep_every_flag() {
        // Arrange
        let window = WindowArguments {
            run: None,
            since: Some("1d".parse().unwrap()),
            until: Some("1h".parse().unwrap()),
        };
        let filters = StatsFilterArguments {
            mode: Some(ModeFilter::Live),
            category: Some("21-ai-ml-llm".parse().unwrap()),
            plan: None,
            target: None,
        };

        // Act
        let read = read_window(&window);
        let filter = attempt_filter(&filters);

        // Assert
        assert_eq!(read.since, window.since);
        assert_eq!(read.until, window.until);
        assert_eq!(read.run, None);
        assert_eq!(
            filter.execution_mode,
            Some(luigi_core::execution::mode::ExecutionMode::Live)
        );
        assert_eq!(filter.category, filters.category);
        assert_eq!(stats_filter(&filters), filter.stats_filter());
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
