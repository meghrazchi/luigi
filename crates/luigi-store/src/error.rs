//! Errors of the PostgreSQL store.
//!
//! No variant ever carries the database URL or the password (ADR-0012), so an error can be
//! logged or shown as it is.

/// Everything that can go wrong while configuring, connecting to or maintaining the database.
///
/// Each message ends with what to do next.
///
/// # Examples
///
/// ```
/// use luigi_store::error::StoreError;
///
/// let error = StoreError::TlsRequired { host: "db.example.com".to_owned() };
/// assert!(error.to_string().contains("sslmode=verify-full"));
/// ```
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum StoreError {
    /// Neither `LUIGI_DATABASE_URL` nor the config file names a database.
    #[error(
        "no database is configured; set LUIGI_DATABASE_URL or `database.url` in the config file \
         (for development: postgres://luigi@localhost:5432/luigi with `docker compose up -d postgres`)"
    )]
    MissingDatabaseUrl,
    /// The database URL could not be parsed. The URL itself is never repeated in the message.
    #[error(
        "the database URL is not a valid PostgreSQL URL; use the form \
         postgres://user@host:port/database and check LUIGI_DATABASE_URL"
    )]
    InvalidDatabaseUrl,
    /// A database host that is not local was configured without verified TLS.
    #[error(
        "the database host `{host}` is not local, so TLS with certificate and host name checks is \
         required; add `sslmode=verify-full` (and `sslrootcert=<file>` for a private CA) to the \
         database URL"
    )]
    TlsRequired {
        /// The configured host name.
        host: String,
    },
    /// The pool settings contradict each other.
    #[error("the database pool settings are invalid: {reason}; fix them in the config file")]
    InvalidPoolSettings {
        /// What is wrong.
        reason: &'static str,
    },
    /// The first connection to the server failed.
    #[error(
        "could not connect to PostgreSQL at {host}:{port}: {source}; check that the server is \
         running (`docker compose up -d postgres` for development) and that the user name, \
         password and TLS settings are right"
    )]
    Connect {
        /// The configured host name.
        host: String,
        /// The configured port.
        port: u16,
        /// The driver error.
        #[source]
        source: sqlx::Error,
    },
    /// Applying the migrations failed.
    #[error(
        "applying the database migrations failed: {source}; run `luigi db migrate` as the \
         database owner (the first migration needs CREATEROLE) and check the server log"
    )]
    Migrate {
        /// The migration error.
        #[source]
        source: sqlx::migrate::MigrateError,
    },
    /// A statement failed.
    #[error(
        "{operation} failed: {source}; check that the database is reachable and migrated \
         (`luigi db migrate`)"
    )]
    Query {
        /// What the store was doing.
        operation: &'static str,
        /// The driver error.
        #[source]
        source: sqlx::Error,
    },
}

/// Builds the error mapper for a failed statement, for use with `map_err`.
pub(crate) fn query_failed(operation: &'static str) -> impl FnOnce(sqlx::Error) -> StoreError {
    move |source| StoreError::Query { operation, source }
}

// How the repository adapters read a driver error: worth a retry, a missing monthly partition,
// or a statement the database rejected for good.

/// SQLSTATE codes and classes after which the same call may succeed: connection exceptions (08),
/// serialization failures and deadlocks (40), insufficient resources (53), operator intervention
/// such as a statement timeout or a server shutdown (57), lock timeouts (55P03) and a session
/// that landed on a read-only standby after a failover (25006).
const TRANSIENT_SQLSTATES: [&str; 6] = ["08", "40", "53", "57", "55P03", "25006"];

/// SQLSTATE of a check violation, which PostgreSQL also raises for a row without a partition.
const CHECK_VIOLATION: &str = "23514";

/// What a failed statement means for the caller.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Failure {
    /// The store could not be reached or gave up for now; retrying may succeed.
    Transient(String),
    /// A row fell into a month that has no partition yet.
    MissingPartition(String),
    /// The database rejected the statement; retrying the same call fails again.
    Rejected(String),
}

/// Classifies a driver error.
pub(crate) fn classify(error: &sqlx::Error) -> Failure {
    let Some(database_error) = error.as_database_error() else {
        return match error {
            sqlx::Error::Io(_)
            | sqlx::Error::Tls(_)
            | sqlx::Error::Protocol(_)
            | sqlx::Error::PoolTimedOut
            | sqlx::Error::PoolClosed
            | sqlx::Error::WorkerCrashed => Failure::Transient(error.to_string()),
            _ => Failure::Rejected(error.to_string()),
        };
    };
    let code = database_error.code().unwrap_or_default().into_owned();
    let detail = format!("SQLSTATE {code}: {}", database_error.message());
    if code == CHECK_VIOLATION && database_error.constraint().is_none() {
        return Failure::MissingPartition(detail);
    }
    if TRANSIENT_SQLSTATES
        .iter()
        .any(|prefix| code.starts_with(prefix))
    {
        return Failure::Transient(detail);
    }
    Failure::Rejected(detail)
}

/// The name of the constraint a database error names, if any.
pub(crate) fn violated_constraint(error: &sqlx::Error) -> Option<&str> {
    error
        .as_database_error()
        .and_then(sqlx::error::DatabaseError::constraint)
}

#[cfg(test)]
mod tests {
    use sqlx::error::{DatabaseError, ErrorKind};

    use super::{Failure, StoreError, classify, query_failed, violated_constraint};
    use crate::test_doubles::{FakeDatabaseError, database_error};

    #[test]
    fn query_failed_with_driver_error_keeps_operation() {
        // Arrange
        let mapper = query_failed("reading the roles");

        // Act
        let error = mapper(sqlx::Error::PoolClosed);

        // Assert
        assert!(matches!(
            error,
            StoreError::Query {
                operation: "reading the roles",
                ..
            }
        ));
    }

    #[test]
    fn display_of_missing_url_names_the_variable() {
        // Arrange
        let error = StoreError::MissingDatabaseUrl;

        // Act
        let message = error.to_string();

        // Assert
        assert!(message.contains("LUIGI_DATABASE_URL"));
    }

    #[test]
    fn classify_when_connection_or_pool_fails_is_transient() {
        // Arrange
        let errors = [
            sqlx::Error::Io(std::io::Error::other("reset")),
            sqlx::Error::Tls("handshake".into()),
            sqlx::Error::Protocol("unexpected message".to_owned()),
            sqlx::Error::PoolTimedOut,
            sqlx::Error::PoolClosed,
            sqlx::Error::WorkerCrashed,
            database_error(Some("08006"), None),
            database_error(Some("40001"), None),
            database_error(Some("57014"), None),
            database_error(Some("55P03"), None),
        ];

        // Act
        let failures: Vec<Failure> = errors.iter().map(classify).collect();

        // Assert
        assert!(
            failures
                .iter()
                .all(|failure| matches!(failure, Failure::Transient(_))),
            "{failures:?}"
        );
    }

    #[test]
    fn classify_when_check_violation_has_no_constraint_is_missing_partition() {
        // Arrange
        let error = database_error(Some("23514"), None);

        // Act
        let failure = classify(&error);

        // Assert
        assert_eq!(
            failure,
            Failure::MissingPartition("SQLSTATE 23514: fake database error".to_owned())
        );
    }

    #[test]
    fn classify_when_statement_is_refused_is_rejected() {
        // Arrange
        let errors = [
            database_error(Some("23514"), Some("runs_profile_check")),
            database_error(Some("42501"), None),
            database_error(None, None),
            sqlx::Error::RowNotFound,
        ];

        // Act
        let failures: Vec<Failure> = errors.iter().map(classify).collect();

        // Assert
        assert!(
            failures
                .iter()
                .all(|failure| matches!(failure, Failure::Rejected(_))),
            "{failures:?}"
        );
    }

    #[test]
    fn violated_constraint_when_database_names_one_returns_it() {
        // Arrange
        let named = database_error(Some("23505"), Some("event_ids_run_sequence_unique"));

        // Act
        let constraint = violated_constraint(&named);

        // Assert
        assert_eq!(constraint, Some("event_ids_run_sequence_unique"));
        assert_eq!(violated_constraint(&sqlx::Error::PoolClosed), None);
        let fake = FakeDatabaseError {
            code: None,
            constraint: None,
        };
        assert_eq!(fake.to_string(), "fake database error");
        assert!(matches!(fake.kind(), ErrorKind::Other));
        let mut boxed: Box<FakeDatabaseError> = Box::new(fake);
        assert_eq!(boxed.as_error_mut().to_string(), "fake database error");
        assert_eq!(boxed.as_error().to_string(), "fake database error");
        assert_eq!(boxed.into_error().to_string(), "fake database error");
    }
}
