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

#[cfg(test)]
mod tests {
    use super::{StoreError, query_failed};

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
}
