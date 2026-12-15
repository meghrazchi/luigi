//! The database part of `luigi doctor` (ADR-0012): server version, migration level, roles and
//! TLS.

use crate::{
    error::{StoreError, query_failed},
    pool::StorePool,
    schema::{applied_migration_versions, latest_known_migration_version},
};

/// The oldest supported server, as `server_version_num` (PostgreSQL 17.0).
pub const MINIMUM_SERVER_VERSION_NUM: i32 = 170_000;

/// The roles the first migration creates (ADR-0012).
pub const REQUIRED_ROLES: [&str; 3] = ["luigi_app", "luigi_migrator", "luigi_readonly"];

/// A problem `luigi doctor` reports about the database, with what to do next.
///
/// # Examples
///
/// ```
/// use luigi_store::doctor::DoctorProblem;
///
/// let problem = DoctorProblem::MigrationsBehind { applied: 0, expected: 20261215000006 };
/// assert!(problem.to_string().contains("luigi db migrate"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum DoctorProblem {
    /// The server is older than PostgreSQL 17.
    #[error(
        "PostgreSQL {found} is too old; Luigi needs PostgreSQL 17 or newer, so upgrade the server"
    )]
    UnsupportedServerVersion {
        /// The version the server reports.
        found: String,
    },
    /// The database lacks migrations this binary needs (0 means none applied).
    #[error(
        "the database schema is at migration {applied}, but this Luigi needs {expected}; run \
         `luigi db migrate`"
    )]
    MigrationsBehind {
        /// The newest applied migration.
        applied: i64,
        /// The newest migration built into this binary.
        expected: i64,
    },
    /// The database was migrated by a newer Luigi.
    #[error(
        "the database schema is at migration {applied}, newer than this Luigi knows ({expected}); \
         upgrade Luigi before using this database"
    )]
    MigrationsAhead {
        /// The newest applied migration.
        applied: i64,
        /// The newest migration built into this binary.
        expected: i64,
    },
    /// Some of the three Luigi roles do not exist.
    #[error(
        "the database roles {} are missing; run `luigi db migrate` as the database owner",
        missing.join(", ")
    )]
    MissingRoles {
        /// The missing role names.
        missing: Vec<String>,
    },
}

/// What the database check found.
///
/// # Examples
///
/// ```
/// use luigi_store::doctor::DoctorReport;
///
/// let report = DoctorReport {
///     server_version: "17.2".to_owned(),
///     server_version_num: 170_002,
///     applied_migration: luigi_store::schema::latest_known_migration_version(),
///     expected_migration: luigi_store::schema::latest_known_migration_version(),
///     present_roles: vec![
///         "luigi_app".to_owned(),
///         "luigi_migrator".to_owned(),
///         "luigi_readonly".to_owned(),
///     ],
///     is_tls_active: false,
/// };
/// assert!(report.is_healthy());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoctorReport {
    /// The server version as text, such as `17.2`.
    pub server_version: String,
    /// The server version as a number, such as `170002`.
    pub server_version_num: i32,
    /// The newest applied migration, 0 when none is applied.
    pub applied_migration: i64,
    /// The newest migration built into this binary.
    pub expected_migration: i64,
    /// Which of [`REQUIRED_ROLES`] exist, sorted.
    pub present_roles: Vec<String>,
    /// Whether this session uses TLS.
    pub is_tls_active: bool,
}

impl DoctorReport {
    /// Every problem in the report. Empty when the database is ready.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_store::doctor::{DoctorProblem, DoctorReport};
    ///
    /// let report = DoctorReport {
    ///     server_version: "16.4".to_owned(),
    ///     server_version_num: 160_004,
    ///     applied_migration: 0,
    ///     expected_migration: 1,
    ///     present_roles: vec![],
    ///     is_tls_active: false,
    /// };
    /// assert_eq!(report.problems().len(), 3);
    /// ```
    #[must_use]
    pub fn problems(&self) -> Vec<DoctorProblem> {
        let mut problems = Vec::new();
        if self.server_version_num < MINIMUM_SERVER_VERSION_NUM {
            problems.push(DoctorProblem::UnsupportedServerVersion {
                found: self.server_version.clone(),
            });
        }
        if self.applied_migration < self.expected_migration {
            problems.push(DoctorProblem::MigrationsBehind {
                applied: self.applied_migration,
                expected: self.expected_migration,
            });
        }
        if self.applied_migration > self.expected_migration {
            problems.push(DoctorProblem::MigrationsAhead {
                applied: self.applied_migration,
                expected: self.expected_migration,
            });
        }
        let missing = self.missing_roles();
        if !missing.is_empty() {
            problems.push(DoctorProblem::MissingRoles { missing });
        }
        problems
    }

    /// Which of [`REQUIRED_ROLES`] do not exist.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_store::doctor::DoctorReport;
    ///
    /// let report = DoctorReport {
    ///     server_version: "17.2".to_owned(),
    ///     server_version_num: 170_002,
    ///     applied_migration: 1,
    ///     expected_migration: 1,
    ///     present_roles: vec!["luigi_app".to_owned()],
    ///     is_tls_active: true,
    /// };
    /// assert_eq!(report.missing_roles(), ["luigi_migrator", "luigi_readonly"]);
    /// ```
    #[must_use]
    pub fn missing_roles(&self) -> Vec<String> {
        REQUIRED_ROLES
            .iter()
            .filter(|role| !self.present_roles.iter().any(|present| present == *role))
            .map(|role| (*role).to_owned())
            .collect()
    }

    /// Whether the database is ready for Luigi.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_store::doctor::DoctorReport;
    ///
    /// let report = DoctorReport {
    ///     server_version: "17.2".to_owned(),
    ///     server_version_num: 170_002,
    ///     applied_migration: 0,
    ///     expected_migration: 1,
    ///     present_roles: vec![],
    ///     is_tls_active: false,
    /// };
    /// assert!(!report.is_healthy());
    /// ```
    #[must_use]
    pub fn is_healthy(&self) -> bool {
        self.problems().is_empty()
    }
}

/// Reads the server version, the migration level, the Luigi roles and the TLS state of the
/// session. Works on a database that was never migrated, and as any of the three roles.
///
/// # Errors
///
/// Returns [`StoreError::Query`] when the database cannot be read.
///
/// # Examples
///
/// ```no_run
/// # async fn example(pool: luigi_store::pool::StorePool) -> Result<(), luigi_store::error::StoreError> {
/// let report = luigi_store::doctor::doctor_check(&pool).await?;
/// for problem in report.problems() {
///     eprintln!("{problem}");
/// }
/// # Ok(())
/// # }
/// ```
pub async fn doctor_check(pool: &StorePool) -> Result<DoctorReport, StoreError> {
    let (server_version, server_version_num, is_tls_active, present_roles): (
        String,
        i32,
        bool,
        Vec<String>,
    ) = sqlx::query_as(
        "SELECT current_setting('server_version'), \
                current_setting('server_version_num')::integer, \
                coalesce((SELECT ssl FROM pg_catalog.pg_stat_ssl WHERE pid = pg_backend_pid()), false), \
                (SELECT coalesce(array_agg(rolname::text ORDER BY rolname), '{}') \
                 FROM pg_catalog.pg_roles WHERE rolname = ANY($1))",
    )
    .bind(REQUIRED_ROLES.as_slice())
    .fetch_one(pool.as_pg_pool())
    .await
    .map_err(query_failed("reading the server version and roles"))?;
    let applied = applied_migration_versions(pool).await?;
    Ok(DoctorReport {
        server_version,
        server_version_num,
        applied_migration: applied.last().copied().unwrap_or_default(),
        expected_migration: latest_known_migration_version(),
        present_roles,
        is_tls_active,
    })
}

#[cfg(test)]
mod tests {
    use super::{DoctorProblem, DoctorReport, REQUIRED_ROLES};

    fn healthy_report() -> DoctorReport {
        DoctorReport {
            server_version: "17.2".to_owned(),
            server_version_num: 170_002,
            applied_migration: 5,
            expected_migration: 5,
            present_roles: REQUIRED_ROLES
                .iter()
                .map(|role| (*role).to_owned())
                .collect(),
            is_tls_active: false,
        }
    }

    #[test]
    fn problems_of_healthy_report_are_empty() {
        // Arrange
        let report = healthy_report();

        // Act
        let problems = report.problems();

        // Assert
        assert_eq!(problems, []);
        assert!(report.is_healthy());
    }

    #[test]
    fn problems_with_old_server_report_unsupported_version() {
        // Arrange
        let report = DoctorReport {
            server_version: "16.4".to_owned(),
            server_version_num: 160_004,
            ..healthy_report()
        };

        // Act
        let problems = report.problems();

        // Assert
        assert_eq!(
            problems,
            [DoctorProblem::UnsupportedServerVersion {
                found: "16.4".to_owned()
            }]
        );
    }

    #[test]
    fn problems_with_older_schema_report_migrations_behind() {
        // Arrange
        let report = DoctorReport {
            applied_migration: 3,
            ..healthy_report()
        };

        // Act
        let problems = report.problems();

        // Assert
        assert_eq!(
            problems,
            [DoctorProblem::MigrationsBehind {
                applied: 3,
                expected: 5
            }]
        );
        assert!(problems[0].to_string().contains("luigi db migrate"));
    }

    #[test]
    fn problems_with_newer_schema_report_migrations_ahead() {
        // Arrange
        let report = DoctorReport {
            applied_migration: 9,
            ..healthy_report()
        };

        // Act
        let problems = report.problems();

        // Assert
        assert_eq!(
            problems,
            [DoctorProblem::MigrationsAhead {
                applied: 9,
                expected: 5
            }]
        );
        assert!(problems[0].to_string().contains("upgrade Luigi"));
    }

    #[test]
    fn problems_with_missing_role_name_it() {
        // Arrange
        let report = DoctorReport {
            present_roles: vec!["luigi_app".to_owned()],
            ..healthy_report()
        };

        // Act
        let problems = report.problems();

        // Assert
        assert_eq!(
            problems,
            [DoctorProblem::MissingRoles {
                missing: vec!["luigi_migrator".to_owned(), "luigi_readonly".to_owned()]
            }]
        );
        assert!(
            problems[0]
                .to_string()
                .contains("luigi_migrator, luigi_readonly")
        );
    }

    #[test]
    fn display_of_unsupported_version_names_the_minimum() {
        // Arrange
        let problem = DoctorProblem::UnsupportedServerVersion {
            found: "15.1".to_owned(),
        };

        // Act
        let message = problem.to_string();

        // Assert
        assert!(message.contains("PostgreSQL 17 or newer"));
    }
}
