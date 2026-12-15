//! `luigi db migrate` and the `database` check of `luigi doctor` (ADR-0012).
//!
//! The database comes from `LUIGI_DATABASE_URL`, with the password optionally kept apart in
//! `LUIGI_DATABASE_PASSWORD`. The config file has no `database.url` yet, so the environment is the
//! only source for now. Neither the URL nor the password is ever printed.

use std::{io::Write, time::Duration};

use luigi_sandbox::preflight::report::{CheckId, CheckStatus, PreflightCheck};
use luigi_store::{
    config::{PoolSettings, StoreConfig},
    doctor::{DoctorReport, doctor_check},
    error::StoreError,
    pool::connect,
    schema::{MigrationReport, migrate},
};
use tokio::runtime::Runtime;

use crate::{
    arguments::MigrateArguments,
    commands::{CHECK_FAILED, CliContext, Environment, ExitStatusCode, SUCCESS},
    output::{OutputError, render_migration},
};

/// What the `database` check needs, shown on the "Needs" line.
pub const DATABASE_REQUIREMENT: &str = "PostgreSQL 17 or newer, migrated by this Luigi version, \
                                        with the roles luigi_app, luigi_migrator and luigi_readonly";

/// The fix shown when no database is configured.
pub const NOT_CONFIGURED_FIX: &str = "Set LUIGI_DATABASE_URL (for development: \
                                      postgres://luigi@localhost:5432/luigi with `docker compose up \
                                      -d postgres`), then run `luigi db migrate`.";

/// How long the CLI waits for a database session before it reports the database as unreachable.
pub const CLI_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

/// Builds the connection settings from the environment, with a small pool for one command.
pub(crate) fn store_config(environment: Environment<'_>) -> Result<StoreConfig, StoreError> {
    StoreConfig::from_sources(environment, None).map(|config| {
        config.with_pool_settings(PoolSettings {
            max_connections: 2,
            min_connections: 1,
            acquire_timeout: CLI_ACQUIRE_TIMEOUT,
            ..PoolSettings::default()
        })
    })
}

/// Where the database is, as `host:port/database`, without user name or password.
///
/// # Examples
///
/// ```
/// use luigi_cli::commands::database::location;
/// use luigi_store::config::StoreConfig;
/// use secrecy::SecretString;
///
/// let config = StoreConfig::from_url(&SecretString::from("postgres://app:pw@localhost:5433/runs"))?;
/// assert_eq!(location(&config), "localhost:5433/runs");
/// # Ok::<(), luigi_store::error::StoreError>(())
/// ```
#[must_use]
pub fn location(config: &StoreConfig) -> String {
    format!(
        "{}:{}/{}",
        config.host(),
        config.port(),
        config.database().unwrap_or_else(|| config.username())
    )
}

/// Turns an error message into a "Fix" line: a capital first letter and a final full stop.
///
/// # Examples
///
/// ```
/// use luigi_cli::commands::database::as_fix;
///
/// assert_eq!(as_fix("run `luigi db migrate`"), "Run `luigi db migrate`.");
/// assert_eq!(as_fix("upgrade the server."), "Upgrade the server.");
/// ```
#[must_use]
pub fn as_fix(message: &str) -> String {
    let first_length = message.chars().next().map_or(0, char::len_utf8);
    let (first, rest) = message.split_at(first_length);
    format!("{}{}.", first.to_uppercase(), rest.trim_end_matches('.'))
}

/// The `database` check when the database could be read.
///
/// It passes when the server is PostgreSQL 17 or newer, the schema is at the migration this
/// binary expects and the three Luigi roles exist. Otherwise it fails, and the fix lists what to
/// do for every problem.
///
/// # Examples
///
/// ```
/// use luigi_cli::commands::database::check_from_report;
/// use luigi_sandbox::preflight::report::CheckStatus;
/// use luigi_store::doctor::DoctorReport;
///
/// let report = DoctorReport {
///     server_version: "17.2".to_owned(),
///     server_version_num: 170_002,
///     applied_migration: 0,
///     expected_migration: 7,
///     present_roles: vec![],
///     is_tls_active: false,
/// };
/// let check = check_from_report("localhost:5432/luigi", &report);
/// assert_eq!(check.status, CheckStatus::Fail);
/// assert!(check.fix.unwrap().contains("luigi db migrate"));
/// ```
#[must_use]
pub fn check_from_report(location: &str, report: &DoctorReport) -> PreflightCheck {
    let tls = if report.is_tls_active {
        "TLS on"
    } else {
        "TLS off"
    };
    let problems = report.problems();
    if problems.is_empty() {
        return PreflightCheck::pass(
            CheckId::Database,
            format!(
                "PostgreSQL {} at {location}, schema at migration {}, roles present, {tls}",
                report.server_version, report.applied_migration
            ),
        );
    }
    let fixes: Vec<String> = problems
        .iter()
        .map(|problem| as_fix(&problem.to_string()))
        .collect();
    PreflightCheck::problem(
        CheckId::Database,
        CheckStatus::Fail,
        format!(
            "PostgreSQL {} at {location} is not ready for Luigi ({tls})",
            report.server_version
        ),
        DATABASE_REQUIREMENT,
        fixes.join(" "),
    )
}

/// The `database` check of `luigi doctor`.
///
/// No database configured is a warning, because the host itself is fine. Invalid settings, an
/// unreachable server and an unready database are failures. The check opens one session, reads
/// the server version, migration level, roles and TLS state, and changes nothing.
///
/// # Examples
///
/// ```
/// use luigi_cli::commands::database::database_check;
/// use luigi_sandbox::preflight::report::CheckStatus;
///
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
/// let check = database_check(&|_| None, &runtime);
/// assert_eq!(check.status, CheckStatus::Warn);
/// # Ok::<(), std::io::Error>(())
/// ```
#[must_use]
pub fn database_check(environment: Environment<'_>, runtime: &Runtime) -> PreflightCheck {
    match store_config(environment) {
        Ok(config) => runtime.block_on(check_configured_database(&config)),
        Err(StoreError::MissingDatabaseUrl) => PreflightCheck::problem(
            CheckId::Database,
            CheckStatus::Warn,
            "no database configured, so it was not checked",
            DATABASE_REQUIREMENT,
            NOT_CONFIGURED_FIX,
        ),
        Err(error) => PreflightCheck::problem(
            CheckId::Database,
            CheckStatus::Fail,
            "the database settings are invalid",
            DATABASE_REQUIREMENT,
            as_fix(&error.to_string()),
        ),
    }
}

/// Connects, reads the database state and closes the session again.
async fn check_configured_database(config: &StoreConfig) -> PreflightCheck {
    let location = location(config);
    let pool = match connect(config).await {
        Ok(pool) => pool,
        Err(error) => {
            return PreflightCheck::problem(
                CheckId::Database,
                CheckStatus::Fail,
                format!("cannot connect to PostgreSQL at {location}"),
                DATABASE_REQUIREMENT,
                as_fix(&error.to_string()),
            );
        }
    };
    let checked = doctor_check(&pool).await;
    pool.close().await;
    match checked {
        Ok(report) => check_from_report(&location, &report),
        Err(error) => PreflightCheck::problem(
            CheckId::Database,
            CheckStatus::Fail,
            format!("cannot read the database state at {location}"),
            DATABASE_REQUIREMENT,
            as_fix(&error.to_string()),
        ),
    }
}

/// Applies every migration this binary knows that the database lacks, and prints what it did.
///
/// Required role: `admin` (ADR-0027; see [`crate::roles`]). It connects with the configured
/// credentials, which must be those of the database owner (the first migration creates the
/// Luigi roles, so it needs `CREATEROLE`). Migrations only move forward (ADR-0035); running it
/// again on an up-to-date database changes nothing. Errors go to `err` with exit code 1.
///
/// # Errors
///
/// Returns [`OutputError`] when writing the result or the error message fails.
///
/// # Examples
///
/// ```
/// use luigi_cli::arguments::{MigrateArguments, OutputFormat};
/// use luigi_cli::commands::{CliContext, database::run_db_migrate};
/// use luigi_sandbox::preflight::host_probe::{HostProbe, SystemHostProbe};
///
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
/// let make_probe = |_boot_canary: bool| -> Box<dyn HostProbe> {
///     Box::new(SystemHostProbe::new(".".into()))
/// };
/// let context = CliContext {
///     make_probe: &make_probe,
///     environment: &|_| None,
///     runtime: &runtime,
///     interrupt: &luigi_cli::commands::ctrl_c,
///     progress_sink: &luigi_cli::progress::ProgressSink::stderr,
/// };
/// let (mut out, mut err) = (Vec::new(), Vec::new());
/// let code = run_db_migrate(&MigrateArguments { format: OutputFormat::Table }, &context, &mut out, &mut err)?;
/// assert_eq!(code, 1);
/// assert!(String::from_utf8(err)?.contains("LUIGI_DATABASE_URL"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn run_db_migrate(
    arguments: &MigrateArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let migrated = store_config(context.environment).and_then(|config| {
        context
            .runtime
            .block_on(migrate_database(&config))
            .map(|report| (location(&config), report))
    });
    match migrated {
        Ok((location, report)) => {
            render_migration(&location, &report, arguments.format, out)?;
            Ok(SUCCESS)
        }
        Err(error) => {
            writeln!(err, "error: {error}")?;
            Ok(CHECK_FAILED)
        }
    }
}

/// Connects, migrates and closes the pool.
async fn migrate_database(config: &StoreConfig) -> Result<MigrationReport, StoreError> {
    let pool = connect(config).await?;
    let migrated = migrate(&pool).await;
    pool.close().await;
    migrated
}

#[cfg(test)]
mod tests {
    use luigi_store::schema::latest_known_migration_version;

    use super::*;

    fn runtime() -> Runtime {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
    }

    fn healthy_report() -> DoctorReport {
        DoctorReport {
            server_version: "17.2".to_owned(),
            server_version_num: 170_002,
            applied_migration: latest_known_migration_version(),
            expected_migration: latest_known_migration_version(),
            present_roles: vec![
                "luigi_app".to_owned(),
                "luigi_migrator".to_owned(),
                "luigi_readonly".to_owned(),
            ],
            is_tls_active: true,
        }
    }

    #[test]
    fn as_fix_when_message_is_empty_or_starts_with_a_wide_character_stays_well_formed() {
        assert_eq!(as_fix(""), ".");
        assert_eq!(as_fix("ébauche"), "Ébauche.");
    }

    #[test]
    fn location_when_database_is_not_named_uses_the_user_name() {
        let url = secrecy::SecretString::from("postgres://analyst@localhost");
        let config = StoreConfig::from_url(&url).unwrap();
        assert_eq!(location(&config), "localhost:5432/analyst");
    }

    #[test]
    fn check_from_report_when_healthy_passes_with_tls_state() {
        let check = check_from_report("db:5432/luigi", &healthy_report());
        assert_eq!(check.status, CheckStatus::Pass);
        assert_eq!(check.id, CheckId::Database);
        assert!(check.summary.ends_with("roles present, TLS on"));
        assert_eq!(check.fix, None);
    }

    #[test]
    fn check_from_report_when_everything_is_wrong_lists_every_fix() {
        let report = DoctorReport {
            server_version: "16.4".to_owned(),
            server_version_num: 160_004,
            applied_migration: 1,
            expected_migration: 7,
            present_roles: vec!["luigi_app".to_owned()],
            is_tls_active: false,
        };
        let check = check_from_report("localhost:5432/luigi", &report);
        assert_eq!(check.status, CheckStatus::Fail);
        assert_eq!(
            check.summary,
            "PostgreSQL 16.4 at localhost:5432/luigi is not ready for Luigi (TLS off)"
        );
        assert_eq!(
            check.fix.unwrap(),
            "PostgreSQL 16.4 is too old; Luigi needs PostgreSQL 17 or newer, so upgrade the \
             server. The database schema is at migration 1, but this Luigi needs 7; run `luigi \
             db migrate`. The database roles luigi_migrator, luigi_readonly are missing; run \
             `luigi db migrate` as the database owner."
        );
    }

    #[test]
    fn database_check_when_not_configured_warns_with_the_setup_fix() {
        let check = database_check(&|_| None, &runtime());
        assert_eq!(check.status, CheckStatus::Warn);
        assert_eq!(check.fix.as_deref(), Some(NOT_CONFIGURED_FIX));
    }

    #[test]
    fn database_check_when_remote_host_lacks_tls_fails_with_the_tls_fix() {
        let environment = |name: &str| {
            (name == "LUIGI_DATABASE_URL")
                .then(|| "postgres://luigi@db.example.com/luigi".to_owned())
        };
        let check = database_check(&environment, &runtime());
        assert_eq!(check.status, CheckStatus::Fail);
        assert_eq!(check.summary, "the database settings are invalid");
        assert!(check.fix.unwrap().contains("sslmode=verify-full"));
    }
}
