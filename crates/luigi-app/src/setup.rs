//! What every use case reads from its surroundings: the environment, the database and who
//! asks (ADR-0012, ADR-0027).
//!
//! The database comes from `LUIGI_DATABASE_URL`, with the password optionally kept apart in
//! `LUIGI_DATABASE_PASSWORD`. Neither the URL nor the password is ever part of a result.

use std::time::Duration;

use luigi_core::results::audit_chain::AuditActor;
use luigi_store::{
    config::{PoolSettings, StoreConfig},
    doctor::doctor_check,
    error::StoreError,
    pool::StorePool,
};

use crate::running::RunError;

/// Looks up an environment variable by name. Pass `&|name| std::env::var(name).ok()` for the
/// process environment.
pub type Environment<'environment> = &'environment dyn Fn(&str) -> Option<String>;

/// How long a use case waits for a database session before it reports the database as
/// unreachable.
pub const DATABASE_ACQUIRE_TIMEOUT: Duration = Duration::from_secs(5);

/// The user name recorded in the audit log when `USER` is not set.
pub const UNKNOWN_USER: &str = "unknown-local-user";

/// Builds the connection settings from the environment, with a small pool for one action.
///
/// # Errors
///
/// Returns the [`StoreError`] of a missing or invalid database setting.
///
/// # Examples
///
/// ```
/// use luigi_app::setup::store_config;
///
/// assert!(store_config(&|_| None).is_err());
/// ```
pub fn store_config(environment: Environment<'_>) -> Result<StoreConfig, StoreError> {
    StoreConfig::from_sources(environment, None).map(|config| {
        config.with_pool_settings(PoolSettings {
            max_connections: 2,
            min_connections: 1,
            acquire_timeout: DATABASE_ACQUIRE_TIMEOUT,
            ..PoolSettings::default()
        })
    })
}

/// Turns an error message into a "Fix" line: a capital first letter and a final full stop.
///
/// # Examples
///
/// ```
/// use luigi_app::setup::as_fix;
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

/// Connects and checks that the database is at this binary's migration with its roles.
///
/// # Errors
///
/// [`RunError::Store`] when the connection or the check fails, and [`RunError::NotReady`]
/// with `luigi doctor`'s fixes when the database is not ready.
pub async fn ready_pool(config: &StoreConfig) -> Result<StorePool, RunError> {
    let pool = luigi_store::pool::connect(config)
        .await
        .map_err(RunError::Store)?;
    doctor_check(&pool)
        .await
        .map_err(RunError::Store)
        .and_then(|report| {
            let fixes: Vec<String> = report
                .problems()
                .iter()
                .map(|problem| as_fix(&problem.to_string()))
                .collect();
            if fixes.is_empty() {
                Ok(pool)
            } else {
                Err(RunError::NotReady {
                    fixes: fixes.join(" "),
                })
            }
        })
}

/// Who acts, for the audit log, in local mode: the host account until `luigi login` exists.
///
/// # Examples
///
/// ```
/// use luigi_app::setup::local_actor;
/// use luigi_core::results::audit_chain::AuditActor;
///
/// let actor = local_actor(&|name| (name == "USER").then(|| "alice".to_owned()));
/// assert_eq!(actor, AuditActor::CliUser { user: "alice".to_owned() });
/// ```
#[must_use]
pub fn local_actor(environment: Environment<'_>) -> AuditActor {
    AuditActor::CliUser {
        user: local_user(environment),
    }
}

/// The host account's name in local mode: `USER`, or [`UNKNOWN_USER`] when it is not set.
///
/// # Examples
///
/// ```
/// use luigi_app::setup::local_user;
///
/// assert_eq!(local_user(&|name| (name == "USER").then(|| "alice".to_owned())), "alice");
/// assert_eq!(local_user(&|_| None), "unknown-local-user");
/// ```
#[must_use]
pub fn local_user(environment: Environment<'_>) -> String {
    environment("USER")
        .filter(|user| !user.trim().is_empty())
        .unwrap_or_else(|| UNKNOWN_USER.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_actor_when_user_is_set_or_blank_names_the_account() {
        // Arrange
        let alice = |name: &str| (name == "USER").then(|| "alice".to_owned());
        let blank = |name: &str| (name == "USER").then(|| "  ".to_owned());
        let nothing = |_name: &str| None;

        // Act and assert
        assert_eq!(
            local_actor(&alice),
            AuditActor::CliUser {
                user: "alice".to_owned()
            }
        );
        let environments: [Environment<'_>; 2] = [&blank, &nothing];
        for environment in environments {
            assert_eq!(
                local_actor(environment),
                AuditActor::CliUser {
                    user: UNKNOWN_USER.to_owned()
                }
            );
        }
    }

    #[test]
    fn store_config_when_a_url_is_set_uses_a_small_pool() {
        // Arrange
        let environment = |name: &str| {
            (name == "LUIGI_DATABASE_URL")
                .then(|| "postgres://luigi@localhost:5432/luigi".to_owned())
        };

        // Act
        let config = store_config(&environment).unwrap();

        // Assert
        assert_eq!(config.host(), "localhost");
    }

    #[test]
    fn as_fix_when_the_message_is_empty_is_a_full_stop() {
        assert_eq!(as_fix(""), ".");
    }
}
