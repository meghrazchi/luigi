//! Database connection settings (ADR-0012).
//!
//! The URL comes from `LUIGI_DATABASE_URL` or the config file, and the password may come
//! separately from `LUIGI_DATABASE_PASSWORD` (or the OS keychain, through the caller). Secrets
//! are held in [`SecretString`] while they travel and are never printed: [`StoreConfig`] has a
//! hand-written `Debug` that leaves them out. A host that is not local needs
//! `sslmode=verify-full`.

use std::{fmt, str::FromStr, time::Duration};

use secrecy::{ExposeSecret, SecretString};
use sqlx::postgres::{PgConnectOptions, PgSslMode};

use crate::error::StoreError;

/// The environment variable that holds the database URL.
pub const DATABASE_URL_VARIABLE: &str = "LUIGI_DATABASE_URL";

/// The environment variable that may hold the database password, kept out of the URL.
pub const DATABASE_PASSWORD_VARIABLE: &str = "LUIGI_DATABASE_PASSWORD";

/// The application name every Luigi session reports to the server (`pg_stat_activity`).
pub const APPLICATION_NAME: &str = "luigi";

/// Host names that count as the local machine, where TLS is optional.
const LOCAL_HOSTS: [&str; 4] = ["localhost", "127.0.0.1", "::1", "[::1]"];

/// Pool size and per-session time limits.
///
/// The time limits are sent as session settings on every connection, on top of the per-role
/// defaults that the first migration sets.
///
/// # Examples
///
/// ```
/// use luigi_store::config::PoolSettings;
///
/// let settings = PoolSettings { max_connections: 4, ..PoolSettings::default() };
/// assert!(settings.validate().is_ok());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PoolSettings {
    /// The most connections the pool opens.
    pub max_connections: u32,
    /// The connections the pool keeps open even when idle.
    pub min_connections: u32,
    /// How long a caller waits for a free connection.
    pub acquire_timeout: Duration,
    /// The longest a single statement may run (`statement_timeout`). Zero disables it.
    pub statement_timeout: Duration,
    /// How long a session may sit idle inside a transaction
    /// (`idle_in_transaction_session_timeout`). Zero disables it.
    pub idle_in_transaction_session_timeout: Duration,
}

impl Default for PoolSettings {
    fn default() -> Self {
        Self {
            max_connections: 16,
            min_connections: 1,
            acquire_timeout: Duration::from_secs(10),
            statement_timeout: Duration::from_secs(30),
            idle_in_transaction_session_timeout: Duration::from_secs(60),
        }
    }
}

impl PoolSettings {
    /// Checks that the settings make sense together.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidPoolSettings`] when `max_connections` is zero or smaller
    /// than `min_connections`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_store::config::PoolSettings;
    ///
    /// let settings = PoolSettings { max_connections: 0, ..PoolSettings::default() };
    /// assert!(settings.validate().is_err());
    /// ```
    pub const fn validate(&self) -> Result<(), StoreError> {
        if self.max_connections == 0 {
            return Err(StoreError::InvalidPoolSettings {
                reason: "max_connections must be at least 1",
            });
        }
        if self.min_connections > self.max_connections {
            return Err(StoreError::InvalidPoolSettings {
                reason: "min_connections must not exceed max_connections",
            });
        }
        Ok(())
    }
}

/// Where and how to connect to PostgreSQL.
///
/// Built from a URL; the password can also be added on its own. The `Debug` output never
/// shows the password.
///
/// # Examples
///
/// ```
/// use luigi_store::config::StoreConfig;
/// use secrecy::SecretString;
///
/// let url = SecretString::from("postgres://luigi:s3cret@localhost:5432/luigi");
/// let config = StoreConfig::from_url(&url)?;
/// assert_eq!(config.host(), "localhost");
/// assert!(!format!("{config:?}").contains("s3cret"));
/// # Ok::<(), luigi_store::error::StoreError>(())
/// ```
#[derive(Clone)]
pub struct StoreConfig {
    connect_options: PgConnectOptions,
    pool_settings: PoolSettings,
}

impl StoreConfig {
    /// Parses a `postgres://` URL.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::InvalidDatabaseUrl`] when the URL cannot be parsed, and
    /// [`StoreError::TlsRequired`] when the host is not local and the URL does not ask for
    /// `sslmode=verify-full`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_store::{config::StoreConfig, error::StoreError};
    /// use secrecy::SecretString;
    ///
    /// let remote = SecretString::from("postgres://luigi@db.example.com/luigi");
    /// assert!(matches!(StoreConfig::from_url(&remote), Err(StoreError::TlsRequired { .. })));
    ///
    /// let verified =
    ///     SecretString::from("postgres://luigi@db.example.com/luigi?sslmode=verify-full");
    /// assert!(StoreConfig::from_url(&verified)?.has_verified_tls());
    /// # Ok::<(), StoreError>(())
    /// ```
    pub fn from_url(url: &SecretString) -> Result<Self, StoreError> {
        // The parse error is dropped on purpose: it may quote parts of the URL.
        let connect_options = PgConnectOptions::from_str(url.expose_secret())
            .map_err(|_parse_error| StoreError::InvalidDatabaseUrl)?;
        let config = Self {
            connect_options,
            pool_settings: PoolSettings::default(),
        };
        if !config.is_local_host() && !config.has_verified_tls() {
            return Err(StoreError::TlsRequired {
                host: config.host().to_owned(),
            });
        }
        Ok(config)
    }

    /// Builds the settings from the environment and the config file.
    ///
    /// `LUIGI_DATABASE_URL` wins over `config_file_url`. When `LUIGI_DATABASE_PASSWORD` is set,
    /// it replaces any password in the URL. `environment` looks a variable up; pass
    /// `&|name| std::env::var(name).ok()` for the process environment.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::MissingDatabaseUrl`] when neither source names a database, and
    /// the errors of [`StoreConfig::from_url`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_store::config::StoreConfig;
    ///
    /// let environment = |name: &str| {
    ///     (name == "LUIGI_DATABASE_URL").then(|| "postgres://luigi@localhost/luigi".to_owned())
    /// };
    /// let config = StoreConfig::from_sources(&environment, None)?;
    /// assert_eq!(config.database(), Some("luigi"));
    /// # Ok::<(), luigi_store::error::StoreError>(())
    /// ```
    pub fn from_sources(
        environment: &dyn Fn(&str) -> Option<String>,
        config_file_url: Option<&SecretString>,
    ) -> Result<Self, StoreError> {
        let url = environment(DATABASE_URL_VARIABLE)
            .map(SecretString::from)
            .or_else(|| config_file_url.cloned())
            .ok_or(StoreError::MissingDatabaseUrl)?;
        let config = Self::from_url(&url)?;
        Ok(match environment(DATABASE_PASSWORD_VARIABLE) {
            Some(password) => config.with_password(&SecretString::from(password)),
            None => config,
        })
    }

    /// Sets the password, replacing any password from the URL.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_store::config::StoreConfig;
    /// use secrecy::SecretString;
    ///
    /// let url = SecretString::from("postgres://luigi@localhost/luigi");
    /// let config = StoreConfig::from_url(&url)?.with_password(&SecretString::from("hunter2"));
    /// assert!(!format!("{config:?}").contains("hunter2"));
    /// # Ok::<(), luigi_store::error::StoreError>(())
    /// ```
    #[must_use]
    pub fn with_password(self, password: &SecretString) -> Self {
        Self {
            connect_options: self.connect_options.password(password.expose_secret()),
            pool_settings: self.pool_settings,
        }
    }

    /// Replaces the pool settings.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_store::config::{PoolSettings, StoreConfig};
    /// use secrecy::SecretString;
    ///
    /// let url = SecretString::from("postgres://luigi@localhost/luigi");
    /// let settings = PoolSettings { max_connections: 2, ..PoolSettings::default() };
    /// let config = StoreConfig::from_url(&url)?.with_pool_settings(settings);
    /// assert_eq!(config.pool_settings().max_connections, 2);
    /// # Ok::<(), luigi_store::error::StoreError>(())
    /// ```
    #[must_use]
    pub fn with_pool_settings(self, pool_settings: PoolSettings) -> Self {
        Self {
            connect_options: self.connect_options,
            pool_settings,
        }
    }

    /// The configured host name (or socket directory).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_store::config::StoreConfig;
    /// use secrecy::SecretString;
    ///
    /// let config = StoreConfig::from_url(&SecretString::from("postgres://luigi@127.0.0.1/luigi"))?;
    /// assert_eq!(config.host(), "127.0.0.1");
    /// # Ok::<(), luigi_store::error::StoreError>(())
    /// ```
    #[must_use]
    pub fn host(&self) -> &str {
        self.connect_options.get_host()
    }

    /// The configured port.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_store::config::StoreConfig;
    /// use secrecy::SecretString;
    ///
    /// let config = StoreConfig::from_url(&SecretString::from("postgres://luigi@localhost:6543/luigi"))?;
    /// assert_eq!(config.port(), 6543);
    /// # Ok::<(), luigi_store::error::StoreError>(())
    /// ```
    #[must_use]
    pub fn port(&self) -> u16 {
        self.connect_options.get_port()
    }

    /// The configured database name, if the URL names one.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_store::config::StoreConfig;
    /// use secrecy::SecretString;
    ///
    /// let config = StoreConfig::from_url(&SecretString::from("postgres://luigi@localhost/stats"))?;
    /// assert_eq!(config.database(), Some("stats"));
    /// # Ok::<(), luigi_store::error::StoreError>(())
    /// ```
    #[must_use]
    pub fn database(&self) -> Option<&str> {
        self.connect_options.get_database()
    }

    /// The configured user name.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_store::config::StoreConfig;
    /// use secrecy::SecretString;
    ///
    /// let config = StoreConfig::from_url(&SecretString::from("postgres://analyst@localhost/luigi"))?;
    /// assert_eq!(config.username(), "analyst");
    /// # Ok::<(), luigi_store::error::StoreError>(())
    /// ```
    #[must_use]
    pub fn username(&self) -> &str {
        self.connect_options.get_username()
    }

    /// Whether the server runs on this machine (loopback address or Unix socket).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_store::config::StoreConfig;
    /// use secrecy::SecretString;
    ///
    /// let config = StoreConfig::from_url(&SecretString::from("postgres://luigi@[::1]/luigi"))?;
    /// assert!(config.is_local_host());
    /// # Ok::<(), luigi_store::error::StoreError>(())
    /// ```
    #[must_use]
    pub fn is_local_host(&self) -> bool {
        let host = self.host();
        self.connect_options.get_socket().is_some()
            || host.starts_with('/')
            || LOCAL_HOSTS.contains(&host)
    }

    /// Whether the connection requires TLS with certificate and host name checks
    /// (`sslmode=verify-full`).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_store::config::StoreConfig;
    /// use secrecy::SecretString;
    ///
    /// let config = StoreConfig::from_url(&SecretString::from("postgres://luigi@localhost/luigi"))?;
    /// assert!(!config.has_verified_tls());
    /// # Ok::<(), luigi_store::error::StoreError>(())
    /// ```
    #[must_use]
    pub fn has_verified_tls(&self) -> bool {
        matches!(self.connect_options.get_ssl_mode(), PgSslMode::VerifyFull)
    }

    /// The pool settings.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_store::config::{PoolSettings, StoreConfig};
    /// use secrecy::SecretString;
    ///
    /// let config = StoreConfig::from_url(&SecretString::from("postgres://luigi@localhost/luigi"))?;
    /// assert_eq!(config.pool_settings(), &PoolSettings::default());
    /// # Ok::<(), luigi_store::error::StoreError>(())
    /// ```
    #[must_use]
    pub const fn pool_settings(&self) -> &PoolSettings {
        &self.pool_settings
    }

    /// The driver options for one session: the URL settings plus the application name, the
    /// time limits and UTC as the session time zone (ADR-0043).
    pub(crate) fn session_connect_options(&self) -> PgConnectOptions {
        self.connect_options
            .clone()
            .application_name(APPLICATION_NAME)
            .options([
                (
                    "statement_timeout",
                    self.pool_settings.statement_timeout.as_millis().to_string(),
                ),
                (
                    "idle_in_transaction_session_timeout",
                    self.pool_settings
                        .idle_in_transaction_session_timeout
                        .as_millis()
                        .to_string(),
                ),
                ("timezone", "UTC".to_owned()),
            ])
    }
}

impl fmt::Debug for StoreConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("StoreConfig")
            .field("host", &self.host())
            .field("port", &self.port())
            .field("database", &self.database())
            .field("username", &self.username())
            .field("ssl_mode", &self.connect_options.get_ssl_mode())
            .field("password", &"<redacted>")
            .field("pool_settings", &self.pool_settings)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use secrecy::SecretString;

    use super::{
        DATABASE_PASSWORD_VARIABLE, DATABASE_URL_VARIABLE, PoolSettings, StoreConfig, StoreError,
    };

    const PASSWORD: &str = "correct-horse-battery-staple";

    fn url(text: &str) -> SecretString {
        SecretString::from(text)
    }

    #[test]
    fn from_url_with_garbage_is_invalid_and_does_not_echo_input() {
        // Arrange
        let garbage = url(&format!("not a url {PASSWORD}"));

        // Act
        let result = StoreConfig::from_url(&garbage);

        // Assert
        let error = result.unwrap_err();
        assert!(matches!(error, StoreError::InvalidDatabaseUrl));
        assert!(!error.to_string().contains(PASSWORD));
    }

    #[test]
    fn from_url_with_remote_host_without_tls_is_rejected() {
        // Arrange
        let remote = url(&format!(
            "postgres://luigi:{PASSWORD}@db.internal:5432/luigi"
        ));

        // Act
        let result = StoreConfig::from_url(&remote);

        // Assert
        let error = result.unwrap_err();
        assert!(matches!(&error, StoreError::TlsRequired { host } if host == "db.internal"));
        assert!(!error.to_string().contains(PASSWORD));
        assert!(!format!("{error:?}").contains(PASSWORD));
    }

    #[test]
    fn from_url_with_remote_host_and_require_mode_is_rejected() {
        // Arrange
        let remote = url("postgres://luigi@db.internal/luigi?sslmode=require");

        // Act
        let result = StoreConfig::from_url(&remote);

        // Assert
        assert!(matches!(result, Err(StoreError::TlsRequired { .. })));
    }

    #[test]
    fn from_url_with_remote_host_and_verify_full_is_accepted() {
        // Arrange
        let remote = url("postgres://luigi@db.internal/luigi?sslmode=verify-full");

        // Act
        let config = StoreConfig::from_url(&remote).unwrap();

        // Assert
        assert!(config.has_verified_tls());
        assert!(!config.is_local_host());
    }

    #[test]
    fn from_url_with_unix_socket_host_is_local() {
        // Arrange
        let socket = url("postgres://luigi@%2Fvar%2Frun%2Fpostgresql/luigi");

        // Act
        let config = StoreConfig::from_url(&socket).unwrap();

        // Assert
        assert!(config.is_local_host());
    }

    #[test]
    fn from_url_with_socket_parameter_is_local() {
        // Arrange
        let socket = url("postgres://luigi@db.internal/luigi?host=/var/run/postgresql");

        // Act
        let config = StoreConfig::from_url(&socket).unwrap();

        // Assert
        assert!(config.is_local_host());
    }

    #[test]
    fn debug_of_config_hides_password_from_url_and_from_override() {
        // Arrange
        let config = StoreConfig::from_url(&url(&format!(
            "postgres://luigi:{PASSWORD}@localhost:5432/luigi"
        )))
        .unwrap()
        .with_password(&SecretString::from(format!("{PASSWORD}-override")));

        // Act
        let rendered = format!("{config:?}");

        // Assert
        assert!(!rendered.contains(PASSWORD));
        assert!(rendered.contains("<redacted>"));
        assert!(rendered.contains("localhost"));
    }

    #[test]
    fn from_sources_without_any_url_is_missing() {
        // Arrange
        let environment = |_name: &str| None;

        // Act
        let result = StoreConfig::from_sources(&environment, None);

        // Assert
        assert!(matches!(result, Err(StoreError::MissingDatabaseUrl)));
    }

    #[test]
    fn from_sources_with_config_file_url_uses_it() {
        // Arrange
        let file_url = url("postgres://luigi@localhost/from_file");

        // Act
        let config = StoreConfig::from_sources(&|_name: &str| None, Some(&file_url)).unwrap();

        // Assert
        assert_eq!(config.database(), Some("from_file"));
    }

    #[test]
    fn from_sources_with_environment_url_wins_over_config_file() {
        // Arrange
        let file_url = url("postgres://luigi@localhost/from_file");
        let environment = |name: &str| {
            (name == DATABASE_URL_VARIABLE)
                .then(|| "postgres://luigi@localhost/from_env".to_owned())
        };

        // Act
        let config = StoreConfig::from_sources(&environment, Some(&file_url)).unwrap();

        // Assert
        assert_eq!(config.database(), Some("from_env"));
    }

    #[test]
    fn from_sources_with_password_variable_keeps_it_out_of_debug() {
        // Arrange
        let variables = [
            (DATABASE_URL_VARIABLE, "postgres://luigi@localhost/luigi"),
            (DATABASE_PASSWORD_VARIABLE, PASSWORD),
        ];
        let environment = |name: &str| {
            variables
                .iter()
                .find(|(variable, _value)| *variable == name)
                .map(|(_variable, value)| (*value).to_owned())
        };

        // Act
        let config = StoreConfig::from_sources(&environment, None).unwrap();

        // Assert
        assert!(!format!("{config:?}").contains(PASSWORD));
        assert_eq!(config.username(), "luigi");
    }

    #[test]
    fn from_sources_with_invalid_url_is_invalid() {
        // Arrange
        let environment = |name: &str| {
            (name == DATABASE_URL_VARIABLE)
                .then(|| "postgres://luigi@localhost:not-a-port/luigi".to_owned())
        };

        // Act
        let result = StoreConfig::from_sources(&environment, None);

        // Assert
        assert!(matches!(result, Err(StoreError::InvalidDatabaseUrl)));
    }

    #[test]
    fn session_connect_options_include_time_limits_and_utc() {
        // Arrange
        let settings = PoolSettings {
            statement_timeout: std::time::Duration::from_secs(5),
            ..PoolSettings::default()
        };
        let config = StoreConfig::from_url(&url("postgres://luigi@localhost/luigi"))
            .unwrap()
            .with_pool_settings(settings);

        // Act
        let options = config.session_connect_options();

        // Assert
        let rendered = options.get_options().unwrap();
        assert!(rendered.contains("statement_timeout=5000"));
        assert!(rendered.contains("idle_in_transaction_session_timeout=60000"));
        assert!(rendered.contains("timezone=UTC"));
        assert_eq!(options.get_application_name(), Some("luigi"));
    }

    #[test]
    fn validate_with_zero_max_connections_is_rejected() {
        // Arrange
        let settings = PoolSettings {
            max_connections: 0,
            min_connections: 0,
            ..PoolSettings::default()
        };

        // Act
        let result = settings.validate();

        // Assert
        assert!(matches!(
            result,
            Err(StoreError::InvalidPoolSettings { .. })
        ));
    }

    #[test]
    fn validate_with_min_above_max_is_rejected() {
        // Arrange
        let settings = PoolSettings {
            max_connections: 2,
            min_connections: 3,
            ..PoolSettings::default()
        };

        // Act
        let result = settings.validate();

        // Assert
        assert!(matches!(
            result,
            Err(StoreError::InvalidPoolSettings { reason }) if reason.contains("min_connections")
        ));
    }

    #[test]
    fn validate_with_defaults_is_accepted() {
        // Arrange
        let settings = PoolSettings::default();

        // Act
        let result = settings.validate();

        // Assert
        assert!(result.is_ok());
    }
}
