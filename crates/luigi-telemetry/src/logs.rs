//! Tracing setup: JSON or pretty logs with an environment-style filter (ADR-0021).
//!
//! [`build_subscriber`] is pure and writes to any `MakeWriter`, so tests capture logs without
//! global state. [`init_tracing`] installs it once per process, writing to standard error,
//! because standard output belongs to the CLI renderer. Timestamps are RFC 3339 in UTC
//! (ADR-0043).

use std::{fmt, str::FromStr};

use tracing::Subscriber;
use tracing_subscriber::{
    EnvFilter,
    fmt::{MakeWriter, writer::BoxMakeWriter},
    layer::SubscriberExt,
};

use crate::error::TelemetryError;

/// Environment variable with the log filter directives, for example `luigi_engine=debug,info`.
pub const LOG_FILTER_ENV_VAR: &str = "LUIGI_LOG";

/// Environment variable with the log format: `json` or `pretty`.
pub const LOG_FORMAT_ENV_VAR: &str = "LUIGI_LOG_FORMAT";

/// Filter used when none is configured.
pub const DEFAULT_FILTER_DIRECTIVES: &str = "info";

/// How log lines are written.
///
/// # Examples
///
/// ```
/// use luigi_telemetry::logs::LogFormat;
///
/// assert_eq!(LogFormat::default(), LogFormat::Json);
/// assert_eq!("pretty".parse::<LogFormat>()?, LogFormat::Pretty);
/// # Ok::<(), luigi_telemetry::error::TelemetryError>(())
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum LogFormat {
    /// One JSON object per line (the default, for machines and log stores).
    #[default]
    Json,
    /// Multi-line, human-readable output for local development.
    Pretty,
}

impl LogFormat {
    /// The lowercase name used in configuration.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_telemetry::logs::LogFormat;
    ///
    /// assert_eq!(LogFormat::Json.as_str(), "json");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Json => "json",
            Self::Pretty => "pretty",
        }
    }
}

impl fmt::Display for LogFormat {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for LogFormat {
    type Err = TelemetryError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text.trim().to_ascii_lowercase().as_str() {
            "json" => Ok(Self::Json),
            "pretty" => Ok(Self::Pretty),
            _ => Err(TelemetryError::UnknownLogFormat {
                value: text.to_owned(),
            }),
        }
    }
}

/// Tracing configuration.
///
/// # Examples
///
/// ```
/// use luigi_telemetry::logs::{LogFormat, TelemetryConfig};
///
/// let config = TelemetryConfig::default();
/// assert_eq!(config.format, LogFormat::Json);
/// assert_eq!(config.filter_directives, "info");
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TelemetryConfig {
    /// How log lines are written.
    pub format: LogFormat,
    /// `EnvFilter` directives, for example `info` or `luigi_engine=debug,info`.
    pub filter_directives: String,
}

impl Default for TelemetryConfig {
    fn default() -> Self {
        Self {
            format: LogFormat::default(),
            filter_directives: String::from(DEFAULT_FILTER_DIRECTIVES),
        }
    }
}

impl TelemetryConfig {
    /// Builds a configuration from the values of [`LOG_FILTER_ENV_VAR`] and
    /// [`LOG_FORMAT_ENV_VAR`]. Missing or blank values use the defaults.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::UnknownLogFormat`] when the format is not `json` or `pretty`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_telemetry::logs::{LogFormat, TelemetryConfig};
    ///
    /// let config = TelemetryConfig::from_environment_values(Some("debug"), Some("pretty"))?;
    /// assert_eq!(config.format, LogFormat::Pretty);
    /// assert_eq!(config.filter_directives, "debug");
    /// # Ok::<(), luigi_telemetry::error::TelemetryError>(())
    /// ```
    pub fn from_environment_values(
        filter_value: Option<&str>,
        format_value: Option<&str>,
    ) -> Result<Self, TelemetryError> {
        let filter_directives = filter_value
            .map(str::trim)
            .filter(|directives| !directives.is_empty())
            .unwrap_or(DEFAULT_FILTER_DIRECTIVES)
            .to_owned();
        let format = match format_value.map(str::trim) {
            Some(text) if !text.is_empty() => text.parse()?,
            Some(_) | None => LogFormat::default(),
        };
        Ok(Self {
            format,
            filter_directives,
        })
    }

    /// Reads [`LOG_FILTER_ENV_VAR`] and [`LOG_FORMAT_ENV_VAR`] from the process environment.
    ///
    /// # Errors
    ///
    /// Returns [`TelemetryError::UnknownLogFormat`] when the format is not `json` or `pretty`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_telemetry::logs::TelemetryConfig;
    ///
    /// let config = TelemetryConfig::from_environment();
    /// assert!(config.is_ok() || std::env::var("LUIGI_LOG_FORMAT").is_ok());
    /// ```
    pub fn from_environment() -> Result<Self, TelemetryError> {
        let filter_value = std::env::var(LOG_FILTER_ENV_VAR).ok();
        let format_value = std::env::var(LOG_FORMAT_ENV_VAR).ok();
        Self::from_environment_values(filter_value.as_deref(), format_value.as_deref())
    }
}

/// Keeps telemetry alive. Hold it until the process exits.
///
/// Logs are written synchronously today, so dropping the guard loses nothing; exporters added
/// later (OTLP, ADR-0021) flush when it is dropped.
///
/// # Examples
///
/// ```
/// use luigi_telemetry::logs::{LogFormat, TelemetryConfig, init_tracing};
///
/// let guard = init_tracing(&TelemetryConfig::default())?;
/// assert_eq!(guard.format(), LogFormat::Json);
/// # Ok::<(), luigi_telemetry::error::TelemetryError>(())
/// ```
#[derive(Debug)]
#[must_use = "hold the guard until the process exits"]
pub struct TelemetryGuard {
    format: LogFormat,
}

impl TelemetryGuard {
    /// The log format that was installed.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_telemetry::logs::{LogFormat, TelemetryConfig, init_tracing};
    ///
    /// let config = TelemetryConfig { format: LogFormat::Pretty, ..TelemetryConfig::default() };
    /// assert_eq!(init_tracing(&config)?.format(), LogFormat::Pretty);
    /// # Ok::<(), luigi_telemetry::error::TelemetryError>(())
    /// ```
    #[must_use]
    pub const fn format(&self) -> LogFormat {
        self.format
    }
}

/// A subscriber that can be installed globally or used for one scope.
pub type BoxedSubscriber = Box<dyn Subscriber + Send + Sync>;

/// Builds the subscriber for `config`, writing to `make_writer`.
///
/// JSON lines carry the current span and the whole span list, so every event shows its
/// `run_id`, `attempt_id` and step.
///
/// # Errors
///
/// Returns [`TelemetryError::InvalidFilter`] when the filter directives do not parse.
///
/// # Examples
///
/// ```
/// use luigi_telemetry::logs::{TelemetryConfig, build_subscriber};
///
/// let subscriber = build_subscriber(&TelemetryConfig::default(), std::io::sink)?;
/// tracing::subscriber::with_default(subscriber, || tracing::info!("hello"));
/// # Ok::<(), luigi_telemetry::error::TelemetryError>(())
/// ```
pub fn build_subscriber<W>(
    config: &TelemetryConfig,
    make_writer: W,
) -> Result<BoxedSubscriber, TelemetryError>
where
    W: for<'writer> MakeWriter<'writer> + Send + Sync + 'static,
{
    build_boxed_subscriber(config, BoxMakeWriter::new(make_writer))
}

/// Builds the subscriber with a type-erased writer, so the logic is compiled once.
fn build_boxed_subscriber(
    config: &TelemetryConfig,
    make_writer: BoxMakeWriter,
) -> Result<BoxedSubscriber, TelemetryError> {
    let filter = EnvFilter::try_new(&config.filter_directives).map_err(|failure| {
        TelemetryError::InvalidFilter {
            directives: config.filter_directives.clone(),
            reason: failure.to_string(),
        }
    })?;
    let registry = tracing_subscriber::registry().with(filter);
    let subscriber: BoxedSubscriber = match config.format {
        LogFormat::Json => Box::new(
            registry.with(
                tracing_subscriber::fmt::layer()
                    .json()
                    .with_ansi(false)
                    .with_current_span(true)
                    .with_span_list(true)
                    .with_writer(make_writer),
            ),
        ),
        LogFormat::Pretty => Box::new(
            registry.with(
                tracing_subscriber::fmt::layer()
                    .pretty()
                    .with_writer(make_writer),
            ),
        ),
    };
    Ok(subscriber)
}

/// Installs the global subscriber for `config`, writing to standard error.
///
/// # Errors
///
/// Returns [`TelemetryError::InvalidFilter`] when the filter does not parse, and
/// [`TelemetryError::AlreadyInitialized`] when a global subscriber is already set (it never
/// panics on a second call).
///
/// # Examples
///
/// ```
/// use luigi_telemetry::error::TelemetryError;
/// use luigi_telemetry::logs::{TelemetryConfig, init_tracing};
///
/// let config = TelemetryConfig::default();
/// let _guard = init_tracing(&config)?;
/// assert_eq!(init_tracing(&config).unwrap_err(), TelemetryError::AlreadyInitialized);
/// # Ok::<(), TelemetryError>(())
/// ```
pub fn init_tracing(config: &TelemetryConfig) -> Result<TelemetryGuard, TelemetryError> {
    let subscriber = build_subscriber(config, std::io::stderr)?;
    tracing::subscriber::set_global_default(subscriber)
        .map_err(|_already_set| TelemetryError::AlreadyInitialized)?;
    Ok(TelemetryGuard {
        format: config.format,
    })
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;
    use crate::captured_logs::CapturedLogs;

    /// Runs `emit` once through the `log` fallback (see `captured_logs`), then again under the subscriber under test, and returns what that subscriber wrote.
    fn capture(config: &TelemetryConfig, emit: impl Fn()) -> String {
        crate::captured_logs::emit_through_log_fallback(&emit);
        let logs = CapturedLogs::default();
        let subscriber = build_subscriber(config, logs.clone()).unwrap();
        tracing::subscriber::with_default(subscriber, emit);
        logs.text()
    }

    #[test]
    fn log_format_when_parsed_accepts_names_in_any_case() {
        // Arrange and Act
        let parsed = [" JSON ", "pretty"].map(|text| text.parse::<LogFormat>().unwrap());

        // Assert
        assert_eq!(parsed, [LogFormat::Json, LogFormat::Pretty]);
        assert_eq!(parsed.map(|format| format.to_string()), ["json", "pretty"]);
    }

    #[test]
    fn log_format_when_unknown_is_rejected() {
        // Arrange and Act
        let error = "xml".parse::<LogFormat>().unwrap_err();

        // Assert
        assert_eq!(
            error,
            TelemetryError::UnknownLogFormat {
                value: String::from("xml")
            }
        );
    }

    #[test]
    fn from_environment_values_when_missing_or_blank_uses_defaults() {
        // Arrange and Act
        let missing = TelemetryConfig::from_environment_values(None, None).unwrap();
        let blank = TelemetryConfig::from_environment_values(Some("  "), Some(" ")).unwrap();

        // Assert
        assert_eq!(missing, TelemetryConfig::default());
        assert_eq!(blank, TelemetryConfig::default());
    }

    #[test]
    fn from_environment_values_when_set_uses_them() {
        // Arrange and Act
        let config =
            TelemetryConfig::from_environment_values(Some(" warn "), Some("pretty")).unwrap();

        // Assert
        assert_eq!(config.filter_directives, "warn");
        assert_eq!(config.format, LogFormat::Pretty);
    }

    #[test]
    fn from_environment_values_when_format_unknown_is_rejected() {
        // Arrange and Act
        let result = TelemetryConfig::from_environment_values(None, Some("xml"));

        // Assert
        assert!(matches!(
            result,
            Err(TelemetryError::UnknownLogFormat { .. })
        ));
    }

    #[test]
    fn from_environment_when_read_matches_the_pure_builder() {
        // Arrange
        let filter_value = std::env::var(LOG_FILTER_ENV_VAR).ok();
        let format_value = std::env::var(LOG_FORMAT_ENV_VAR).ok();

        // Act
        let config = TelemetryConfig::from_environment();

        // Assert
        assert_eq!(
            config,
            TelemetryConfig::from_environment_values(
                filter_value.as_deref(),
                format_value.as_deref()
            )
        );
    }

    #[test]
    fn build_subscriber_when_filter_is_invalid_is_rejected_with_the_directives() {
        // Arrange
        let config = TelemetryConfig {
            filter_directives: String::from("luigi=notalevel"),
            ..TelemetryConfig::default()
        };

        // Act
        let result = build_subscriber(&config, io::sink);

        // Assert
        assert!(matches!(
            result,
            Err(TelemetryError::InvalidFilter { directives, .. }) if directives == "luigi=notalevel"
        ));
    }

    #[test]
    fn build_subscriber_when_json_writes_one_object_per_event_with_utc_time() {
        // Arrange
        let config = TelemetryConfig::default();

        // Act
        let text = capture(&config, || tracing::info!(attempt_count = 3, "run started"));

        // Assert
        let line: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
        assert_eq!(line["level"], "INFO");
        assert_eq!(line["fields"]["message"], "run started");
        assert_eq!(line["fields"]["attempt_count"], 3);
        assert!(line["timestamp"].as_str().unwrap().ends_with('Z'));
    }

    #[test]
    fn build_subscriber_when_filter_excludes_level_disables_it() {
        // Arrange
        let config = TelemetryConfig {
            filter_directives: String::from("warn"),
            ..TelemetryConfig::default()
        };
        let subscriber = build_subscriber(&config, io::sink).unwrap();

        // Act
        let (is_info_enabled, is_warn_enabled) =
            tracing::subscriber::with_default(subscriber, || {
                (
                    tracing::enabled!(tracing::Level::INFO),
                    tracing::enabled!(tracing::Level::WARN),
                )
            });

        // Assert
        assert_eq!((is_info_enabled, is_warn_enabled), (false, true));
    }

    #[test]
    fn build_subscriber_when_pretty_writes_readable_text() {
        // Arrange
        let config = TelemetryConfig {
            format: LogFormat::Pretty,
            ..TelemetryConfig::default()
        };

        // Act
        let text = capture(&config, || tracing::info!("run started"));

        // Assert
        assert!(text.contains("run started"));
        assert!(serde_json::from_str::<serde_json::Value>(text.trim()).is_err());
    }

    #[test]
    fn init_tracing_when_filter_is_invalid_is_rejected_without_installing() {
        // Arrange
        let config = TelemetryConfig {
            filter_directives: String::from("luigi=notalevel"),
            ..TelemetryConfig::default()
        };

        // Act
        let result = init_tracing(&config);

        // Assert
        assert!(matches!(result, Err(TelemetryError::InvalidFilter { .. })));
    }

    #[test]
    fn init_tracing_when_called_twice_returns_already_initialized() {
        // Arrange
        let config = TelemetryConfig::default();

        // Act
        let first = init_tracing(&config);
        let second = init_tracing(&config);

        // Assert
        assert_eq!(first.unwrap().format(), LogFormat::Json);
        assert_eq!(second.unwrap_err(), TelemetryError::AlreadyInitialized);
    }
}
