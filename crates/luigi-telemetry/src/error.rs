//! Errors from telemetry setup and metrics rendering.

use std::fmt;

/// Errors from telemetry setup and metrics rendering, each with a hint on what to do next.
///
/// # Examples
///
/// ```
/// use luigi_telemetry::error::TelemetryError;
///
/// let error = TelemetryError::AlreadyInitialized;
/// assert!(error.to_string().contains("once"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TelemetryError {
    /// The log filter directives do not parse.
    #[error(
        "invalid log filter `{directives}`: {reason}; use directives such as `info` or \
         `luigi_engine=debug,info`"
    )]
    InvalidFilter {
        /// The rejected directives.
        directives: String,
        /// Why parsing failed.
        reason: String,
    },
    /// The log format is not `json` or `pretty`.
    #[error("unknown log format `{value}`; use `json` or `pretty`")]
    UnknownLogFormat {
        /// The rejected value.
        value: String,
    },
    /// A global tracing subscriber is already set.
    #[error(
        "tracing is already initialized in this process; call init_tracing once at startup and \
         keep the returned guard"
    )]
    AlreadyInitialized,
    /// The metrics could not be written as `OpenMetrics` text.
    #[error("metrics could not be encoded as OpenMetrics text ({0}); please report this as a bug")]
    MetricsEncoding(#[source] fmt::Error),
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use super::*;

    #[test]
    fn telemetry_error_when_displayed_gives_a_hint_for_every_variant() {
        // Arrange
        let cases = [
            (
                TelemetryError::InvalidFilter {
                    directives: String::from("=="),
                    reason: String::from("bad"),
                },
                "luigi_engine=debug,info",
            ),
            (
                TelemetryError::UnknownLogFormat {
                    value: String::from("xml"),
                },
                "use `json` or `pretty`",
            ),
            (TelemetryError::AlreadyInitialized, "call init_tracing once"),
            (
                TelemetryError::MetricsEncoding(fmt::Error),
                "report this as a bug",
            ),
        ];

        // Act and Assert
        for (error, hint) in cases {
            assert!(error.to_string().contains(hint), "{error}");
        }
    }

    #[test]
    fn metrics_encoding_when_asked_for_source_returns_the_fmt_error() {
        // Arrange
        let error = TelemetryError::MetricsEncoding(fmt::Error);

        // Act
        let source = error.source();

        // Assert
        assert!(source.is_some());
    }
}
