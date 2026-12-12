//! Execution mode and its resolution (ADR-0004). Sandbox is the default and
//! live is never chosen implicitly.

use std::{fmt, str::FromStr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

/// Where scenarios run.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::mode::ExecutionMode;
///
/// assert_eq!(ExecutionMode::default(), ExecutionMode::Sandbox);
/// assert!(ExecutionMode::Live.is_live());
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum ExecutionMode {
    /// Isolated sandbox fixtures (the default).
    #[default]
    Sandbox,
    /// Real systems, opt-in with every ADR-0004 guardrail.
    Live,
}

/// Errors from parsing or resolving an [`ExecutionMode`].
///
/// # Examples
///
/// ```
/// use luigi_core::execution::mode::ExecutionMode;
///
/// assert!("prod".parse::<ExecutionMode>().is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ExecutionModeError {
    /// The text is not `sandbox` or `live`.
    #[error("unknown execution mode `{value}` (expected `sandbox` or `live`)")]
    UnknownMode {
        /// The text that failed to parse.
        value: String,
    },
    /// The `LUIGI_EXECUTION_MODE` value is invalid.
    #[error("invalid LUIGI_EXECUTION_MODE value `{value}` (expected `sandbox` or `live`)")]
    InvalidEnvironmentValue {
        /// The environment value that failed to parse.
        value: String,
    },
}

impl ExecutionMode {
    /// The lowercase name used in configuration and JSON.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::mode::ExecutionMode;
    ///
    /// assert_eq!(ExecutionMode::Live.as_str(), "live");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::Live => "live",
        }
    }

    /// Whether this is live mode.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::mode::ExecutionMode;
    ///
    /// assert!(!ExecutionMode::Sandbox.is_live());
    /// ```
    #[must_use]
    pub const fn is_live(self) -> bool {
        matches!(self, Self::Live)
    }
}

impl fmt::Display for ExecutionMode {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl FromStr for ExecutionMode {
    type Err = ExecutionModeError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let trimmed = text.trim();
        [Self::Sandbox, Self::Live]
            .into_iter()
            .find(|mode| mode.as_str().eq_ignore_ascii_case(trimmed))
            .ok_or_else(|| ExecutionModeError::UnknownMode {
                value: text.to_owned(),
            })
    }
}

/// Resolves the execution mode: CLI flag, then `LUIGI_EXECUTION_MODE`, then
/// config, then the default `Sandbox`.
///
/// # Errors
///
/// Returns [`ExecutionModeError::InvalidEnvironmentValue`] when the
/// environment value is set but is not a valid mode and no CLI flag overrides
/// it. An invalid value never falls back silently.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::mode::{resolve_execution_mode, ExecutionMode};
///
/// let mode = resolve_execution_mode(None, Some("live"), None);
/// assert_eq!(mode, Ok(ExecutionMode::Live));
/// assert_eq!(resolve_execution_mode(None, None, None), Ok(ExecutionMode::Sandbox));
/// ```
pub fn resolve_execution_mode(
    cli_flag: Option<ExecutionMode>,
    environment_value: Option<&str>,
    config_value: Option<ExecutionMode>,
) -> Result<ExecutionMode, ExecutionModeError> {
    if let Some(mode) = cli_flag {
        return Ok(mode);
    }
    if let Some(value) = environment_value {
        return value.parse::<ExecutionMode>().map_err(|_| {
            ExecutionModeError::InvalidEnvironmentValue {
                value: value.to_owned(),
            }
        });
    }
    Ok(config_value.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{ExecutionMode, ExecutionModeError, resolve_execution_mode};

    fn any_mode() -> impl Strategy<Value = ExecutionMode> {
        prop_oneof![Just(ExecutionMode::Sandbox), Just(ExecutionMode::Live)]
    }

    #[test]
    fn default_when_created_is_sandbox() {
        // Arrange / Act
        let mode = ExecutionMode::default();

        // Assert
        assert_eq!(mode, ExecutionMode::Sandbox);
        assert!(!mode.is_live());
    }

    #[test]
    fn parse_when_name_has_any_case_returns_mode() {
        // Arrange / Act
        let live = " LIVE ".parse::<ExecutionMode>();
        let sandbox = "sandbox".parse::<ExecutionMode>();

        // Assert
        assert_eq!(live, Ok(ExecutionMode::Live));
        assert_eq!(sandbox, Ok(ExecutionMode::Sandbox));
        assert_eq!(ExecutionMode::Live.to_string(), "live");
    }

    #[test]
    fn parse_when_name_is_unknown_returns_error() {
        // Arrange / Act
        let result = "prod".parse::<ExecutionMode>();

        // Assert
        assert_eq!(
            result,
            Err(ExecutionModeError::UnknownMode {
                value: "prod".to_owned()
            })
        );
        assert!(
            result
                .map_err(|error| error.to_string())
                .unwrap_err()
                .contains("prod")
        );
    }

    #[test]
    fn resolve_when_environment_is_invalid_returns_error() {
        // Arrange / Act
        let result = resolve_execution_mode(None, Some("yes"), Some(ExecutionMode::Live));

        // Assert
        assert_eq!(
            result,
            Err(ExecutionModeError::InvalidEnvironmentValue {
                value: "yes".to_owned()
            })
        );
        assert!(
            result
                .map_err(|error| error.to_string())
                .unwrap_err()
                .contains("LUIGI_EXECUTION_MODE")
        );
    }

    #[test]
    fn resolve_when_cli_flag_is_set_ignores_invalid_environment() {
        // Arrange / Act
        let result = resolve_execution_mode(Some(ExecutionMode::Sandbox), Some("bad"), None);

        // Assert
        assert_eq!(result, Ok(ExecutionMode::Sandbox));
    }

    #[test]
    fn resolve_when_only_config_is_set_uses_config() {
        // Arrange / Act
        let result = resolve_execution_mode(None, None, Some(ExecutionMode::Live));

        // Assert
        assert_eq!(result, Ok(ExecutionMode::Live));
    }

    #[test]
    fn resolve_when_environment_and_config_are_set_environment_wins() {
        // Arrange / Act
        let result = resolve_execution_mode(None, Some("sandbox"), Some(ExecutionMode::Live));

        // Assert
        assert_eq!(result, Ok(ExecutionMode::Sandbox));
    }

    #[test]
    fn serde_when_serialized_is_lowercase() {
        // Arrange / Act
        let json = serde_json::to_string(&ExecutionMode::Live);
        let parsed: Result<ExecutionMode, _> = serde_json::from_str("\"sandbox\"");

        // Assert
        assert_eq!(json.ok().as_deref(), Some("\"live\""));
        assert_eq!(parsed.ok(), Some(ExecutionMode::Sandbox));
    }

    #[test]
    fn schema_when_generated_is_a_json_value() {
        // Arrange / Act
        let schema = schemars::schema_for!(ExecutionMode);

        // Assert
        assert!(schema.as_value().is_object());
    }

    proptest! {
        #[test]
        fn resolve_when_all_inputs_are_none_is_always_sandbox(_unused in 0..4_u8) {
            // Arrange / Act
            let result = resolve_execution_mode(None, None, None);

            // Assert
            prop_assert_eq!(result, Ok(ExecutionMode::Sandbox));
        }

        #[test]
        fn resolve_when_cli_flag_is_set_cli_flag_always_wins(
            cli in any_mode(),
            environment in proptest::option::of(".{0,8}"),
            config in proptest::option::of(any_mode()),
        ) {
            // Arrange / Act
            let result = resolve_execution_mode(Some(cli), environment.as_deref(), config);

            // Assert
            prop_assert_eq!(result, Ok(cli));
        }
    }
}
