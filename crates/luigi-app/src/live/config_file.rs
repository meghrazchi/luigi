//! The Luigi config file and the execution mode it may not set (ADR-0004, ADR-0061 b, l).
//!
//! The file is TOML, read from `LUIGI_CONFIG_FILE`, else `$XDG_CONFIG_HOME/luigi/config.toml`,
//! else `$HOME/.config/luigi/config.toml`. A file that does not exist at a default place means
//! "all defaults"; a file named by `LUIGI_CONFIG_FILE` must exist. Unknown keys are errors.
//!
//! It knows three settings today:
//!
//! - `execution_mode`: only `sandbox` is accepted. `live` is refused (ADR-0061 b), so no setting
//!   can make live the default for a machine.
//! - `[mcp] allow_live`: lets the MCP server plan (dry-run) live runs and check live targets
//!   (ADR-0061 l). Default `false`. It never lets MCP confirm or start a live run.
//! - `[api] allow_live`: lets the local HTTP API plan (dry-run) live runs, check live targets and
//!   write target configurations (ADR-0065). Default `false`. It never lets the API confirm or
//!   start a live run.

use std::{
    io::ErrorKind,
    path::{Path, PathBuf},
};

use luigi_core::execution::mode::{ExecutionMode, ExecutionModeError, resolve_execution_mode};
use serde::Deserialize;

use crate::setup::Environment;

/// The variable that names the config file.
pub const CONFIG_FILE_VARIABLE: &str = "LUIGI_CONFIG_FILE";

/// The variable that may ask for an execution mode; `live` is refused (ADR-0061 b).
pub const EXECUTION_MODE_VARIABLE: &str = "LUIGI_EXECUTION_MODE";

/// The `[mcp]` table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpSettings {
    /// Whether `run_scenarios` may dry-run live runs and `check_target` may run (ADR-0061 l).
    #[serde(default)]
    pub allow_live: bool,
}

/// The `[api]` table.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ApiSettings {
    /// Whether the HTTP API may dry-run live runs, check live targets and write target
    /// configurations (ADR-0065).
    #[serde(default)]
    pub allow_live: bool,
}

/// The settings of the config file.
///
/// # Examples
///
/// ```
/// use luigi_app::live::config_file::LuigiConfig;
///
/// let config = LuigiConfig::parse("[mcp]\nallow_live = true\n")?;
/// assert!(config.mcp.allow_live);
/// assert!(LuigiConfig::parse("unknown = 1").is_err());
/// # Ok::<(), luigi_app::live::config_file::ConfigFileError>(())
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LuigiConfig {
    /// The execution mode the file asks for; `live` is refused when the mode is resolved.
    #[serde(default)]
    pub execution_mode: Option<ExecutionMode>,
    /// The MCP server's settings.
    #[serde(default)]
    pub mcp: McpSettings,
    /// The HTTP API's settings.
    #[serde(default)]
    pub api: ApiSettings,
}

/// Why the config file could not be used. Each message says what to fix.
#[derive(Debug, thiserror::Error)]
pub enum ConfigFileError {
    /// The file could not be read.
    #[error(
        "cannot read the config file {path}: {source}; fix the path in LUIGI_CONFIG_FILE, or \
         unset it to use the default place"
    )]
    Unreadable {
        /// The file.
        path: String,
        /// The I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The file is not valid.
    #[error(
        "the config file {path} is invalid: {reason}; the known keys are execution_mode, \
         [mcp] allow_live and [api] allow_live"
    )]
    Invalid {
        /// The file.
        path: String,
        /// The parser's message.
        reason: String,
    },
}

impl LuigiConfig {
    /// Parses the text of a config file.
    ///
    /// # Errors
    ///
    /// [`ConfigFileError::Invalid`] for invalid TOML or unknown keys.
    ///
    /// # Examples
    ///
    /// See [`LuigiConfig`].
    pub fn parse(text: &str) -> Result<Self, ConfigFileError> {
        Self::from_text(text).map_err(|reason| ConfigFileError::Invalid {
            path: "(text)".to_owned(),
            reason,
        })
    }

    /// Parses the text, or gives the parser's message.
    fn from_text(text: &str) -> Result<Self, String> {
        toml::from_str(text).map_err(|error| error.message().to_owned())
    }

    /// Reads the config file the environment points at, or the defaults when there is none.
    ///
    /// # Errors
    ///
    /// [`ConfigFileError`] when the file cannot be read or is invalid.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_app::live::config_file::LuigiConfig;
    ///
    /// assert_eq!(LuigiConfig::load(&|_| None)?, LuigiConfig::default());
    /// # Ok::<(), luigi_app::live::config_file::ConfigFileError>(())
    /// ```
    pub fn load(environment: Environment<'_>) -> Result<Self, ConfigFileError> {
        if let Some(named) = environment(CONFIG_FILE_VARIABLE).filter(|path| !path.is_empty()) {
            return Self::read(Path::new(&named), true);
        }
        default_config_path(environment)
            .map_or_else(|| Ok(Self::default()), |path| Self::read(&path, false))
    }

    /// Reads one file; a missing file is the defaults unless `must_exist`.
    fn read(path: &Path, must_exist: bool) -> Result<Self, ConfigFileError> {
        let shown = path.display().to_string();
        match std::fs::read_to_string(path) {
            Ok(text) => Self::from_text(&text).map_err(|reason| ConfigFileError::Invalid {
                path: shown,
                reason,
            }),
            Err(error) if error.kind() == ErrorKind::NotFound && !must_exist => Ok(Self::default()),
            Err(source) => Err(ConfigFileError::Unreadable {
                path: shown,
                source,
            }),
        }
    }
}

/// The default place of the config file, when `XDG_CONFIG_HOME` or `HOME` is set.
///
/// # Examples
///
/// ```
/// use luigi_app::live::config_file::default_config_path;
///
/// let environment = |name: &str| (name == "HOME").then(|| "/home/alice".to_owned());
/// assert_eq!(
///     default_config_path(&environment),
///     Some("/home/alice/.config/luigi/config.toml".into())
/// );
/// ```
#[must_use]
pub fn default_config_path(environment: Environment<'_>) -> Option<PathBuf> {
    let non_empty = |name: &str| environment(name).filter(|value| !value.is_empty());
    non_empty("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| non_empty("HOME").map(|home| Path::new(&home).join(".config")))
        .map(|base| base.join("luigi").join("config.toml"))
}

/// Resolves the execution mode of a command: the `--mode` flag, then `LUIGI_EXECUTION_MODE`,
/// then the config file, then sandbox. A `live` setting is refused even with the flag
/// (ADR-0061 b, p).
///
/// # Errors
///
/// [`ExecutionModeError`] when a setting asks for live or the variable is invalid.
///
/// # Examples
///
/// ```
/// use luigi_app::live::config_file::{LuigiConfig, resolve_mode};
/// use luigi_core::execution::mode::ExecutionMode;
///
/// let config = LuigiConfig::default();
/// assert_eq!(resolve_mode(None, &|_| None, &config), Ok(ExecutionMode::Sandbox));
/// let live_variable = |name: &str| (name == "LUIGI_EXECUTION_MODE").then(|| "live".to_owned());
/// assert!(resolve_mode(Some(ExecutionMode::Live), &live_variable, &config).is_err());
/// ```
pub fn resolve_mode(
    flag: Option<ExecutionMode>,
    environment: Environment<'_>,
    config: &LuigiConfig,
) -> Result<ExecutionMode, ExecutionModeError> {
    resolve_execution_mode(
        flag,
        environment(EXECUTION_MODE_VARIABLE).as_deref(),
        config.execution_mode,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup<const COUNT: usize>(
        pairs: [(&'static str, String); COUNT],
    ) -> impl Fn(&str) -> Option<String> {
        let owned = Vec::from(pairs);
        move |name| {
            owned
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.clone())
        }
    }

    #[test]
    fn parse_when_the_text_has_an_unknown_key_names_the_text_and_the_key() {
        // Act
        let error = LuigiConfig::parse("allow_everything = true\n").unwrap_err();

        // Assert
        assert!(
            matches!(
                &error,
                ConfigFileError::Invalid { path, reason }
                    if path == "(text)" && reason.contains("allow_everything")
            ),
            "{error:?}"
        );
    }

    #[test]
    fn load_when_the_named_file_exists_reads_it() {
        // Arrange
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("luigi.toml");
        std::fs::write(
            &path,
            "execution_mode = \"sandbox\"\n[mcp]\nallow_live = true\n[api]\nallow_live = true\n",
        )
        .unwrap();
        let environment = lookup([(CONFIG_FILE_VARIABLE, path.display().to_string())]);

        // Act
        let config = LuigiConfig::load(&environment).unwrap();

        // Assert
        assert_eq!(config.execution_mode, Some(ExecutionMode::Sandbox));
        assert!(config.mcp.allow_live);
        assert!(config.api.allow_live);
    }

    #[test]
    fn load_when_the_named_file_is_missing_or_invalid_refuses_with_the_path() {
        // Arrange
        let folder = tempfile::tempdir().unwrap();
        let missing = folder.path().join("missing.toml");
        let invalid = folder.path().join("invalid.toml");
        std::fs::write(&invalid, "[mcp]\nallow_live = \"yes\"\n").unwrap();

        // Act
        let missing_error = LuigiConfig::load(&lookup([(
            CONFIG_FILE_VARIABLE,
            missing.display().to_string(),
        )]))
        .unwrap_err();
        let invalid_error = LuigiConfig::load(&lookup([(
            CONFIG_FILE_VARIABLE,
            invalid.display().to_string(),
        )]))
        .unwrap_err();

        // Assert
        assert!(matches!(missing_error, ConfigFileError::Unreadable { .. }));
        assert!(missing_error.to_string().contains("LUIGI_CONFIG_FILE"));
        assert!(matches!(invalid_error, ConfigFileError::Invalid { .. }));
        assert!(
            invalid_error
                .to_string()
                .contains(&invalid.display().to_string())
        );
    }

    #[test]
    fn load_when_the_default_file_is_missing_or_present_uses_defaults_or_reads_it() {
        // Arrange
        let folder = tempfile::tempdir().unwrap();
        let home = folder.path().display().to_string();
        let environment = lookup([("HOME", home.clone())]);
        let xdg = lookup([("XDG_CONFIG_HOME", home), ("HOME", "/nowhere".to_owned())]);

        // Act
        let absent = LuigiConfig::load(&environment).unwrap();
        std::fs::create_dir_all(folder.path().join("luigi")).unwrap();
        std::fs::write(
            folder.path().join("luigi/config.toml"),
            "[mcp]\nallow_live = true\n",
        )
        .unwrap();
        let present = LuigiConfig::load(&xdg).unwrap();

        // Assert
        assert_eq!(absent, LuigiConfig::default());
        assert!(present.mcp.allow_live);
        assert_eq!(
            LuigiConfig::load(&|_| None).unwrap(),
            LuigiConfig::default()
        );
    }

    #[test]
    fn read_when_the_default_path_is_a_folder_reports_it_unreadable() {
        let folder = tempfile::tempdir().unwrap();
        let error = LuigiConfig::read(folder.path(), false).unwrap_err();
        assert!(matches!(error, ConfigFileError::Unreadable { .. }));
    }

    #[test]
    fn resolve_mode_when_a_setting_asks_for_live_is_refused_even_with_the_flag() {
        // Arrange
        let live_config = LuigiConfig::parse("execution_mode = \"live\"").unwrap();
        let live_variable = lookup([(EXECUTION_MODE_VARIABLE, "live".to_owned())]);

        // Act
        let from_config = resolve_mode(Some(ExecutionMode::Live), &|_| None, &live_config);
        let from_variable = resolve_mode(None, &live_variable, &LuigiConfig::default());
        let from_flag = resolve_mode(
            Some(ExecutionMode::Live),
            &|_| None,
            &LuigiConfig::default(),
        );

        // Assert
        assert_eq!(from_config, Err(ExecutionModeError::LiveFromConfigRefused));
        assert_eq!(
            from_variable,
            Err(ExecutionModeError::LiveFromEnvironmentRefused)
        );
        assert_eq!(from_flag, Ok(ExecutionMode::Live));
    }
}
