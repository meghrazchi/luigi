//! The scope file and the target configurations on disk (ADR-0061 c).
//!
//! - The scope file is `--scope <FILE>`, else `LUIGI_SCOPE_FILE`, else `./luigi-scope.toml`. On
//!   Unix it is refused when group or others may write it, or when another user owns it.
//! - A target configuration is `<targets-dir>/<target_id>.toml`, where the folder is
//!   `--targets-dir <DIR>`, else `LUIGI_TARGETS_DIR`, else `./luigi-targets/`. Its `target_id`
//!   must match the file name. A relative `tls.ca_file` starts at the targets folder.
//!
//! The bytes are kept as read, because the plan hash covers their SHA-256 (ADR-0061 i).

use std::path::{Path, PathBuf};

use luigi_core::{
    live::{scope::ScopeFile, target_config::TargetConfig},
    primitives::{content_hash::ContentHash, ids::TargetId},
};

use super::error::LiveError;
use crate::setup::Environment;

/// The variable that names the scope file.
pub const SCOPE_FILE_VARIABLE: &str = "LUIGI_SCOPE_FILE";
/// The scope file when nothing names one.
pub const DEFAULT_SCOPE_FILE: &str = "luigi-scope.toml";
/// The variable that names the targets folder.
pub const TARGETS_DIR_VARIABLE: &str = "LUIGI_TARGETS_DIR";
/// The targets folder when nothing names one.
pub const DEFAULT_TARGETS_DIR: &str = "luigi-targets";

/// Where the live files are.
///
/// # Examples
///
/// ```
/// use luigi_app::live::files::LivePaths;
///
/// let paths = LivePaths::resolve(None, None, &|_| None);
/// assert_eq!(paths.scope_file, std::path::PathBuf::from("luigi-scope.toml"));
/// assert!(paths.target_config(&"bot".parse()?).ends_with("luigi-targets/bot.toml"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LivePaths {
    /// The scope file.
    pub scope_file: PathBuf,
    /// The folder of target configurations.
    pub targets_dir: PathBuf,
}

impl LivePaths {
    /// The paths from the flags, else the environment, else the defaults.
    #[must_use]
    pub fn resolve(
        scope_flag: Option<&Path>,
        targets_flag: Option<&Path>,
        environment: Environment<'_>,
    ) -> Self {
        let from = |flag: Option<&Path>, variable: &str, default: &str| {
            flag.map(Path::to_path_buf)
                .or_else(|| {
                    environment(variable)
                        .filter(|value| !value.is_empty())
                        .map(PathBuf::from)
                })
                .unwrap_or_else(|| PathBuf::from(default))
        };
        Self {
            scope_file: from(scope_flag, SCOPE_FILE_VARIABLE, DEFAULT_SCOPE_FILE),
            targets_dir: from(targets_flag, TARGETS_DIR_VARIABLE, DEFAULT_TARGETS_DIR),
        }
    }

    /// The configuration file of a target.
    #[must_use]
    pub fn target_config(&self, target_id: &TargetId) -> PathBuf {
        self.targets_dir.join(format!("{target_id}.toml"))
    }
}

/// The scope file as read.
#[derive(Clone, Debug)]
pub struct LoadedScope {
    /// The bytes, for the plan hash.
    pub bytes: Vec<u8>,
    /// The parsed file.
    pub file: ScopeFile,
}

impl LoadedScope {
    /// The content hash of the file, for the run record.
    #[must_use]
    pub fn content_hash(&self) -> ContentHash {
        ContentHash::of_bytes(&self.bytes)
    }
}

/// A target configuration as read.
#[derive(Clone, Debug)]
pub struct LoadedTarget {
    /// The bytes, for the plan hash.
    pub bytes: Vec<u8>,
    /// The parsed configuration.
    pub config: TargetConfig,
    /// The private CA in PEM, when `tls.ca_file` names one.
    pub ca_pem: Option<Vec<u8>>,
}

/// Why a scope file's access rights are refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScopeAccessProblem {
    /// Group or others may write the file.
    WritableByOthers,
    /// Another user owns the file.
    OwnedByAnotherUser,
}

impl ScopeAccessProblem {
    /// What is wrong and how to fix it.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_app::live::files::ScopeAccessProblem;
    ///
    /// assert!(ScopeAccessProblem::WritableByOthers.describe().contains("chmod"));
    /// ```
    #[must_use]
    pub const fn describe(self) -> &'static str {
        match self {
            Self::WritableByOthers => {
                "group or others may write it, so someone else could widen the scope; run \
                 `chmod go-w` on it"
            }
            Self::OwnedByAnotherUser => {
                "another user owns it; the scope file must belong to the user running Luigi \
                 (ask an admin to install a copy you own)"
            }
        }
    }
}

/// Checks a scope file's mode and owner (ADR-0061 c).
///
/// # Errors
///
/// The first [`ScopeAccessProblem`].
///
/// # Examples
///
/// ```
/// use luigi_app::live::files::{ScopeAccessProblem, check_scope_access};
///
/// assert_eq!(check_scope_access(0o600, 501, 501), Ok(()));
/// assert_eq!(check_scope_access(0o664, 501, 501), Err(ScopeAccessProblem::WritableByOthers));
/// assert_eq!(check_scope_access(0o644, 0, 501), Err(ScopeAccessProblem::OwnedByAnotherUser));
/// ```
pub const fn check_scope_access(
    mode: u32,
    owner: u32,
    current_user: u32,
) -> Result<(), ScopeAccessProblem> {
    if mode & 0o022 != 0 {
        return Err(ScopeAccessProblem::WritableByOthers);
    }
    if owner != current_user {
        return Err(ScopeAccessProblem::OwnedByAnotherUser);
    }
    Ok(())
}

/// Checks the scope file's mode and owner against the current user, on Unix.
#[cfg(unix)]
fn scope_access(path: &Path) -> Result<(), ScopeAccessProblem> {
    // Reading failed before this is called when the file is missing, so a failed `stat` here
    // is a race; it is reported as the file being owned by someone else, which refuses too.
    use std::os::unix::fs::MetadataExt;

    std::fs::metadata(path).map_or(Err(ScopeAccessProblem::OwnedByAnotherUser), |metadata| {
        check_scope_access(
            metadata.mode(),
            metadata.uid(),
            rustix::process::geteuid().as_raw(),
        )
    })
}

/// Reads and checks the scope file.
///
/// # Errors
///
/// [`LiveError::ScopeFileUnreadable`], [`LiveError::ScopeFileAccess`] or
/// [`LiveError::ScopeFile`].
pub fn read_scope_file(path: &Path) -> Result<LoadedScope, LiveError> {
    let shown = path.display().to_string();
    let bytes = std::fs::read(path).map_err(|source| LiveError::ScopeFileUnreadable {
        path: shown.clone(),
        source,
    })?;
    #[cfg(unix)]
    scope_access(path).map_err(|problem| LiveError::ScopeFileAccess {
        path: shown.clone(),
        problem: problem.describe().to_owned(),
    })?;
    let text = String::from_utf8_lossy(&bytes);
    let file = ScopeFile::parse(&text).map_err(|source| LiveError::ScopeFile {
        path: shown,
        source,
    })?;
    Ok(LoadedScope { bytes, file })
}

/// Reads and checks the configuration of a target, and its private CA.
///
/// # Errors
///
/// [`LiveError::TargetConfigUnreadable`], [`LiveError::TargetConfig`],
/// [`LiveError::TargetIdMismatch`] or [`LiveError::CaFileUnreadable`].
pub fn read_target_config(
    paths: &LivePaths,
    target_id: &TargetId,
) -> Result<LoadedTarget, LiveError> {
    let path = paths.target_config(target_id);
    let shown = path.display().to_string();
    let bytes = std::fs::read(&path).map_err(|source| LiveError::TargetConfigUnreadable {
        path: shown.clone(),
        source,
    })?;
    let config = TargetConfig::parse(&String::from_utf8_lossy(&bytes)).map_err(|source| {
        LiveError::TargetConfig {
            path: shown.clone(),
            source,
        }
    })?;
    if &config.target_id != target_id {
        return Err(LiveError::TargetIdMismatch {
            path: shown,
            expected: target_id.clone(),
            found: config.target_id,
        });
    }
    let ca_pem = config
        .tls
        .as_ref()
        .map(|tls| {
            let ca_path = paths.targets_dir.join(&tls.ca_file);
            std::fs::read(&ca_path).map_err(|source| LiveError::CaFileUnreadable {
                path: ca_path.display().to_string(),
                source,
            })
        })
        .transpose()?;
    Ok(LoadedTarget {
        bytes,
        config,
        ca_pem,
    })
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    const SCOPE: &str = r#"
format_version = 1
[[targets]]
target_id = "bot"
kind = "llm-app"
hosts = ["bot.luigi-test.invalid:443"]
owner = "team"
authorization_reference = "SEC-1"
valid_from = "2026-01-01T00:00:00Z"
valid_until = "2036-01-01T00:00:00Z"
environment = "staging"
model_provider = "other"
"#;

    const CONFIG: &str = r#"
format_version = 1
target_id = "bot"
connector = "openai-compatible"
endpoint = "https://bot.luigi-test.invalid/v1/chat/completions"
model = "bot-model"
[auth]
type = "none"
"#;

    #[test]
    fn check_scope_access_when_another_user_owns_the_file_refuses_it() {
        // Act
        let owned_by_root = check_scope_access(0o600, 0, 501);
        let owned_by_the_user = check_scope_access(0o600, 501, 501);

        // Assert
        assert_eq!(owned_by_root, Err(ScopeAccessProblem::OwnedByAnotherUser));
        assert_eq!(owned_by_the_user, Ok(()));
    }

    fn write(path: &Path, text: &str, mode: u32) {
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    #[test]
    fn resolve_when_flags_and_variables_are_given_prefers_the_flags() {
        // Arrange
        let variables = [
            (SCOPE_FILE_VARIABLE, "from-env.toml"),
            (TARGETS_DIR_VARIABLE, "env-targets"),
        ];
        let environment = |name: &str| {
            variables
                .iter()
                .find(|(variable, _)| *variable == name)
                .map(|(_, value)| (*value).to_owned())
        };

        // Act
        let flagged = LivePaths::resolve(
            Some(Path::new("flag.toml")),
            Some(Path::new("flag-targets")),
            &environment,
        );
        let from_environment = LivePaths::resolve(None, None, &environment);

        // Assert
        assert_eq!(flagged.scope_file, PathBuf::from("flag.toml"));
        assert_eq!(flagged.targets_dir, PathBuf::from("flag-targets"));
        assert_eq!(from_environment.scope_file, PathBuf::from("from-env.toml"));
        assert_eq!(from_environment.targets_dir, PathBuf::from("env-targets"));
    }

    #[test]
    fn read_scope_file_when_private_and_valid_reads_it() {
        // Arrange
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("scope.toml");
        write(&path, SCOPE, 0o600);

        // Act
        let loaded = read_scope_file(&path).unwrap();

        // Assert
        assert_eq!(loaded.file.entries().len(), 1);
        assert_eq!(
            loaded.content_hash(),
            ContentHash::of_bytes(SCOPE.as_bytes())
        );
    }

    #[test]
    fn read_scope_file_when_missing_writable_or_invalid_refuses() {
        // Arrange
        let folder = tempfile::tempdir().unwrap();
        let writable = folder.path().join("writable.toml");
        write(&writable, SCOPE, 0o666);
        let invalid = folder.path().join("invalid.toml");
        write(&invalid, "format_version = 1\nunknown = 1\n", 0o600);

        // Act
        let missing_error = read_scope_file(&folder.path().join("missing.toml")).unwrap_err();
        let writable_error = read_scope_file(&writable).unwrap_err();
        let invalid_error = read_scope_file(&invalid).unwrap_err();

        // Assert
        assert!(matches!(
            missing_error,
            LiveError::ScopeFileUnreadable { .. }
        ));
        assert!(matches!(writable_error, LiveError::ScopeFileAccess { .. }));
        assert!(writable_error.to_string().contains("chmod go-w"));
        assert!(matches!(invalid_error, LiveError::ScopeFile { .. }));
    }

    #[test]
    fn scope_access_when_the_file_vanished_refuses() {
        let folder = tempfile::tempdir().unwrap();
        assert_eq!(
            scope_access(&folder.path().join("gone.toml")),
            Err(ScopeAccessProblem::OwnedByAnotherUser)
        );
        assert!(
            ScopeAccessProblem::OwnedByAnotherUser
                .describe()
                .contains("owns")
        );
    }

    #[test]
    fn read_target_config_when_valid_reads_it_and_its_ca() {
        // Arrange
        let folder = tempfile::tempdir().unwrap();
        let paths = LivePaths::resolve(None, Some(folder.path()), &|_| None);
        let with_tls = format!("{CONFIG}[tls]\nca_file = \"ca.pem\"\n");
        write(&folder.path().join("bot.toml"), &with_tls, 0o644);
        write(&folder.path().join("ca.pem"), "PEM", 0o644);

        // Act
        let loaded = read_target_config(&paths, &"bot".parse().unwrap()).unwrap();

        // Assert
        assert_eq!(loaded.config.target_id.as_str(), "bot");
        assert_eq!(loaded.ca_pem.as_deref(), Some(b"PEM".as_slice()));
        assert_eq!(loaded.bytes, with_tls.as_bytes());
    }

    #[test]
    fn read_target_config_when_missing_invalid_misnamed_or_without_its_ca_refuses() {
        // Arrange
        let folder = tempfile::tempdir().unwrap();
        let paths = LivePaths::resolve(None, Some(folder.path()), &|_| None);
        write(
            &folder.path().join("invalid.toml"),
            "format_version = 1\n",
            0o644,
        );
        write(&folder.path().join("other.toml"), CONFIG, 0o644);
        let without_ca = CONFIG.replace("\"bot\"", "\"nocert\"") + "[tls]\nca_file = \"no.pem\"\n";
        write(&folder.path().join("nocert.toml"), &without_ca, 0o644);

        // Act
        let errors = ["missing", "invalid", "other", "nocert"]
            .map(|name| read_target_config(&paths, &name.parse().unwrap()).unwrap_err());

        // Assert
        assert!(matches!(
            errors[0],
            LiveError::TargetConfigUnreadable { .. }
        ));
        assert!(matches!(errors[1], LiveError::TargetConfig { .. }));
        assert!(matches!(errors[2], LiveError::TargetIdMismatch { .. }));
        assert!(matches!(errors[3], LiveError::CaFileUnreadable { .. }));
    }
}
