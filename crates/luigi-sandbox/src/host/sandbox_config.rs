//! `SandboxConfig`: environment-driven paths, binaries and jail identity (ADR-0054 (i)).

use std::path::{Path, PathBuf};

/// Environment variable naming the sandbox root directory.
pub const SANDBOX_ROOT_ENV: &str = "LUIGI_SANDBOX_ROOT";
/// Environment variable naming the Firecracker binary.
pub const FIRECRACKER_BIN_ENV: &str = "LUIGI_FIRECRACKER_BIN";
/// Environment variable naming the jailer binary.
pub const JAILER_BIN_ENV: &str = "LUIGI_JAILER_BIN";
/// Environment variable naming the pinned `runsc` of the gVisor backend (ADR-0079 a).
pub const RUNSC_BIN_ENV: &str = "LUIGI_RUNSC_BIN";
/// Environment variable naming the sudo binary used by the narrow jailer launcher.
pub const SUDO_BIN_ENV: &str = "LUIGI_SUDO_BIN";
/// Environment variable naming the guest image directory.
pub const GUEST_IMAGE_DIR_ENV: &str = "LUIGI_GUEST_IMAGE_DIR";
/// Environment variable naming the AI guest image directory (ADR-0068 c).
pub const AI_GUEST_IMAGE_DIR_ENV: &str = "LUIGI_AI_GUEST_IMAGE_DIR";
/// Environment variable naming the model image directory (ADR-0069).
pub const MODEL_IMAGE_DIR_ENV: &str = "LUIGI_MODEL_IMAGE_DIR";
/// Environment variable naming the parent cgroup of every jailed instance.
pub const JAILER_CGROUP_PARENT_ENV: &str = "LUIGI_JAILER_CGROUP_PARENT";

/// Default sandbox root directory.
pub const DEFAULT_SANDBOX_ROOT: &str = "/srv/luigi";
/// Default Firecracker binary.
pub const DEFAULT_FIRECRACKER_BIN: &str = "/usr/local/bin/firecracker";
/// Default jailer binary.
pub const DEFAULT_JAILER_BIN: &str = "/usr/local/bin/jailer";
/// Default `runsc` binary: the pinned release with its `gvisor-bin/` helpers next to it.
pub const DEFAULT_RUNSC_BIN: &str = "/usr/local/lib/luigi-gvisor/runsc";
/// Default sudo binary.
pub const DEFAULT_SUDO_BIN: &str = "/usr/bin/sudo";
/// Default parent cgroup name.
pub const DEFAULT_CGROUP_PARENT: &str = "luigi";
/// Guest image directory below the sandbox root when none is configured.
const DEFAULT_IMAGE_SUBDIRECTORY: &str = "images/luigi-guest-agent";
/// AI guest image directory below the sandbox root when none is configured.
const DEFAULT_AI_GUEST_IMAGE_SUBDIRECTORY: &str = "images/luigi-ai-guest";
/// Model image directory below the sandbox root when none is configured.
const DEFAULT_MODEL_IMAGE_SUBDIRECTORY: &str = "images/luigi-model-server";
/// Longest accepted cgroup parent name.
const MAX_CGROUP_PARENT_LEN: usize = 32;

/// Error returned when the sandbox configuration is not acceptable.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::host::sandbox_config::{SandboxConfig, SandboxConfigError};
///
/// let error = SandboxConfig::from_lookup(&|_| None, 0, 0).unwrap_err();
/// assert_eq!(error, SandboxConfigError::RootIdentity);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SandboxConfigError {
    /// A path setting is not absolute.
    #[error("{setting} must be an absolute path, but it is {value}")]
    NotAbsolute {
        /// Name of the environment variable.
        setting: &'static str,
        /// The rejected value.
        value: String,
    },
    /// The process runs as the root account.
    #[error("sandbox runs must not use the root account; run Luigi as a normal user")]
    RootIdentity,
    /// The parent cgroup name has a bad shape.
    #[error(
        "{JAILER_CGROUP_PARENT_ENV} must be 1 to 32 characters from a-z, 0-9, - and _, but it is {value}"
    )]
    InvalidCgroupParent {
        /// The rejected value.
        value: String,
    },
}

/// Resolved host configuration of the Firecracker sandbox.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::host::sandbox_config::SandboxConfig;
///
/// let config = SandboxConfig::from_lookup(&|_| None, 1000, 1000).unwrap();
/// assert!(config.jail_base().ends_with("jail"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxConfig {
    /// Root directory holding `jail/`, `snapshots/`, `work/` and `images/`.
    pub sandbox_root: PathBuf,
    /// Firecracker binary.
    pub firecracker_binary: PathBuf,
    /// Jailer binary.
    pub jailer_binary: PathBuf,
    /// Sudo binary used by the narrow privileged launcher.
    pub sudo_binary: PathBuf,
    /// The pinned `runsc` of the gVisor backend, run rootless (never through sudo).
    pub runsc_binary: PathBuf,
    /// Directory holding the kernel, root file system and manifest.
    pub guest_image_dir: PathBuf,
    /// The AI guest image directory (`LUIGI_AI_GUEST_IMAGE_DIR`).
    pub ai_guest_image_dir: PathBuf,
    /// The model image directory (`LUIGI_MODEL_IMAGE_DIR`).
    pub model_image_dir: PathBuf,
    /// Parent cgroup of every jailed instance.
    pub parent_cgroup: String,
    /// User id the jailed process runs as (never 0).
    pub jail_uid: u32,
    /// Group id the jailed process runs as (never 0).
    pub jail_gid: u32,
}

impl SandboxConfig {
    /// Builds the configuration from a variable lookup and the caller identity.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxConfigError`] when a path is relative, the identity is root or the
    /// cgroup parent name is malformed.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::host::sandbox_config::SandboxConfig;
    ///
    /// let config = SandboxConfig::from_lookup(&|_| None, 1000, 1000).unwrap();
    /// assert_eq!(config.parent_cgroup, "luigi");
    /// ```
    pub fn from_lookup(
        lookup: &dyn Fn(&str) -> Option<String>,
        uid: u32,
        gid: u32,
    ) -> Result<Self, SandboxConfigError> {
        if uid == 0 || gid == 0 {
            return Err(SandboxConfigError::RootIdentity);
        }
        let sandbox_root = path_setting(lookup, SANDBOX_ROOT_ENV, DEFAULT_SANDBOX_ROOT)?;
        let firecracker_binary =
            path_setting(lookup, FIRECRACKER_BIN_ENV, DEFAULT_FIRECRACKER_BIN)?;
        let jailer_binary = path_setting(lookup, JAILER_BIN_ENV, DEFAULT_JAILER_BIN)?;
        let sudo_binary = path_setting(lookup, SUDO_BIN_ENV, DEFAULT_SUDO_BIN)?;
        let runsc_binary = path_setting(lookup, RUNSC_BIN_ENV, DEFAULT_RUNSC_BIN)?;
        let guest_image_dir = image_setting(
            lookup,
            GUEST_IMAGE_DIR_ENV,
            &sandbox_root,
            DEFAULT_IMAGE_SUBDIRECTORY,
        )?;
        let ai_guest_image_dir = image_setting(
            lookup,
            AI_GUEST_IMAGE_DIR_ENV,
            &sandbox_root,
            DEFAULT_AI_GUEST_IMAGE_SUBDIRECTORY,
        )?;
        let model_image_dir = image_setting(
            lookup,
            MODEL_IMAGE_DIR_ENV,
            &sandbox_root,
            DEFAULT_MODEL_IMAGE_SUBDIRECTORY,
        )?;
        let parent_cgroup =
            lookup(JAILER_CGROUP_PARENT_ENV).unwrap_or_else(|| DEFAULT_CGROUP_PARENT.to_owned());
        if !valid_cgroup_parent(&parent_cgroup) {
            return Err(SandboxConfigError::InvalidCgroupParent {
                value: parent_cgroup,
            });
        }
        Ok(Self {
            sandbox_root,
            firecracker_binary,
            jailer_binary,
            sudo_binary,
            runsc_binary,
            guest_image_dir,
            ai_guest_image_dir,
            model_image_dir,
            parent_cgroup,
            jail_uid: uid,
            jail_gid: gid,
        })
    }

    /// Builds the configuration from the process environment and the real user and group ids.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxConfigError`] under the same conditions as [`Self::from_lookup`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::host::sandbox_config::SandboxConfig;
    ///
    /// let _result = SandboxConfig::from_environment();
    /// ```
    pub fn from_environment() -> Result<Self, SandboxConfigError> {
        Self::from_lookup(
            &|name| std::env::var(name).ok(),
            rustix::process::getuid().as_raw(),
            rustix::process::getgid().as_raw(),
        )
    }

    /// Directory holding one jail per instance.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::host::sandbox_config::SandboxConfig;
    ///
    /// let config = SandboxConfig::from_lookup(&|_| None, 1000, 1000).unwrap();
    /// assert!(config.jail_base().ends_with("jail"));
    /// ```
    #[must_use]
    pub fn jail_base(&self) -> PathBuf {
        self.sandbox_root.join("jail")
    }

    /// Directory holding prepared snapshots.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::host::sandbox_config::SandboxConfig;
    ///
    /// let config = SandboxConfig::from_lookup(&|_| None, 1000, 1000).unwrap();
    /// assert!(config.snapshot_dir().ends_with("snapshots"));
    /// ```
    #[must_use]
    pub fn snapshot_dir(&self) -> PathBuf {
        self.sandbox_root.join("snapshots")
    }

    /// Directory holding per-instance working files.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::host::sandbox_config::SandboxConfig;
    ///
    /// let config = SandboxConfig::from_lookup(&|_| None, 1000, 1000).unwrap();
    /// assert!(config.work_dir().ends_with("work"));
    /// ```
    #[must_use]
    pub fn work_dir(&self) -> PathBuf {
        self.sandbox_root.join("work")
    }
}

/// Reads a path setting, falling back to its default, and requires an absolute path.
fn path_setting(
    lookup: &dyn Fn(&str) -> Option<String>,
    setting: &'static str,
    default: &str,
) -> Result<PathBuf, SandboxConfigError> {
    absolute(
        setting,
        lookup(setting).unwrap_or_else(|| default.to_owned()),
    )
}

/// Accepts the value only when it is an absolute path.
/// An image directory: the variable's absolute path, or `subdirectory` below the sandbox root.
fn image_setting(
    lookup: &dyn Fn(&str) -> Option<String>,
    setting: &'static str,
    sandbox_root: &Path,
    subdirectory: &str,
) -> Result<PathBuf, SandboxConfigError> {
    lookup(setting).map_or_else(
        || Ok(sandbox_root.join(subdirectory)),
        |value| absolute(setting, value),
    )
}

fn absolute(setting: &'static str, value: String) -> Result<PathBuf, SandboxConfigError> {
    if Path::new(&value).is_absolute() {
        Ok(PathBuf::from(value))
    } else {
        Err(SandboxConfigError::NotAbsolute { setting, value })
    }
}

/// Returns true when the name matches `[a-z0-9_-]{1,32}`.
fn valid_cgroup_parent(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_CGROUP_PARENT_LEN
        && name
            .bytes()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use std::{collections::HashMap, path::PathBuf};

    use super::{SandboxConfig, SandboxConfigError};

    fn config_with(pairs: &[(&str, &str)]) -> Result<SandboxConfig, SandboxConfigError> {
        let map: HashMap<String, String> = pairs
            .iter()
            .map(|(key, value)| ((*key).to_owned(), (*value).to_owned()))
            .collect();
        SandboxConfig::from_lookup(&|name| map.get(name).cloned(), 1000, 1001)
    }

    #[test]
    fn from_lookup_when_nothing_is_set_returns_defaults() {
        // Act
        let config = config_with(&[]).unwrap();

        // Assert
        assert_eq!(config.sandbox_root, PathBuf::from("/srv/luigi"));
        assert_eq!(
            config.firecracker_binary,
            PathBuf::from("/usr/local/bin/firecracker")
        );
        assert_eq!(config.jailer_binary, PathBuf::from("/usr/local/bin/jailer"));
        assert_eq!(config.sudo_binary, PathBuf::from("/usr/bin/sudo"));
        assert_eq!(
            config.runsc_binary,
            PathBuf::from("/usr/local/lib/luigi-gvisor/runsc")
        );
        assert_eq!(
            config.guest_image_dir,
            PathBuf::from("/srv/luigi/images/luigi-guest-agent")
        );
        assert_eq!(
            config.ai_guest_image_dir,
            PathBuf::from("/srv/luigi/images/luigi-ai-guest")
        );
        assert_eq!(
            config.model_image_dir,
            PathBuf::from("/srv/luigi/images/luigi-model-server")
        );
        assert_eq!(config.parent_cgroup, "luigi");
        assert_eq!((config.jail_uid, config.jail_gid), (1000, 1001));
    }

    #[test]
    fn from_lookup_when_values_are_set_returns_them() {
        // Act
        let config = config_with(&[
            ("LUIGI_SANDBOX_ROOT", "/data/sb"),
            ("LUIGI_FIRECRACKER_BIN", "/opt/fc"),
            ("LUIGI_JAILER_BIN", "/opt/jl"),
            ("LUIGI_SUDO_BIN", "/opt/sudo"),
            ("LUIGI_RUNSC_BIN", "/opt/gvisor/runsc"),
            ("LUIGI_GUEST_IMAGE_DIR", "/data/img"),
            ("LUIGI_AI_GUEST_IMAGE_DIR", "/data/ai"),
            ("LUIGI_MODEL_IMAGE_DIR", "/data/model"),
            ("LUIGI_JAILER_CGROUP_PARENT", "ci_1-a"),
        ])
        .unwrap();

        // Assert
        assert_eq!(config.jail_base(), PathBuf::from("/data/sb/jail"));
        assert_eq!(config.snapshot_dir(), PathBuf::from("/data/sb/snapshots"));
        assert_eq!(config.work_dir(), PathBuf::from("/data/sb/work"));
        assert_eq!(config.guest_image_dir, PathBuf::from("/data/img"));
        assert_eq!(config.ai_guest_image_dir, PathBuf::from("/data/ai"));
        assert_eq!(config.model_image_dir, PathBuf::from("/data/model"));
        assert_eq!(config.firecracker_binary, PathBuf::from("/opt/fc"));
        assert_eq!(config.runsc_binary, PathBuf::from("/opt/gvisor/runsc"));
        assert_eq!(config.parent_cgroup, "ci_1-a");
    }

    #[test]
    fn from_lookup_when_a_path_is_relative_returns_not_absolute() {
        // Arrange
        let settings = [
            "LUIGI_SANDBOX_ROOT",
            "LUIGI_FIRECRACKER_BIN",
            "LUIGI_JAILER_BIN",
            "LUIGI_SUDO_BIN",
            "LUIGI_RUNSC_BIN",
        ];

        // Act and assert
        for setting in settings {
            let error = config_with(&[(setting, "relative/path")]).unwrap_err();
            assert!(
                matches!(&error, SandboxConfigError::NotAbsolute { setting: name, .. } if *name == setting)
            );
            assert!(error.to_string().contains(setting));
        }
    }

    #[test]
    fn from_lookup_when_an_image_dir_is_relative_returns_not_absolute() {
        for setting in [
            "LUIGI_GUEST_IMAGE_DIR",
            "LUIGI_AI_GUEST_IMAGE_DIR",
            "LUIGI_MODEL_IMAGE_DIR",
        ] {
            // Act
            let error = config_with(&[(setting, "img")]).unwrap_err();

            // Assert
            assert!(
                matches!(&error, SandboxConfigError::NotAbsolute { setting: name, .. } if *name == setting)
            );
        }
    }

    #[test]
    fn from_lookup_when_uid_or_gid_is_zero_returns_root_identity() {
        // Act
        let uid_error = SandboxConfig::from_lookup(&|_| None, 0, 5).unwrap_err();
        let gid_error = SandboxConfig::from_lookup(&|_| None, 5, 0).unwrap_err();

        // Assert
        assert_eq!(uid_error, SandboxConfigError::RootIdentity);
        assert_eq!(gid_error, SandboxConfigError::RootIdentity);
        assert!(uid_error.to_string().contains("root account"));
    }

    #[test]
    fn from_lookup_when_cgroup_parent_is_bad_returns_invalid_cgroup_parent() {
        // Arrange
        let too_long = "a".repeat(33);
        let bad_values = ["", "Upper", "has space", "dot.dot", too_long.as_str()];

        // Act and assert
        for value in bad_values {
            let error = config_with(&[("LUIGI_JAILER_CGROUP_PARENT", value)]).unwrap_err();
            assert_eq!(
                error,
                SandboxConfigError::InvalidCgroupParent {
                    value: value.to_owned()
                }
            );
            assert!(error.to_string().contains("LUIGI_JAILER_CGROUP_PARENT"));
        }
    }

    #[test]
    fn from_lookup_when_cgroup_parent_has_maximum_length_returns_config() {
        // Act
        let config = config_with(&[("LUIGI_JAILER_CGROUP_PARENT", &"a".repeat(32))]).unwrap();

        // Assert
        assert_eq!(config.parent_cgroup.len(), 32);
    }

    #[test]
    fn from_environment_when_called_returns_config_or_root_identity() {
        // Act
        let outcome = SandboxConfig::from_environment();

        // Assert: success exactly when the test runs as a normal account.
        let normal_account =
            rustix::process::getuid().as_raw() != 0 && rustix::process::getgid().as_raw() != 0;
        assert_eq!(outcome.is_ok(), normal_account);
    }
}
