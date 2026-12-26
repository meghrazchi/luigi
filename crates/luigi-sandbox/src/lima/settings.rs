//! Where `limactl` is, which Lima home Luigi uses, and the commands built from them
//! (ADR-0080 b, e).
//!
//! Every `limactl` command sets `LIMA_HOME` to Luigi's own Lima home, so the person's
//! `~/.lima/_config` files cannot add mounts or forwards to Luigi's VM.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use luigi_core::ports::host_command::HostCommand;

use super::INSTANCE_NAME;

/// Names the `limactl` to use; otherwise it is looked up in the `PATH`.
pub const LIMACTL_BIN_ENV: &str = "LUIGI_LIMACTL_BIN";
/// Names Luigi's Lima home; otherwise it is `~/.luigi/lima`.
pub const LIMA_HOME_ENV: &str = "LUIGI_LIMA_HOME";
/// The variable `limactl` reads its home from.
pub const LIMACTL_HOME_VARIABLE: &str = "LIMA_HOME";
/// The program name looked up in the `PATH` when [`LIMACTL_BIN_ENV`] is not set.
pub const DEFAULT_LIMACTL: &str = "limactl";

/// Where `limactl` is and which Lima home it uses.
///
/// # Examples
///
/// ```
/// use std::path::Path;
///
/// use luigi_sandbox::lima::settings::LimaSettings;
///
/// let settings = LimaSettings::from_environment(&|name| match name {
///     "HOME" => Some("/Users/someone".to_owned()),
///     _ => None,
/// });
/// assert_eq!(settings.limactl, "limactl");
/// assert_eq!(settings.lima_home.as_deref(), Some(Path::new("/Users/someone/.luigi/lima")));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LimaSettings {
    /// The `limactl` program: a path, or a name looked up in the `PATH`.
    pub limactl: String,
    /// Luigi's Lima home, or `None` when neither [`LIMA_HOME_ENV`] nor `HOME` is set.
    pub lima_home: Option<PathBuf>,
}

impl LimaSettings {
    /// Reads [`LIMACTL_BIN_ENV`], [`LIMA_HOME_ENV`] and `HOME` through `environment`. Empty
    /// values count as unset.
    ///
    /// # Examples
    ///
    /// See [`LimaSettings`].
    #[must_use]
    pub fn from_environment(environment: &dyn Fn(&str) -> Option<String>) -> Self {
        let read = |name: &str| environment(name).filter(|value| !value.trim().is_empty());
        let lima_home = read(LIMA_HOME_ENV)
            .map(PathBuf::from)
            .or_else(|| read("HOME").map(|home| Path::new(&home).join(".luigi").join("lima")));
        Self {
            limactl: read(LIMACTL_BIN_ENV).unwrap_or_else(|| DEFAULT_LIMACTL.to_owned()),
            lima_home,
        }
    }

    /// `limactl --version`, which needs no Lima home.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    ///
    /// use luigi_sandbox::lima::settings::LimaSettings;
    ///
    /// let settings = LimaSettings::from_environment(&|_| None);
    /// let command = settings.version_command(Duration::from_secs(30));
    /// assert_eq!(command.display_line(), "limactl --version");
    /// ```
    #[must_use]
    pub fn version_command(&self, timeout: Duration) -> HostCommand {
        HostCommand::new(self.limactl.clone(), ["--version"], timeout)
    }

    /// `limactl <arguments>` in `lima_home`.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::{path::Path, time::Duration};
    ///
    /// use luigi_sandbox::lima::settings::LimaSettings;
    ///
    /// let settings = LimaSettings::from_environment(&|_| None);
    /// let command = settings.limactl_command(
    ///     Path::new("/srv/lima"),
    ///     &["list", "--json"],
    ///     Duration::from_secs(30),
    /// );
    /// assert_eq!(command.display_line(), "limactl list --json");
    /// assert_eq!(command.environment, [("LIMA_HOME".to_owned(), "/srv/lima".to_owned())]);
    /// ```
    #[must_use]
    pub fn limactl_command(
        &self,
        lima_home: &Path,
        arguments: &[&str],
        timeout: Duration,
    ) -> HostCommand {
        HostCommand::new(self.limactl.clone(), arguments.iter().copied(), timeout)
            .with_environment(LIMACTL_HOME_VARIABLE, lima_home.to_string_lossy())
    }

    /// Runs `program` with `arguments` inside Luigi's VM: `limactl shell --workdir /
    /// luigi-sandbox <program> <arguments>`. Its standard input and output are the program's,
    /// carried over SSH on vsock: the stream the engine reaches the in-VM backend through
    /// (ADR-0080 h). `program` and `arguments` are fixed by Luigi, never scenario or target
    /// data.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::{path::Path, time::Duration};
    ///
    /// use luigi_sandbox::lima::settings::LimaSettings;
    ///
    /// let settings = LimaSettings::from_environment(&|_| None);
    /// let command = settings.shell_command(
    ///     Path::new("/srv/lima"),
    ///     "test",
    ///     &["-c", "/dev/kvm"],
    ///     Duration::from_secs(30),
    /// );
    /// assert_eq!(
    ///     command.display_line(),
    ///     "limactl shell --workdir / luigi-sandbox test -c /dev/kvm"
    /// );
    /// ```
    #[must_use]
    pub fn shell_command(
        &self,
        lima_home: &Path,
        program: &str,
        arguments: &[&str],
        timeout: Duration,
    ) -> HostCommand {
        let words: Vec<&str> = ["shell", "--workdir", "/", INSTANCE_NAME, program]
            .into_iter()
            .chain(arguments.iter().copied())
            .collect();
        self.limactl_command(lima_home, &words, timeout)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_environment_prefers_the_luigi_settings_and_ignores_empty_values() {
        let values = std::collections::HashMap::from([
            (LIMACTL_BIN_ENV, "/opt/homebrew/bin/limactl"),
            (LIMA_HOME_ENV, "/Volumes/big/lima"),
            ("HOME", "/Users/someone"),
        ]);
        let named = LimaSettings::from_environment(&|name| {
            values.get(name).map(|value| (*value).to_owned())
        });
        let empty = LimaSettings::from_environment(&|_| Some("  ".to_owned()));

        assert_eq!(named.limactl, "/opt/homebrew/bin/limactl");
        assert_eq!(named.lima_home, Some(PathBuf::from("/Volumes/big/lima")));
        assert_eq!(empty.limactl, DEFAULT_LIMACTL);
        assert_eq!(empty.lima_home, None);
    }
}
