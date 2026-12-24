//! Creating, starting, stopping and deleting Luigi's Lima instance (ADR-0080 f).
//!
//! Every operation first reads the instance's state with `limactl list --json`, so it is
//! idempotent: `start` creates the instance only when it is missing and starts it only when it
//! is not running; `stop` and `delete` do nothing for an instance already stopped or missing.
//! Every `limactl` call has its own time limit.

use std::{
    fs,
    path::{Path, PathBuf},
    time::Duration,
};

use luigi_core::ports::host_command::{HostCommand, HostCommandError, HostCommandPort};
use serde::Deserialize;

use super::{
    INSTANCE_NAME,
    host_facts::{LimactlState, MINIMUM_LIMA_VERSION, MacFacts, NestedVirtualization},
    settings::LimaSettings,
    template::{BUNDLED_TEMPLATE, NESTED_OFF_EXPRESSION},
};
use crate::preflight::resources::free_disk_bytes;

/// The time limit of `limactl list` and of checks inside the VM.
pub const LIST_TIMEOUT: Duration = Duration::from_secs(30);
/// The time limit of `limactl create`.
pub const CREATE_TIMEOUT: Duration = Duration::from_mins(2);
/// The time limit of `limactl start`; the first start downloads the image.
pub const START_TIMEOUT: Duration = Duration::from_mins(15);
/// The time limit of `limactl stop`.
pub const STOP_TIMEOUT: Duration = Duration::from_mins(3);
/// The time limit of `limactl delete`.
pub const DELETE_TIMEOUT: Duration = Duration::from_mins(2);
/// The free space creating the instance needs in the Lima home.
pub const CREATE_FREE_BYTES: u64 = 10 * 1024 * 1024 * 1024;
/// The folder, inside the Lima home, that holds the written template. Lima skips names that
/// start with `_`.
pub const TEMPLATE_FOLDER: &str = "_luigi";
/// The size of a GiB, for messages.
const GIB_BYTES: u64 = 1024 * 1024 * 1024;

/// The state of Luigi's instance.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::lima::instance::InstanceState;
///
/// let state = InstanceState::from_list("{\"name\":\"luigi-sandbox\",\"status\":\"Running\"}\n")?;
/// assert_eq!(state, InstanceState::Running);
/// assert_eq!(InstanceState::from_list("")?, InstanceState::Missing);
/// # Ok::<(), luigi_sandbox::lima::instance::LimaError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstanceState {
    /// Not created.
    Missing,
    /// Created and stopped.
    Stopped,
    /// Running.
    Running,
    /// Lima reports it broken, or in a state Luigi does not know.
    Broken {
        /// Lima's status and errors.
        reason: String,
    },
}

/// One line of `limactl list --json`.
#[derive(Debug, Deserialize)]
struct ListedInstance {
    name: String,
    #[serde(default)]
    status: String,
    #[serde(default)]
    errors: Option<Vec<serde_json::Value>>,
}

impl InstanceState {
    /// Reads Luigi's instance from the output of `limactl list --json` (one JSON object per
    /// line).
    ///
    /// # Errors
    ///
    /// [`LimaError::UnreadableList`] when a line is not an instance.
    ///
    /// # Examples
    ///
    /// See [`InstanceState`].
    pub fn from_list(stdout: &str) -> Result<Self, LimaError> {
        for line in stdout
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
        {
            let listed: ListedInstance =
                serde_json::from_str(line).map_err(|error| LimaError::UnreadableList {
                    reason: error.to_string(),
                })?;
            if listed.name == INSTANCE_NAME {
                return Ok(Self::from_listed(listed));
            }
        }
        Ok(Self::Missing)
    }

    fn from_listed(listed: ListedInstance) -> Self {
        let errors = listed.errors.unwrap_or_default();
        match listed.status.as_str() {
            "Running" if errors.is_empty() => Self::Running,
            "Stopped" if errors.is_empty() => Self::Stopped,
            status => {
                let details: Vec<String> = errors
                    .iter()
                    .map(|error| {
                        error
                            .as_str()
                            .map_or_else(|| error.to_string(), str::to_owned)
                    })
                    .collect();
                Self::Broken {
                    reason: if details.is_empty() {
                        format!("status `{status}`")
                    } else {
                        format!("status `{status}`: {}", details.join("; "))
                    },
                }
            }
        }
    }

    /// The stable slug: `missing`, `stopped`, `running` or `broken`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::lima::instance::InstanceState;
    ///
    /// assert_eq!(InstanceState::Stopped.slug(), "stopped");
    /// ```
    #[must_use]
    pub const fn slug(&self) -> &'static str {
        match self {
            Self::Missing => "missing",
            Self::Stopped => "stopped",
            Self::Running => "running",
            Self::Broken { .. } => "broken",
        }
    }
}

/// What a lifecycle operation did.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::lima::instance::LifecycleOutcome;
///
/// assert_eq!(LifecycleOutcome::AlreadyRunning.message(), "the Lima VM luigi-sandbox was already running");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleOutcome {
    /// The instance was created and started.
    CreatedAndStarted,
    /// The stopped instance was started.
    Started,
    /// The instance was already running; nothing was done.
    AlreadyRunning,
    /// The running instance was stopped.
    Stopped,
    /// The instance was not running; nothing was done.
    AlreadyStopped,
    /// The instance was deleted.
    Deleted,
    /// There was no instance; nothing was done.
    AlreadyDeleted,
}

impl LifecycleOutcome {
    /// One line for the person.
    ///
    /// # Examples
    ///
    /// See [`LifecycleOutcome`].
    #[must_use]
    pub const fn message(self) -> &'static str {
        match self {
            Self::CreatedAndStarted => "created and started the Lima VM luigi-sandbox",
            Self::Started => "started the Lima VM luigi-sandbox",
            Self::AlreadyRunning => "the Lima VM luigi-sandbox was already running",
            Self::Stopped => "stopped the Lima VM luigi-sandbox",
            Self::AlreadyStopped => "the Lima VM luigi-sandbox was not running",
            Self::Deleted => "deleted the Lima VM luigi-sandbox",
            Self::AlreadyDeleted => "there was no Lima VM luigi-sandbox to delete",
        }
    }
}

/// Why a Lima operation could not be done, with what to do next.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::lima::instance::LimaError;
///
/// assert!(LimaError::LimactlMissing.to_string().contains("brew install lima"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LimaError {
    /// Lima is for macOS only.
    #[error(
        "Lima is only used on macOS; on {os} Luigi runs sandboxes directly, so run `luigi doctor` \
         to check this host"
    )]
    NotMacos {
        /// The host's operating system.
        os: String,
    },
    /// `limactl` is not installed.
    #[error(
        "Lima is not installed (`limactl` was not found); install it with `brew install lima`, \
         or set LUIGI_LIMACTL_BIN to its path, then run the command again"
    )]
    LimactlMissing,
    /// `limactl` is older than Luigi needs.
    #[error(
        "Lima {version} is older than {minimum}, which Luigi needs; upgrade it with `brew upgrade \
         lima`, then run the command again"
    )]
    LimactlTooOld {
        /// The installed version.
        version: String,
        /// The oldest version Luigi works with.
        minimum: String,
    },
    /// `limactl --version` could not be read.
    #[error("Lima's version could not be read ({reason}); reinstall it with `brew reinstall lima`")]
    LimactlUnreadable {
        /// Why.
        reason: String,
    },
    /// There is no home folder to put Luigi's Lima home in.
    #[error("Luigi cannot tell where to keep its Lima VM: set LUIGI_LIMA_HOME (or HOME)")]
    NoLimaHome,
    /// A `limactl` command could not be run.
    #[error(transparent)]
    Command(#[from] HostCommandError),
    /// A `limactl` command ran and failed.
    #[error(
        "`{command}` failed: {message}; run `luigi lima status`, and if the VM is broken, run \
         `luigi lima delete` and then `luigi lima start`"
    )]
    CommandFailed {
        /// The command line.
        command: String,
        /// Lima's last message.
        message: String,
    },
    /// `limactl list --json` printed something Luigi cannot read.
    #[error(
        "the output of `limactl list --json` could not be read ({reason}); check that Lima is \
         2.3.0 or later with `limactl --version`"
    )]
    UnreadableList {
        /// Why.
        reason: String,
    },
    /// Lima reports the instance broken.
    #[error(
        "the Lima VM luigi-sandbox is broken ({reason}); run `luigi lima delete` and then `luigi \
         lima start`"
    )]
    Broken {
        /// Lima's status and errors.
        reason: String,
    },
    /// Not enough free space to create the instance.
    #[error(
        "only {free_gib} GiB is free in {}; creating the Lima VM needs 10 GiB (the image is about \
         0.9 GB and the disk grows with use), so free some space or set LUIGI_LIMA_HOME to a \
         folder on a bigger disk",
        lima_home.display()
    )]
    LowDisk {
        /// Free GiB, rounded down.
        free_gib: u64,
        /// The Lima home.
        lima_home: PathBuf,
    },
    /// The template could not be written.
    #[error(
        "the Lima template could not be written to {} ({reason}); check that the folder is \
         writable, or set LUIGI_LIMA_HOME to another folder",
        path.display()
    )]
    TemplateNotWritten {
        /// Where it was to be written.
        path: PathBuf,
        /// Why.
        reason: String,
    },
}

/// Luigi's Lima instance, driven through a [`HostCommandPort`].
///
/// # Examples
///
/// ```
/// use std::path::Path;
///
/// use luigi_core::ports::host_command::HostCommandOutput;
/// use luigi_sandbox::lima::{
///     instance::{InstanceState, LifecycleOutcome, LimaInstance},
///     settings::LimaSettings,
/// };
/// use luigi_test_support::fakes::host_command::ScriptedHostCommand;
///
/// let fake = ScriptedHostCommand::new();
/// fake.answer(&["limactl", "list"], Ok(HostCommandOutput::success("")));
/// let settings = LimaSettings::from_environment(&|_| None);
/// let instance = LimaInstance::new(&fake, &settings, Path::new("/srv/lima"));
///
/// assert_eq!(instance.state()?, InstanceState::Missing);
/// assert_eq!(instance.stop()?, LifecycleOutcome::AlreadyStopped);
/// assert_eq!(instance.delete()?, LifecycleOutcome::AlreadyDeleted);
/// # Ok::<(), luigi_sandbox::lima::instance::LimaError>(())
/// ```
pub struct LimaInstance<'lima> {
    runner: &'lima dyn HostCommandPort,
    settings: &'lima LimaSettings,
    lima_home: &'lima Path,
}

impl<'lima> LimaInstance<'lima> {
    /// The instance in `lima_home`, driven through `runner`.
    ///
    /// # Examples
    ///
    /// See [`LimaInstance`].
    #[must_use]
    pub fn new(
        runner: &'lima dyn HostCommandPort,
        settings: &'lima LimaSettings,
        lima_home: &'lima Path,
    ) -> Self {
        Self {
            runner,
            settings,
            lima_home,
        }
    }

    /// Runs `limactl <arguments>` and fails when it does not exit `0`.
    fn limactl(&self, arguments: &[&str], timeout: Duration) -> Result<String, LimaError> {
        self.checked(
            &self
                .settings
                .limactl_command(self.lima_home, arguments, timeout),
        )
    }

    /// Runs `command` and fails when it does not exit `0`.
    fn checked(&self, command: &HostCommand) -> Result<String, LimaError> {
        let output = self.runner.run(command)?;
        if output.is_success() {
            Ok(output.stdout)
        } else {
            Err(LimaError::CommandFailed {
                command: command.display_line(),
                message: output.last_message().to_owned(),
            })
        }
    }

    /// The instance's state.
    ///
    /// # Errors
    ///
    /// [`LimaError`] when `limactl list --json` cannot be run or read.
    ///
    /// # Examples
    ///
    /// See [`LimaInstance`].
    pub fn state(&self) -> Result<InstanceState, LimaError> {
        InstanceState::from_list(&self.limactl(&["list", "--json"], LIST_TIMEOUT)?)
    }

    /// Creates the instance when it is missing and starts it when it is not running. Creating
    /// needs [`CREATE_FREE_BYTES`] free (`free_bytes`, when known), writes the bundled template
    /// into the Lima home and turns nested virtualization off when the Mac has none.
    ///
    /// # Errors
    ///
    /// [`LimaError::Broken`] for a broken instance, [`LimaError::LowDisk`] when there is not
    /// enough space, and any error of the `limactl` commands.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::Path;
    ///
    /// use luigi_core::ports::host_command::HostCommandOutput;
    /// use luigi_sandbox::lima::{
    ///     host_facts::NestedVirtualization,
    ///     instance::{LifecycleOutcome, LimaInstance},
    ///     settings::LimaSettings,
    /// };
    /// use luigi_test_support::fakes::host_command::ScriptedHostCommand;
    ///
    /// let fake = ScriptedHostCommand::new();
    /// fake.answer(
    ///     &["limactl", "list"],
    ///     Ok(HostCommandOutput::success("{\"name\":\"luigi-sandbox\",\"status\":\"Stopped\"}")),
    /// );
    /// fake.answer(&["limactl", "start"], Ok(HostCommandOutput::success("")));
    /// let settings = LimaSettings::from_environment(&|_| None);
    /// let instance = LimaInstance::new(&fake, &settings, Path::new("/srv/lima"));
    ///
    /// let outcome = instance.start(&NestedVirtualization::Available, None)?;
    /// assert_eq!(outcome, LifecycleOutcome::Started);
    /// # Ok::<(), luigi_sandbox::lima::instance::LimaError>(())
    /// ```
    pub fn start(
        &self,
        nested: &NestedVirtualization,
        free_bytes: Option<u64>,
    ) -> Result<LifecycleOutcome, LimaError> {
        let outcome = match self.state()? {
            InstanceState::Running => return Ok(LifecycleOutcome::AlreadyRunning),
            InstanceState::Broken { reason } => return Err(LimaError::Broken { reason }),
            InstanceState::Stopped => LifecycleOutcome::Started,
            InstanceState::Missing => {
                self.create(nested, free_bytes)?;
                LifecycleOutcome::CreatedAndStarted
            }
        };
        self.limactl(&["start", "--tty=false", INSTANCE_NAME], START_TIMEOUT)?;
        Ok(outcome)
    }

    /// Writes the template and runs `limactl create`.
    fn create(
        &self,
        nested: &NestedVirtualization,
        free_bytes: Option<u64>,
    ) -> Result<(), LimaError> {
        if let Some(free) = free_bytes.filter(|free| *free < CREATE_FREE_BYTES) {
            return Err(LimaError::LowDisk {
                free_gib: free.checked_div(GIB_BYTES).unwrap_or_default(),
                lima_home: self.lima_home.to_path_buf(),
            });
        }
        let template = write_template(self.lima_home)?;
        let template_argument = template.to_string_lossy();
        let name_argument = format!("--name={INSTANCE_NAME}");
        let mut arguments = vec!["create", name_argument.as_str(), "--tty=false"];
        if !nested.is_available() {
            arguments.extend(["--set", NESTED_OFF_EXPRESSION]);
        }
        arguments.push(template_argument.as_ref());
        self.limactl(&arguments, CREATE_TIMEOUT).map(drop)
    }

    /// Stops the instance when it is running. A stop that fails is retried once with
    /// `--force`.
    ///
    /// # Errors
    ///
    /// Any error of the `limactl` commands.
    ///
    /// # Examples
    ///
    /// See [`LimaInstance`].
    pub fn stop(&self) -> Result<LifecycleOutcome, LimaError> {
        if self.state()? != InstanceState::Running {
            return Ok(LifecycleOutcome::AlreadyStopped);
        }
        if self
            .limactl(&["stop", INSTANCE_NAME], STOP_TIMEOUT)
            .is_err()
        {
            self.limactl(&["stop", "--force", INSTANCE_NAME], STOP_TIMEOUT)?;
        }
        Ok(LifecycleOutcome::Stopped)
    }

    /// Deletes the instance, running or not, when it exists.
    ///
    /// # Errors
    ///
    /// Any error of the `limactl` commands.
    ///
    /// # Examples
    ///
    /// See [`LimaInstance`].
    pub fn delete(&self) -> Result<LifecycleOutcome, LimaError> {
        if self.state()? == InstanceState::Missing {
            return Ok(LifecycleOutcome::AlreadyDeleted);
        }
        self.limactl(&["delete", "--force", INSTANCE_NAME], DELETE_TIMEOUT)?;
        Ok(LifecycleOutcome::Deleted)
    }

    /// Whether the running VM shows `/dev/kvm`, which Firecracker needs inside it.
    ///
    /// # Errors
    ///
    /// Any error of `limactl shell`, other than the check's own "no" (exit code `1`).
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::Path;
    ///
    /// use luigi_core::ports::host_command::HostCommandOutput;
    /// use luigi_sandbox::lima::{instance::LimaInstance, settings::LimaSettings};
    /// use luigi_test_support::fakes::host_command::ScriptedHostCommand;
    ///
    /// let fake = ScriptedHostCommand::new();
    /// fake.answer(&["limactl", "shell"], Ok(HostCommandOutput::success("")));
    /// let settings = LimaSettings::from_environment(&|_| None);
    /// let instance = LimaInstance::new(&fake, &settings, Path::new("/srv/lima"));
    ///
    /// assert!(instance.has_kvm()?);
    /// # Ok::<(), luigi_sandbox::lima::instance::LimaError>(())
    /// ```
    pub fn has_kvm(&self) -> Result<bool, LimaError> {
        let command =
            self.settings
                .shell_command(self.lima_home, "test", &["-c", "/dev/kvm"], LIST_TIMEOUT);
        let output = self.runner.run(&command)?;
        match output.exit_code {
            Some(0) => Ok(true),
            Some(1) => Ok(false),
            _ => Err(LimaError::CommandFailed {
                command: command.display_line(),
                message: output.last_message().to_owned(),
            }),
        }
    }
}

/// A lifecycle operation of `luigi lima`.
///
/// # Examples
///
/// See [`perform`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LifecycleAction {
    /// Create the instance when missing, and start it.
    Start,
    /// Stop the instance.
    Stop,
    /// Delete the instance.
    Delete,
}

/// Fails unless `limactl` is installed and new enough.
///
/// # Errors
///
/// [`LimaError::LimactlMissing`], [`LimaError::LimactlTooOld`] or
/// [`LimaError::LimactlUnreadable`].
///
/// # Examples
///
/// ```
/// use luigi_sandbox::lima::{host_facts::LimactlState, instance::{LimaError, require_ready}};
///
/// assert_eq!(require_ready(&LimactlState::Missing), Err(LimaError::LimactlMissing));
/// ```
pub fn require_ready(limactl: &LimactlState) -> Result<(), LimaError> {
    match limactl {
        LimactlState::Ready { .. } => Ok(()),
        LimactlState::Missing => Err(LimaError::LimactlMissing),
        LimactlState::TooOld { version } => Err(LimaError::LimactlTooOld {
            version: version.to_string(),
            minimum: MINIMUM_LIMA_VERSION.to_string(),
        }),
        LimactlState::Unreadable { reason } => Err(LimaError::LimactlUnreadable {
            reason: reason.clone(),
        }),
    }
}

/// Runs `action` on Luigi's instance on a host running `os`: macOS only, with Lima 2.3.0 or
/// later. `start` reads the Mac's nested virtualization and the free space of the Lima home.
///
/// # Errors
///
/// [`LimaError::NotMacos`] on other systems, the errors of [`require_ready`],
/// [`LimaError::NoLimaHome`], and the errors of the operation.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::lima::{
///     instance::{LifecycleAction, LimaError, perform},
///     settings::LimaSettings,
/// };
/// use luigi_test_support::fakes::host_command::ScriptedHostCommand;
///
/// let settings = LimaSettings::from_environment(&|_| None);
/// let fake = ScriptedHostCommand::new();
/// assert!(matches!(
///     perform(LifecycleAction::Start, &fake, &settings, "linux"),
///     Err(LimaError::NotMacos { .. })
/// ));
/// assert_eq!(perform(LifecycleAction::Stop, &fake, &settings, "macos"), Err(LimaError::LimactlMissing));
/// ```
pub fn perform(
    action: LifecycleAction,
    runner: &dyn HostCommandPort,
    settings: &LimaSettings,
    os: &str,
) -> Result<LifecycleOutcome, LimaError> {
    if os != "macos" {
        return Err(LimaError::NotMacos { os: os.to_owned() });
    }
    require_ready(&LimactlState::read(runner, settings))?;
    let lima_home = settings.lima_home.as_deref().ok_or(LimaError::NoLimaHome)?;
    let instance = LimaInstance::new(runner, settings, lima_home);
    match action {
        LifecycleAction::Start => {
            let nested = MacFacts::read(runner).nested_virtualization();
            instance.start(&nested, free_space(lima_home))
        }
        LifecycleAction::Stop => instance.stop(),
        LifecycleAction::Delete => instance.delete(),
    }
}

/// Free bytes where the Lima home is, or would be created.
fn free_space(lima_home: &Path) -> Option<u64> {
    lima_home.ancestors().find_map(free_disk_bytes)
}

/// Writes the bundled template to `<lima_home>/_luigi/luigi-sandbox.yaml` and returns the path.
fn write_template(lima_home: &Path) -> Result<PathBuf, LimaError> {
    let folder = lima_home.join(TEMPLATE_FOLDER);
    let path = folder.join(format!("{INSTANCE_NAME}.yaml"));
    fs::create_dir_all(&folder)
        .and_then(|()| fs::write(&path, BUNDLED_TEMPLATE))
        .map_err(|error| LimaError::TemplateNotWritten {
            path: path.clone(),
            reason: error.to_string(),
        })?;
    Ok(path)
}

#[cfg(test)]
mod tests {
    use luigi_core::ports::host_command::HostCommandOutput;
    use luigi_test_support::fakes::host_command::ScriptedHostCommand;

    use super::*;

    const RUNNING: &str = "{\"name\":\"luigi-sandbox\",\"status\":\"Running\"}";
    const STOPPED: &str = "{\"name\":\"luigi-sandbox\",\"status\":\"Stopped\"}";

    fn listed(fake: &ScriptedHostCommand, line: &str) {
        fake.answer(&["limactl", "list"], Ok(HostCommandOutput::success(line)));
    }

    fn settings() -> LimaSettings {
        LimaSettings::from_environment(&|_| None)
    }

    fn ready(fake: &ScriptedHostCommand) {
        fake.answer(
            &["limactl", "--version"],
            Ok(HostCommandOutput::success("limactl version 2.3.1")),
        );
    }

    #[test]
    fn perform_runs_each_action_after_checking_lima() {
        let home = tempfile::tempdir().unwrap();
        let lima_home = home.path().join("not-yet").join("lima");
        let settings = LimaSettings {
            limactl: "limactl".to_owned(),
            lima_home: Some(lima_home.clone()),
        };
        let fake = ScriptedHostCommand::new();
        ready(&fake);
        fake.answer(&["sw_vers"], Ok(HostCommandOutput::success("26.2")));
        fake.answer(&["sysctl"], Ok(HostCommandOutput::success("Apple M4")));
        listed(&fake, STOPPED);
        fake.answer(&["limactl"], Ok(HostCommandOutput::success("")));

        let started = perform(LifecycleAction::Start, &fake, &settings, "macos").unwrap();
        let stopped = perform(LifecycleAction::Stop, &fake, &settings, "macos").unwrap();
        let deleted = perform(LifecycleAction::Delete, &fake, &settings, "macos").unwrap();

        assert_eq!(started, LifecycleOutcome::Started);
        assert_eq!(stopped, LifecycleOutcome::AlreadyStopped);
        assert_eq!(deleted, LifecycleOutcome::Deleted);
        assert!(free_space(&lima_home).is_some());
    }

    #[test]
    fn perform_without_a_lima_home_or_with_an_old_lima_refuses() {
        let homeless = ScriptedHostCommand::new();
        ready(&homeless);
        let old = ScriptedHostCommand::new();
        old.answer(
            &["limactl", "--version"],
            Ok(HostCommandOutput::success("limactl version 2.2.0")),
        );
        let unreadable = LimactlState::Unreadable {
            reason: "odd".to_owned(),
        };

        let no_home = perform(LifecycleAction::Delete, &homeless, &settings(), "macos");
        let too_old = perform(LifecycleAction::Delete, &old, &settings(), "macos");

        assert_eq!(no_home, Err(LimaError::NoLimaHome));
        assert_eq!(
            too_old,
            Err(LimaError::LimactlTooOld {
                version: "2.2.0".to_owned(),
                minimum: "2.3.0".to_owned()
            })
        );
        assert!(matches!(
            require_ready(&unreadable),
            Err(LimaError::LimactlUnreadable { .. })
        ));
    }

    #[test]
    fn from_list_skips_other_instances_and_reports_broken_ones_with_their_errors() {
        let other = "{\"name\":\"default\",\"status\":\"Running\"}\n";
        let broken = format!(
            "{other}{}",
            "{\"name\":\"luigi-sandbox\",\"status\":\"Broken\",\"errors\":[\"disk gone\",{\"code\":5}]}"
        );
        let unknown = "{\"name\":\"luigi-sandbox\",\"status\":\"Starting\"}";
        let running_with_errors =
            "{\"name\":\"luigi-sandbox\",\"status\":\"Running\",\"errors\":[\"agent lost\"]}";

        assert_eq!(
            InstanceState::from_list(other).unwrap(),
            InstanceState::Missing
        );
        assert_eq!(
            InstanceState::from_list(&broken).unwrap(),
            InstanceState::Broken {
                reason: "status `Broken`: disk gone; {\"code\":5}".to_owned()
            }
        );
        assert_eq!(
            InstanceState::from_list(unknown).unwrap(),
            InstanceState::Broken {
                reason: "status `Starting`".to_owned()
            }
        );
        assert_eq!(
            InstanceState::from_list(running_with_errors)
                .unwrap()
                .slug(),
            "broken"
        );
        assert_eq!(InstanceState::Missing.slug(), "missing");
        assert_eq!(InstanceState::Running.slug(), "running");
    }

    #[test]
    fn from_list_when_a_line_is_not_an_instance_is_unreadable() {
        let error = InstanceState::from_list("level=warning msg=\"hello\"").unwrap_err();

        assert!(matches!(error, LimaError::UnreadableList { .. }));
        assert!(error.to_string().contains("limactl --version"));
    }

    #[test]
    fn start_when_missing_writes_the_template_creates_and_starts_the_instance() {
        let home = tempfile::tempdir().unwrap();
        let fake = ScriptedHostCommand::new();
        listed(&fake, "");
        fake.answer(&["limactl", "create"], Ok(HostCommandOutput::success("")));
        fake.answer(&["limactl", "start"], Ok(HostCommandOutput::success("")));
        let settings = settings();
        let instance = LimaInstance::new(&fake, &settings, home.path());

        let outcome = instance
            .start(&NestedVirtualization::Available, Some(CREATE_FREE_BYTES))
            .unwrap();

        let template = home.path().join("_luigi").join("luigi-sandbox.yaml");
        assert_eq!(outcome, LifecycleOutcome::CreatedAndStarted);
        assert_eq!(fs::read_to_string(&template).unwrap(), BUNDLED_TEMPLATE);
        assert_eq!(
            fake.call_lines(),
            [
                "limactl list --json".to_owned(),
                format!(
                    "limactl create --name=luigi-sandbox --tty=false {}",
                    template.display()
                ),
                "limactl start --tty=false luigi-sandbox".to_owned(),
            ]
        );
        let calls = fake.calls();
        assert!(calls.iter().all(|call| call.environment
            == [(
                "LIMA_HOME".to_owned(),
                home.path().to_string_lossy().into_owned()
            )]));
        assert_eq!(calls[1].timeout, CREATE_TIMEOUT);
        assert_eq!(calls[2].timeout, START_TIMEOUT);
    }

    #[test]
    fn start_without_nested_virtualization_creates_the_instance_with_it_turned_off() {
        let home = tempfile::tempdir().unwrap();
        let fake = ScriptedHostCommand::new();
        listed(&fake, "");
        fake.answer(&["limactl"], Ok(HostCommandOutput::success("")));
        let settings = settings();
        let instance = LimaInstance::new(&fake, &settings, home.path());
        let older_mac = NestedVirtualization::Unavailable {
            reason: "Apple M1 is older than M3".to_owned(),
        };

        instance.start(&older_mac, None).unwrap();

        let create = &fake.calls()[1];
        assert_eq!(
            create.arguments[3..5],
            [
                "--set".to_owned(),
                ".nestedVirtualization = false".to_owned()
            ]
        );
    }

    #[test]
    fn start_when_running_or_broken_does_not_start_again() {
        let running = ScriptedHostCommand::new();
        listed(&running, RUNNING);
        let broken = ScriptedHostCommand::new();
        listed(
            &broken,
            "{\"name\":\"luigi-sandbox\",\"status\":\"Broken\"}",
        );
        let settings = settings();
        let home = Path::new("/srv/lima");

        let already = LimaInstance::new(&running, &settings, home)
            .start(&NestedVirtualization::Available, None)
            .unwrap();
        let error = LimaInstance::new(&broken, &settings, home)
            .start(&NestedVirtualization::Available, None)
            .unwrap_err();

        assert_eq!(already, LifecycleOutcome::AlreadyRunning);
        assert_eq!(running.calls().len(), 1);
        assert!(matches!(error, LimaError::Broken { .. }));
        assert!(error.to_string().contains("luigi lima delete"));
    }

    #[test]
    fn start_with_too_little_space_refuses_before_creating() {
        let fake = ScriptedHostCommand::new();
        listed(&fake, "");
        let settings = settings();
        let instance = LimaInstance::new(&fake, &settings, Path::new("/srv/lima"));

        let error = instance
            .start(&NestedVirtualization::Available, Some(3 * GIB_BYTES + 5))
            .unwrap_err();

        assert_eq!(
            error,
            LimaError::LowDisk {
                free_gib: 3,
                lima_home: PathBuf::from("/srv/lima")
            }
        );
        assert!(error.to_string().contains("10 GiB"));
        assert_eq!(fake.calls().len(), 1);
    }

    #[test]
    fn start_when_the_template_cannot_be_written_says_where() {
        let folder = tempfile::tempdir().unwrap();
        let not_a_folder = folder.path().join("file");
        fs::write(&not_a_folder, "x").unwrap();
        let fake = ScriptedHostCommand::new();
        listed(&fake, "");
        let settings = settings();
        let instance = LimaInstance::new(&fake, &settings, &not_a_folder);

        let error = instance
            .start(&NestedVirtualization::Available, None)
            .unwrap_err();

        assert!(matches!(error, LimaError::TemplateNotWritten { .. }));
        assert!(error.to_string().contains("LUIGI_LIMA_HOME"));
    }

    #[test]
    fn start_when_limactl_start_fails_reports_lima_s_last_message() {
        let fake = ScriptedHostCommand::new();
        listed(&fake, STOPPED);
        fake.answer(
            &["limactl", "start"],
            Ok(HostCommandOutput::failure(
                1,
                "level=info\nlevel=fatal msg=\"probe failed\"",
            )),
        );
        let settings = settings();
        let instance = LimaInstance::new(&fake, &settings, Path::new("/srv/lima"));

        let error = instance
            .start(&NestedVirtualization::Available, None)
            .unwrap_err();

        assert_eq!(
            error,
            LimaError::CommandFailed {
                command: "limactl start --tty=false luigi-sandbox".to_owned(),
                message: "level=fatal msg=\"probe failed\"".to_owned(),
            }
        );
    }

    #[test]
    fn stop_when_running_stops_and_retries_with_force_when_the_stop_fails() {
        let gentle = ScriptedHostCommand::new();
        listed(&gentle, RUNNING);
        gentle.answer(&["limactl", "stop"], Ok(HostCommandOutput::success("")));
        let forced = ScriptedHostCommand::new();
        listed(&forced, RUNNING);
        forced.answer(
            &["limactl", "stop"],
            Ok(HostCommandOutput::failure(1, "stuck")),
        );
        forced.answer(
            &["limactl", "stop", "--force"],
            Ok(HostCommandOutput::success("")),
        );
        let settings = settings();
        let home = Path::new("/srv/lima");

        let gentle_outcome = LimaInstance::new(&gentle, &settings, home).stop().unwrap();
        let forced_outcome = LimaInstance::new(&forced, &settings, home).stop().unwrap();

        assert_eq!(gentle_outcome, LifecycleOutcome::Stopped);
        assert_eq!(forced_outcome, LifecycleOutcome::Stopped);
        assert_eq!(
            forced.call_lines(),
            [
                "limactl list --json",
                "limactl stop luigi-sandbox",
                "limactl stop --force luigi-sandbox"
            ]
        );
    }

    #[test]
    fn stop_when_even_the_forced_stop_fails_reports_it() {
        let fake = ScriptedHostCommand::new();
        listed(&fake, RUNNING);
        fake.answer(
            &["limactl", "stop"],
            Ok(HostCommandOutput::failure(1, "stuck")),
        );
        let settings = settings();

        let error = LimaInstance::new(&fake, &settings, Path::new("/srv/lima"))
            .stop()
            .unwrap_err();

        assert!(
            matches!(error, LimaError::CommandFailed { command, .. } if command.contains("--force"))
        );
    }

    #[test]
    fn delete_when_missing_does_nothing_and_require_ready_wants_lima_installed() {
        let fake = ScriptedHostCommand::new();
        listed(&fake, "");
        let settings = settings();

        let outcome = LimaInstance::new(&fake, &settings, Path::new("/srv/lima"))
            .delete()
            .unwrap();

        assert_eq!(outcome, LifecycleOutcome::AlreadyDeleted);
        assert_eq!(fake.calls().len(), 1);
        assert_eq!(
            require_ready(&LimactlState::Missing),
            Err(LimaError::LimactlMissing)
        );
    }

    #[test]
    fn delete_when_stopped_deletes_with_force() {
        let fake = ScriptedHostCommand::new();
        listed(&fake, STOPPED);
        fake.answer(&["limactl", "delete"], Ok(HostCommandOutput::success("")));
        let settings = settings();

        let outcome = LimaInstance::new(&fake, &settings, Path::new("/srv/lima"))
            .delete()
            .unwrap();

        assert_eq!(outcome, LifecycleOutcome::Deleted);
        assert_eq!(fake.call_lines()[1], "limactl delete --force luigi-sandbox");
        assert_eq!(fake.calls()[1].timeout, DELETE_TIMEOUT);
    }

    #[test]
    fn state_when_limactl_cannot_run_returns_the_command_error() {
        let fake = ScriptedHostCommand::new();
        fake.answer(
            &["limactl", "list"],
            Err(HostCommandError::TimedOut {
                command: "limactl list --json".to_owned(),
                timeout: LIST_TIMEOUT,
            }),
        );
        let settings = settings();

        let error = LimaInstance::new(&fake, &settings, Path::new("/srv/lima"))
            .state()
            .unwrap_err();

        assert!(matches!(
            error,
            LimaError::Command(HostCommandError::TimedOut { .. })
        ));
        assert!(error.to_string().contains("30 seconds"));
    }

    #[test]
    fn every_operation_when_limactl_cannot_run_returns_the_command_error() {
        let fake = ScriptedHostCommand::new();
        fake.answer(
            &["limactl"],
            Err(HostCommandError::Failed {
                command: "limactl".to_owned(),
                reason: "interrupted".to_owned(),
            }),
        );
        let settings = settings();
        let instance = LimaInstance::new(&fake, &settings, Path::new("/srv/lima"));
        let is_command_error =
            |result: Result<_, LimaError>| matches!(result, Err(LimaError::Command(_)));

        assert!(is_command_error(
            instance.start(&NestedVirtualization::Available, None)
        ));
        assert!(is_command_error(instance.stop()));
        assert!(is_command_error(instance.delete()));
        assert!(is_command_error(
            instance.has_kvm().map(|_| LifecycleOutcome::Deleted)
        ));
    }

    #[test]
    fn delete_when_limactl_delete_fails_reports_it() {
        let fake = ScriptedHostCommand::new();
        listed(&fake, RUNNING);
        fake.answer(
            &["limactl", "delete"],
            Ok(HostCommandOutput::failure(1, "in use")),
        );
        let settings = settings();

        let error = LimaInstance::new(&fake, &settings, Path::new("/srv/lima"))
            .delete()
            .unwrap_err();

        assert!(matches!(error, LimaError::CommandFailed { message, .. } if message == "in use"));
    }

    #[test]
    fn perform_outside_macos_refuses_before_running_anything() {
        let fake = ScriptedHostCommand::new();

        let result = perform(LifecycleAction::Stop, &fake, &settings(), "linux");

        assert_eq!(
            result,
            Err(LimaError::NotMacos {
                os: "linux".to_owned()
            })
        );
        assert_eq!(fake.calls(), Vec::new());
    }

    #[test]
    fn has_kvm_reads_yes_no_and_a_failing_shell() {
        let answer_with = |output| {
            let fake = ScriptedHostCommand::new();
            fake.answer(&["limactl", "shell"], Ok(output));
            let settings = settings();
            LimaInstance::new(&fake, &settings, Path::new("/srv/lima")).has_kvm()
        };

        assert!(!answer_with(HostCommandOutput::failure(1, "")).unwrap());
        assert!(matches!(
            answer_with(HostCommandOutput::failure(255, "ssh: connection refused")),
            Err(LimaError::CommandFailed { message, .. }) if message == "ssh: connection refused"
        ));
    }

    #[test]
    fn lifecycle_messages_and_hints_name_the_next_command() {
        let messages = [
            LifecycleOutcome::CreatedAndStarted,
            LifecycleOutcome::AlreadyRunning,
            LifecycleOutcome::Started,
            LifecycleOutcome::Stopped,
            LifecycleOutcome::AlreadyStopped,
            LifecycleOutcome::Deleted,
            LifecycleOutcome::AlreadyDeleted,
        ]
        .map(LifecycleOutcome::message);
        let errors = [
            LimaError::NotMacos {
                os: "linux".to_owned(),
            },
            LimaError::LimactlTooOld {
                version: "1.2.0".to_owned(),
                minimum: "2.3.0".to_owned(),
            },
            LimaError::LimactlUnreadable {
                reason: "odd".to_owned(),
            },
            LimaError::NoLimaHome,
        ]
        .map(|error| error.to_string());

        assert!(
            messages
                .iter()
                .all(|message| message.contains("luigi-sandbox"))
        );
        assert!(errors[0].contains("luigi doctor"));
        assert!(errors[1].contains("brew upgrade lima"));
        assert!(errors[2].contains("brew reinstall lima"));
        assert!(errors[3].contains("LUIGI_LIMA_HOME"));
    }
}
