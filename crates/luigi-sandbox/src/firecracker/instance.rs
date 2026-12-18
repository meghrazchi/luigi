//! The record the Firecracker machine keeps for each sandbox instance, and the small pure
//! helpers around it (ADR-0054 (a), ADR-0047).

use std::{
    io,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};

use luigi_core::primitives::{
    content_hash::ContentHash,
    ids::{SandboxProfileName, TargetId},
};

use super::{
    agent_link::AgentLinkError,
    api_client::ApiError,
    cleanup::CleanupError,
    evidence::Timings,
    jailer::{JailPaths, JailerError},
    launcher::{LaunchError, VmmProcess},
    limits::{LimitsError, SandboxLimits},
    snapshot_store::{LinkMode, SnapshotError},
};
use crate::images::{catalog::BootImage, manifest::ImageError};

/// Name of the console log file in the working directory.
pub const CONSOLE_LOG_NAME: &str = "console.log";

/// The backend-neutral step error, shared with the guest session code.
pub use crate::guest_session::step_error::StepError;

/// Implements `From<$error> for StepError` as a failure carrying the error's text.
macro_rules! failed_from {
    ($($error:ty),+ $(,)?) => {
        $(
            impl From<$error> for StepError {
                fn from(error: $error) -> Self {
                    Self::Failed(error.to_string())
                }
            }
        )+
    };
}

failed_from!(
    LaunchError,
    SnapshotError,
    JailerError,
    LimitsError,
    CleanupError,
    ImageError,
    serde_json::Error,
);

impl From<ApiError> for StepError {
    fn from(error: ApiError) -> Self {
        match error {
            ApiError::TimedOut { .. } => Self::TimedOut,
            other => Self::Failed(other.to_string()),
        }
    }
}

impl From<AgentLinkError> for StepError {
    fn from(error: AgentLinkError) -> Self {
        match error {
            AgentLinkError::TimedOut => Self::TimedOut,
            AgentLinkError::Failed(reason) => Self::Failed(reason.to_owned()),
        }
    }
}

/// Builds a mapper from an I/O error to a [`StepError`] that names the action and the path.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use luigi_sandbox::firecracker::instance::{io_at, StepError};
///
/// let error = io_at("create", Path::new("/x"))(std::io::Error::other("boom"));
/// assert!(matches!(error, StepError::Failed(message) if message.contains("/x")));
/// ```
pub fn io_at<'path>(
    action: &'static str,
    path: &'path Path,
) -> impl Fn(io::Error) -> StepError + 'path {
    move |error| StepError::Failed(format!("could not {action} {}: {error}", path.display()))
}

/// Hard-links `source` to `target`.
///
/// # Errors
///
/// Returns the operating system error, for example when the files are on different file systems.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::instance::hard_link_files;
///
/// assert!(hard_link_files(std::path::Path::new("/no/such/file"), std::path::Path::new("/tmp/x")).is_err());
/// ```
pub fn hard_link_files(source: &Path, target: &Path) -> io::Result<()> {
    std::fs::hard_link(source, target)
}

/// Hard-links `source` to `target`, and copies when linking fails.
///
/// `link` is a plain function so tests can force the fallback.
///
/// # Errors
///
/// Returns the copy error when the copy also fails.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::{
///     instance::{hard_link_files, link_or_copy},
///     snapshot_store::LinkMode,
/// };
///
/// let directory = std::env::temp_dir().join(format!("lg{}-doc-link", std::process::id()));
/// std::fs::create_dir_all(&directory)?;
/// let source = directory.join("a");
/// std::fs::write(&source, b"x")?;
/// let mode = link_or_copy(&source, &directory.join("b"), hard_link_files)?;
/// assert_eq!(mode, LinkMode::HardLinked);
/// # std::fs::remove_dir_all(&directory)?;
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn link_or_copy(
    source: &Path,
    target: &Path,
    link: fn(&Path, &Path) -> io::Result<()>,
) -> io::Result<LinkMode> {
    if link(source, target).is_ok() {
        return Ok(LinkMode::HardLinked);
    }
    std::fs::copy(source, target).map(|_| LinkMode::Copied)
}

/// The weaker of two link modes: copying anywhere makes the whole instance "copied".
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::{instance::combine_link_modes, snapshot_store::LinkMode};
///
/// assert_eq!(
///     combine_link_modes(LinkMode::HardLinked, LinkMode::Copied),
///     LinkMode::Copied
/// );
/// ```
#[must_use]
pub const fn combine_link_modes(first: LinkMode, second: LinkMode) -> LinkMode {
    match (first, second) {
        (LinkMode::HardLinked, LinkMode::HardLinked) => LinkMode::HardLinked,
        _ => LinkMode::Copied,
    }
}

/// The instant `timeout` after `start`. A timeout too large to represent gives `start` itself.
///
/// # Examples
///
/// ```
/// use std::time::{Duration, Instant};
/// use luigi_sandbox::firecracker::instance::deadline_after;
///
/// let now = Instant::now();
/// assert!(deadline_after(now, Duration::from_secs(1)) > now);
/// assert_eq!(deadline_after(now, Duration::MAX), now);
/// ```
#[must_use]
pub fn deadline_after(start: Instant, timeout: Duration) -> Instant {
    start.checked_add(timeout).unwrap_or(start)
}

/// How long one action may take: the action timeout, cut to what is left of the attempt timeout.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use luigi_core::primitives::ids::SandboxProfileName;
/// use luigi_sandbox::firecracker::{instance::action_budget, limits::limits_for_profile};
///
/// let limits = limits_for_profile(&SandboxProfileName::new("default")?)?;
/// assert_eq!(action_budget(&limits, Duration::ZERO), limits.action_timeout);
/// assert_eq!(action_budget(&limits, limits.attempt_timeout), Duration::ZERO);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn action_budget(limits: &SandboxLimits, since_boot: Duration) -> Duration {
    limits
        .attempt_timeout
        .saturating_sub(since_boot)
        .min(limits.action_timeout)
}

/// What the Firecracker machine knows about one instance.
pub struct InstanceRecord {
    /// The sandbox profile.
    pub profile: SandboxProfileName,
    /// The target the instance was routed for; the AI guest boots its fixture (ADR-0068 c).
    pub target_id: TargetId,
    /// The jail id (the instance id as text).
    pub jail_id: String,
    /// The jail paths.
    pub paths: JailPaths,
    /// The working directory (console log).
    pub work_dir: PathBuf,
    /// The limits of the profile.
    pub limits: SandboxLimits,
    /// The routed guest image: kernel, root file system and optional read-only data drive.
    pub boot: BootImage,
    /// The snapshot this instance restores from.
    pub snapshot: Option<ContentHash>,
    /// How the image and snapshot files reached the jail.
    pub link_mode: LinkMode,
    /// Whether the privileged jailer was started (so privileged cleanup is needed).
    pub launched: bool,
    /// The running VMM, until it is killed.
    pub process: Option<Box<dyn VmmProcess>>,
    /// Timings of the lifecycle steps.
    pub timings: Timings,
    /// When boot began; the attempt timeout counts from here.
    pub boot_started: Instant,
}

impl InstanceRecord {
    /// The console log path.
    #[must_use]
    pub fn console_log(&self) -> PathBuf {
        self.work_dir.join(CONSOLE_LOG_NAME)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::firecracker::limits::limits_for_profile;

    fn default_limits() -> SandboxLimits {
        limits_for_profile(&SandboxProfileName::new("default").unwrap()).unwrap()
    }

    fn record() -> InstanceRecord {
        InstanceRecord {
            profile: SandboxProfileName::new("default").unwrap(),
            target_id: TargetId::new("linux-guest").unwrap(),
            jail_id: "01ARZ3NDEKTSV4RRFFQ69G5FAV".to_owned(),
            paths: JailPaths::new(Path::new("/srv/luigi/jail"), "01ARZ3NDEKTSV4RRFFQ69G5FAV")
                .unwrap(),
            work_dir: PathBuf::from("/srv/luigi/work/x"),
            limits: default_limits(),
            boot: BootImage::new(
                luigi_core::execution::guest_routing::GuestImage::Probe,
                PathBuf::from("/img/vmlinux"),
                PathBuf::from("/img/rootfs.ext4"),
            ),
            snapshot: None,
            link_mode: LinkMode::HardLinked,
            launched: false,
            process: None,
            timings: Timings::default(),
            boot_started: Instant::now(),
        }
    }

    #[test]
    fn step_error_from_other_errors_keeps_text_and_timeouts() {
        let json_error = serde_json::from_str::<serde_json::Value>("{").unwrap_err();
        let failures: Vec<StepError> = vec![
            LaunchError::PidFile {
                message: "m".to_owned(),
            }
            .into(),
            SnapshotError::Metadata {
                message: "m".to_owned(),
            }
            .into(),
            JailerError::RootIdentity.into(),
            LimitsError::UnknownProfile {
                profile: "p".to_owned(),
            }
            .into(),
            CleanupError::WorkDir {
                path: "/w".into(),
                message: "m".to_owned(),
            }
            .into(),
            json_error.into(),
            ApiError::TooLarge.into(),
            AgentLinkError::Failed("fixed").into(),
        ];
        assert!(
            failures
                .iter()
                .all(|error| matches!(error, StepError::Failed(_)))
        );
        assert_eq!(failures[7], StepError::Failed("fixed".to_owned()));
        assert_eq!(
            StepError::from(ApiError::TimedOut {
                path: "/s".to_owned()
            }),
            StepError::TimedOut
        );
        assert_eq!(
            StepError::from(AgentLinkError::TimedOut),
            StepError::TimedOut
        );
    }

    #[test]
    fn io_at_names_the_action_and_the_path() {
        let error = io_at("create", Path::new("/some/path"))(io::Error::other("boom"));
        assert_eq!(
            error,
            StepError::Failed("could not create /some/path: boom".to_owned())
        );
    }

    fn failing_link(_source: &Path, _target: &Path) -> io::Result<()> {
        Err(io::Error::other("cross-device"))
    }

    #[test]
    fn link_or_copy_links_when_possible_and_copies_when_not() {
        let directory = tempfile::tempdir().unwrap();
        let source = directory.path().join("source");
        std::fs::write(&source, b"payload").unwrap();

        let linked = link_or_copy(&source, &directory.path().join("linked"), hard_link_files);
        let copied = link_or_copy(&source, &directory.path().join("copied"), failing_link);

        assert_eq!(linked.unwrap(), LinkMode::HardLinked);
        assert_eq!(copied.unwrap(), LinkMode::Copied);
        assert_eq!(
            std::fs::read(directory.path().join("copied")).unwrap(),
            b"payload"
        );
    }

    #[test]
    fn link_or_copy_when_source_is_missing_returns_the_copy_error() {
        let directory = tempfile::tempdir().unwrap();

        let result = link_or_copy(
            &directory.path().join("missing"),
            &directory.path().join("target"),
            failing_link,
        );

        assert!(result.is_err());
    }

    #[test]
    fn combine_link_modes_is_copied_when_either_is_copied() {
        use LinkMode::{Copied, HardLinked};
        assert_eq!(combine_link_modes(HardLinked, HardLinked), HardLinked);
        assert_eq!(combine_link_modes(HardLinked, Copied), Copied);
        assert_eq!(combine_link_modes(Copied, HardLinked), Copied);
        assert_eq!(combine_link_modes(Copied, Copied), Copied);
    }

    #[test]
    fn deadline_after_adds_the_timeout_and_saturates_at_the_start() {
        let now = Instant::now();
        assert_eq!(
            deadline_after(now, Duration::from_secs(2)),
            now.checked_add(Duration::from_secs(2)).unwrap()
        );
        assert_eq!(deadline_after(now, Duration::MAX), now);
    }

    #[test]
    fn action_budget_is_cut_to_the_remaining_attempt_time() {
        let limits = default_limits();
        assert_eq!(
            action_budget(&limits, Duration::ZERO),
            limits.action_timeout
        );
        assert_eq!(
            action_budget(
                &limits,
                limits
                    .attempt_timeout
                    .saturating_sub(Duration::from_secs(3))
            ),
            Duration::from_secs(3)
        );
        assert_eq!(
            action_budget(
                &limits,
                limits
                    .attempt_timeout
                    .saturating_add(Duration::from_secs(1))
            ),
            Duration::ZERO
        );
    }

    #[test]
    fn record_console_log_is_in_the_work_dir() {
        assert_eq!(
            record().console_log(),
            PathBuf::from("/srv/luigi/work/x/console.log")
        );
    }
}
