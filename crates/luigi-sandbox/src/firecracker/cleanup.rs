//! Idempotent destroy of one instance: kill the VMM, remove the jail and the cgroup, and remove
//! the working directory (ADR-0020, ADR-0054).
//!
//! Every step runs even when an earlier one failed, so a partial failure leaves as little behind
//! as possible. The first error is the one reported.

use std::{
    io,
    path::{Path, PathBuf},
    time::Duration,
};

use super::{
    jailer::{JailerError, JailerSettings, cleanup_commands},
    launcher::{LaunchError, VmmLauncher, VmmProcess},
};

/// Why cleaning up an instance failed.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::cleanup::CleanupError;
///
/// let error = CleanupError::WorkDir { path: "/w".into(), message: "busy".to_owned() };
/// assert!(error.to_string().contains("/w"));
/// ```
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum CleanupError {
    /// The VMM could not be stopped.
    #[error("could not stop the VMM: {0}")]
    Kill(LaunchError),
    /// The cleanup commands could not be built.
    #[error("could not build the cleanup commands: {0}")]
    Commands(JailerError),
    /// A privileged cleanup command failed.
    #[error("cleanup command failed: {0}")]
    Command(LaunchError),
    /// A directory could not be removed.
    #[error("could not remove {}: {message}", path.display())]
    WorkDir {
        /// The directory.
        path: PathBuf,
        /// The operating system message.
        message: String,
    },
}

/// Keeps the first error and drops later ones.
fn keep_first(slot: &mut Option<CleanupError>, error: CleanupError) {
    if slot.is_none() {
        *slot = Some(error);
    }
}

/// Removes `path` and everything below it. A path that does not exist counts as removed.
fn remove_tree(path: &Path) -> Result<(), CleanupError> {
    match std::fs::remove_dir_all(path) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => Err(CleanupError::WorkDir {
            path: path.to_path_buf(),
            message: error.to_string(),
        }),
        _ => Ok(()),
    }
}

/// Kills the process in `slot` and empties the slot. A failed kill leaves the process in place,
/// so a later attempt can try again.
///
/// # Errors
///
/// Returns [`CleanupError::Kill`] when the process could not be stopped.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use luigi_sandbox::firecracker::cleanup::kill_in_place;
///
/// let mut slot = None;
/// assert!(kill_in_place(&mut slot, Duration::from_secs(1)).is_ok());
/// ```
pub fn kill_in_place(
    slot: &mut Option<Box<dyn VmmProcess>>,
    timeout: Duration,
) -> Result<(), CleanupError> {
    if let Some(process) = slot.as_mut() {
        process.kill(timeout).map_err(CleanupError::Kill)?;
        *slot = None;
    }
    Ok(())
}

/// Removes the jail directory and the jail's cgroup through the privileged launcher, then the
/// working directory. All steps run; the first error is reported.
///
/// # Errors
///
/// Returns [`CleanupError::Commands`], [`CleanupError::Command`] or [`CleanupError::WorkDir`].
///
/// # Examples
///
/// ```no_run
/// use std::time::Duration;
/// use luigi_sandbox::firecracker::{
///     cleanup::cleanup_instance, jailer::JailerSettings, launcher::CommandLauncher,
/// };
///
/// let settings = JailerSettings {
///     jailer_binary: "/usr/local/bin/jailer".into(),
///     firecracker_binary: "/usr/local/bin/firecracker".into(),
///     sudo_binary: "/usr/bin/sudo".into(),
///     jail_base: "/srv/luigi/jail".into(),
///     uid: 1000,
///     gid: 1000,
///     parent_cgroup: "luigi".to_owned(),
/// };
/// cleanup_instance(
///     &CommandLauncher,
///     &settings,
///     "01ARZ3NDEKTSV4RRFFQ69G5FAV",
///     std::path::Path::new("/srv/luigi/work/01ARZ3NDEKTSV4RRFFQ69G5FAV"),
///     Duration::from_secs(2),
/// )?;
/// # Ok::<(), luigi_sandbox::firecracker::cleanup::CleanupError>(())
/// ```
pub fn cleanup_instance(
    launcher: &dyn VmmLauncher,
    settings: &JailerSettings,
    jail_id: &str,
    work_dir: &Path,
    timeout: Duration,
) -> Result<(), CleanupError> {
    let mut first = None;
    match cleanup_commands(settings, jail_id) {
        Ok(commands) => {
            for command in &commands {
                if let Err(error) = launcher.run_to_completion(command, timeout) {
                    keep_first(&mut first, CleanupError::Command(error));
                }
            }
        }
        Err(error) => keep_first(&mut first, CleanupError::Commands(error)),
    }
    if let Err(error) = remove_tree(work_dir) {
        keep_first(&mut first, error);
    }
    first.map_or(Ok(()), Err)
}

/// Cleans up an instance whose VMM never started: the jail directory and the working directory
/// were made by this process, so no privileged command is needed.
///
/// # Errors
///
/// Returns [`CleanupError::WorkDir`] for the first directory that could not be removed.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::cleanup::cleanup_unlaunched;
///
/// let missing = std::path::Path::new("/definitely/not/here");
/// assert!(cleanup_unlaunched(missing, missing).is_ok());
/// ```
pub fn cleanup_unlaunched(jail_dir: &Path, work_dir: &Path) -> Result<(), CleanupError> {
    let mut first = None;
    for directory in [jail_dir, work_dir] {
        if let Err(error) = remove_tree(directory) {
            keep_first(&mut first, error);
        }
    }
    first.map_or(Ok(()), Err)
}

/// Kills the VMM (when there is one) and then runs [`cleanup_instance`]. Both steps run; the
/// first error is reported.
///
/// # Errors
///
/// Returns the first [`CleanupError`].
///
/// # Examples
///
/// ```no_run
/// use std::time::Duration;
/// use luigi_sandbox::firecracker::{
///     cleanup::teardown, jailer::JailerSettings, launcher::CommandLauncher,
/// };
///
/// # let settings = JailerSettings {
/// #     jailer_binary: "/j".into(), firecracker_binary: "/f".into(), sudo_binary: "/s".into(),
/// #     jail_base: "/srv/luigi/jail".into(), uid: 1000, gid: 1000, parent_cgroup: "luigi".to_owned(),
/// # };
/// let mut process = None;
/// teardown(
///     &CommandLauncher,
///     &settings,
///     "01ARZ3NDEKTSV4RRFFQ69G5FAV",
///     std::path::Path::new("/srv/luigi/work/01ARZ3NDEKTSV4RRFFQ69G5FAV"),
///     &mut process,
///     Duration::from_secs(2),
/// )?;
/// # Ok::<(), luigi_sandbox::firecracker::cleanup::CleanupError>(())
/// ```
pub fn teardown(
    launcher: &dyn VmmLauncher,
    settings: &JailerSettings,
    jail_id: &str,
    work_dir: &Path,
    process: &mut Option<Box<dyn VmmProcess>>,
    timeout: Duration,
) -> Result<(), CleanupError> {
    let killed = kill_in_place(process, timeout);
    let cleaned = cleanup_instance(launcher, settings, jail_id, work_dir, timeout);
    killed.and(cleaned)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;
    use crate::firecracker::testing::{FakeVmmLauncher, test_jailer_settings};

    const JAIL_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    const TIMEOUT: Duration = Duration::from_secs(2);

    fn launcher() -> Arc<FakeVmmLauncher> {
        Arc::new(FakeVmmLauncher::new())
    }

    #[test]
    fn cleanup_instance_when_everything_works_runs_both_commands_and_removes_the_work_dir() {
        let directory = tempfile::tempdir().unwrap();
        let work_dir = directory.path().join("work");
        std::fs::create_dir_all(work_dir.join("nested")).unwrap();
        let launcher = launcher();

        cleanup_instance(
            launcher.as_ref(),
            &test_jailer_settings(directory.path()),
            JAIL_ID,
            &work_dir,
            TIMEOUT,
        )
        .unwrap();

        assert_eq!(launcher.cleanup_commands().len(), 2);
        assert!(!work_dir.exists());
    }

    #[test]
    fn cleanup_instance_when_commands_fail_runs_everything_and_reports_the_first_error() {
        let directory = tempfile::tempdir().unwrap();
        let work_dir = directory.path().join("work");
        std::fs::create_dir_all(&work_dir).unwrap();
        let launcher = launcher();
        launcher.set_cleanup_fails(true);

        let error = cleanup_instance(
            launcher.as_ref(),
            &test_jailer_settings(directory.path()),
            JAIL_ID,
            &work_dir,
            TIMEOUT,
        )
        .unwrap_err();

        assert!(matches!(
            error,
            CleanupError::Command(LaunchError::Failed { .. })
        ));
        assert_eq!(launcher.cleanup_commands().len(), 2);
        assert!(!work_dir.exists());
    }

    #[test]
    fn cleanup_instance_when_jail_id_is_invalid_still_removes_the_work_dir() {
        let directory = tempfile::tempdir().unwrap();
        let work_dir = directory.path().join("work");
        std::fs::create_dir_all(&work_dir).unwrap();
        let launcher = launcher();

        let error = cleanup_instance(
            launcher.as_ref(),
            &test_jailer_settings(directory.path()),
            "not-a-ulid",
            &work_dir,
            TIMEOUT,
        )
        .unwrap_err();

        assert!(matches!(error, CleanupError::Commands(_)));
        assert_eq!(launcher.cleanup_commands().len(), 0);
        assert!(!work_dir.exists());
    }

    #[test]
    fn cleanup_instance_when_work_dir_is_a_file_reports_a_work_dir_error() {
        let directory = tempfile::tempdir().unwrap();
        let work_dir = directory.path().join("work-file");
        std::fs::write(&work_dir, b"x").unwrap();
        let launcher = launcher();

        let error = cleanup_instance(
            launcher.as_ref(),
            &test_jailer_settings(directory.path()),
            JAIL_ID,
            &work_dir,
            TIMEOUT,
        )
        .unwrap_err();

        assert!(matches!(error, CleanupError::WorkDir { .. }));
    }

    #[test]
    fn cleanup_instance_when_command_and_work_dir_both_fail_keeps_the_command_error() {
        let directory = tempfile::tempdir().unwrap();
        let work_dir = directory.path().join("work-file");
        std::fs::write(&work_dir, b"x").unwrap();
        let launcher = launcher();
        launcher.set_cleanup_fails(true);

        let error = cleanup_instance(
            launcher.as_ref(),
            &test_jailer_settings(directory.path()),
            JAIL_ID,
            &work_dir,
            TIMEOUT,
        )
        .unwrap_err();

        assert!(matches!(error, CleanupError::Command(_)));
    }

    #[test]
    fn cleanup_unlaunched_removes_both_directories_without_privileged_commands() {
        let directory = tempfile::tempdir().unwrap();
        let jail = directory.path().join("jail");
        let work = directory.path().join("work");
        std::fs::create_dir_all(&jail).unwrap();
        std::fs::create_dir_all(&work).unwrap();

        cleanup_unlaunched(&jail, &work).unwrap();

        assert!(!jail.exists());
        assert!(!work.exists());
    }

    #[test]
    fn cleanup_unlaunched_when_both_fail_reports_the_first_directory() {
        let directory = tempfile::tempdir().unwrap();
        let jail = directory.path().join("jail-file");
        let work = directory.path().join("work-file");
        std::fs::write(&jail, b"x").unwrap();
        std::fs::write(&work, b"x").unwrap();

        let error = cleanup_unlaunched(&jail, &work).unwrap_err();

        assert!(matches!(&error, CleanupError::WorkDir { path, .. } if *path == jail));
    }

    #[test]
    fn kill_in_place_with_an_empty_slot_succeeds() {
        let mut slot = None;
        assert!(kill_in_place(&mut slot, TIMEOUT).is_ok());
    }

    #[test]
    fn kill_in_place_when_kill_fails_keeps_the_process_for_a_retry() {
        let directory = tempfile::tempdir().unwrap();
        let launcher = launcher();
        let mut slot = Some(launcher.start_process(directory.path(), JAIL_ID));
        launcher.set_kill_fails(true);

        let error = kill_in_place(&mut slot, TIMEOUT).unwrap_err();

        assert!(matches!(
            error,
            CleanupError::Kill(LaunchError::KillTimedOut { .. })
        ));
        assert!(slot.is_some());
        launcher.set_kill_fails(false);
        kill_in_place(&mut slot, TIMEOUT).unwrap();
        assert!(slot.is_none());
        assert_eq!(launcher.kill_count(), 1);
    }

    #[test]
    fn teardown_when_kill_and_cleanup_both_fail_reports_the_kill_error() {
        let directory = tempfile::tempdir().unwrap();
        let work_dir = directory.path().join("work");
        std::fs::create_dir_all(&work_dir).unwrap();
        let launcher = launcher();
        let mut slot = Some(launcher.start_process(directory.path(), JAIL_ID));
        launcher.set_kill_fails(true);
        launcher.set_cleanup_fails(true);

        let error = teardown(
            launcher.as_ref(),
            &test_jailer_settings(directory.path()),
            JAIL_ID,
            &work_dir,
            &mut slot,
            TIMEOUT,
        )
        .unwrap_err();

        assert!(matches!(error, CleanupError::Kill(_)));
        assert_eq!(launcher.cleanup_commands().len(), 2);
    }

    #[test]
    fn teardown_when_everything_works_kills_and_cleans() {
        let directory = tempfile::tempdir().unwrap();
        let work_dir = directory.path().join("work");
        std::fs::create_dir_all(&work_dir).unwrap();
        let launcher = launcher();
        let mut slot = Some(launcher.start_process(directory.path(), JAIL_ID));

        teardown(
            launcher.as_ref(),
            &test_jailer_settings(directory.path()),
            JAIL_ID,
            &work_dir,
            &mut slot,
            TIMEOUT,
        )
        .unwrap();

        assert!(slot.is_none());
        assert_eq!(launcher.kill_count(), 1);
        assert!(!work_dir.exists());
    }
}
