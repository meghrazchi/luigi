//! The `runsc` command lines Luigi runs: rootless, no network, `systrap` (ADR-0070 a, ADR-0079).
//!
//! Every command carries the same global flags, so a later command (`kill`, `delete`) finds the
//! container that `run` started in the same state folder. The flags are fixed: nothing from a
//! scenario or a target reaches a `runsc` command line.

use std::{
    ffi::OsString,
    path::{Path, PathBuf},
};

/// The global flags of every `runsc` command.
///
/// - `--rootless`: `runsc` runs as the Luigi user in its own user namespace; never through sudo.
/// - `--network=none`: the sandbox has only its own loopback interface.
/// - `--platform=systrap`: no KVM needed.
/// - `--ignore-cgroups`: rootless without delegated cgroups (ADR-0079 c).
/// - `--overlay2=none`: the root stays read-only; no writable overlay is added.
/// - `--host-uds=none`, `--host-fifo=none`: no host sockets or pipes can be opened.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::gvisor::runsc_command::GLOBAL_FLAGS;
///
/// assert!(GLOBAL_FLAGS.contains(&"--network=none"));
/// assert!(GLOBAL_FLAGS.contains(&"--rootless"));
/// ```
pub const GLOBAL_FLAGS: [&str; 7] = [
    "--rootless",
    "--network=none",
    "--platform=systrap",
    "--ignore-cgroups",
    "--overlay2=none",
    "--host-uds=none",
    "--host-fifo=none",
];

/// One `runsc` invocation: the binary and its arguments.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use luigi_sandbox::gvisor::runsc_command::RunscCommand;
///
/// let command = RunscCommand::run(Path::new("/opt/runsc"), Path::new("/w/state"), Path::new("/w/bundle"), "01ARZ3NDEKTSV4RRFFQ69G5FAV");
/// assert_eq!(command.arguments.last().unwrap(), "01ARZ3NDEKTSV4RRFFQ69G5FAV");
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunscCommand {
    /// The `runsc` binary.
    pub binary: PathBuf,
    /// The arguments, global flags first.
    pub arguments: Vec<OsString>,
}

impl RunscCommand {
    fn with(binary: &Path, state_dir: &Path, subcommand: &[OsString]) -> Self {
        let mut arguments: Vec<OsString> = vec!["--root".into(), state_dir.into()];
        arguments.extend(GLOBAL_FLAGS.iter().map(OsString::from));
        arguments.extend(subcommand.iter().cloned());
        Self {
            binary: binary.to_path_buf(),
            arguments,
        }
    }

    /// `runsc run --bundle <bundle> <id>`: create and start the container and wait for it.
    ///
    /// # Examples
    ///
    /// See [`RunscCommand`].
    #[must_use]
    pub fn run(binary: &Path, state_dir: &Path, bundle_dir: &Path, container_id: &str) -> Self {
        Self::with(
            binary,
            state_dir,
            &[
                "run".into(),
                "--bundle".into(),
                bundle_dir.into(),
                container_id.into(),
            ],
        )
    }

    /// `runsc kill --all <id> KILL`: stop every process of the container.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::Path;
    /// use luigi_sandbox::gvisor::runsc_command::RunscCommand;
    ///
    /// let command = RunscCommand::kill(Path::new("/opt/runsc"), Path::new("/w/state"), "id1");
    /// assert!(command.arguments.iter().any(|argument| argument == "KILL"));
    /// ```
    #[must_use]
    pub fn kill(binary: &Path, state_dir: &Path, container_id: &str) -> Self {
        Self::with(
            binary,
            state_dir,
            &[
                "kill".into(),
                "--all".into(),
                container_id.into(),
                "KILL".into(),
            ],
        )
    }

    /// `runsc delete --force <id>`: remove the container and its sandbox.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::path::Path;
    /// use luigi_sandbox::gvisor::runsc_command::RunscCommand;
    ///
    /// let command = RunscCommand::delete(Path::new("/opt/runsc"), Path::new("/w/state"), "id1");
    /// assert!(command.arguments.iter().any(|argument| argument == "--force"));
    /// ```
    #[must_use]
    pub fn delete(binary: &Path, state_dir: &Path, container_id: &str) -> Self {
        Self::with(
            binary,
            state_dir,
            &["delete".into(), "--force".into(), container_id.into()],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn texts(command: &RunscCommand) -> Vec<String> {
        command
            .arguments
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn run_puts_the_state_folder_and_every_global_flag_before_the_subcommand() {
        let command = RunscCommand::run(
            Path::new("/opt/runsc"),
            Path::new("/w/state"),
            Path::new("/w/bundle"),
            "cid",
        );

        let mut expected = vec!["--root".to_owned(), "/w/state".to_owned()];
        expected.extend(GLOBAL_FLAGS.iter().map(|flag| (*flag).to_owned()));
        expected.extend(["run", "--bundle", "/w/bundle", "cid"].map(str::to_owned));
        assert_eq!(texts(&command), expected);
        assert_eq!(command.binary, PathBuf::from("/opt/runsc"));
    }

    #[test]
    fn kill_and_delete_use_the_same_state_folder_and_flags() {
        let binary = Path::new("/opt/runsc");
        let state = Path::new("/w/state");

        let kill = texts(&RunscCommand::kill(binary, state, "cid"));
        let delete = texts(&RunscCommand::delete(binary, state, "cid"));

        assert!(kill.ends_with(&["kill", "--all", "cid", "KILL"].map(str::to_owned)));
        assert!(delete.ends_with(&["delete", "--force", "cid"].map(str::to_owned)));
        for arguments in [kill, delete] {
            assert_eq!(
                arguments.get(..9),
                texts(&RunscCommand::run(binary, state, state, "x")).get(..9)
            );
        }
    }

    #[test]
    fn global_flags_never_give_the_sandbox_a_network_host_files_or_privilege() {
        for forbidden in [
            "--network=host",
            "--network=sandbox",
            "--host-uds=all",
            "--net-raw",
        ] {
            assert!(!GLOBAL_FLAGS.contains(&forbidden), "{forbidden}");
        }
        assert!(GLOBAL_FLAGS.iter().all(|flag| !flag.contains("sudo")));
    }
}
