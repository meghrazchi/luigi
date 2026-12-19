//! Process launcher port with a real implementation (ADR-0054 (b)).
//!
//! No shell is involved: programs start with an explicit argument list, a cleared environment
//! and a fixed `PATH`.

use std::{
    fs::OpenOptions,
    io,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use rustix::{
    io::Errno,
    process::{Pid, Signal},
};

use super::jailer::LaunchCommand;

/// The only `PATH` a launched process sees.
const FIXED_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
/// How often a waiting loop checks the child.
const POLL_INTERVAL: Duration = Duration::from_millis(5);
/// Mode of the console log file.
const CONSOLE_LOG_MODE: u32 = 0o600;

/// Errors from starting, stopping and waiting for a process.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LaunchError {
    /// The program could not be started.
    #[error("could not start {program}: {message}")]
    Spawn {
        /// The program path.
        program: PathBuf,
        /// The operating system message.
        message: String,
    },
    /// A file or process operation failed.
    #[error("operation on {path} failed: {message}")]
    Operation {
        /// The file or program involved.
        path: PathBuf,
        /// The operating system message.
        message: String,
    },
    /// The pid file text is not a usable process id.
    #[error("pid file is not valid: {message}")]
    PidFile {
        /// What is wrong with it.
        message: String,
    },
    /// Sending a signal failed.
    #[error("could not signal process {pid}: {message}")]
    Signal {
        /// The process id.
        pid: u32,
        /// The operating system message.
        message: String,
    },
    /// The process was still running after the kill timeout.
    #[error("process {pid} did not exit after being killed")]
    KillTimedOut {
        /// The process id: the launcher's, or the VMM's when the VMM outlived the kill.
        pid: u32,
    },
    /// A command did not finish in time and was killed.
    #[error("{program} did not finish in time and was killed")]
    TimedOut {
        /// The program path.
        program: PathBuf,
    },
    /// A command exited with a failure status.
    #[error("{program} failed with {status}")]
    Failed {
        /// The program path.
        program: PathBuf,
        /// The exit status text.
        status: String,
    },
}

/// A running VMM started by a [`VmmLauncher`].
pub trait VmmProcess: Send {
    /// The process id of the launched program (sudo or the jailer).
    fn launcher_pid(&self) -> u32;
    /// The process id of Firecracker, once the jailer has written its pid file.
    fn vmm_pid(&self) -> Option<u32>;
    /// Kills the VMM and the launcher and waits up to `timeout` for the launcher to exit.
    ///
    /// # Errors
    ///
    /// Returns [`LaunchError::Signal`], [`LaunchError::Operation`] or [`LaunchError::KillTimedOut`].
    fn kill(&mut self, timeout: Duration) -> Result<(), LaunchError>;
    /// Whether the VMM is gone: the launcher failed, or it finished and Firecracker (the pid in
    /// the pid file) is missing or dead. A launcher that exited with status 0 while Firecracker
    /// still runs (the jailer with `--new-pid-ns`) does not count as gone.
    ///
    /// # Errors
    ///
    /// Returns [`LaunchError::Operation`] when the process state cannot be read.
    fn has_exited(&mut self) -> Result<bool, LaunchError>;
}

/// Starts processes for the Firecracker adapter.
pub trait VmmLauncher: Send + Sync {
    /// Starts `command` in the background with its output appended to `console_log`.
    ///
    /// # Errors
    ///
    /// Returns [`LaunchError::Operation`] when the log cannot be opened and [`LaunchError::Spawn`]
    /// when the program cannot start.
    fn launch(
        &self,
        command: &LaunchCommand,
        console_log: &Path,
        pid_file: &Path,
    ) -> Result<Box<dyn VmmProcess>, LaunchError>;

    /// Runs `command` to completion, killing it after `timeout`.
    ///
    /// # Errors
    ///
    /// Returns [`LaunchError::Spawn`], [`LaunchError::TimedOut`] or [`LaunchError::Failed`].
    fn run_to_completion(
        &self,
        command: &LaunchCommand,
        timeout: Duration,
    ) -> Result<(), LaunchError>;
}

/// Parses the text of a jailer pid file into a process id.
///
/// # Errors
///
/// Returns [`LaunchError::PidFile`] for empty, non-numeric, negative, zero or too large input.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::launcher::parse_pid_file;
///
/// assert_eq!(parse_pid_file("4242\n")?, 4242);
/// assert!(parse_pid_file("-1").is_err());
/// # Ok::<(), luigi_sandbox::firecracker::launcher::LaunchError>(())
/// ```
pub fn parse_pid_file(text: &str) -> Result<u32, LaunchError> {
    let trimmed = text.trim();
    let pid = trimmed.parse::<u32>().map_err(|_| LaunchError::PidFile {
        message: format!("'{trimmed}' is not a positive number"),
    })?;
    if pid == 0 || i32::try_from(pid).is_err() {
        return Err(LaunchError::PidFile {
            message: format!("{pid} is not a usable process id"),
        });
    }
    Ok(pid)
}

fn io_result<T>(result: io::Result<T>, path: &Path) -> Result<T, LaunchError> {
    result.map_err(|error| LaunchError::Operation {
        path: path.to_path_buf(),
        message: error.to_string(),
    })
}

fn spawn_result(result: io::Result<Child>, program: &Path) -> Result<Child, LaunchError> {
    result.map_err(|error| LaunchError::Spawn {
        program: program.to_path_buf(),
        message: error.to_string(),
    })
}

fn to_pid(pid: u32) -> Result<Pid, LaunchError> {
    i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .ok_or_else(|| LaunchError::Signal {
            pid,
            message: "not a usable process id".to_owned(),
        })
}

/// Maps the result of `kill(2)`: a process that is already gone counts as success.
fn classify_signal_result(pid: u32, result: Result<(), Errno>) -> Result<(), LaunchError> {
    match result {
        Ok(()) | Err(Errno::SRCH) => Ok(()),
        Err(errno) => Err(LaunchError::Signal {
            pid,
            message: errno.to_string(),
        }),
    }
}

fn kill_vmm(pid: u32) -> Result<(), LaunchError> {
    let target = to_pid(pid)?;
    classify_signal_result(pid, rustix::process::kill_process(target, Signal::KILL))
}

fn build_command(command: &LaunchCommand) -> Command {
    let mut process = Command::new(&command.program);
    process
        .args(&command.arguments)
        .env_clear()
        .env("PATH", FIXED_PATH)
        .stdin(Stdio::null());
    process
}

/// The parts of a child process the launcher needs; a fake stands in for it in tests.
trait ChildControl {
    fn id(&self) -> u32;
    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>>;
    fn kill(&mut self) -> io::Result<()>;
    fn wait(&mut self) -> io::Result<ExitStatus>;
}

impl ChildControl for Child {
    fn id(&self) -> u32 {
        Self::id(self)
    }

    fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        Self::try_wait(self)
    }

    fn kill(&mut self) -> io::Result<()> {
        Self::kill(self)
    }

    fn wait(&mut self) -> io::Result<ExitStatus> {
        Self::wait(self)
    }
}

/// Polls `child` until it exits or `timeout` passes; `None` means it is still running.
fn wait_for_exit<C: ChildControl>(
    child: &mut C,
    timeout: Duration,
) -> Result<Option<ExitStatus>, LaunchError> {
    let program = Path::new("child process");
    // A timeout too large to represent means "no deadline".
    let deadline = Instant::now().checked_add(timeout);
    loop {
        if let Some(status) = io_result(child.try_wait(), program)? {
            return Ok(Some(status));
        }
        if deadline.is_some_and(|limit| Instant::now() >= limit) {
            return Ok(None);
        }
        thread::sleep(POLL_INTERVAL);
    }
}

/// Kills the VMM (when its pid is known) and then the launcher, and waits for the launcher.
fn kill_child<C: ChildControl>(
    child: &mut C,
    vmm_pid: Option<u32>,
    timeout: Duration,
) -> Result<(), LaunchError> {
    if let Some(pid) = vmm_pid {
        kill_vmm(pid)?;
    }
    io_result(child.kill(), Path::new("launcher process"))?;
    let exit = wait_for_exit(child, timeout)?;
    finish_kill(exit, child.id())?;
    // With `--new-pid-ns` the launcher exited long ago, so its exit says nothing about the VMM.
    // The jail's cgroup can only be removed once the VMM has left it, so wait for the VMM too.
    vmm_pid.map_or(Ok(()), |pid| wait_for_vmm_exit(pid, timeout))
}

/// Polls until the process `pid` is gone, or reports [`LaunchError::KillTimedOut`] after
/// `timeout`.
fn wait_for_vmm_exit(pid: u32, timeout: Duration) -> Result<(), LaunchError> {
    // A timeout too large to represent means "no deadline".
    let deadline = Instant::now().checked_add(timeout);
    loop {
        if !process_is_alive(pid) {
            return Ok(());
        }
        if deadline.is_some_and(|limit| Instant::now() >= limit) {
            return Err(LaunchError::KillTimedOut { pid });
        }
        thread::sleep(POLL_INTERVAL);
    }
}

/// Waits for `child` to finish, killing and reaping it after `timeout`.
fn run_child<C: ChildControl>(
    child: &mut C,
    program: &Path,
    timeout: Duration,
) -> Result<(), LaunchError> {
    if let Some(status) = wait_for_exit(child, timeout)? {
        return check_exit(program, status);
    }
    io_result(child.kill(), program)?;
    io_result(child.wait(), program)?;
    Err(LaunchError::TimedOut {
        program: program.to_path_buf(),
    })
}

fn check_exit(program: &Path, status: ExitStatus) -> Result<(), LaunchError> {
    if status.success() {
        Ok(())
    } else {
        Err(LaunchError::Failed {
            program: program.to_path_buf(),
            status: status.to_string(),
        })
    }
}

/// Whether a process id names a live process. Only "no such process" counts as dead; a
/// process this user may not signal (it runs under the jail user) is alive.
fn process_is_alive(pid: u32) -> bool {
    to_pid(pid).is_ok_and(|target| rustix::process::test_kill_process(target) != Err(Errno::SRCH))
}

/// Whether the VMM is gone. With `--new-pid-ns` the jailer exits with status 0 as soon as
/// Firecracker runs in its new namespace, so a finished launcher alone does not mean the VMM
/// is gone: it is gone when the launcher failed or when the pid in the pid file is missing or
/// dead.
fn poll_exited(child: &mut dyn ChildControl, vmm_pid: Option<u32>) -> Result<bool, LaunchError> {
    let status = io_result(child.try_wait(), Path::new("launcher process"))?;
    Ok(status.is_some_and(|exit| !exit.success() || !vmm_pid.is_some_and(process_is_alive)))
}

fn finish_kill(exit: Option<ExitStatus>, pid: u32) -> Result<(), LaunchError> {
    exit.map(|_| ()).ok_or(LaunchError::KillTimedOut { pid })
}

/// Opens the console log twice (stdout and stderr share one append-only file, mode 0600).
fn open_console_streams(path: &Path) -> Result<(Stdio, Stdio), LaunchError> {
    let opened = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(CONSOLE_LOG_MODE)
        .open(path)
        .and_then(|log| log.try_clone().map(|clone| (log, clone)));
    let (stdout, stderr) = io_result(opened, path)?;
    Ok((Stdio::from(stdout), Stdio::from(stderr)))
}

/// The real launcher: starts programs with `std::process::Command`.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::launcher::{CommandLauncher, VmmLauncher};
/// use luigi_sandbox::firecracker::jailer::LaunchCommand;
/// use std::time::Duration;
///
/// let command = LaunchCommand { program: "/bin/true".into(), arguments: vec![] };
/// CommandLauncher.run_to_completion(&command, Duration::from_secs(5))?;
/// # Ok::<(), luigi_sandbox::firecracker::launcher::LaunchError>(())
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct CommandLauncher;

struct ChildProcess {
    child: Child,
    pid_file: PathBuf,
}

impl VmmProcess for ChildProcess {
    fn launcher_pid(&self) -> u32 {
        self.child.id()
    }

    fn vmm_pid(&self) -> Option<u32> {
        let text = std::fs::read_to_string(&self.pid_file).ok()?;
        parse_pid_file(&text).ok()
    }

    fn kill(&mut self, timeout: Duration) -> Result<(), LaunchError> {
        let vmm_pid = self.vmm_pid();
        kill_child(&mut self.child, vmm_pid, timeout)
    }

    fn has_exited(&mut self) -> Result<bool, LaunchError> {
        let vmm_pid = self.vmm_pid();
        poll_exited(&mut self.child, vmm_pid)
    }
}

impl VmmLauncher for CommandLauncher {
    fn launch(
        &self,
        command: &LaunchCommand,
        console_log: &Path,
        pid_file: &Path,
    ) -> Result<Box<dyn VmmProcess>, LaunchError> {
        let (stdout, stderr) = open_console_streams(console_log)?;
        let mut process = build_command(command);
        process.stdout(stdout).stderr(stderr);
        let child = spawn_result(process.spawn(), &command.program)?;
        Ok(Box::new(ChildProcess {
            child,
            pid_file: pid_file.to_path_buf(),
        }))
    }

    fn run_to_completion(
        &self,
        command: &LaunchCommand,
        timeout: Duration,
    ) -> Result<(), LaunchError> {
        let mut process = build_command(command);
        process.stdout(Stdio::null()).stderr(Stdio::null());
        let mut child = spawn_result(process.spawn(), &command.program)?;
        run_child(&mut child, &command.program, timeout)
    }
}

#[cfg(test)]
mod tests {
    use std::{
        ffi::OsString,
        os::unix::{fs::PermissionsExt, process::ExitStatusExt},
    };

    use super::*;

    fn command(program: &str, arguments: &[&str]) -> LaunchCommand {
        LaunchCommand {
            program: PathBuf::from(program),
            arguments: arguments.iter().map(OsString::from).collect(),
        }
    }

    fn wait_until_exited(process: &mut dyn VmmProcess) {
        let deadline = Instant::now()
            .checked_add(Duration::from_secs(5))
            .expect("deadline");
        while !process.has_exited().expect("state") {
            assert!(Instant::now() < deadline, "process did not exit");
            thread::sleep(Duration::from_millis(10));
        }
    }

    #[expect(
        clippy::struct_excessive_bools,
        reason = "independent failure switches of a test fake"
    )]
    struct FakeChild {
        fail_try_wait: bool,
        fail_kill: bool,
        fail_wait: bool,
        ignore_kill: bool,
        exited: bool,
        exit_code: i32,
    }

    impl FakeChild {
        const fn healthy() -> Self {
            Self {
                fail_try_wait: false,
                fail_kill: false,
                fail_wait: false,
                ignore_kill: false,
                exited: false,
                exit_code: 0,
            }
        }
    }

    impl ChildControl for FakeChild {
        fn id(&self) -> u32 {
            77
        }

        fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
            if self.fail_try_wait {
                return Err(io::Error::other("try_wait failed"));
            }
            Ok(self
                .exited
                .then(|| ExitStatus::from_raw(self.exit_code << 8)))
        }

        fn kill(&mut self) -> io::Result<()> {
            if self.fail_kill {
                return Err(io::Error::other("kill failed"));
            }
            self.exited = !self.ignore_kill;
            Ok(())
        }

        fn wait(&mut self) -> io::Result<ExitStatus> {
            if self.fail_wait {
                return Err(io::Error::other("wait failed"));
            }
            Ok(ExitStatus::from_raw(0))
        }
    }

    #[test]
    fn poll_exited_when_try_wait_fails_reports_io_error() {
        let mut child = FakeChild {
            fail_try_wait: true,
            ..FakeChild::healthy()
        };
        assert!(
            poll_exited(&mut child, None)
                .expect_err("fails")
                .to_string()
                .contains("try_wait failed")
        );
    }

    #[test]
    fn poll_exited_follows_the_vmm_pid_once_the_launcher_finished() {
        let mut running = FakeChild::healthy();
        assert!(!poll_exited(&mut running, Some(std::process::id())).expect("state"));
        let mut done = FakeChild {
            exited: true,
            ..FakeChild::healthy()
        };
        assert!(poll_exited(&mut done, None).expect("no pid file"));
        assert!(poll_exited(&mut done, Some(2_147_483_647)).expect("dead pid"));
        assert!(!poll_exited(&mut done, Some(std::process::id())).expect("live vmm"));
        let mut failed = FakeChild {
            exited: true,
            exit_code: 1,
            ..FakeChild::healthy()
        };
        assert!(poll_exited(&mut failed, Some(std::process::id())).expect("failed launcher"));
    }

    #[test]
    fn launch_launcher_exits_zero_while_the_vmm_pid_lives_is_not_exited() {
        let dir = tempfile::tempdir().expect("dir");
        let pid_file = dir.path().join("vmm.pid");
        std::fs::write(&pid_file, format!("{}\n", std::process::id())).expect("pid file");
        let mut process = CommandLauncher
            .launch(
                &command("/usr/bin/true", &[]),
                &dir.path().join("log"),
                &pid_file,
            )
            .expect("launch");
        thread::sleep(Duration::from_millis(300));
        assert!(!process.has_exited().expect("vmm alive"));
        std::fs::write(&pid_file, "2147483647").expect("dead pid");
        assert!(process.has_exited().expect("vmm gone"));
    }

    #[test]
    fn launch_launcher_exits_nonzero_without_pid_file_is_exited_at_once() {
        let dir = tempfile::tempdir().expect("dir");
        let mut process = CommandLauncher
            .launch(
                &command("/usr/bin/false", &[]),
                &dir.path().join("log"),
                &dir.path().join("vmm.pid"),
            )
            .expect("launch");
        wait_until_exited(process.as_mut());
    }

    #[test]
    fn kill_child_every_failure_is_reported() {
        let wait = Duration::from_millis(20);
        let mut broken_kill = FakeChild {
            fail_kill: true,
            ..FakeChild::healthy()
        };
        assert!(
            kill_child(&mut broken_kill, None, wait)
                .expect_err("kill")
                .to_string()
                .contains("kill failed")
        );
        let mut broken_wait = FakeChild {
            fail_try_wait: true,
            ..FakeChild::healthy()
        };
        assert!(
            kill_child(&mut broken_wait, None, wait)
                .expect_err("wait")
                .to_string()
                .contains("try_wait failed")
        );
        let mut healthy = FakeChild::healthy();
        assert!(
            kill_child(&mut healthy, Some(0), wait)
                .expect_err("pid")
                .to_string()
                .contains("process 0")
        );
        assert!(!healthy.exited);
        kill_child(&mut healthy, None, wait).expect("killed");
        assert!(healthy.exited);
        let mut gone = FakeChild::healthy();
        kill_child(&mut gone, Some(2_147_483_647), wait).expect("a VMM that is already gone");
        let mut deaf = FakeChild {
            ignore_kill: true,
            ..FakeChild::healthy()
        };
        assert_eq!(
            kill_child(&mut deaf, Some(2_147_483_647), wait),
            Err(LaunchError::KillTimedOut { pid: 77 })
        );
    }

    #[test]
    fn kill_child_when_the_vmm_pid_is_known_returns_only_after_the_vmm_is_gone() {
        // Arrange: with `--new-pid-ns` the jailer has already exited, so only the VMM pid shows
        // when the VM is really gone. Returning earlier let the cgroup removal race the dying
        // VMM. A thread reaps the stand-in VMM, as the host's init does for Firecracker.
        let mut vmm = Command::new("/bin/sleep").arg("30").spawn().expect("spawn");
        let vmm_pid = vmm.id();
        let reaper = thread::spawn(move || vmm.wait());
        let mut launcher = FakeChild::healthy();

        // Act
        kill_child(&mut launcher, Some(vmm_pid), Duration::from_secs(5)).expect("killed");

        // Assert
        assert!(!process_is_alive(vmm_pid));
        assert!(!reaper.join().expect("reaper").expect("status").success());
    }

    #[test]
    fn wait_for_vmm_exit_when_the_vmm_lives_on_reports_a_kill_timeout() {
        wait_for_vmm_exit(2_147_483_647, Duration::from_millis(20)).expect("dead pid");
        let own = std::process::id();
        assert_eq!(
            wait_for_vmm_exit(own, Duration::from_millis(20)),
            Err(LaunchError::KillTimedOut { pid: own })
        );
    }

    #[test]
    fn run_child_every_failure_is_reported() {
        let wait = Duration::from_millis(20);
        let program = Path::new("/bin/fake");
        let mut broken_poll = FakeChild {
            fail_try_wait: true,
            ..FakeChild::healthy()
        };
        assert!(run_child(&mut broken_poll, program, wait).is_err());
        let mut broken_kill = FakeChild {
            fail_kill: true,
            ..FakeChild::healthy()
        };
        assert!(
            run_child(&mut broken_kill, program, wait)
                .expect_err("kill")
                .to_string()
                .contains("kill failed")
        );
        let mut broken_wait = FakeChild {
            fail_wait: true,
            ..FakeChild::healthy()
        };
        assert!(
            run_child(&mut broken_wait, program, wait)
                .expect_err("wait")
                .to_string()
                .contains("wait failed")
        );
        let mut slow = FakeChild::healthy();
        assert!(matches!(
            run_child(&mut slow, program, wait),
            Err(LaunchError::TimedOut { .. })
        ));
        let mut done = FakeChild {
            exited: true,
            ..FakeChild::healthy()
        };
        run_child(&mut done, program, wait).expect("finished");
    }

    #[test]
    fn parse_pid_file_accepts_a_pid_with_whitespace() {
        assert_eq!(parse_pid_file(" 4242\n").expect("pid"), 4242);
    }

    #[test]
    fn parse_pid_file_rejects_bad_text() {
        for bad in [
            "",
            "   ",
            "-5",
            "abc",
            "12x",
            "0",
            "99999999999999999999",
            "4294967295",
        ] {
            let error = parse_pid_file(bad).expect_err(bad);
            assert!(matches!(error, LaunchError::PidFile { .. }), "{bad}");
            assert!(error.to_string().starts_with("pid file is not valid"));
        }
    }

    #[test]
    fn launch_sleep_then_kill_exits_and_kills_the_vmm_pid_from_the_pid_file() {
        let dir = tempfile::tempdir().expect("dir");
        let log = dir.path().join("console.log");
        let pid_file = dir.path().join("vmm.pid");
        let mut process = CommandLauncher
            .launch(&command("/bin/sleep", &["30"]), &log, &pid_file)
            .expect("launch");
        let launcher_pid = process.launcher_pid();
        assert!(launcher_pid > 0);
        assert_eq!(process.vmm_pid(), None);
        assert!(!process.has_exited().expect("running"));
        std::fs::write(&pid_file, format!("{launcher_pid}\n")).expect("pid file");
        assert_eq!(process.vmm_pid(), Some(launcher_pid));
        process.kill(Duration::from_secs(5)).expect("kill");
        assert!(process.has_exited().expect("exited"));
        let mode = std::fs::metadata(&log).expect("log").permissions().mode();
        assert_eq!(mode & 0o777, 0o600);
    }

    #[test]
    fn kill_vmm_pid_that_is_already_gone_still_kills_the_launcher() {
        let dir = tempfile::tempdir().expect("dir");
        let pid_file = dir.path().join("vmm.pid");
        std::fs::write(&pid_file, "2147483647").expect("pid file");
        let mut process = CommandLauncher
            .launch(
                &command("/bin/sleep", &["30"]),
                &dir.path().join("log"),
                &pid_file,
            )
            .expect("launch");
        process.kill(Duration::from_secs(5)).expect("kill");
        assert!(process.has_exited().expect("exited"));
    }

    #[test]
    fn launch_true_reports_exit_and_captures_output_in_the_log() {
        let dir = tempfile::tempdir().expect("dir");
        let log = dir.path().join("console.log");
        let mut process = CommandLauncher
            .launch(
                &command("/bin/echo", &["hello"]),
                &log,
                &dir.path().join("p"),
            )
            .expect("launch");
        wait_until_exited(process.as_mut());
        assert_eq!(std::fs::read_to_string(&log).expect("log"), "hello\n");
    }

    #[test]
    fn launch_clears_the_environment_and_sets_a_fixed_path() {
        let dir = tempfile::tempdir().expect("dir");
        let log = dir.path().join("console.log");
        let mut process = CommandLauncher
            .launch(&command("/usr/bin/env", &[]), &log, &dir.path().join("p"))
            .expect("launch");
        wait_until_exited(process.as_mut());
        assert_eq!(
            std::fs::read_to_string(&log).expect("log"),
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin\n"
        );
    }

    #[test]
    fn launch_missing_program_reports_spawn_error() {
        let dir = tempfile::tempdir().expect("dir");
        let error = CommandLauncher
            .launch(
                &command("/nonexistent/luigi-program", &[]),
                &dir.path().join("l"),
                &dir.path().join("p"),
            )
            .err()
            .expect("spawn failure");
        assert!(matches!(error, LaunchError::Spawn { .. }));
        assert!(error.to_string().contains("/nonexistent/luigi-program"));
    }

    #[test]
    fn launch_unwritable_console_log_reports_io_error() {
        let dir = tempfile::tempdir().expect("dir");
        let error = CommandLauncher
            .launch(
                &command("/bin/true", &[]),
                &dir.path().join("missing/log"),
                &dir.path().join("p"),
            )
            .err()
            .expect("io failure");
        assert!(matches!(error, LaunchError::Operation { .. }));
    }

    #[test]
    fn run_to_completion_success_failure_and_missing_program() {
        let launcher = CommandLauncher;
        let wait = Duration::from_secs(10);
        launcher
            .run_to_completion(&command("/bin/true", &[]), wait)
            .expect("true");
        let failed = launcher
            .run_to_completion(&command("/bin/false", &[]), wait)
            .expect_err("false");
        assert!(matches!(failed, LaunchError::Failed { .. }));
        assert!(failed.to_string().contains("/bin/false failed with"));
        let missing = launcher
            .run_to_completion(&command("/nonexistent/luigi-program", &[]), wait)
            .expect_err("missing");
        assert!(matches!(missing, LaunchError::Spawn { .. }));
    }

    #[test]
    fn run_to_completion_slow_program_times_out_and_is_reaped() {
        let started = Instant::now();
        let error = CommandLauncher
            .run_to_completion(&command("/bin/sleep", &["5"]), Duration::from_millis(50))
            .expect_err("timeout");
        assert_eq!(
            error,
            LaunchError::TimedOut {
                program: PathBuf::from("/bin/sleep")
            }
        );
        assert!(started.elapsed() < Duration::from_secs(4));
    }

    #[test]
    fn wait_for_exit_running_child_returns_none_at_the_timeout() {
        let mut child = Command::new("/bin/sleep").arg("30").spawn().expect("spawn");
        assert_eq!(
            wait_for_exit(&mut child, Duration::from_millis(30)).expect("wait"),
            None
        );
        child.kill().expect("kill");
        child.wait().expect("reap");
    }

    #[test]
    fn wait_for_exit_huge_timeout_does_not_overflow() {
        let mut child = Command::new("/bin/true").spawn().expect("spawn");
        let status = wait_for_exit(&mut child, Duration::MAX).expect("wait");
        assert!(status.is_some());
    }

    #[test]
    fn finish_kill_without_exit_reports_kill_timeout() {
        let error = finish_kill(None, 77).expect_err("timeout");
        assert_eq!(error, LaunchError::KillTimedOut { pid: 77 });
        assert!(error.to_string().contains("77"));
    }

    #[test]
    fn classify_signal_result_covers_ok_gone_and_denied() {
        assert!(classify_signal_result(5, Ok(())).is_ok());
        assert!(classify_signal_result(5, Err(Errno::SRCH)).is_ok());
        let error = classify_signal_result(5, Err(Errno::PERM)).expect_err("denied");
        assert!(matches!(error, LaunchError::Signal { pid: 5, .. }));
    }

    #[test]
    fn to_pid_rejects_zero_and_oversized_ids() {
        assert!(to_pid(0).is_err());
        assert!(to_pid(u32::MAX).is_err());
        assert!(kill_vmm(0).is_err());
        assert!(to_pid(1).is_ok());
    }

    #[test]
    fn io_and_spawn_result_map_errors_with_context() {
        let failure = io::Error::other("boom");
        let error = io_result::<()>(Err(failure), Path::new("/x")).expect_err("io");
        assert_eq!(
            error,
            LaunchError::Operation {
                path: PathBuf::from("/x"),
                message: "boom".to_owned()
            }
        );
        let spawn =
            spawn_result(Err(io::Error::other("nope")), Path::new("/y")).expect_err("spawn");
        assert!(spawn.to_string().contains("could not start /y: nope"));
    }

    #[test]
    fn check_exit_nonzero_status_is_failed() {
        let status = Command::new("/bin/false").status().expect("status");
        assert!(check_exit(Path::new("/bin/false"), status).is_err());
    }
}
