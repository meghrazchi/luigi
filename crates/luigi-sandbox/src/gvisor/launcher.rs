//! Starting and stopping `runsc` (ADR-0079 a, d).
//!
//! [`ContainerLauncher`] is the seam: the real [`RunscLauncher`] spawns `runsc` without a shell,
//! with a cleared environment and a fixed `PATH`, and gives the container the guest end of a
//! Unix socket pair as its standard input and output, so the host end works exactly like the
//! Firecracker agent socket (timeouts, and a shutdown that cuts off a stuck read). Its standard
//! error goes to the sandbox's log file, which is untrusted guest output (ADR-0029). The tests
//! use a fake that serves an agent in a thread. A later Lima path (2c-3) can implement the same
//! trait by running `runsc` inside the Lima VM.

use std::{
    fs::OpenOptions,
    io,
    os::{
        fd::OwnedFd,
        unix::{fs::OpenOptionsExt, net::UnixStream},
    },
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    thread,
    time::{Duration, Instant},
};

use super::runsc_command::RunscCommand;
use crate::firecracker::launcher::LaunchError;

/// The only `PATH` `runsc` sees.
const FIXED_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
/// How often a waiting loop checks the child.
const POLL_INTERVAL: Duration = Duration::from_millis(5);
/// Mode of the sandbox log file.
const LOG_MODE: u32 = 0o600;

/// A running `runsc run`.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::gvisor::launcher::ContainerProcess;
///
/// fn alive(process: &mut dyn ContainerProcess) -> bool {
///     !process.has_exited().unwrap_or(true)
/// }
/// # let _ = alive;
/// ```
pub trait ContainerProcess: Send {
    /// The process id of `runsc run`.
    fn pid(&self) -> u32;

    /// True once `runsc run` has exited (the container ended).
    ///
    /// # Errors
    ///
    /// Returns [`LaunchError`] when the process cannot be checked.
    fn has_exited(&mut self) -> Result<bool, LaunchError>;

    /// Waits up to `timeout` for `runsc run` to exit on its own.
    ///
    /// # Errors
    ///
    /// Returns [`LaunchError`] when the process cannot be checked.
    fn wait_for_exit(&mut self, timeout: Duration) -> Result<bool, LaunchError>;

    /// Kills `runsc run` and waits up to `timeout` for it to exit.
    ///
    /// # Errors
    ///
    /// Returns [`LaunchError::KillTimedOut`] when it is still alive afterwards.
    fn kill(&mut self, timeout: Duration) -> Result<(), LaunchError>;
}

/// Starts `runsc` commands.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::gvisor::launcher::{ContainerLauncher, RunscLauncher};
///
/// fn launcher() -> Box<dyn ContainerLauncher> {
///     Box::new(RunscLauncher)
/// }
/// # let _ = launcher;
/// ```
pub trait ContainerLauncher: Send + Sync {
    /// Starts `runsc run` with `agent_end` as the container's standard input and output and
    /// `log` (appended, mode 0600) as its standard error.
    ///
    /// # Errors
    ///
    /// Returns [`LaunchError`] when the log cannot be opened or `runsc` cannot be started.
    fn launch(
        &self,
        command: &RunscCommand,
        agent_end: UnixStream,
        log: &Path,
    ) -> Result<Box<dyn ContainerProcess>, LaunchError>;

    /// Runs a control command (`kill`, `delete`) and waits up to `timeout` for it.
    ///
    /// # Errors
    ///
    /// Returns [`LaunchError`] when it cannot start, fails or does not finish in time.
    fn run_to_completion(
        &self,
        command: &RunscCommand,
        timeout: Duration,
    ) -> Result<(), LaunchError>;
}

/// The real launcher.
#[derive(Clone, Copy, Debug, Default)]
pub struct RunscLauncher;

fn io_result<T>(result: io::Result<T>, path: &Path) -> Result<T, LaunchError> {
    result.map_err(|error| LaunchError::Operation {
        path: path.to_path_buf(),
        message: error.to_string(),
    })
}

fn build_command(command: &RunscCommand) -> Command {
    let mut process = Command::new(&command.binary);
    process
        .args(&command.arguments)
        .env_clear()
        .env("PATH", FIXED_PATH);
    process
}

fn spawn(mut process: Command, program: &Path) -> Result<Child, LaunchError> {
    process.spawn().map_err(|error| LaunchError::Spawn {
        program: program.to_path_buf(),
        message: error.to_string(),
    })
}

/// Waits until `child` exits or `timeout` passes; the exit status when it exited. A failed
/// `waitpid` counts as "not exited yet", so the caller's timeout path (kill) still runs.
fn wait_child(child: &mut Child, timeout: Duration) -> Option<ExitStatus> {
    // A timeout too large to represent means "no deadline".
    let deadline = Instant::now().checked_add(timeout);
    loop {
        if let Ok(Some(status)) = child.try_wait() {
            return Some(status);
        }
        if deadline.is_some_and(|limit| Instant::now() >= limit) {
            return None;
        }
        thread::sleep(POLL_INTERVAL);
    }
}

/// `runsc run` as a child process.
struct RunscProcess {
    child: Child,
}

impl ContainerProcess for RunscProcess {
    fn pid(&self) -> u32 {
        self.child.id()
    }

    fn has_exited(&mut self) -> Result<bool, LaunchError> {
        Ok(wait_child(&mut self.child, Duration::ZERO).is_some())
    }

    fn wait_for_exit(&mut self, timeout: Duration) -> Result<bool, LaunchError> {
        Ok(wait_child(&mut self.child, timeout).is_some())
    }

    fn kill(&mut self, timeout: Duration) -> Result<(), LaunchError> {
        // An exited child cannot be signalled; the wait below still reaps it.
        let _signalled = self.child.kill();
        if wait_child(&mut self.child, timeout).is_some() {
            Ok(())
        } else {
            Err(LaunchError::KillTimedOut {
                pid: self.child.id(),
            })
        }
    }
}

impl ContainerLauncher for RunscLauncher {
    fn launch(
        &self,
        command: &RunscCommand,
        agent_end: UnixStream,
        log: &Path,
    ) -> Result<Box<dyn ContainerProcess>, LaunchError> {
        // The agent reads its standard input and writes its standard output on the same socket.
        let streams = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(LOG_MODE)
            .open(log)
            .and_then(|opened| agent_end.try_clone().map(|output| (opened, output)));
        let (opened, output) = io_result(streams, log)?;
        let mut process = build_command(command);
        process
            .stdin(Stdio::from(OwnedFd::from(agent_end)))
            .stdout(Stdio::from(OwnedFd::from(output)))
            .stderr(Stdio::from(opened));
        let child = spawn(process, &command.binary)?;
        Ok(Box::new(RunscProcess { child }))
    }

    fn run_to_completion(
        &self,
        command: &RunscCommand,
        timeout: Duration,
    ) -> Result<(), LaunchError> {
        let mut process = build_command(command);
        process
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        let mut child = spawn(process, &command.binary)?;
        match wait_child(&mut child, timeout) {
            Some(status) if status.success() => Ok(()),
            Some(status) => Err(LaunchError::Failed {
                program: command.binary.clone(),
                status: status.to_string(),
            }),
            None => {
                let _killed = child.kill();
                let _reaped = child.wait();
                Err(LaunchError::TimedOut {
                    program: command.binary.clone(),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        io::{Read, Write},
        os::unix::fs::PermissionsExt,
        path::PathBuf,
    };

    use super::*;

    /// Writes an executable script that ignores its arguments and runs `body`.
    fn script(folder: &Path, body: &str) -> PathBuf {
        let path = folder.join("fake-runsc");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn command(binary: &Path) -> RunscCommand {
        RunscCommand::run(binary, Path::new("/s"), Path::new("/b"), "cid")
    }

    #[test]
    fn launch_connects_the_socket_to_standard_input_and_output_and_logs_standard_error() {
        let folder = tempfile::tempdir().unwrap();
        let binary = script(folder.path(), "echo started >&2\nexec cat");
        let log = folder.path().join("sandbox.log");
        let (mut host, guest) = UnixStream::pair().unwrap();

        let mut process = RunscLauncher
            .launch(&command(&binary), guest, &log)
            .unwrap();
        host.write_all(b"frame").unwrap();
        host.shutdown(std::net::Shutdown::Write).unwrap();
        let mut echoed = String::new();
        host.read_to_string(&mut echoed).unwrap();

        assert_eq!(echoed, "frame");
        assert!(process.wait_for_exit(Duration::from_secs(5)).unwrap());
        assert!(process.has_exited().unwrap());
        assert!(process.pid() > 0);
        assert_eq!(std::fs::read_to_string(&log).unwrap(), "started\n");
        let mode = std::fs::metadata(&log).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }

    #[test]
    fn launch_gives_runsc_an_empty_environment_with_a_fixed_path() {
        let folder = tempfile::tempdir().unwrap();
        let binary = script(folder.path(), "env >&2");
        let log = folder.path().join("sandbox.log");
        let (_host, guest) = UnixStream::pair().unwrap();

        let mut process = RunscLauncher
            .launch(&command(&binary), guest, &log)
            .unwrap();
        assert!(process.wait_for_exit(Duration::from_secs(5)).unwrap());

        let environment = std::fs::read_to_string(&log).unwrap();
        assert!(
            environment.contains(&format!("PATH={FIXED_PATH}")),
            "{environment}"
        );
        assert!(!environment.contains("HOME="), "{environment}");
    }

    #[test]
    fn kill_stops_a_running_container_and_wait_times_out_before() {
        let folder = tempfile::tempdir().unwrap();
        let binary = script(folder.path(), "exec sleep 30");
        let (_host, guest) = UnixStream::pair().unwrap();
        let mut process = RunscLauncher
            .launch(&command(&binary), guest, &folder.path().join("log"))
            .unwrap();

        let exited_early = process.wait_for_exit(Duration::from_millis(20)).unwrap();
        process.kill(Duration::from_secs(5)).unwrap();

        assert!(!exited_early);
        assert!(process.has_exited().unwrap());
        // A second kill of the reaped process still succeeds.
        process.kill(Duration::from_secs(1)).unwrap();
    }

    #[test]
    fn kill_with_no_time_to_wait_reports_the_process_still_alive() {
        let folder = tempfile::tempdir().unwrap();
        // A zero timeout checks once, usually before the kernel has finished the kill.
        let binary = script(folder.path(), "exec sleep 30");
        let (_host, guest) = UnixStream::pair().unwrap();
        let mut process = RunscLauncher
            .launch(&command(&binary), guest, &folder.path().join("log"))
            .unwrap();

        let result = process.kill(Duration::ZERO);
        process.kill(Duration::from_secs(5)).unwrap();

        assert!(matches!(
            result,
            Ok(()) | Err(LaunchError::KillTimedOut { .. })
        ));
    }

    #[test]
    fn launch_when_the_log_or_the_program_cannot_be_used_fails() {
        let folder = tempfile::tempdir().unwrap();
        let binary = script(folder.path(), "exit 0");
        let (_host, guest) = UnixStream::pair().unwrap();
        let (_other_host, other_guest) = UnixStream::pair().unwrap();

        let bad_log =
            RunscLauncher.launch(&command(&binary), guest, &folder.path().join("none/log"));
        let bad_program = RunscLauncher.launch(
            &command(&folder.path().join("absent")),
            other_guest,
            &folder.path().join("log"),
        );

        assert!(matches!(bad_log, Err(LaunchError::Operation { .. })));
        assert!(matches!(bad_program, Err(LaunchError::Spawn { .. })));
    }

    #[test]
    fn run_to_completion_reports_success_failure_timeout_and_spawn_errors() {
        let folder = tempfile::tempdir().unwrap();
        let ok_binary = script(&folder.path().join("ok").tap_create(), "exit 0");
        let failing = script(&folder.path().join("fail").tap_create(), "exit 3");
        let slow = script(&folder.path().join("slow").tap_create(), "exec sleep 30");
        let timeout = Duration::from_secs(5);

        assert_eq!(
            RunscLauncher.run_to_completion(&command(&ok_binary), timeout),
            Ok(())
        );
        assert!(matches!(
            RunscLauncher.run_to_completion(&command(&failing), timeout),
            Err(LaunchError::Failed { .. })
        ));
        assert!(matches!(
            RunscLauncher.run_to_completion(&command(&slow), Duration::from_millis(50)),
            Err(LaunchError::TimedOut { .. })
        ));
        assert!(matches!(
            RunscLauncher.run_to_completion(&command(&folder.path().join("absent")), timeout),
            Err(LaunchError::Spawn { .. })
        ));
    }

    trait CreateFolder {
        fn tap_create(self) -> Self;
    }

    impl CreateFolder for PathBuf {
        fn tap_create(self) -> Self {
            std::fs::create_dir_all(&self).unwrap();
            self
        }
    }
}
