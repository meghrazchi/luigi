//! The real [`HostCommandPort`]: runs a program with no shell, bounded in time and output.
//!
//! Standard input is closed. Standard output and standard error are read on two threads, each
//! keeping at most [`MAX_OUTPUT_BYTES`] and discarding the rest, so a chatty program never
//! blocks. A program that runs over its time limit is killed. A program can leave a background
//! process holding its output open (`limactl start` starts Lima's host agent); output is then
//! collected for at most [`OUTPUT_GRACE`] after the program exits.

use std::{
    io::{self, Read},
    process::{Child, Command, Stdio},
    sync::mpsc::{self, Receiver},
    thread,
    time::{Duration, Instant},
};

use luigi_core::ports::host_command::{
    HostCommand, HostCommandError, HostCommandOutput, HostCommandPort,
};

/// The most bytes kept of each output stream.
pub const MAX_OUTPUT_BYTES: usize = 256 * 1024;
/// How long output is collected after the program exits.
pub const OUTPUT_GRACE: Duration = Duration::from_secs(2);
/// How often a running program is polled.
const POLL_INTERVAL: Duration = Duration::from_millis(10);

/// Runs host programs for real.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
///
/// use luigi_core::ports::host_command::{HostCommand, HostCommandError, HostCommandPort};
/// use luigi_sandbox::lima::system_command::SystemHostCommand;
///
/// let command = HostCommand::new("/bin/sh", ["-c", "echo ready"], Duration::from_secs(5));
/// assert_eq!(SystemHostCommand.run(&command)?.stdout_line(), "ready");
/// # Ok::<(), HostCommandError>(())
/// ```
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemHostCommand;

/// How a started program ended.
enum ChildEnd {
    /// It exited and this is what it printed.
    Finished(HostCommandOutput),
    /// It ran over its time limit and was killed.
    TimedOut,
}

impl HostCommandPort for SystemHostCommand {
    fn run(&self, command: &HostCommand) -> Result<HostCommandOutput, HostCommandError> {
        match run_child(command) {
            Ok(ChildEnd::Finished(output)) => Ok(output),
            Ok(ChildEnd::TimedOut) => Err(HostCommandError::TimedOut {
                command: command.display_line(),
                timeout: command.timeout,
            }),
            Err(error) => Err(classify_error(command, &error)),
        }
    }
}

/// A missing or non-executable program is "not found"; anything else failed.
fn classify_error(command: &HostCommand, error: &io::Error) -> HostCommandError {
    match error.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied => HostCommandError::NotFound {
            program: command.program.clone(),
        },
        _ => HostCommandError::Failed {
            command: command.display_line(),
            reason: error.to_string(),
        },
    }
}

/// Starts the program, waits for it within its limit and collects its output.
///
/// The steps are chained so that every error, whichever step it comes from, leaves through
/// one path. When an output thread cannot be started, the program is left to finish on its
/// own: its standard input is closed, so it cannot wait for Luigi.
fn run_child(command: &HostCommand) -> io::Result<ChildEnd> {
    let mut child = Command::new(&command.program)
        .args(&command.arguments)
        .envs(
            command
                .environment
                .iter()
                .map(|(name, value)| (name, value)),
        )
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let deadline = Instant::now().checked_add(command.timeout);
    read_in_background(child.stdout.take()).and_then(|stdout| {
        read_in_background(child.stderr.take()).and_then(|stderr| {
            wait_until(&mut child, deadline).map(|exit| {
                exit.map_or_else(
                    || {
                        // Best effort: the program may have exited just now.
                        let _killed = child.kill();
                        let _reaped = child.wait();
                        ChildEnd::TimedOut
                    },
                    |status| {
                        ChildEnd::Finished(HostCommandOutput {
                            exit_code: status.code(),
                            stdout: collect(&stdout),
                            stderr: collect(&stderr),
                        })
                    },
                )
            })
        })
    })
}

/// Waits for the program to exit, or returns `None` at the deadline.
fn wait_until(
    child: &mut Child,
    deadline: Option<Instant>,
) -> io::Result<Option<std::process::ExitStatus>> {
    loop {
        let polled = child.try_wait();
        let is_running = matches!(polled, Ok(None));
        if !is_running || deadline.is_some_and(|limit| Instant::now() >= limit) {
            return polled;
        }
        thread::sleep(POLL_INTERVAL);
    }
}

/// Reads `stream` to its end on a thread, keeping at most [`MAX_OUTPUT_BYTES`].
fn read_in_background<R: Read + Send + 'static>(
    stream: Option<R>,
) -> io::Result<Receiver<Vec<u8>>> {
    let (sender, receiver) = mpsc::sync_channel(1);
    thread::Builder::new()
        .name("luigi-host-command-output".to_owned())
        .spawn(move || {
            let kept = stream.map_or_else(Vec::new, read_bounded);
            // The receiver is gone when the grace period ran out; nothing waits for it then.
            let _sent = sender.send(kept);
        })
        .map(|_detached| receiver)
}

/// Reads `stream` to its end, keeping the first [`MAX_OUTPUT_BYTES`].
fn read_bounded<R: Read>(mut stream: R) -> Vec<u8> {
    let mut kept = Vec::new();
    let mut buffer = [0_u8; 8192];
    while let Ok(count @ 1..) = stream.read(&mut buffer) {
        let room = MAX_OUTPUT_BYTES.saturating_sub(kept.len());
        kept.extend(buffer.iter().take(count.min(room)));
    }
    kept
}

/// What the reader thread collected, or nothing when it did not finish within the grace.
fn collect(receiver: &Receiver<Vec<u8>>) -> String {
    let bytes = receiver.recv_timeout(OUTPUT_GRACE).unwrap_or_default();
    String::from_utf8_lossy(&bytes).into_owned()
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn shell(script: &str, timeout: Duration) -> HostCommand {
        HostCommand::new("/bin/sh", ["-c", script], timeout)
    }

    #[test]
    fn run_when_the_program_succeeds_returns_its_output_and_sees_the_environment() {
        let command = shell("echo \"$LIMA_HOME\"; echo warn >&2", Duration::from_secs(5))
            .with_environment("LIMA_HOME", "/srv/lima");

        let output = SystemHostCommand.run(&command).unwrap();

        assert!(output.is_success());
        assert_eq!(output.stdout_line(), "/srv/lima");
        assert_eq!(output.stderr.trim(), "warn");
    }

    #[test]
    fn run_when_the_program_fails_returns_its_exit_code_not_an_error() {
        let output = SystemHostCommand
            .run(&shell("exit 3", Duration::from_secs(5)))
            .unwrap();

        assert_eq!(output.exit_code, Some(3));
    }

    #[test]
    fn run_when_the_program_runs_too_long_kills_it_and_times_out() {
        let started = Instant::now();

        let result = SystemHostCommand.run(&shell("sleep 30", Duration::from_millis(100)));

        assert!(matches!(result, Err(HostCommandError::TimedOut { .. })));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn run_when_the_program_is_missing_or_not_executable_is_not_found() {
        let folder = tempfile::tempdir().unwrap();
        let plain_file = folder.path().join("plain");
        fs::write(&plain_file, "not a program").unwrap();
        let missing = HostCommand::new(
            "/nonexistent/limactl",
            ["--version"],
            Duration::from_secs(1),
        );
        let not_executable = HostCommand::new(
            plain_file.to_string_lossy(),
            Vec::<String>::new(),
            Duration::from_secs(1),
        );

        assert!(matches!(
            SystemHostCommand.run(&missing),
            Err(HostCommandError::NotFound { .. })
        ));
        assert!(matches!(
            SystemHostCommand.run(&not_executable),
            Err(HostCommandError::NotFound { .. })
        ));
    }

    #[test]
    fn run_when_the_program_cannot_be_started_fails_with_the_reason() {
        // A NUL byte cannot be passed to a program, so the start itself fails.
        let command = HostCommand::new("/bin/echo", ["bad\0argument"], Duration::from_secs(1));

        let result = SystemHostCommand.run(&command);

        assert!(
            matches!(&result, Err(HostCommandError::Failed { reason, .. }) if reason.contains("nul")),
            "{result:?}"
        );
    }

    #[test]
    fn run_keeps_at_most_the_output_bound_of_a_long_output() {
        let command = shell("head -c 600000 /dev/zero", Duration::from_secs(10));

        let output = SystemHostCommand.run(&command).unwrap();

        assert_eq!(output.stdout.len(), MAX_OUTPUT_BYTES);
    }

    #[test]
    fn run_when_a_background_process_keeps_the_output_open_returns_after_the_grace() {
        let started = Instant::now();

        let output = SystemHostCommand
            .run(&shell(
                "(sleep 5 &) ; echo started",
                Duration::from_secs(10),
            ))
            .unwrap();

        assert!(output.is_success());
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn read_in_background_without_a_stream_collects_nothing() {
        let receiver = read_in_background::<io::Empty>(None).unwrap();

        assert_eq!(collect(&receiver), "");
    }
}
