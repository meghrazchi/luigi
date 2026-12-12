//! Doctor checks `firecracker` and `jailer`: the pinned releases are installed (ADR-0054 (m)).

use std::{
    io::Read,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

use super::report::{CheckId, CheckStatus, PreflightCheck};

/// How long `--version` may take before the tool counts as not runnable.
const VERSION_TIMEOUT: Duration = Duration::from_secs(2);
/// How often the child is polled while waiting for it to exit.
const POLL_INTERVAL: Duration = Duration::from_millis(10);
/// The most output bytes that are read from `--version`.
const MAX_VERSION_OUTPUT_BYTES: u64 = 4096;
/// Version line prefixes printed by the two tools.
const VERSION_PREFIXES: [&str; 2] = ["Firecracker v", "Jailer v"];

/// What running `<binary> --version` found.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::firecracker_tools::ToolVersion;
/// let found = ToolVersion::Found { version: "1.2.3".to_owned() };
/// assert_ne!(found, ToolVersion::Missing);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToolVersion {
    /// The tool ran and reported its version.
    Found {
        /// The version without a leading `v`.
        version: String,
    },
    /// There is no file at the path.
    Missing,
    /// The file exists but did not report a version.
    NotRunnable {
        /// A short reason for diagnostics.
        reason: String,
    },
}

/// Reads the version from the first line of `--version` output.
///
/// Accepts `Firecracker v1.2.3` and `Jailer v1.2.3` and returns `1.2.3`.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::firecracker_tools::parse_firecracker_version;
/// assert_eq!(parse_firecracker_version("Firecracker v1.2.3\n"), Some("1.2.3".to_owned()));
/// assert_eq!(parse_firecracker_version("Jailer v1.2.3"), Some("1.2.3".to_owned()));
/// assert_eq!(parse_firecracker_version("something else"), None);
/// ```
#[must_use]
pub fn parse_firecracker_version(output: &str) -> Option<String> {
    let line = output.lines().next()?.trim();
    let rest = VERSION_PREFIXES
        .iter()
        .find_map(|prefix| line.strip_prefix(prefix))?;
    let version = rest.split_whitespace().next()?;
    let starts_with_digit = version
        .chars()
        .next()
        .is_some_and(|character| character.is_ascii_digit());
    let only_version_characters = version
        .chars()
        .all(|character| character.is_ascii_digit() || character == '.');
    (starts_with_digit && only_version_characters).then(|| version.to_owned())
}

/// Runs `<binary> --version` without a shell and with a short timeout.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::firecracker_tools::{probe_tool_version, ToolVersion};
/// let status = probe_tool_version(std::path::Path::new("/definitely/not/here"));
/// assert_eq!(status, ToolVersion::Missing);
/// ```
#[must_use]
pub fn probe_tool_version(binary: &Path) -> ToolVersion {
    run_probe(binary, &["--version"], VERSION_TIMEOUT)
}

/// What running a command printed, before any parsing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum CommandOutput {
    /// The command exited successfully and printed this text (lossy UTF-8, capped).
    Printed(String),
    /// There is no file at the path.
    Missing,
    /// The command could not be run, timed out or exited with an error.
    NotRunnable {
        /// A short reason for diagnostics.
        reason: String,
    },
}

/// Runs `binary` with `args`, waits at most `timeout` and reads a version from its output.
fn run_probe(binary: &Path, args: &[&str], timeout: Duration) -> ToolVersion {
    match run_for_output(binary, args, timeout) {
        CommandOutput::Missing => ToolVersion::Missing,
        CommandOutput::NotRunnable { reason } => ToolVersion::NotRunnable { reason },
        CommandOutput::Printed(text) => parse_firecracker_version(&text).map_or_else(
            || ToolVersion::NotRunnable {
                reason: "it printed no version".to_owned(),
            },
            |version| ToolVersion::Found { version },
        ),
    }
}

/// Runs `binary` with `args` without a shell, waits at most `timeout` and returns its output.
pub(super) fn run_for_output(binary: &Path, args: &[&str], timeout: Duration) -> CommandOutput {
    let spawned = Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn();
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return CommandOutput::Missing;
        }
        Err(error) => {
            return CommandOutput::NotRunnable {
                reason: error.kind().to_string(),
            };
        }
    };
    let reader = child.stdout.take().map(|stdout| {
        thread::spawn(move || {
            let mut bytes = Vec::new();
            let _read = stdout
                .take(MAX_VERSION_OUTPUT_BYTES)
                .read_to_end(&mut bytes);
            bytes
        })
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait().ok().flatten() {
            Some(status) => break Some(status),
            None if started.elapsed() >= timeout => {
                let _killed = child.kill();
                let _reaped = child.wait();
                break None;
            }
            None => thread::sleep(POLL_INTERVAL),
        }
    };
    let bytes = reader
        .and_then(|handle| handle.join().ok())
        .unwrap_or_default();
    let not_runnable = |reason: &str| CommandOutput::NotRunnable {
        reason: reason.to_owned(),
    };
    match status {
        None => not_runnable("it did not answer in time"),
        Some(status) if !status.success() => not_runnable("it exited with an error"),
        Some(_) => CommandOutput::Printed(String::from_utf8_lossy(&bytes).into_owned()),
    }
}

/// Turns what was found into a check for one tool.
///
/// `tool_name` is the name shown to people (`Firecracker` or `jailer`), `setting` the variable
/// that overrides the path, and `pinned` the version this Luigi requires.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use luigi_sandbox::preflight::{
///     firecracker_tools::{evaluate_tool, ToolVersion},
///     report::{CheckId, CheckStatus},
/// };
/// let found = ToolVersion::Found { version: "1.18.0".to_owned() };
/// let check = evaluate_tool(
///     CheckId::Firecracker,
///     "Firecracker",
///     "LUIGI_FIRECRACKER_BIN",
///     Path::new("/usr/local/bin/firecracker"),
///     &found,
///     "1.18.0",
///     "linux",
/// );
/// assert_eq!(check.status, CheckStatus::Pass);
/// assert_eq!(check.summary, "Firecracker 1.18.0 found");
/// ```
#[must_use]
pub fn evaluate_tool(
    id: CheckId,
    tool_name: &str,
    setting: &str,
    binary: &Path,
    status: &ToolVersion,
    pinned: &str,
    host_os: &str,
) -> PreflightCheck {
    if host_os != "linux" {
        return PreflightCheck::problem(
            id,
            CheckStatus::Warn,
            "not checked: sandbox runs need Linux",
            "Linux with KVM for sandbox runs.",
            "Nothing to do on this host. Use a Linux host for sandbox runs.",
        );
    }
    let requirement = format!("{tool_name} {pinned} for sandbox runs.");
    let path = binary.display();
    match status {
        ToolVersion::Found { version } if version == pinned => {
            PreflightCheck::pass(id, format!("{tool_name} {version} found"))
        }
        ToolVersion::Found { version } => PreflightCheck::problem(
            id,
            CheckStatus::Fail,
            format!("{tool_name} {version} found, but {pinned} is required"),
            requirement,
            "Install the pinned release (see the system requirements guide).",
        ),
        ToolVersion::Missing => PreflightCheck::problem(
            id,
            CheckStatus::Warn,
            format!("{tool_name} not found at {path}"),
            requirement,
            format!(
                "Install the pinned release (see the system requirements guide) or set {setting}."
            ),
        ),
        ToolVersion::NotRunnable { .. } => PreflightCheck::problem(
            id,
            CheckStatus::Fail,
            format!("{tool_name} at {path} could not be run"),
            requirement,
            "Check that the file is executable and built for this CPU.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(version: &str) -> ToolVersion {
        ToolVersion::Found {
            version: version.to_owned(),
        }
    }

    fn firecracker_check(status: &ToolVersion, host_os: &str) -> PreflightCheck {
        evaluate_tool(
            CheckId::Firecracker,
            "Firecracker",
            "LUIGI_FIRECRACKER_BIN",
            Path::new("/opt/fc/firecracker"),
            status,
            "1.18.0",
            host_os,
        )
    }

    #[test]
    fn parse_firecracker_version_when_known_first_lines_returns_the_version() {
        assert_eq!(
            parse_firecracker_version("Firecracker v1.2.3\n\nsecond line"),
            Some("1.2.3".to_owned())
        );
        assert_eq!(
            parse_firecracker_version("Jailer v10.20.30 extra"),
            Some("10.20.30".to_owned())
        );
    }

    #[test]
    fn parse_firecracker_version_when_text_is_not_a_version_line_returns_none() {
        for text in [
            "",
            "Firecracker",
            "Firecracker v",
            "Firecracker vx.y",
            "Firecracker v1.2.3-rc1",
            "Docker v1.2.3",
            "\nFirecracker v1.2.3",
        ] {
            assert_eq!(parse_firecracker_version(text), None, "text {text:?}");
        }
    }

    #[test]
    fn run_probe_when_program_prints_a_version_line_returns_found() {
        let status = run_probe(
            Path::new("/bin/echo"),
            &["Firecracker v1.2.3"],
            Duration::from_secs(5),
        );
        assert_eq!(status, found("1.2.3"));
    }

    #[test]
    fn run_probe_when_program_prints_no_version_returns_not_runnable() {
        let status = run_probe(Path::new("/usr/bin/true"), &[], Duration::from_secs(5));
        assert!(matches!(status, ToolVersion::NotRunnable { .. }));
    }

    #[test]
    fn run_probe_when_program_exits_with_an_error_returns_not_runnable() {
        let status = run_probe(Path::new("/usr/bin/false"), &[], Duration::from_secs(5));
        assert!(matches!(status, ToolVersion::NotRunnable { .. }));
    }

    #[test]
    fn run_probe_when_program_runs_too_long_kills_it_and_returns_not_runnable() {
        let started = Instant::now();
        let status = run_probe(Path::new("/bin/sleep"), &["30"], Duration::from_millis(50));
        assert!(matches!(status, ToolVersion::NotRunnable { .. }));
        assert!(started.elapsed() < Duration::from_secs(20));
    }

    #[test]
    fn run_probe_when_path_does_not_exist_returns_missing() {
        let status = run_probe(
            Path::new("/definitely/not/here"),
            &[],
            Duration::from_secs(1),
        );
        assert_eq!(status, ToolVersion::Missing);
    }

    #[test]
    fn run_probe_when_path_cannot_be_executed_returns_not_runnable() {
        let status = run_probe(Path::new("/"), &[], Duration::from_secs(1));
        assert!(matches!(status, ToolVersion::NotRunnable { .. }));
    }

    #[test]
    fn probe_tool_version_when_path_does_not_exist_returns_missing() {
        let status = probe_tool_version(Path::new("/definitely/not/here"));
        assert_eq!(status, ToolVersion::Missing);
    }

    #[test]
    fn evaluate_tool_when_version_matches_the_pin_passes() {
        let check = firecracker_check(&found("1.18.0"), "linux");
        assert_eq!(check.status, CheckStatus::Pass);
        assert_eq!(check.summary, "Firecracker 1.18.0 found");
        assert_eq!(check.requirement, None);
        assert_eq!(check.fix, None);
    }

    #[test]
    fn evaluate_tool_when_jailer_matches_the_pin_passes_with_its_name() {
        let check = evaluate_tool(
            CheckId::Jailer,
            "jailer",
            "LUIGI_JAILER_BIN",
            Path::new("/opt/fc/jailer"),
            &found("1.18.0"),
            "1.18.0",
            "linux",
        );
        assert_eq!(check.id, CheckId::Jailer);
        assert_eq!(check.summary, "jailer 1.18.0 found");
    }

    #[test]
    fn evaluate_tool_when_binary_is_missing_warns_and_names_the_setting() {
        let check = evaluate_tool(
            CheckId::Jailer,
            "jailer",
            "LUIGI_JAILER_BIN",
            Path::new("/opt/fc/jailer"),
            &ToolVersion::Missing,
            "1.18.0",
            "linux",
        );
        assert_eq!(check.status, CheckStatus::Warn);
        assert_eq!(check.summary, "jailer not found at /opt/fc/jailer");
        assert_eq!(
            check.requirement.as_deref(),
            Some("jailer 1.18.0 for sandbox runs.")
        );
        assert_eq!(
            check.fix.as_deref(),
            Some(
                "Install the pinned release (see the system requirements guide) or set LUIGI_JAILER_BIN."
            )
        );
    }

    #[test]
    fn evaluate_tool_when_version_differs_fails_with_both_versions() {
        let check = firecracker_check(&found("1.2.3"), "linux");
        assert_eq!(check.status, CheckStatus::Fail);
        assert_eq!(
            check.summary,
            "Firecracker 1.2.3 found, but 1.18.0 is required"
        );
        assert_eq!(
            check.requirement.as_deref(),
            Some("Firecracker 1.18.0 for sandbox runs.")
        );
        assert_eq!(
            check.fix.as_deref(),
            Some("Install the pinned release (see the system requirements guide).")
        );
    }

    #[test]
    fn evaluate_tool_when_binary_cannot_run_fails_without_raw_os_text() {
        let status = ToolVersion::NotRunnable {
            reason: "permission denied".to_owned(),
        };
        let check = firecracker_check(&status, "linux");
        assert_eq!(check.status, CheckStatus::Fail);
        assert_eq!(
            check.summary,
            "Firecracker at /opt/fc/firecracker could not be run"
        );
        assert_eq!(
            check.fix.as_deref(),
            Some("Check that the file is executable and built for this CPU.")
        );
    }

    #[test]
    fn evaluate_tool_when_host_is_not_linux_warns_whatever_was_found() {
        for status in [found("1.18.0"), ToolVersion::Missing] {
            let check = firecracker_check(&status, "macos");
            assert_eq!(check.status, CheckStatus::Warn);
            assert_eq!(check.summary, "not checked: sandbox runs need Linux");
            assert_eq!(
                check.requirement.as_deref(),
                Some("Linux with KVM for sandbox runs.")
            );
            assert_eq!(
                check.fix.as_deref(),
                Some("Nothing to do on this host. Use a Linux host for sandbox runs.")
            );
        }
    }
}
