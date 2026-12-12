//! Doctor check `sudo`: the sudo that starts the jailer can load the narrow jailer rule
//! (ADR-0054 (b)).
//!
//! The rule pins the jailer arguments with regular expressions. Only classic sudo 1.9.10 and
//! newer supports that. sudo-rs, the default `sudo` on Ubuntu 25.10 and newer, does not, so
//! `visudo` rejects the rule there and no sandbox can start.

use std::{path::Path, time::Duration};

use super::{
    firecracker_tools::{CommandOutput, run_for_output},
    report::{CheckId, CheckStatus, PreflightCheck},
};

/// The oldest classic sudo with regular expressions in command arguments.
pub const MINIMUM_CLASSIC_SUDO: (u32, u32, u32) = (1, 9, 10);
/// How long `sudo --version` may take before sudo counts as not runnable.
const VERSION_TIMEOUT: Duration = Duration::from_secs(2);
/// First-line prefix printed by classic sudo.
const CLASSIC_PREFIX: &str = "Sudo version ";
/// First-line prefix printed by sudo-rs.
const SUDO_RS_PREFIX: &str = "sudo-rs ";
/// The requirement shown when the check does not pass.
const REQUIREMENT: &str = "Classic sudo 1.9.10 or newer, to start the jailer.";

/// What running `sudo --version` found.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::sudo_support::SudoVersion;
/// let classic = SudoVersion::Classic { version: "1.9.15p5".to_owned() };
/// assert_ne!(classic, SudoVersion::Missing);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SudoVersion {
    /// Classic sudo (sudo.ws) reported this version, for example `1.9.15p5`.
    Classic {
        /// The version as printed.
        version: String,
    },
    /// sudo-rs reported this version.
    SudoRs {
        /// The version as printed.
        version: String,
    },
    /// There is no file at the path.
    Missing,
    /// The file exists but did not report a version this check understands.
    NotRunnable {
        /// A short reason for diagnostics.
        reason: String,
    },
}

/// Reads which sudo this is from the first line of `sudo --version`.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::sudo_support::{parse_sudo_version, SudoVersion};
/// assert_eq!(
///     parse_sudo_version("Sudo version 1.9.15p5\nSudoers policy plugin version 1.9.15p5"),
///     Some(SudoVersion::Classic { version: "1.9.15p5".to_owned() })
/// );
/// assert_eq!(
///     parse_sudo_version("sudo-rs 0.2.8"),
///     Some(SudoVersion::SudoRs { version: "0.2.8".to_owned() })
/// );
/// assert_eq!(parse_sudo_version("something else"), None);
/// ```
#[must_use]
pub fn parse_sudo_version(output: &str) -> Option<SudoVersion> {
    let line = output.lines().next()?.trim();
    let first_word = |rest: &str| rest.split_whitespace().next().map(str::to_owned);
    if let Some(rest) = line.strip_prefix(CLASSIC_PREFIX) {
        return first_word(rest).map(|version| SudoVersion::Classic { version });
    }
    line.strip_prefix(SUDO_RS_PREFIX)
        .and_then(first_word)
        .map(|version| SudoVersion::SudoRs { version })
}

/// True when a classic sudo version such as `1.9.15p5` is at least
/// [`MINIMUM_CLASSIC_SUDO`]. A version that cannot be read counts as too old.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::sudo_support::supports_argument_patterns;
/// assert!(supports_argument_patterns("1.9.10"));
/// assert!(supports_argument_patterns("1.9.15p5"));
/// assert!(!supports_argument_patterns("1.9.9"));
/// assert!(!supports_argument_patterns("unknown"));
/// ```
#[must_use]
pub fn supports_argument_patterns(version: &str) -> bool {
    let mut parts = version.split('.').map(|part| {
        let digits: String = part.chars().take_while(char::is_ascii_digit).collect();
        digits.parse::<u32>().ok()
    });
    let (Some(Some(major)), Some(Some(minor)), Some(Some(patch))) =
        (parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    (major, minor, patch) >= MINIMUM_CLASSIC_SUDO
}

/// Runs `<binary> --version` without a shell and with a short timeout.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::sudo_support::{probe_sudo_version, SudoVersion};
/// let status = probe_sudo_version(std::path::Path::new("/definitely/not/here"));
/// assert_eq!(status, SudoVersion::Missing);
/// ```
#[must_use]
pub fn probe_sudo_version(binary: &Path) -> SudoVersion {
    version_from_output(run_for_output(binary, &["--version"], VERSION_TIMEOUT))
}

/// Turns command output into a sudo version.
fn version_from_output(output: CommandOutput) -> SudoVersion {
    match output {
        CommandOutput::Missing => SudoVersion::Missing,
        CommandOutput::NotRunnable { reason } => SudoVersion::NotRunnable { reason },
        CommandOutput::Printed(text) => {
            parse_sudo_version(&text).unwrap_or_else(|| SudoVersion::NotRunnable {
                reason: "it printed no sudo version".to_owned(),
            })
        }
    }
}

/// Turns what was found into the `sudo` check.
///
/// `setting` is the variable that overrides the sudo path.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use luigi_sandbox::preflight::{
///     report::CheckStatus,
///     sudo_support::{evaluate_sudo, SudoVersion},
/// };
/// let rs = SudoVersion::SudoRs { version: "0.2.8".to_owned() };
/// let check = evaluate_sudo(&rs, Path::new("/usr/bin/sudo"), "LUIGI_SUDO_BIN", "linux");
/// assert_eq!(check.status, CheckStatus::Fail);
/// assert_eq!(check.summary, "sudo-rs 0.2.8 found, but the jailer rule needs classic sudo");
/// ```
#[must_use]
pub fn evaluate_sudo(
    status: &SudoVersion,
    binary: &Path,
    setting: &str,
    host_os: &str,
) -> PreflightCheck {
    let id = CheckId::Sudo;
    if host_os != "linux" {
        return PreflightCheck::problem(
            id,
            CheckStatus::Warn,
            "not checked: sandbox runs need Linux",
            "Linux with KVM for sandbox runs.",
            "Nothing to do on this host. Use a Linux host for sandbox runs.",
        );
    }
    let path = binary.display();
    let use_classic = format!(
        "Install classic sudo 1.9.10 or newer and make it the system sudo, or set {setting} to it \
         (see the system requirements guide)."
    );
    match status {
        SudoVersion::Classic { version } if supports_argument_patterns(version) => {
            PreflightCheck::pass(id, format!("sudo {version} found"))
        }
        SudoVersion::Classic { version } => PreflightCheck::problem(
            id,
            CheckStatus::Fail,
            format!("sudo {version} found, but 1.9.10 or newer is required"),
            REQUIREMENT,
            use_classic,
        ),
        SudoVersion::SudoRs { version } => PreflightCheck::problem(
            id,
            CheckStatus::Fail,
            format!("sudo-rs {version} found, but the jailer rule needs classic sudo"),
            REQUIREMENT,
            use_classic,
        ),
        SudoVersion::Missing => PreflightCheck::problem(
            id,
            CheckStatus::Warn,
            format!("sudo not found at {path}"),
            REQUIREMENT,
            use_classic,
        ),
        SudoVersion::NotRunnable { .. } => PreflightCheck::problem(
            id,
            CheckStatus::Fail,
            format!("sudo at {path} did not report its version"),
            REQUIREMENT,
            format!("Check that {path} is sudo and can be run, or set {setting}."),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SETTING: &str = "LUIGI_SUDO_BIN";

    fn check(status: &SudoVersion) -> PreflightCheck {
        evaluate_sudo(status, Path::new("/usr/bin/sudo"), SETTING, "linux")
    }

    fn classic(version: &str) -> SudoVersion {
        SudoVersion::Classic {
            version: version.to_owned(),
        }
    }

    #[test]
    fn parse_sudo_version_when_classic_or_sudo_rs_returns_the_flavour_and_version() {
        assert_eq!(
            parse_sudo_version("Sudo version 1.9.13p3\nmore"),
            Some(classic("1.9.13p3"))
        );
        assert_eq!(
            parse_sudo_version("  sudo-rs 0.2.5 extra\n"),
            Some(SudoVersion::SudoRs {
                version: "0.2.5".to_owned()
            })
        );
    }

    #[test]
    fn parse_sudo_version_when_text_is_not_a_sudo_version_line_returns_none() {
        for text in [
            "",
            "Sudo version",
            "Sudo version ",
            "sudo-rs",
            "doas 6.8",
            "\nSudo version 1.9.15",
        ] {
            assert_eq!(parse_sudo_version(text), None, "text {text:?}");
        }
    }

    #[test]
    fn supports_argument_patterns_when_compared_with_the_minimum_orders_numerically() {
        for version in ["1.9.10", "1.9.15p5", "1.10.0", "2.0.0"] {
            assert!(supports_argument_patterns(version), "version {version}");
        }
        for version in [
            "1.9.9", "1.9.9p2", "1.8.31", "0.2.8", "1.9", "", "x.y.z", "1.9.p1",
        ] {
            assert!(!supports_argument_patterns(version), "version {version}");
        }
    }

    #[test]
    fn version_from_output_when_each_output_kind_maps_to_the_matching_version() {
        assert_eq!(
            version_from_output(CommandOutput::Missing),
            SudoVersion::Missing
        );
        assert_eq!(
            version_from_output(CommandOutput::NotRunnable {
                reason: "timeout".to_owned()
            }),
            SudoVersion::NotRunnable {
                reason: "timeout".to_owned()
            }
        );
        assert_eq!(
            version_from_output(CommandOutput::Printed("Sudo version 1.9.15p5".to_owned())),
            classic("1.9.15p5")
        );
        assert!(matches!(
            version_from_output(CommandOutput::Printed("hello".to_owned())),
            SudoVersion::NotRunnable { .. }
        ));
    }

    #[test]
    fn probe_sudo_version_when_path_does_not_exist_returns_missing() {
        assert_eq!(
            probe_sudo_version(Path::new("/definitely/not/here")),
            SudoVersion::Missing
        );
    }

    #[test]
    fn evaluate_sudo_when_classic_sudo_is_new_enough_passes() {
        let result = check(&classic("1.9.15p5"));
        assert_eq!(result.id, CheckId::Sudo);
        assert_eq!(result.status, CheckStatus::Pass);
        assert_eq!(result.summary, "sudo 1.9.15p5 found");
        assert_eq!(result.fix, None);
    }

    #[test]
    fn evaluate_sudo_when_classic_sudo_is_too_old_fails_with_the_minimum() {
        let result = check(&classic("1.9.5p2"));
        assert_eq!(result.status, CheckStatus::Fail);
        assert_eq!(
            result.summary,
            "sudo 1.9.5p2 found, but 1.9.10 or newer is required"
        );
        assert_eq!(result.requirement.as_deref(), Some(REQUIREMENT));
        assert!(result.fix.as_deref().unwrap().contains(SETTING));
    }

    #[test]
    fn evaluate_sudo_when_sudo_rs_fails_and_asks_for_classic_sudo() {
        let result = check(&SudoVersion::SudoRs {
            version: "0.2.8".to_owned(),
        });
        assert_eq!(result.status, CheckStatus::Fail);
        assert_eq!(
            result.summary,
            "sudo-rs 0.2.8 found, but the jailer rule needs classic sudo"
        );
        assert_eq!(
            result.fix.as_deref(),
            Some(
                "Install classic sudo 1.9.10 or newer and make it the system sudo, or set \
                 LUIGI_SUDO_BIN to it (see the system requirements guide)."
            )
        );
    }

    #[test]
    fn evaluate_sudo_when_missing_warns_with_the_path() {
        let result = check(&SudoVersion::Missing);
        assert_eq!(result.status, CheckStatus::Warn);
        assert_eq!(result.summary, "sudo not found at /usr/bin/sudo");
    }

    #[test]
    fn evaluate_sudo_when_not_runnable_fails_without_raw_os_text() {
        let result = check(&SudoVersion::NotRunnable {
            reason: "permission denied".to_owned(),
        });
        assert_eq!(result.status, CheckStatus::Fail);
        assert_eq!(
            result.summary,
            "sudo at /usr/bin/sudo did not report its version"
        );
        assert_eq!(
            result.fix.as_deref(),
            Some("Check that /usr/bin/sudo is sudo and can be run, or set LUIGI_SUDO_BIN.")
        );
    }

    #[test]
    fn evaluate_sudo_when_host_is_not_linux_warns_whatever_was_found() {
        for status in [classic("1.9.15"), SudoVersion::Missing] {
            let result = evaluate_sudo(&status, Path::new(""), SETTING, "macos");
            assert_eq!(result.status, CheckStatus::Warn);
            assert_eq!(result.summary, "not checked: sandbox runs need Linux");
        }
    }
}
