//! Doctor checks for the gVisor backend (ADR-0070, ADR-0079): the pinned `runsc`, unprivileged
//! user namespaces for it, and how its limits compare with Firecracker's.

use std::{path::Path, time::Duration};

use super::{
    firecracker_tools::{CommandOutput, run_for_output},
    report::{CheckId, CheckStatus, PreflightCheck},
};
use crate::{
    host::sandbox_config::RUNSC_BIN_ENV,
    images::gvisor_pins::{GvisorPins, GvisorPinsError},
};

/// The `AppArmor` profile in `sandbox-images/host/` that allows user namespaces for `runsc`.
pub const APPARMOR_PROFILE_NAME: &str = "luigi-gvisor";

/// How long `runsc --version` may take.
const VERSION_TIMEOUT: Duration = Duration::from_secs(5);

/// What running `runsc --version` printed.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::gvisor_checks::RunscVersion;
///
/// assert_ne!(RunscVersion::Missing, RunscVersion::Printed("runsc version release-1".to_owned()));
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RunscVersion {
    /// It ran; this is the first line it printed.
    Printed(String),
    /// There is no file at the path.
    Missing,
    /// The file exists but did not run.
    NotRunnable,
}

/// What the host says about `runsc`: its version line and whether every pinned file matches.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::gvisor_checks::{RunscFacts, RunscVersion};
///
/// let facts = RunscFacts { version: RunscVersion::Missing, install: Ok(()) };
/// assert!(facts.install.is_ok());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RunscFacts {
    /// What `runsc --version` printed.
    pub version: RunscVersion,
    /// The hash check of `runsc` and its `gvisor-bin/` helpers against the pins.
    pub install: Result<(), GvisorPinsError>,
}

/// Probes the `runsc` at `binary`: runs `--version` without a shell and hashes every pinned file.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::{images::gvisor_pins::GvisorPins, preflight::gvisor_checks::{probe_runsc, RunscVersion}};
///
/// let pins = GvisorPins::bundled()?;
/// let facts = probe_runsc(std::path::Path::new("/definitely/not/runsc"), &pins, "x86_64");
/// assert_eq!(facts.version, RunscVersion::Missing);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[must_use]
pub fn probe_runsc(binary: &Path, pins: &GvisorPins, arch: &str) -> RunscFacts {
    let version = match run_for_output(binary, &["--version"], VERSION_TIMEOUT) {
        CommandOutput::Printed(text) => {
            RunscVersion::Printed(text.lines().next().unwrap_or_default().trim().to_owned())
        }
        CommandOutput::Missing => RunscVersion::Missing,
        CommandOutput::NotRunnable { .. } => RunscVersion::NotRunnable,
    };
    RunscFacts {
        version,
        install: pins.verify_install(binary, arch),
    }
}

const NOT_LINUX: &str = "not checked: gVisor sandboxes need Linux";
const NOT_LINUX_NEED: &str = "Linux for gVisor sandbox runs.";
const NOT_LINUX_FIX: &str = "Nothing to do on this host. Use a Linux host for sandbox runs.";

/// The `runsc` check: the pinned release, every file matching its pin.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use luigi_sandbox::preflight::{gvisor_checks::{evaluate_runsc, RunscFacts, RunscVersion}, report::CheckStatus};
///
/// let facts = RunscFacts { version: RunscVersion::Printed("runsc version release-1".to_owned()), install: Ok(()) };
/// let check = evaluate_runsc(&facts, Path::new("/opt/runsc"), "runsc version release-1", "linux");
/// assert_eq!(check.status, CheckStatus::Pass);
/// ```
#[must_use]
pub fn evaluate_runsc(
    facts: &RunscFacts,
    binary: &Path,
    pinned_line: &str,
    host_os: &str,
) -> PreflightCheck {
    let id = CheckId::Runsc;
    if host_os != "linux" {
        return PreflightCheck::problem(
            id,
            CheckStatus::Warn,
            NOT_LINUX,
            NOT_LINUX_NEED,
            NOT_LINUX_FIX,
        );
    }
    let requirement = format!("The pinned gVisor release ({pinned_line}) for gVisor runs.");
    let install_fix = "Install it with `python3 -I sandbox-images/build-guest-image.py fetch-gvisor` \
                       (see the system requirements guide).";
    let path = binary.display();
    match (&facts.version, &facts.install) {
        (RunscVersion::Missing, _) => PreflightCheck::problem(
            id,
            CheckStatus::Warn,
            format!("runsc not found at {path}"),
            requirement,
            format!("{install_fix} Or set {RUNSC_BIN_ENV}."),
        ),
        (RunscVersion::NotRunnable, _) => PreflightCheck::problem(
            id,
            CheckStatus::Fail,
            format!("runsc at {path} could not be run"),
            requirement,
            "Check that the file is executable and built for this CPU.",
        ),
        (RunscVersion::Printed(line), _) if line != pinned_line => PreflightCheck::problem(
            id,
            CheckStatus::Fail,
            format!("runsc reports `{line}`, but the pinned release is required"),
            requirement,
            install_fix,
        ),
        (RunscVersion::Printed(_), Err(error)) => PreflightCheck::problem(
            id,
            CheckStatus::Fail,
            format!("runsc at {path} does not match the pins: {error}"),
            requirement,
            install_fix,
        ),
        (RunscVersion::Printed(line), Ok(())) => {
            PreflightCheck::pass(id, format!("{line} found, every file matches its pin"))
        }
    }
}

/// What the host allows for unprivileged user namespaces, which rootless `runsc` needs. `None`
/// means the setting does not exist or cannot be read.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::gvisor_checks::UserNamespaceFacts;
///
/// let facts = UserNamespaceFacts::default();
/// assert_eq!(facts.max_user_namespaces, None);
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UserNamespaceFacts {
    /// `user.max_user_namespaces`.
    pub max_user_namespaces: Option<u64>,
    /// `kernel.unprivileged_userns_clone` (Debian kernels).
    pub unprivileged_clone: Option<bool>,
    /// `kernel.apparmor_restrict_unprivileged_userns` (Ubuntu 23.10 and newer).
    pub apparmor_restricts: Option<bool>,
    /// Whether the `luigi-gvisor` `AppArmor` profile is loaded. Only root can read the list
    /// of loaded profiles, so a normal Luigi user sees `None` here.
    pub profile_loaded: Option<bool>,
    /// Whether `/etc/apparmor.d/luigi-gvisor` defines the `luigi-gvisor` profile. Anyone can
    /// read it, so it stands in for `profile_loaded` when that cannot be read.
    pub profile_installed: Option<bool>,
}

/// Reads a sysctl file as a number.
fn read_number(path: &Path) -> Option<u64> {
    std::fs::read_to_string(path).ok()?.trim().parse().ok()
}

/// Whether the `AppArmor` profile list names `profile` (lines are `name (mode)`).
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::gvisor_checks::lists_profile;
///
/// assert!(lists_profile("luigi-gvisor (unconfined)\nother (enforce)\n", "luigi-gvisor"));
/// assert!(!lists_profile("luigi-gvisor-old (enforce)\n", "luigi-gvisor"));
/// ```
#[must_use]
pub fn lists_profile(profiles: &str, profile: &str) -> bool {
    profiles
        .lines()
        .any(|line| line.split_whitespace().next() == Some(profile))
}

/// Whether an `AppArmor` profile file defines `profile` (a line `profile <name> ...`).
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::gvisor_checks::defines_profile;
///
/// assert!(defines_profile("profile luigi-gvisor /usr/local/lib/luigi-gvisor/** {\n", "luigi-gvisor"));
/// assert!(!defines_profile("# profile luigi-gvisor\n", "luigi-gvisor"));
/// ```
#[must_use]
pub fn defines_profile(content: &str, profile: &str) -> bool {
    content.lines().any(|line| {
        let mut words = line.split_whitespace();
        words.next() == Some("profile") && words.next() == Some(profile)
    })
}

/// Reads the user-namespace settings of the real host below `proc_root`, `security_root` and
/// `apparmor_dir` (`/proc`, `/sys/kernel/security` and `/etc/apparmor.d` on a real host).
/// Never writes anything.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use luigi_sandbox::preflight::gvisor_checks::read_user_namespace_facts;
///
/// let facts = read_user_namespace_facts(Path::new("/nowhere"), Path::new("/nowhere"), Path::new("/nowhere"));
/// assert_eq!(facts.max_user_namespaces, None);
/// ```
#[must_use]
pub fn read_user_namespace_facts(
    proc_root: &Path,
    security_root: &Path,
    apparmor_dir: &Path,
) -> UserNamespaceFacts {
    let flag = |relative: &str| read_number(&proc_root.join(relative)).map(|value| value != 0);
    UserNamespaceFacts {
        max_user_namespaces: read_number(&proc_root.join("sys/user/max_user_namespaces")),
        unprivileged_clone: flag("sys/kernel/unprivileged_userns_clone"),
        apparmor_restricts: flag("sys/kernel/apparmor_restrict_unprivileged_userns"),
        profile_loaded: std::fs::read_to_string(security_root.join("apparmor/profiles"))
            .ok()
            .map(|profiles| lists_profile(&profiles, APPARMOR_PROFILE_NAME)),
        profile_installed: std::fs::read_to_string(apparmor_dir.join(APPARMOR_PROFILE_NAME))
            .ok()
            .map(|content| defines_profile(&content, APPARMOR_PROFILE_NAME)),
    }
}

/// The `user-namespaces` check.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::{gvisor_checks::{evaluate_user_namespaces, UserNamespaceFacts}, report::CheckStatus};
///
/// let check = evaluate_user_namespaces(&UserNamespaceFacts::default(), "linux");
/// assert_eq!(check.status, CheckStatus::Pass);
/// ```
#[must_use]
pub fn evaluate_user_namespaces(facts: &UserNamespaceFacts, host_os: &str) -> PreflightCheck {
    let id = CheckId::UserNamespaces;
    if host_os != "linux" {
        return PreflightCheck::problem(
            id,
            CheckStatus::Warn,
            NOT_LINUX,
            NOT_LINUX_NEED,
            NOT_LINUX_FIX,
        );
    }
    let requirement = "Unprivileged user namespaces for runsc (rootless gVisor, ADR-0070).";
    let profile_fix = "Install the AppArmor profile: `sudo install -m 0644 \
                       sandbox-images/host/luigi-gvisor.apparmor /etc/apparmor.d/luigi-gvisor && \
                       sudo apparmor_parser -r /etc/apparmor.d/luigi-gvisor`. Do not turn the \
                       restriction off for the whole host.";
    if facts.max_user_namespaces == Some(0) || facts.unprivileged_clone == Some(false) {
        return PreflightCheck::problem(
            id,
            CheckStatus::Fail,
            "unprivileged user namespaces are turned off on this host",
            requirement,
            "Set user.max_user_namespaces above 0 (and kernel.unprivileged_userns_clone=1 on \
             Debian), or use Firecracker on a host with KVM.",
        );
    }
    // Only root can read the loaded profiles. A normal user falls back to the installed file:
    // if it is installed but not loaded, runsc cannot create its user namespace and refuses to
    // start, so the fallback never lets a sandbox run with less isolation.
    match (
        facts.apparmor_restricts,
        facts.profile_loaded,
        facts.profile_installed,
    ) {
        (Some(true), Some(true), _) => {
            PreflightCheck::pass(id, "allowed for runsc by the luigi-gvisor AppArmor profile")
        }
        (Some(true), Some(false), _) => PreflightCheck::problem(
            id,
            CheckStatus::Fail,
            "AppArmor restricts user namespaces and the luigi-gvisor profile is not loaded",
            requirement,
            profile_fix,
        ),
        (Some(true), None, Some(true)) => PreflightCheck::pass(
            id,
            "allowed for runsc by the installed luigi-gvisor AppArmor profile (only root can \
             see whether it is loaded; runsc refuses to start if it is not)",
        ),
        (Some(true), None, _) => PreflightCheck::problem(
            id,
            CheckStatus::Fail,
            "AppArmor restricts user namespaces and the luigi-gvisor profile is not installed",
            requirement,
            profile_fix,
        ),
        _ => PreflightCheck::pass(id, "unprivileged user namespaces are allowed"),
    }
}

/// The `gvisor-limits` check: it warns when gVisor would run the attempts (no usable KVM),
/// because without delegated cgroups its limits are weaker than Firecracker's (ADR-0070,
/// ADR-0079 c).
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::{gvisor_checks::evaluate_gvisor_limits, report::CheckStatus};
///
/// assert_eq!(evaluate_gvisor_limits(true, "linux").status, CheckStatus::Pass);
/// assert_eq!(evaluate_gvisor_limits(false, "linux").status, CheckStatus::Warn);
/// ```
#[must_use]
pub fn evaluate_gvisor_limits(is_kvm_usable: bool, host_os: &str) -> PreflightCheck {
    let id = CheckId::GvisorLimits;
    if host_os != "linux" {
        return PreflightCheck::problem(
            id,
            CheckStatus::Warn,
            NOT_LINUX,
            NOT_LINUX_NEED,
            NOT_LINUX_FIX,
        );
    }
    if is_kvm_usable {
        return PreflightCheck::pass(id, "not used: Firecracker runs the attempts on this host");
    }
    PreflightCheck::problem(
        id,
        CheckStatus::Warn,
        "weaker than Firecracker: without delegated cgroups the gVisor Sentry limits address \
         space, processes and CPU time, but not the CPU count or memory size",
        "Hard CPU and memory limits (Firecracker on Linux with KVM).",
        "Use a Linux host with KVM for runs that need hard limits; gVisor runs are labelled and \
         do not count for the MVP gate (ADR-0070 c).",
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const LINE: &str = "runsc version release-20261214.0";

    fn facts(version: RunscVersion, install: Result<(), GvisorPinsError>) -> RunscFacts {
        RunscFacts { version, install }
    }

    fn runsc_check(facts: &RunscFacts) -> PreflightCheck {
        evaluate_runsc(facts, Path::new("/opt/runsc"), LINE, "linux")
    }

    #[test]
    fn evaluate_runsc_for_every_finding_gives_the_matching_status() {
        let printed = |line: &str| RunscVersion::Printed(line.to_owned());
        let mismatch = Err(GvisorPinsError::HashMismatch {
            file: "gvisor-bin/gvisor_sentry".to_owned(),
        });
        let cases = [
            (
                facts(printed(LINE), Ok(())),
                CheckStatus::Pass,
                "every file matches",
            ),
            (
                facts(RunscVersion::Missing, Ok(())),
                CheckStatus::Warn,
                "not found at /opt/runsc",
            ),
            (
                facts(RunscVersion::NotRunnable, Ok(())),
                CheckStatus::Fail,
                "could not be run",
            ),
            (
                facts(printed("runsc version release-1"), Ok(())),
                CheckStatus::Fail,
                "release-1",
            ),
            (
                facts(printed(LINE), mismatch),
                CheckStatus::Fail,
                "gvisor_sentry",
            ),
        ];

        for (found, status, text) in cases {
            let check = runsc_check(&found);

            assert_eq!(check.id, CheckId::Runsc);
            assert_eq!(check.status, status, "{text}");
            assert!(check.summary.contains(text), "{}", check.summary);
        }
    }

    #[test]
    fn evaluate_runsc_when_missing_names_the_setting_and_install_command() {
        let check = runsc_check(&facts(RunscVersion::Missing, Ok(())));

        let fix = check.fix.unwrap();
        assert!(fix.contains(RUNSC_BIN_ENV));
        assert!(fix.contains("fetch-gvisor"));
    }

    #[test]
    fn every_check_on_another_system_warns_without_reading_anything() {
        let checks = [
            evaluate_runsc(
                &facts(RunscVersion::Missing, Ok(())),
                Path::new(""),
                LINE,
                "macos",
            ),
            evaluate_user_namespaces(&UserNamespaceFacts::default(), "macos"),
            evaluate_gvisor_limits(false, "macos"),
        ];

        for check in checks {
            assert_eq!(check.status, CheckStatus::Warn);
            assert!(check.summary.contains("need Linux"));
        }
    }

    #[test]
    fn evaluate_user_namespaces_for_every_host_setting_gives_the_matching_status() {
        let with = |max, clone, restricts, loaded| UserNamespaceFacts {
            max_user_namespaces: max,
            unprivileged_clone: clone,
            apparmor_restricts: restricts,
            profile_loaded: loaded,
            profile_installed: None,
        };
        let installed = |file| UserNamespaceFacts {
            profile_installed: file,
            ..with(Some(10), None, Some(true), None)
        };
        let cases = [
            (with(Some(0), None, None, None), CheckStatus::Fail),
            (with(Some(10), Some(false), None, None), CheckStatus::Fail),
            (
                with(Some(10), Some(true), Some(true), Some(true)),
                CheckStatus::Pass,
            ),
            (
                with(Some(10), None, Some(true), Some(false)),
                CheckStatus::Fail,
            ),
            (with(Some(10), None, Some(true), None), CheckStatus::Fail),
            (installed(Some(true)), CheckStatus::Pass),
            (installed(Some(false)), CheckStatus::Fail),
            (with(Some(10), None, Some(false), None), CheckStatus::Pass),
            (with(None, None, None, None), CheckStatus::Pass),
        ];

        for (found, status) in cases {
            let check = evaluate_user_namespaces(&found, "linux");

            assert_eq!(check.status, status, "{found:?}");
            assert_eq!(check.id, CheckId::UserNamespaces);
        }
    }

    #[test]
    fn evaluate_user_namespaces_when_the_profile_is_missing_says_how_to_install_it() {
        let found = UserNamespaceFacts {
            apparmor_restricts: Some(true),
            profile_loaded: Some(false),
            ..UserNamespaceFacts::default()
        };

        let fix = evaluate_user_namespaces(&found, "linux").fix.unwrap();

        assert!(fix.contains("sandbox-images/host/luigi-gvisor.apparmor"));
        assert!(fix.contains("Do not turn the restriction off"));
    }

    #[test]
    fn read_user_namespace_facts_reads_the_sysctls_and_the_profile_list_or_nothing() {
        let folder = tempfile::tempdir().unwrap();
        let proc_root = folder.path().join("proc");
        let security = folder.path().join("security");
        std::fs::create_dir_all(proc_root.join("sys/user")).unwrap();
        std::fs::create_dir_all(proc_root.join("sys/kernel")).unwrap();
        std::fs::create_dir_all(security.join("apparmor")).unwrap();
        let apparmor_dir = folder.path().join("apparmor.d");
        std::fs::create_dir_all(&apparmor_dir).unwrap();
        std::fs::write(
            apparmor_dir.join("luigi-gvisor"),
            include_str!("../../../../sandbox-images/host/luigi-gvisor.apparmor"),
        )
        .unwrap();
        std::fs::write(proc_root.join("sys/user/max_user_namespaces"), "63\n").unwrap();
        std::fs::write(
            proc_root.join("sys/kernel/apparmor_restrict_unprivileged_userns"),
            "1\n",
        )
        .unwrap();
        std::fs::write(
            proc_root.join("sys/kernel/unprivileged_userns_clone"),
            "0\n",
        )
        .unwrap();
        std::fs::write(
            security.join("apparmor/profiles"),
            "luigi-gvisor (unconfined)\n",
        )
        .unwrap();

        let found = read_user_namespace_facts(&proc_root, &security, &apparmor_dir);
        let empty = folder.path().join("empty");
        let nothing = read_user_namespace_facts(&empty, &empty, &empty);

        assert_eq!(
            found,
            UserNamespaceFacts {
                max_user_namespaces: Some(63),
                unprivileged_clone: Some(false),
                apparmor_restricts: Some(true),
                profile_loaded: Some(true),
                profile_installed: Some(true),
            }
        );
        assert_eq!(nothing, UserNamespaceFacts::default());
    }

    #[test]
    fn probe_runsc_reads_the_first_line_of_the_version_and_checks_the_install() {
        let folder = tempfile::tempdir().unwrap();
        let script = folder.path().join("runsc");
        std::fs::write(
            &script,
            format!("#!/bin/sh\necho '{LINE} '\necho 'spec: 1'\n"),
        )
        .unwrap();
        let failing = folder.path().join("failing");
        std::fs::write(&failing, "#!/bin/sh\nexit 1\n").unwrap();
        for path in [&script, &failing] {
            let executable = std::os::unix::fs::PermissionsExt::from_mode(0o755);
            std::fs::set_permissions(path, executable).unwrap();
        }
        let pins = GvisorPins::bundled().unwrap();

        let found = probe_runsc(&script, &pins, "x86_64");
        let broken = probe_runsc(&failing, &pins, "x86_64");

        assert_eq!(found.version, RunscVersion::Printed(LINE.to_owned()));
        assert!(matches!(
            found.install,
            Err(GvisorPinsError::HashMismatch { .. })
        ));
        assert_eq!(broken.version, RunscVersion::NotRunnable);
        let absent = probe_runsc(&folder.path().join("absent"), &pins, "x86_64");
        assert_eq!(absent.version, RunscVersion::Missing);
    }

    #[test]
    fn evaluate_gvisor_limits_with_kvm_passes_and_without_warns_with_the_reason() {
        let with_kvm = evaluate_gvisor_limits(true, "linux");
        let without = evaluate_gvisor_limits(false, "linux");

        assert_eq!(with_kvm.id, CheckId::GvisorLimits);
        assert!(without.summary.contains("weaker than Firecracker"));
        assert!(without.fix.unwrap().contains("MVP gate"));
    }
}
