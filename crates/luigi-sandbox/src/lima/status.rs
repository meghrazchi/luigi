//! The state of the Lima path in one report, and the `lima` check of `luigi doctor`
//! (ADR-0080 i, ADR-0053).
//!
//! `luigi lima status` and the doctor's `lima` check show the same words: what Lima, the Mac,
//! the VM and the backend inside it look like, and the next step.

use std::path::Path;

use luigi_core::{
    execution::sandbox_backend::SandboxBackend, ports::host_command::HostCommandPort,
};
use serde::Serialize;

use super::{
    INSTANCE_NAME,
    backend_choice::choose_from_value,
    host_facts::{
        INSTALL_HINT, LimactlState, MINIMUM_LIMA_VERSION, MacFacts, NestedVirtualization,
        UPGRADE_HINT,
    },
    instance::{InstanceState, LimaError, LimaInstance},
    settings::LimaSettings,
};
use crate::preflight::report::{CheckId, CheckStatus, PreflightCheck};

/// What the doctor's `lima` check needs, when it does not pass.
pub const LIMA_REQUIREMENT: &str =
    "Lima 2.3.0 or later, installed with Homebrew, and the luigi-sandbox VM running.";

/// `limactl`, as the report shows it.
///
/// # Examples
///
/// See [`LimaStatus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LimactlReport {
    /// `ready`, `missing`, `too-old` or `unreadable`.
    pub state: &'static str,
    /// The version, when it could be read.
    pub version: Option<String>,
    /// The program Luigi runs.
    pub program: String,
    /// One line.
    pub summary: String,
}

/// The Mac, as the report shows it.
///
/// # Examples
///
/// See [`LimaStatus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MacReport {
    /// The macOS version, when it could be read.
    pub macos_version: Option<String>,
    /// The chip, when it could be read.
    pub chip: Option<String>,
    /// True on Apple M3 or later with macOS 15 or later.
    pub nested_virtualization: bool,
    /// One line.
    pub summary: String,
}

/// The VM, as the report shows it.
///
/// # Examples
///
/// See [`LimaStatus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VmReport {
    /// The instance name, `luigi-sandbox`.
    pub name: &'static str,
    /// `missing`, `stopped`, `running`, `broken`, or `unknown` when it was not checked.
    pub state: &'static str,
    /// Luigi's Lima home, when known.
    pub lima_home: Option<String>,
    /// One line.
    pub summary: String,
}

/// The backend inside the VM, as the report shows it.
///
/// # Examples
///
/// See [`LimaStatus`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BackendReport {
    /// The backend, or `None` when none can be chosen.
    pub backend: Option<SandboxBackend>,
    /// One line: the backend and its isolation, or why there is none.
    pub summary: String,
}

/// The Lima path in one report.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::host_command::HostCommandOutput;
/// use luigi_sandbox::lima::{settings::LimaSettings, status::LimaStatus};
/// use luigi_test_support::fakes::host_command::ScriptedHostCommand;
///
/// let fake = ScriptedHostCommand::new();
/// fake.answer(&["sw_vers"], Ok(HostCommandOutput::success("15.3")));
/// fake.answer(&["sysctl"], Ok(HostCommandOutput::success("Apple M4")));
/// let settings = LimaSettings::from_environment(&|_| None);
///
/// let status = LimaStatus::gather(&fake, &settings, None);
/// assert_eq!(status.lima.state, "missing");
/// assert_eq!(status.next_step.as_deref(), Some("Run `brew install lima`, then `luigi lima start`."));
/// assert_eq!(status.lima_check().status.slug(), "warn");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LimaStatus {
    /// `limactl`.
    pub lima: LimactlReport,
    /// The Mac.
    pub mac: MacReport,
    /// The VM.
    pub instance: VmReport,
    /// The backend inside the VM.
    pub backend: BackendReport,
    /// What to do next, when something is missing.
    pub next_step: Option<String>,
}

/// The VM's state, or why it was not checked.
enum VmState {
    Known(InstanceState),
    NotChecked(String),
}

impl LimaStatus {
    /// Reads Lima, the Mac, the VM and, when it runs, `/dev/kvm` inside it, through `runner`.
    /// `backend_value` is the value of `LUIGI_SANDBOX_BACKEND`. Nothing is changed.
    ///
    /// # Examples
    ///
    /// See [`LimaStatus`].
    #[must_use]
    pub fn gather(
        runner: &dyn HostCommandPort,
        settings: &LimaSettings,
        backend_value: Option<&str>,
    ) -> Self {
        let mac_facts = MacFacts::read(runner);
        let nested = mac_facts.nested_virtualization();
        let limactl = LimactlState::read(runner, settings);
        let (vm_state, guest_kvm) = read_vm(runner, settings, &limactl);
        let backend = match choose_from_value(backend_value, &nested, guest_kvm) {
            Ok(backend) => BackendReport {
                backend: Some(backend),
                summary: format!(
                    "{} inside the Lima VM, {}",
                    backend.display_name(),
                    backend.isolation_note()
                ),
            },
            Err(error) => BackendReport {
                backend: None,
                summary: error.to_string(),
            },
        };
        let next_step = next_step(&limactl, &vm_state);
        Self {
            lima: limactl_report(&limactl, &settings.limactl),
            mac: mac_report(&mac_facts, &nested),
            instance: vm_report(&vm_state, settings.lima_home.as_deref()),
            backend,
            next_step,
        }
    }

    /// The report as table rows: a label and one line each, with the next step last.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::lima::{settings::LimaSettings, status::LimaStatus};
    /// use luigi_test_support::fakes::host_command::ScriptedHostCommand;
    ///
    /// let status = LimaStatus::gather(&ScriptedHostCommand::new(), &LimaSettings::from_environment(&|_| None), None);
    /// let labels: Vec<&str> = status.rows().iter().map(|(label, _)| *label).collect();
    /// assert_eq!(labels, ["Lima", "Mac", "VM", "Backend", "Next"]);
    /// ```
    #[must_use]
    pub fn rows(&self) -> Vec<(&'static str, String)> {
        let mut rows = vec![
            ("Lima", self.lima.summary.clone()),
            ("Mac", self.mac.summary.clone()),
            ("VM", self.instance.summary.clone()),
            ("Backend", self.backend.summary.clone()),
        ];
        rows.extend(self.next_step.clone().map(|step| ("Next", step)));
        rows
    }

    /// The doctor's `lima` check: `pass` when the VM runs with a backend inside, `fail` when the
    /// VM is broken, `warn` otherwise (macOS still runs the demo targets, ADR-0053).
    ///
    /// # Examples
    ///
    /// See [`LimaStatus`].
    #[must_use]
    pub fn lima_check(&self) -> PreflightCheck {
        let fix = || {
            self.next_step
                .clone()
                .unwrap_or_else(|| "See the backend line of `luigi lima status`.".to_owned())
        };
        match (self.instance.state, self.backend.backend) {
            ("running", Some(_)) => PreflightCheck::pass(
                CheckId::Lima,
                format!(
                    "{}; VM {} running, {}; runs through it are not in this version yet",
                    self.lima.summary, INSTANCE_NAME, self.backend.summary
                ),
            ),
            ("broken", _) => PreflightCheck::problem(
                CheckId::Lima,
                CheckStatus::Fail,
                self.instance.summary.clone(),
                LIMA_REQUIREMENT,
                fix(),
            ),
            ("running", None) => PreflightCheck::problem(
                CheckId::Lima,
                CheckStatus::Warn,
                self.backend.summary.clone(),
                LIMA_REQUIREMENT,
                fix(),
            ),
            (_, _) if self.lima.state != "ready" => PreflightCheck::problem(
                CheckId::Lima,
                CheckStatus::Warn,
                format!("Lima {}", self.lima.summary),
                LIMA_REQUIREMENT,
                fix(),
            ),
            (_, _) => PreflightCheck::problem(
                CheckId::Lima,
                CheckStatus::Warn,
                self.instance.summary.clone(),
                LIMA_REQUIREMENT,
                fix(),
            ),
        }
    }
}

/// The VM's state and, when it runs, whether it shows `/dev/kvm`.
fn read_vm(
    runner: &dyn HostCommandPort,
    settings: &LimaSettings,
    limactl: &LimactlState,
) -> (VmState, Option<bool>) {
    if !limactl.is_ready() {
        return (VmState::NotChecked("Lima is not ready".to_owned()), None);
    }
    let Some(lima_home) = settings.lima_home.as_deref() else {
        return (VmState::NotChecked(LimaError::NoLimaHome.to_string()), None);
    };
    let instance = LimaInstance::new(runner, settings, lima_home);
    match instance.state() {
        Ok(InstanceState::Running) => (
            VmState::Known(InstanceState::Running),
            instance.has_kvm().ok(),
        ),
        Ok(state) => (VmState::Known(state), None),
        Err(error) => (VmState::NotChecked(error.to_string()), None),
    }
}

fn limactl_report(limactl: &LimactlState, program: &str) -> LimactlReport {
    let (version, summary) = match limactl {
        LimactlState::Ready { version } => (
            Some(version.to_string()),
            format!("limactl {version} ({program})"),
        ),
        LimactlState::Missing => (None, format!("not installed (`{program}` not found)")),
        LimactlState::TooOld { version } => (
            Some(version.to_string()),
            format!("limactl {version} is older than {MINIMUM_LIMA_VERSION}"),
        ),
        LimactlState::Unreadable { reason } => (None, format!("version unreadable: {reason}")),
    };
    LimactlReport {
        state: limactl.slug(),
        version,
        program: program.to_owned(),
        summary,
    }
}

fn mac_report(facts: &MacFacts, nested: &NestedVirtualization) -> MacReport {
    let macos = facts.macos_version.map_or_else(
        || "an unknown version".to_owned(),
        |version| version.to_string(),
    );
    let chip = facts.chip_name.as_deref().unwrap_or("an unknown chip");
    let nesting = match nested {
        NestedVirtualization::Available => "nested virtualization available".to_owned(),
        NestedVirtualization::Unavailable { reason } => {
            format!("no nested virtualization ({reason})")
        }
    };
    MacReport {
        macos_version: facts.macos_version.map(|version| version.to_string()),
        chip: facts.chip_name.clone(),
        nested_virtualization: nested.is_available(),
        summary: format!("macOS {macos} on {chip}: {nesting}"),
    }
}

fn vm_report(vm_state: &VmState, lima_home: Option<&Path>) -> VmReport {
    let home = lima_home.map(|home| home.display().to_string());
    let (state, summary) = match (vm_state, home.as_deref()) {
        (VmState::NotChecked(why), _) => ("unknown", format!("not checked: {why}")),
        (VmState::Known(InstanceState::Missing), Some(home)) => (
            "missing",
            format!("{INSTANCE_NAME} not created (Lima home {home})"),
        ),
        (VmState::Known(InstanceState::Broken { reason }), _) => {
            ("broken", format!("{INSTANCE_NAME} is broken: {reason}"))
        }
        (VmState::Known(known), Some(home)) => (
            known.slug(),
            format!("{INSTANCE_NAME} {} (Lima home {home})", known.slug()),
        ),
        (VmState::Known(known), None) => {
            (known.slug(), format!("{INSTANCE_NAME} {}", known.slug()))
        }
    };
    VmReport {
        name: INSTANCE_NAME,
        state,
        lima_home: home,
        summary,
    }
}

fn next_step(limactl: &LimactlState, vm_state: &VmState) -> Option<String> {
    let step = match (limactl, vm_state) {
        (LimactlState::Missing, _) => format!("Run `{INSTALL_HINT}`, then `luigi lima start`."),
        (LimactlState::TooOld { .. }, _) => {
            format!("Run `{UPGRADE_HINT}`, then `luigi lima start`.")
        }
        (LimactlState::Unreadable { .. }, _) => "Run `brew reinstall lima`.".to_owned(),
        (_, VmState::NotChecked(why)) => {
            format!("Fix this, then run `luigi lima status` again: {why}")
        }
        (_, VmState::Known(InstanceState::Missing)) => {
            "Run `luigi lima start` (the first start downloads about 0.9 GB).".to_owned()
        }
        (_, VmState::Known(InstanceState::Stopped)) => "Run `luigi lima start`.".to_owned(),
        (_, VmState::Known(InstanceState::Broken { .. })) => {
            "Run `luigi lima delete`, then `luigi lima start`.".to_owned()
        }
        (_, VmState::Known(InstanceState::Running)) => return None,
    };
    Some(step)
}

#[cfg(test)]
mod tests {
    use luigi_core::ports::host_command::{HostCommandError, HostCommandOutput};
    use luigi_test_support::fakes::host_command::ScriptedHostCommand;

    use super::*;

    const RUNNING: &str = "{\"name\":\"luigi-sandbox\",\"status\":\"Running\"}";

    fn mac(fake: &ScriptedHostCommand, chip: &str) {
        fake.answer(&["sw_vers"], Ok(HostCommandOutput::success("26.2.1")));
        fake.answer(&["sysctl"], Ok(HostCommandOutput::success(chip)));
    }

    fn lima_ready(fake: &ScriptedHostCommand) {
        fake.answer(
            &["limactl", "--version"],
            Ok(HostCommandOutput::success("limactl version 2.3.1")),
        );
    }

    fn settings() -> LimaSettings {
        LimaSettings::from_environment(&|name| {
            (name == "HOME").then(|| "/Users/someone".to_owned())
        })
    }

    #[test]
    fn gather_on_an_m4_with_the_vm_running_and_kvm_inside_passes_with_firecracker() {
        let fake = ScriptedHostCommand::new();
        mac(&fake, "Apple M4");
        lima_ready(&fake);
        fake.answer(
            &["limactl", "list"],
            Ok(HostCommandOutput::success(RUNNING)),
        );
        fake.answer(&["limactl", "shell"], Ok(HostCommandOutput::success("")));

        let status = LimaStatus::gather(&fake, &settings(), None);
        let check = status.lima_check();

        assert_eq!(status.backend.backend, Some(SandboxBackend::Firecracker));
        assert_eq!(status.next_step, None);
        assert_eq!(status.rows().len(), 4);
        assert_eq!(
            status.mac.summary,
            "macOS 26.2.1 on Apple M4: nested virtualization available"
        );
        assert_eq!(check.status, CheckStatus::Pass);
        assert_eq!(
            check.summary,
            "limactl 2.3.1 (limactl); VM luigi-sandbox running, Firecracker inside the Lima VM, \
             microVM isolation; runs through it are not in this version yet"
        );
    }

    #[test]
    fn gather_on_an_m1_says_gvisor_is_not_in_this_build() {
        let fake = ScriptedHostCommand::new();
        mac(&fake, "Apple M1");
        lima_ready(&fake);
        fake.answer(
            &["limactl", "list"],
            Ok(HostCommandOutput::success(RUNNING)),
        );
        fake.answer(&["limactl", "shell"], Ok(HostCommandOutput::failure(1, "")));

        let status = LimaStatus::gather(&fake, &settings(), Some("auto"));
        let check = status.lima_check();

        assert_eq!(status.backend.backend, None);
        assert!(!status.mac.nested_virtualization);
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(check.summary.contains("not available in this build"));
        assert_eq!(
            check.fix.as_deref(),
            Some("See the backend line of `luigi lima status`.")
        );
    }

    #[test]
    fn gather_with_the_vm_missing_or_stopped_says_to_start_it() {
        let state_of = |listed: &str| {
            let fake = ScriptedHostCommand::new();
            mac(&fake, "Apple M3 Pro");
            lima_ready(&fake);
            fake.answer(&["limactl", "list"], Ok(HostCommandOutput::success(listed)));
            LimaStatus::gather(&fake, &settings(), None)
        };

        let missing = state_of("");
        let stopped = state_of("{\"name\":\"luigi-sandbox\",\"status\":\"Stopped\"}");

        assert_eq!(missing.instance.state, "missing");
        assert_eq!(
            missing.instance.summary,
            "luigi-sandbox not created (Lima home /Users/someone/.luigi/lima)"
        );
        assert!(missing.next_step.as_deref().unwrap().contains("0.9 GB"));
        assert_eq!(missing.lima_check().status, CheckStatus::Warn);
        assert_eq!(missing.lima_check().summary, missing.instance.summary);
        assert_eq!(
            stopped.instance.summary,
            "luigi-sandbox stopped (Lima home /Users/someone/.luigi/lima)"
        );
        assert_eq!(
            stopped.next_step.as_deref(),
            Some("Run `luigi lima start`.")
        );
        assert_eq!(
            stopped.backend.summary,
            "Firecracker inside the Lima VM, microVM isolation"
        );
    }

    #[test]
    fn gather_with_a_broken_vm_fails_the_check() {
        let fake = ScriptedHostCommand::new();
        mac(&fake, "Apple M4");
        lima_ready(&fake);
        fake.answer(
            &["limactl", "list"],
            Ok(HostCommandOutput::success(
                "{\"name\":\"luigi-sandbox\",\"status\":\"Broken\"}",
            )),
        );

        let status = LimaStatus::gather(&fake, &settings(), None);
        let check = status.lima_check();

        assert_eq!(
            status.instance.summary,
            "luigi-sandbox is broken: status `Broken`"
        );
        assert_eq!(check.status, CheckStatus::Fail);
        assert_eq!(
            check.fix.as_deref(),
            Some("Run `luigi lima delete`, then `luigi lima start`.")
        );
        assert_eq!(check.requirement.as_deref(), Some(LIMA_REQUIREMENT));
    }

    #[test]
    fn gather_without_lima_says_to_install_it_with_homebrew() {
        let fake = ScriptedHostCommand::new();
        mac(&fake, "Apple M4");

        let status = LimaStatus::gather(&fake, &settings(), None);

        assert_eq!(status.lima.summary, "not installed (`limactl` not found)");
        assert_eq!(
            status.next_step.as_deref(),
            Some("Run `brew install lima`, then `luigi lima start`.")
        );
        assert_eq!(
            status.lima_check().summary,
            "Lima not installed (`limactl` not found)"
        );
        assert_eq!(
            status.rows().last(),
            Some(&(
                "Next",
                "Run `brew install lima`, then `luigi lima start`.".to_owned()
            ))
        );
    }

    #[test]
    fn gather_with_lima_old_or_unreadable_says_how_to_fix_lima_first() {
        let status_for = |answer| {
            let fake = ScriptedHostCommand::new();
            mac(&fake, "Apple M4");
            fake.answer(&["limactl", "--version"], answer);
            LimaStatus::gather(&fake, &settings(), None)
        };

        let old = status_for(Ok(HostCommandOutput::success("limactl version 1.0.0")));
        let unreadable = status_for(Ok(HostCommandOutput::success("limactl version ?")));

        assert_eq!(old.lima.summary, "limactl 1.0.0 is older than 2.3.0");
        assert_eq!(old.lima.version.as_deref(), Some("1.0.0"));
        assert_eq!(old.instance.summary, "not checked: Lima is not ready");
        assert_eq!(
            old.lima_check().summary,
            "Lima limactl 1.0.0 is older than 2.3.0"
        );
        assert_eq!(
            old.next_step.as_deref(),
            Some("Run `brew upgrade lima`, then `luigi lima start`.")
        );
        assert_eq!(unreadable.lima.state, "unreadable");
        assert_eq!(
            unreadable.next_step.as_deref(),
            Some("Run `brew reinstall lima`.")
        );
    }

    #[test]
    fn gather_without_a_lima_home_or_a_readable_list_does_not_guess_the_vm() {
        let no_home = ScriptedHostCommand::new();
        lima_ready(&no_home);
        let failing_list = ScriptedHostCommand::new();
        lima_ready(&failing_list);
        failing_list.answer(
            &["limactl", "list"],
            Err(HostCommandError::Failed {
                command: "limactl list --json".to_owned(),
                reason: "interrupted".to_owned(),
            }),
        );

        let homeless =
            LimaStatus::gather(&no_home, &LimaSettings::from_environment(&|_| None), None);
        let unlisted = LimaStatus::gather(&failing_list, &settings(), None);

        assert_eq!(homeless.instance.state, "unknown");
        assert!(homeless.instance.summary.contains("LUIGI_LIMA_HOME"));
        assert_eq!(homeless.instance.lima_home, None);
        assert_eq!(
            homeless.mac.summary,
            "macOS an unknown version on an unknown chip: no nested virtualization (the macOS version could not be read)"
        );
        assert!(
            unlisted
                .next_step
                .as_deref()
                .unwrap()
                .contains("interrupted")
        );
        assert!(
            no_home
                .call_lines()
                .iter()
                .all(|line| !line.contains("list"))
        );
    }

    #[test]
    fn vm_report_without_a_home_shows_the_state_alone() {
        let report = vm_report(&VmState::Known(InstanceState::Running), None);

        assert_eq!(report.summary, "luigi-sandbox running");
        assert_eq!(report.state, "running");
    }
}
