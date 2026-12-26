//! Preflight check results, what the host can run, and the aggregate report.

use serde::Serialize;

/// Outcome of one preflight check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckStatus {
    /// The check passed.
    Pass,
    /// Something is limited or could not be checked, but nothing on this host is blocked.
    Warn,
    /// Something this host should be able to do is blocked; it needs fixing.
    Fail,
}

impl CheckStatus {
    /// Returns the stable lowercase slug of the status.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::preflight::report::CheckStatus;
    /// assert_eq!(CheckStatus::Warn.slug(), "warn");
    /// ```
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Warn => "warn",
            Self::Fail => "fail",
        }
    }
}

/// Identifier of a preflight check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CheckId {
    /// The operating system and CPU architecture are supported.
    Platform,
    /// The KVM device is usable.
    Kvm,
    /// Luigi is not running as root.
    NonRoot,
    /// There is enough free disk space.
    DiskSpace,
    /// There are enough CPU cores to run attempts in parallel.
    CpuCores,
    /// The pinned Firecracker release is installed.
    Firecracker,
    /// The pinned jailer release is installed.
    Jailer,
    /// The guest image is built and matches its recorded hashes.
    GuestImage,
    /// The AI guest image (fixture apps and mock LLM) is built and verified; sandbox runs need it.
    AiGuestImage,
    /// The local model image is built and verified; only `--model local` needs it.
    ModelImage,
    /// The sudo that starts the jailer can load the narrow jailer rule.
    Sudo,
    /// The pinned gVisor `runsc` and its helpers are installed (ADR-0079 a).
    Runsc,
    /// Unprivileged user namespaces are allowed for rootless `runsc` (ADR-0070 a).
    UserNamespaces,
    /// How the gVisor limits compare with Firecracker's (ADR-0070, ADR-0079 c).
    GvisorLimits,
    /// Sandbox egress is denied.
    EgressDeny,
    /// The PostgreSQL database is reachable, new enough, migrated and has the Luigi roles. The
    /// CLI adds this check; host preflight never produces it.
    Database,
    /// The Lima VM that runs sandboxes on macOS is installed and running (ADR-0080). The CLI
    /// adds this check on macOS; host preflight never produces it.
    Lima,
}

impl CheckId {
    /// Returns the stable kebab-case slug of the check.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::preflight::report::CheckId;
    /// assert_eq!(CheckId::EgressDeny.slug(), "egress-deny");
    /// ```
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::Platform => "platform",
            Self::Kvm => "kvm",
            Self::NonRoot => "non-root",
            Self::DiskSpace => "disk-space",
            Self::CpuCores => "cpu-cores",
            Self::Firecracker => "firecracker",
            Self::Jailer => "jailer",
            Self::GuestImage => "guest-image",
            Self::AiGuestImage => "ai-guest-image",
            Self::ModelImage => "model-image",
            Self::Sudo => "sudo",
            Self::Runsc => "runsc",
            Self::UserNamespaces => "user-namespaces",
            Self::GvisorLimits => "gvisor-limits",
            Self::EgressDeny => "egress-deny",
            Self::Database => "database",
            Self::Lima => "lima",
        }
    }
}

/// The result of a single preflight check.
///
/// `summary` is one short line. `requirement` and `fix` are set only when the check did not
/// pass, so a healthy host prints one line per check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreflightCheck {
    /// Which check this is.
    pub id: CheckId,
    /// The outcome.
    pub status: CheckStatus,
    /// One short line saying what was found.
    pub summary: String,
    /// What Luigi needs, when the check did not pass.
    pub requirement: Option<String>,
    /// What to do about it, when the check did not pass.
    pub fix: Option<String>,
}

impl PreflightCheck {
    /// Builds a passing check with only a summary.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::preflight::report::{CheckId, CheckStatus, PreflightCheck};
    /// let check = PreflightCheck::pass(CheckId::NonRoot, "running as a normal user");
    /// assert_eq!(check.status, CheckStatus::Pass);
    /// assert_eq!(check.fix, None);
    /// ```
    #[must_use]
    pub fn pass(id: CheckId, summary: impl Into<String>) -> Self {
        Self {
            id,
            status: CheckStatus::Pass,
            summary: summary.into(),
            requirement: None,
            fix: None,
        }
    }

    /// Builds a warning or failure with what is needed and how to fix it.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::preflight::report::{CheckId, CheckStatus, PreflightCheck};
    /// let check = PreflightCheck::problem(
    ///     CheckId::Kvm,
    ///     CheckStatus::Fail,
    ///     "KVM not found",
    ///     "Linux with KVM",
    ///     "enable virtualization",
    /// );
    /// assert_eq!(check.requirement.as_deref(), Some("Linux with KVM"));
    /// ```
    #[must_use]
    pub fn problem(
        id: CheckId,
        status: CheckStatus,
        summary: impl Into<String>,
        requirement: impl Into<String>,
        fix: impl Into<String>,
    ) -> Self {
        Self {
            id,
            status,
            summary: summary.into(),
            requirement: Some(requirement.into()),
            fix: Some(fix.into()),
        }
    }
}

/// Something Luigi can do, as far as this host is concerned.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CapabilityId {
    /// The mock LLM and the practice apps on 127.0.0.1.
    DemoTargets,
    /// Scenario attempts inside microVM sandboxes.
    SandboxRuns,
    /// Scenario attempts inside rootless gVisor sandboxes, the fallback without KVM (ADR-0070).
    GvisorRuns,
}

impl CapabilityId {
    /// Returns the label shown to people.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::preflight::report::CapabilityId;
    /// assert_eq!(CapabilityId::SandboxRuns.label(), "Sandbox runs");
    /// ```
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::DemoTargets => "Demo targets (mock LLM and practice apps)",
            Self::SandboxRuns => "Sandbox runs",
            Self::GvisorRuns => "gVisor sandbox runs (fallback without KVM)",
        }
    }
}

/// Whether a capability works on this host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum CapabilityState {
    /// It works on this host now.
    Ready,
    /// The host meets the requirements, but this version of Luigi does not ship it yet.
    NotInThisVersion,
    /// The host cannot run it until something is fixed.
    NeedsFix,
    /// This kind of host cannot run it.
    NotSupported,
}

impl CapabilityState {
    /// Returns the short label shown to people.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::preflight::report::CapabilityState;
    /// assert_eq!(CapabilityState::NeedsFix.label(), "needs a fix");
    /// ```
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Ready => "ready",
            Self::NotInThisVersion => "host ready, not in this version yet",
            Self::NeedsFix => "needs a fix",
            Self::NotSupported => "not supported here",
        }
    }
}

/// What the host can run, with a short reason when it cannot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Capability {
    /// Which capability.
    pub id: CapabilityId,
    /// Whether it works here.
    pub state: CapabilityState,
    /// A short reason, or `None` when it is ready.
    pub reason: Option<String>,
}

/// The host the checks ran on.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct HostSummary {
    /// Operating system name, as in `std::env::consts::OS`.
    pub os: String,
    /// CPU architecture, as in `std::env::consts::ARCH`.
    pub arch: String,
}

/// All preflight results for a host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PreflightReport {
    host: HostSummary,
    checks: Vec<PreflightCheck>,
    capabilities: Vec<Capability>,
    has_failures: bool,
}

impl PreflightReport {
    /// Builds a report from check results and capabilities.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::preflight::report::{HostSummary, PreflightReport};
    /// let host = HostSummary { os: "linux".to_owned(), arch: "x86_64".to_owned() };
    /// assert!(!PreflightReport::new(host, Vec::new(), Vec::new()).has_failures());
    /// ```
    #[must_use]
    pub fn new(
        host: HostSummary,
        checks: Vec<PreflightCheck>,
        capabilities: Vec<Capability>,
    ) -> Self {
        let has_failures = checks.iter().any(|check| check.status == CheckStatus::Fail);
        Self {
            host,
            checks,
            capabilities,
            has_failures,
        }
    }

    /// Returns the host the checks ran on.
    #[must_use]
    pub const fn host(&self) -> &HostSummary {
        &self.host
    }

    /// Returns the checks in order.
    #[must_use]
    pub fn checks(&self) -> &[PreflightCheck] {
        &self.checks
    }

    /// Returns what the host can run.
    #[must_use]
    pub fn capabilities(&self) -> &[Capability] {
        &self.capabilities
    }

    /// Returns true when any check failed.
    #[must_use]
    pub const fn has_failures(&self) -> bool {
        self.has_failures
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host() -> HostSummary {
        HostSummary {
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
        }
    }

    fn check(status: CheckStatus) -> PreflightCheck {
        PreflightCheck::problem(CheckId::Kvm, status, "summary", "needs", "fix")
    }

    #[test]
    fn slug_when_each_variant_returns_kebab_case() {
        assert_eq!(CheckStatus::Pass.slug(), "pass");
        assert_eq!(CheckStatus::Warn.slug(), "warn");
        assert_eq!(CheckStatus::Fail.slug(), "fail");
        assert_eq!(CheckId::Platform.slug(), "platform");
        assert_eq!(CheckId::Kvm.slug(), "kvm");
        assert_eq!(CheckId::NonRoot.slug(), "non-root");
        assert_eq!(CheckId::DiskSpace.slug(), "disk-space");
        assert_eq!(CheckId::CpuCores.slug(), "cpu-cores");
        assert_eq!(CheckId::Firecracker.slug(), "firecracker");
        assert_eq!(CheckId::Jailer.slug(), "jailer");
        assert_eq!(CheckId::GuestImage.slug(), "guest-image");
        assert_eq!(CheckId::AiGuestImage.slug(), "ai-guest-image");
        assert_eq!(CheckId::ModelImage.slug(), "model-image");
        assert_eq!(CheckId::Sudo.slug(), "sudo");
        assert_eq!(CheckId::EgressDeny.slug(), "egress-deny");
        assert_eq!(CheckId::Database.slug(), "database");
        assert_eq!(CheckId::Runsc.slug(), "runsc");
        assert_eq!(CheckId::UserNamespaces.slug(), "user-namespaces");
        assert_eq!(CheckId::GvisorLimits.slug(), "gvisor-limits");
        assert_eq!(CheckId::Lima.slug(), "lima");
    }

    #[test]
    fn label_when_each_capability_variant_is_not_empty() {
        assert!(
            CapabilityId::DemoTargets
                .label()
                .starts_with("Demo targets")
        );
        assert_eq!(CapabilityId::SandboxRuns.label(), "Sandbox runs");
        assert!(CapabilityId::GvisorRuns.label().starts_with("gVisor"));
        assert_eq!(CapabilityState::Ready.label(), "ready");
        assert!(
            CapabilityState::NotInThisVersion
                .label()
                .contains("not in this version")
        );
        assert_eq!(CapabilityState::NeedsFix.label(), "needs a fix");
        assert_eq!(CapabilityState::NotSupported.label(), "not supported here");
    }

    #[test]
    fn pass_when_built_has_no_requirement_or_fix() {
        let built = PreflightCheck::pass(CheckId::NonRoot, "fine");
        assert_eq!(built.status, CheckStatus::Pass);
        assert_eq!(built.summary, "fine");
        assert_eq!(built.requirement, None);
        assert_eq!(built.fix, None);
    }

    #[test]
    fn has_failures_when_any_check_fails_returns_true() {
        let report = PreflightReport::new(
            host(),
            vec![check(CheckStatus::Pass), check(CheckStatus::Fail)],
            Vec::new(),
        );
        assert!(report.has_failures());
        assert_eq!(report.checks().len(), 2);
        assert_eq!(report.host().os, "linux");
        assert_eq!(report.capabilities().len(), 0);
    }

    #[test]
    fn has_failures_when_only_pass_and_warn_returns_false() {
        let report = PreflightReport::new(
            host(),
            vec![check(CheckStatus::Pass), check(CheckStatus::Warn)],
            Vec::new(),
        );
        assert!(!report.has_failures());
    }
}
