//! What the host can run, derived from the check results (ADR-0053), and whether `luigi run`
//! can use the Firecracker backend (ADR-0068 f).

use luigi_core::execution::sandbox_backend::BackendAvailability;

use super::{
    platform::PlatformSupport,
    report::{
        Capability, CapabilityId, CapabilityState, CheckId, CheckStatus, PreflightCheck,
        PreflightReport,
    },
};

/// Checks that block everything when they fail.
const BLOCKING_FOR_ALL: [CheckId; 2] = [CheckId::NonRoot, CheckId::DiskSpace];

/// Checks that must pass for sandbox runs: a warning here (a missing tool or image) also
/// leaves them unavailable.
const MUST_PASS_FOR_SANDBOX: [CheckId; 7] = [
    CheckId::NonRoot,
    CheckId::Kvm,
    CheckId::Firecracker,
    CheckId::Jailer,
    CheckId::GuestImage,
    CheckId::AiGuestImage,
    CheckId::Sudo,
];

/// Checks that must pass for gVisor runs (ADR-0070): no KVM, Firecracker, jailer or sudo.
const MUST_PASS_FOR_GVISOR: [CheckId; 5] = [
    CheckId::NonRoot,
    CheckId::Runsc,
    CheckId::UserNamespaces,
    CheckId::GuestImage,
    CheckId::AiGuestImage,
];

/// Checks that block sandbox runs only when they fail (a skipped egress check warns).
const BLOCKING_FOR_SANDBOX: [CheckId; 2] = [CheckId::DiskSpace, CheckId::EgressDeny];

/// Returns the first failed check among `ids`, if any.
fn first_failure<'checks>(
    checks: &'checks [PreflightCheck],
    ids: &[CheckId],
) -> Option<&'checks PreflightCheck> {
    checks
        .iter()
        .find(|check| check.status == CheckStatus::Fail && ids.contains(&check.id))
}

/// Builds a capability that needs a fix, pointing at the failed check.
fn needs_fix(id: CapabilityId, failed: &PreflightCheck) -> Capability {
    Capability {
        id,
        state: CapabilityState::NeedsFix,
        reason: Some(format!("{}: {}", failed.id.slug(), failed.summary)),
    }
}

/// Derives what the host can run from its platform and check results.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::capabilities::derive_capabilities;
/// use luigi_sandbox::preflight::platform::PlatformSupport;
/// use luigi_sandbox::preflight::report::CapabilityState;
/// let capabilities = derive_capabilities(PlatformSupport::DemoOnly, &[]);
/// assert_eq!(capabilities[0].state, CapabilityState::Ready);
/// assert_eq!(capabilities[1].state, CapabilityState::NotSupported);
/// ```
#[must_use]
pub fn derive_capabilities(support: PlatformSupport, checks: &[PreflightCheck]) -> Vec<Capability> {
    vec![
        demo_targets(support, checks),
        sandbox_runs(support, checks),
        gvisor_runs(support, checks),
    ]
}

fn demo_targets(support: PlatformSupport, checks: &[PreflightCheck]) -> Capability {
    let id = CapabilityId::DemoTargets;
    match support {
        PlatformSupport::Full | PlatformSupport::DemoOnly => {
            first_failure(checks, &BLOCKING_FOR_ALL).map_or(
                Capability {
                    id,
                    state: CapabilityState::Ready,
                    reason: None,
                },
                |failed| needs_fix(id, failed),
            )
        }
        PlatformSupport::WindowsNotYet
        | PlatformSupport::UnsupportedArchitecture
        | PlatformSupport::UnsupportedSystem => Capability {
            id,
            state: CapabilityState::NotSupported,
            reason: Some("needs Linux or macOS on x86_64 or aarch64".to_owned()),
        },
    }
}

fn sandbox_runs(support: PlatformSupport, checks: &[PreflightCheck]) -> Capability {
    isolated_runs(
        CapabilityId::SandboxRuns,
        support,
        checks,
        &MUST_PASS_FOR_SANDBOX,
        "needs Linux with KVM on x86_64 or aarch64",
    )
}

fn gvisor_runs(support: PlatformSupport, checks: &[PreflightCheck]) -> Capability {
    isolated_runs(
        CapabilityId::GvisorRuns,
        support,
        checks,
        &MUST_PASS_FOR_GVISOR,
        "needs Linux on x86_64 or aarch64",
    )
}

/// A capability of an isolating backend: ready when every `must_pass` check passes and no
/// blocking check fails.
fn isolated_runs(
    id: CapabilityId,
    support: PlatformSupport,
    checks: &[PreflightCheck],
    must_pass: &[CheckId],
    unsupported: &str,
) -> Capability {
    if support != PlatformSupport::Full {
        return Capability {
            id,
            state: CapabilityState::NotSupported,
            reason: Some(unsupported.to_owned()),
        };
    }
    checks
        .iter()
        .find(|check| match check.status {
            CheckStatus::Pass => false,
            CheckStatus::Warn => must_pass.contains(&check.id),
            CheckStatus::Fail => {
                must_pass.contains(&check.id) || BLOCKING_FOR_SANDBOX.contains(&check.id)
            }
        })
        .map_or(
            Capability {
                id,
                state: CapabilityState::Ready,
                reason: None,
            },
            |blocking| needs_fix(id, blocking),
        )
}

/// Whether `luigi run` can use the Firecracker backend: exactly when the `sandbox-runs`
/// capability is ready. Otherwise the reason names the first check that stands in the way.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::sandbox_backend::BackendAvailability;
/// use luigi_sandbox::preflight::{
///     capabilities::firecracker_availability,
///     host_probe::{SystemHostProbe, run_preflight},
/// };
///
/// let report = run_preflight(&SystemHostProbe::new(".".into()));
/// if cfg!(not(target_os = "linux")) {
///     assert!(matches!(
///         firecracker_availability(&report),
///         BackendAvailability::Unavailable { .. }
///     ));
/// }
/// ```
#[must_use]
pub fn firecracker_availability(report: &PreflightReport) -> BackendAvailability {
    availability_of(report, CapabilityId::SandboxRuns)
}

/// Whether `luigi run` can use the gVisor backend: exactly when the `gvisor-runs` capability is
/// ready (ADR-0070 b). Otherwise the reason names the first check that stands in the way.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::sandbox_backend::BackendAvailability;
/// use luigi_sandbox::preflight::{
///     capabilities::gvisor_availability,
///     host_probe::{SystemHostProbe, run_preflight},
/// };
///
/// let report = run_preflight(&SystemHostProbe::new(".".into()));
/// if cfg!(not(target_os = "linux")) {
///     assert!(!gvisor_availability(&report).is_available());
/// }
/// ```
#[must_use]
pub fn gvisor_availability(report: &PreflightReport) -> BackendAvailability {
    availability_of(report, CapabilityId::GvisorRuns)
}

fn availability_of(report: &PreflightReport, id: CapabilityId) -> BackendAvailability {
    let capability = report
        .capabilities()
        .iter()
        .find(|capability| capability.id == id);
    match capability {
        Some(capability) if capability.state == CapabilityState::Ready => {
            BackendAvailability::Available
        }
        other => BackendAvailability::Unavailable {
            reason: other
                .and_then(|capability| capability.reason.clone())
                .unwrap_or_else(|| "sandbox runs are not supported on this host".to_owned()),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(id: CheckId) -> PreflightCheck {
        PreflightCheck::problem(id, CheckStatus::Fail, "broken", "needs", "fix")
    }

    #[test]
    fn derive_capabilities_when_linux_healthy_demo_and_sandbox_runs_are_ready() {
        let capabilities = derive_capabilities(PlatformSupport::Full, &[]);
        assert_eq!(capabilities[0].id, CapabilityId::DemoTargets);
        assert_eq!(capabilities[0].state, CapabilityState::Ready);
        assert_eq!(capabilities[0].reason, None);
        assert_eq!(capabilities[1].id, CapabilityId::SandboxRuns);
        assert_eq!(capabilities[1].state, CapabilityState::Ready);
        assert_eq!(capabilities[1].reason, None);
    }

    #[test]
    fn derive_capabilities_when_kvm_fails_sandbox_needs_fix_demo_ready() {
        let capabilities = derive_capabilities(PlatformSupport::Full, &[failed(CheckId::Kvm)]);
        assert_eq!(capabilities[0].state, CapabilityState::Ready);
        assert_eq!(capabilities[1].state, CapabilityState::NeedsFix);
        assert_eq!(capabilities[1].reason.as_deref(), Some("kvm: broken"));
    }

    #[test]
    fn derive_capabilities_when_a_sandbox_check_fails_sandbox_needs_fix_demo_ready() {
        for id in [
            CheckId::Firecracker,
            CheckId::Jailer,
            CheckId::GuestImage,
            CheckId::EgressDeny,
        ] {
            let capabilities = derive_capabilities(PlatformSupport::Full, &[failed(id)]);
            assert_eq!(capabilities[0].state, CapabilityState::Ready);
            assert_eq!(capabilities[1].state, CapabilityState::NeedsFix);
            assert_eq!(
                capabilities[1].reason,
                Some(format!("{}: broken", id.slug()))
            );
        }
    }

    #[test]
    fn derive_capabilities_when_root_both_need_fix() {
        let checks = [failed(CheckId::NonRoot)];
        let capabilities = derive_capabilities(PlatformSupport::Full, &checks);
        assert_eq!(capabilities[0].state, CapabilityState::NeedsFix);
        assert_eq!(capabilities[1].state, CapabilityState::NeedsFix);
    }

    #[test]
    fn derive_capabilities_when_macos_with_low_disk_demo_needs_fix() {
        let checks = [failed(CheckId::DiskSpace)];
        let capabilities = derive_capabilities(PlatformSupport::DemoOnly, &checks);
        assert_eq!(capabilities[0].state, CapabilityState::NeedsFix);
        assert_eq!(capabilities[1].state, CapabilityState::NotSupported);
    }

    #[test]
    fn derive_capabilities_when_platform_unsupported_nothing_runs() {
        for support in [
            PlatformSupport::WindowsNotYet,
            PlatformSupport::UnsupportedArchitecture,
            PlatformSupport::UnsupportedSystem,
        ] {
            let capabilities = derive_capabilities(support, &[]);
            assert_eq!(capabilities[0].state, CapabilityState::NotSupported);
            assert_eq!(capabilities[1].state, CapabilityState::NotSupported);
        }
    }

    #[test]
    fn derive_capabilities_when_warnings_only_a_must_pass_check_blocks_sandbox_runs() {
        let warning =
            |id| PreflightCheck::problem(id, CheckStatus::Warn, "limited", "needs", "fix");

        let skipped_egress =
            derive_capabilities(PlatformSupport::Full, &[warning(CheckId::EgressDeny)]);
        let missing_image =
            derive_capabilities(PlatformSupport::Full, &[warning(CheckId::AiGuestImage)]);

        assert_eq!(skipped_egress[1].state, CapabilityState::Ready);
        assert_eq!(missing_image[0].state, CapabilityState::Ready);
        assert_eq!(missing_image[1].state, CapabilityState::NeedsFix);
        assert_eq!(
            missing_image[1].reason.as_deref(),
            Some("ai-guest-image: limited")
        );
    }

    #[test]
    fn derive_capabilities_gvisor_runs_need_runsc_and_user_namespaces_but_not_kvm() {
        let warning =
            |id| PreflightCheck::problem(id, CheckStatus::Warn, "limited", "needs", "fix");

        let without_kvm = derive_capabilities(PlatformSupport::Full, &[failed(CheckId::Kvm)]);
        let without_runsc = derive_capabilities(PlatformSupport::Full, &[warning(CheckId::Runsc)]);
        let blocked_namespaces =
            derive_capabilities(PlatformSupport::Full, &[failed(CheckId::UserNamespaces)]);
        let weaker_limits =
            derive_capabilities(PlatformSupport::Full, &[warning(CheckId::GvisorLimits)]);
        let on_macos = derive_capabilities(PlatformSupport::DemoOnly, &[]);

        assert_eq!(without_kvm[2].id, CapabilityId::GvisorRuns);
        assert_eq!(without_kvm[2].state, CapabilityState::Ready);
        assert_eq!(without_runsc[1].state, CapabilityState::Ready);
        assert_eq!(without_runsc[2].reason.as_deref(), Some("runsc: limited"));
        assert_eq!(
            blocked_namespaces[2].reason.as_deref(),
            Some("user-namespaces: broken")
        );
        assert_eq!(weaker_limits[2].state, CapabilityState::Ready);
        assert_eq!(on_macos[2].state, CapabilityState::NotSupported);
        assert_eq!(
            on_macos[2].reason.as_deref(),
            Some("needs Linux on x86_64 or aarch64")
        );
    }

    #[test]
    fn gvisor_availability_follows_the_gvisor_runs_capability() {
        let ready = report_with(PlatformSupport::Full, vec![failed(CheckId::Kvm)]);
        let blocked = report_with(PlatformSupport::Full, vec![failed(CheckId::Runsc)]);

        assert_eq!(gvisor_availability(&ready), BackendAvailability::Available);
        assert_eq!(
            gvisor_availability(&blocked),
            BackendAvailability::Unavailable {
                reason: "runsc: broken".to_owned()
            }
        );
    }

    fn report_with(support: PlatformSupport, checks: Vec<PreflightCheck>) -> PreflightReport {
        let capabilities = derive_capabilities(support, &checks);
        let host = crate::preflight::report::HostSummary {
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
        };
        PreflightReport::new(host, checks, capabilities)
    }

    #[test]
    fn firecracker_availability_follows_the_sandbox_runs_capability() {
        // Arrange
        let ready = report_with(PlatformSupport::Full, Vec::new());
        let blocked = report_with(PlatformSupport::Full, vec![failed(CheckId::Kvm)]);
        let unsupported = report_with(PlatformSupport::DemoOnly, Vec::new());
        let empty = PreflightReport::new(
            crate::preflight::report::HostSummary {
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
            },
            Vec::new(),
            Vec::new(),
        );

        // Act
        let availability = [&ready, &blocked, &unsupported, &empty].map(firecracker_availability);

        // Assert
        let unavailable = |reason: &str| BackendAvailability::Unavailable {
            reason: reason.to_owned(),
        };
        assert_eq!(
            availability,
            [
                BackendAvailability::Available,
                unavailable("kvm: broken"),
                unavailable("needs Linux with KVM on x86_64 or aarch64"),
                unavailable("sandbox runs are not supported on this host"),
            ]
        );
    }
}
