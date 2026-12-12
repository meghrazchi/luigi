//! What the host can run, derived from the check results (ADR-0053).

use super::{
    platform::PlatformSupport,
    report::{Capability, CapabilityId, CapabilityState, CheckId, CheckStatus, PreflightCheck},
};

/// Checks that block everything when they fail.
const BLOCKING_FOR_ALL: [CheckId; 2] = [CheckId::NonRoot, CheckId::DiskSpace];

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
    vec![demo_targets(support, checks), sandbox_runs(support, checks)]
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
    let id = CapabilityId::SandboxRuns;
    if support != PlatformSupport::Full {
        return Capability {
            id,
            state: CapabilityState::NotSupported,
            reason: Some("needs Linux with KVM on x86_64 or aarch64".to_owned()),
        };
    }
    first_failure(
        checks,
        &[
            CheckId::NonRoot,
            CheckId::DiskSpace,
            CheckId::Kvm,
            CheckId::Firecracker,
            CheckId::Jailer,
            CheckId::GuestImage,
            CheckId::Sudo,
            CheckId::EgressDeny,
        ],
    )
    .map_or_else(
        || Capability {
            id,
            state: CapabilityState::NotInThisVersion,
            reason: Some("the sandbox runtime ships in a later version".to_owned()),
        },
        |failed| needs_fix(id, failed),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(id: CheckId) -> PreflightCheck {
        PreflightCheck::problem(id, CheckStatus::Fail, "broken", "needs", "fix")
    }

    #[test]
    fn derive_capabilities_when_linux_healthy_demo_ready_sandbox_not_in_version() {
        let capabilities = derive_capabilities(PlatformSupport::Full, &[]);
        assert_eq!(capabilities[0].id, CapabilityId::DemoTargets);
        assert_eq!(capabilities[0].state, CapabilityState::Ready);
        assert_eq!(capabilities[0].reason, None);
        assert_eq!(capabilities[1].id, CapabilityId::SandboxRuns);
        assert_eq!(capabilities[1].state, CapabilityState::NotInThisVersion);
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
    fn derive_capabilities_when_only_warnings_ignores_them() {
        let warning =
            PreflightCheck::problem(CheckId::Kvm, CheckStatus::Warn, "limited", "needs", "fix");
        let capabilities = derive_capabilities(PlatformSupport::Full, &[warning]);
        assert_eq!(capabilities[1].state, CapabilityState::NotInThisVersion);
    }
}
