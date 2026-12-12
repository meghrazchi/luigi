//! Host facts needed by preflight checks, behind a seam for tests.

use std::path::Path;

use super::{
    egress::{EgressProbe, PendingNamespaceEgressProbe, check_egress_denied},
    kvm::{KVM_DEVICE_PATH, KvmStatus, evaluate_kvm, probe_kvm_device},
    privileges::{current_effective_uid, evaluate_privileges},
    report::PreflightReport,
};

/// Source of host facts for preflight checks.
pub trait HostProbe {
    /// KVM device status.
    fn kvm_status(&self) -> KvmStatus;
    /// Effective user id of this process.
    fn effective_uid(&self) -> u32;
    /// Operating system name, as in `std::env::consts::OS`.
    fn host_os(&self) -> &str;
    /// The egress probe to use.
    fn egress_probe(&self) -> &dyn EgressProbe;
}

/// Probes the real host. Never sends network packets.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemHostProbe {
    egress: PendingNamespaceEgressProbe,
}

impl HostProbe for SystemHostProbe {
    fn kvm_status(&self) -> KvmStatus {
        probe_kvm_device(Path::new(KVM_DEVICE_PATH))
    }

    fn effective_uid(&self) -> u32 {
        current_effective_uid()
    }

    fn host_os(&self) -> &str {
        std::env::consts::OS
    }

    fn egress_probe(&self) -> &dyn EgressProbe {
        &self.egress
    }
}

/// Runs all checks in order: kvm, non-root, egress-deny.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::host_probe::{run_preflight, SystemHostProbe};
/// let report = run_preflight(&SystemHostProbe::default());
/// assert_eq!(report.checks().len(), 3);
/// ```
#[must_use]
pub fn run_preflight(probe: &dyn HostProbe) -> PreflightReport {
    PreflightReport::new(vec![
        evaluate_kvm(&probe.kvm_status(), probe.host_os()),
        evaluate_privileges(probe.effective_uid()),
        check_egress_denied(probe.egress_probe()),
    ])
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddrV4;

    use super::*;
    use crate::preflight::{
        egress::EgressProbeResult,
        report::{CheckId, CheckStatus},
    };

    struct BlockedProbe;

    impl EgressProbe for BlockedProbe {
        fn probe(&self, _destination: SocketAddrV4) -> EgressProbeResult {
            EgressProbeResult::Blocked
        }
    }

    struct FakeHost;

    #[allow(
        clippy::unnecessary_literal_bound,
        reason = "the trait signature returns borrowed text; the fake returns literals"
    )]
    impl HostProbe for FakeHost {
        fn kvm_status(&self) -> KvmStatus {
            KvmStatus::Available
        }
        fn effective_uid(&self) -> u32 {
            1000
        }
        fn host_os(&self) -> &str {
            "linux"
        }
        fn egress_probe(&self) -> &dyn EgressProbe {
            &BlockedProbe
        }
    }

    #[test]
    fn run_preflight_when_host_is_ready_returns_ordered_passes() {
        let report = run_preflight(&FakeHost);
        let ids: Vec<CheckId> = report.checks().iter().map(|check| check.id).collect();
        assert_eq!(ids, [CheckId::Kvm, CheckId::NonRoot, CheckId::EgressDeny]);
        assert!(
            report
                .checks()
                .iter()
                .all(|check| check.status == CheckStatus::Pass)
        );
    }

    #[test]
    fn run_preflight_when_real_host_has_three_checks_and_non_root_passes() {
        let report = run_preflight(&SystemHostProbe::default());
        assert_eq!(report.checks().len(), 3);
        let non_root = report
            .checks()
            .iter()
            .find(|check| check.id == CheckId::NonRoot);
        assert_eq!(non_root.map(|check| check.status), Some(CheckStatus::Pass));
    }
}
