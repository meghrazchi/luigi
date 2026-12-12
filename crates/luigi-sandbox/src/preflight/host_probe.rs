//! Host facts needed by preflight checks, behind a seam for tests.

use std::path::{Path, PathBuf};

use super::{
    capabilities::derive_capabilities,
    egress::{EgressProbe, PendingNamespaceEgressProbe, check_egress_denied},
    kvm::{KVM_DEVICE_PATH, KvmContext, KvmStatus, evaluate_kvm, probe_kvm_device},
    platform::{classify_platform, evaluate_platform},
    privileges::{current_effective_uid, evaluate_privileges},
    report::{HostSummary, PreflightReport},
    resources::{available_cores, evaluate_cpu_cores, evaluate_disk_space, free_disk_bytes},
};

/// Files that container runtimes create inside a container.
pub const CONTAINER_MARKER_PATHS: [&str; 2] = ["/.dockerenv", "/run/.containerenv"];

/// Source of host facts for preflight checks.
pub trait HostProbe {
    /// Operating system name, as in `std::env::consts::OS`.
    fn host_os(&self) -> &str;
    /// CPU architecture, as in `std::env::consts::ARCH`.
    fn host_arch(&self) -> &str;
    /// True when this process runs inside a container.
    fn in_container(&self) -> bool;
    /// KVM device status.
    fn kvm_status(&self) -> KvmStatus;
    /// Effective user id of this process.
    fn effective_uid(&self) -> u32;
    /// The directory whose free space matters (where Luigi writes its data).
    fn data_directory(&self) -> &Path;
    /// Bytes free in [`HostProbe::data_directory`], if readable.
    fn free_disk_bytes(&self) -> Option<u64>;
    /// CPU cores this process may use, if known.
    fn available_cores(&self) -> Option<usize>;
    /// The egress probe to use.
    fn egress_probe(&self) -> &dyn EgressProbe;
}

/// Probes the real host. Never sends network packets and never writes files.
#[derive(Debug, Clone)]
pub struct SystemHostProbe {
    egress: PendingNamespaceEgressProbe,
    data_directory: PathBuf,
}

impl SystemHostProbe {
    /// Probes the real host, measuring free space in `data_directory`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::preflight::host_probe::{HostProbe, SystemHostProbe};
    /// let probe = SystemHostProbe::new(".".into());
    /// assert_eq!(probe.data_directory(), std::path::Path::new("."));
    /// ```
    #[must_use]
    pub const fn new(data_directory: PathBuf) -> Self {
        Self {
            egress: PendingNamespaceEgressProbe,
            data_directory,
        }
    }
}

impl HostProbe for SystemHostProbe {
    fn host_os(&self) -> &str {
        std::env::consts::OS
    }

    fn host_arch(&self) -> &str {
        std::env::consts::ARCH
    }

    fn in_container(&self) -> bool {
        CONTAINER_MARKER_PATHS
            .iter()
            .any(|marker| Path::new(marker).exists())
    }

    fn kvm_status(&self) -> KvmStatus {
        probe_kvm_device(Path::new(KVM_DEVICE_PATH))
    }

    fn effective_uid(&self) -> u32 {
        current_effective_uid()
    }

    fn data_directory(&self) -> &Path {
        &self.data_directory
    }

    fn free_disk_bytes(&self) -> Option<u64> {
        free_disk_bytes(&self.data_directory)
    }

    fn available_cores(&self) -> Option<usize> {
        available_cores()
    }

    fn egress_probe(&self) -> &dyn EgressProbe {
        &self.egress
    }
}

/// Runs all checks in order (platform, kvm, non-root, disk-space, cpu-cores, egress-deny) and
/// derives what the host can run.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::host_probe::{run_preflight, SystemHostProbe};
/// let report = run_preflight(&SystemHostProbe::new(".".into()));
/// assert_eq!(report.checks().len(), 6);
/// assert_eq!(report.capabilities().len(), 2);
/// ```
#[must_use]
pub fn run_preflight(probe: &dyn HostProbe) -> PreflightReport {
    let (os, arch) = (probe.host_os(), probe.host_arch());
    let kvm_context = KvmContext {
        host_os: os,
        in_container: probe.in_container(),
    };
    let checks = vec![
        evaluate_platform(os, arch),
        evaluate_kvm(&probe.kvm_status(), kvm_context),
        evaluate_privileges(probe.effective_uid()),
        evaluate_disk_space(probe.free_disk_bytes(), probe.data_directory()),
        evaluate_cpu_cores(probe.available_cores()),
        check_egress_denied(probe.egress_probe()),
    ];
    let capabilities = derive_capabilities(classify_platform(os, arch), &checks);
    let host = HostSummary {
        os: os.to_owned(),
        arch: arch.to_owned(),
    };
    PreflightReport::new(host, checks, capabilities)
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddrV4;

    use super::*;
    use crate::preflight::{
        egress::EgressProbeResult,
        report::{CapabilityState, CheckId, CheckStatus},
        resources::RECOMMENDED_FREE_BYTES,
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
        fn host_os(&self) -> &str {
            "linux"
        }
        fn host_arch(&self) -> &str {
            "x86_64"
        }
        fn in_container(&self) -> bool {
            false
        }
        fn kvm_status(&self) -> KvmStatus {
            KvmStatus::Available
        }
        fn effective_uid(&self) -> u32 {
            1000
        }
        fn data_directory(&self) -> &Path {
            Path::new("/data")
        }
        fn free_disk_bytes(&self) -> Option<u64> {
            Some(RECOMMENDED_FREE_BYTES)
        }
        fn available_cores(&self) -> Option<usize> {
            Some(8)
        }
        fn egress_probe(&self) -> &dyn EgressProbe {
            &BlockedProbe
        }
    }

    #[test]
    fn run_preflight_when_host_is_ready_returns_ordered_passes() {
        let report = run_preflight(&FakeHost);
        let ids: Vec<CheckId> = report.checks().iter().map(|check| check.id).collect();
        assert_eq!(
            ids,
            [
                CheckId::Platform,
                CheckId::Kvm,
                CheckId::NonRoot,
                CheckId::DiskSpace,
                CheckId::CpuCores,
                CheckId::EgressDeny
            ]
        );
        assert!(
            report
                .checks()
                .iter()
                .all(|check| check.status == CheckStatus::Pass)
        );
        assert_eq!(report.host().arch, "x86_64");
        assert_eq!(
            report.capabilities()[1].state,
            CapabilityState::NotInThisVersion
        );
    }

    #[test]
    fn run_preflight_when_real_host_has_six_checks_and_non_root_passes() {
        let probe = SystemHostProbe::new(PathBuf::from("."));
        let report = run_preflight(&probe);
        assert_eq!(report.checks().len(), 6);
        assert_eq!(report.host().os, std::env::consts::OS);
        let non_root = report
            .checks()
            .iter()
            .find(|check| check.id == CheckId::NonRoot);
        assert_eq!(non_root.map(|check| check.status), Some(CheckStatus::Pass));
        assert_eq!(probe.free_disk_bytes(), free_disk_bytes(Path::new(".")));
        assert_eq!(probe.available_cores(), available_cores());
        let expected_container = CONTAINER_MARKER_PATHS
            .iter()
            .any(|marker| Path::new(marker).exists());
        assert_eq!(probe.in_container(), expected_container);
    }
}
