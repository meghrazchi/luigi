//! KVM device probing and evaluation.

use std::{fs::OpenOptions, io::ErrorKind, path::Path};

use super::report::{CheckId, CheckStatus, PreflightCheck};

/// Path of the KVM device on Linux hosts.
pub const KVM_DEVICE_PATH: &str = "/dev/kvm";

/// Whether the KVM device can be used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KvmStatus {
    /// The device opens for read and write.
    Available,
    /// The device does not exist.
    Missing,
    /// The device exists but cannot be opened.
    NotAccessible {
        /// The operating system error text.
        reason: String,
    },
}

/// Opens the device read and write to see whether it is usable.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::kvm::{probe_kvm_device, KvmStatus};
/// let status = probe_kvm_device(std::path::Path::new("/definitely/not/here"));
/// assert_eq!(status, KvmStatus::Missing);
/// ```
#[must_use]
pub fn probe_kvm_device(path: &Path) -> KvmStatus {
    match OpenOptions::new().read(true).write(true).open(path) {
        Ok(_) => KvmStatus::Available,
        Err(error) if error.kind() == ErrorKind::NotFound => KvmStatus::Missing,
        Err(error) => KvmStatus::NotAccessible {
            reason: error.to_string(),
        },
    }
}

/// Turns a KVM status into a check result.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::kvm::{evaluate_kvm, KvmStatus};
/// use luigi_sandbox::preflight::report::CheckStatus;
/// assert_eq!(evaluate_kvm(&KvmStatus::Available, "linux").status, CheckStatus::Pass);
/// ```
#[must_use]
pub fn evaluate_kvm(status: &KvmStatus, host_os: &str) -> PreflightCheck {
    let (check_status, summary, explanation) = match status {
        KvmStatus::Available => (
            CheckStatus::Pass,
            "KVM is available".to_owned(),
            "The KVM device opens for read and write.".to_owned(),
        ),
        KvmStatus::Missing if host_os == "macos" => (
            CheckStatus::Fail,
            "KVM is not available: sandbox adapters are unavailable on this host".to_owned(),
            "macOS has no /dev/kvm and Firecracker needs KVM. The Lima/Virtualization.framework \
             path that runs the supervisor in a Linux VM arrives in Phase 2b. Until then only \
             the mock LLM and fixture apps run, on 127.0.0.1."
                .to_owned(),
        ),
        KvmStatus::Missing => (
            CheckStatus::Fail,
            "KVM is not available: sandbox adapters are unavailable on this host".to_owned(),
            "No KVM device was found. Enable hardware virtualization and the kvm kernel module, \
             or use the gVisor fallback (arrives in Phase 2b)."
                .to_owned(),
        ),
        KvmStatus::NotAccessible { reason } => (
            CheckStatus::Fail,
            format!("KVM exists but is not accessible: {reason}"),
            "Add your user to the kvm group and log in again. Never run Luigi as root to work \
             around this."
                .to_owned(),
        ),
    };
    PreflightCheck {
        id: CheckId::Kvm,
        status: check_status,
        summary,
        explanation,
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn probe_kvm_device_when_file_is_writable_returns_available() {
        let file = tempfile::NamedTempFile::new().unwrap();
        assert_eq!(probe_kvm_device(file.path()), KvmStatus::Available);
    }

    #[test]
    fn probe_kvm_device_when_path_is_missing_returns_missing() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(
            probe_kvm_device(&dir.path().join("absent")),
            KvmStatus::Missing
        );
    }

    #[test]
    fn probe_kvm_device_when_mode_is_zero_returns_not_accessible() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(matches!(
            probe_kvm_device(file.path()),
            KvmStatus::NotAccessible { .. }
        ));
    }

    #[test]
    fn evaluate_kvm_when_available_passes() {
        let check = evaluate_kvm(&KvmStatus::Available, "linux");
        assert_eq!(check.status, CheckStatus::Pass);
        assert_eq!(check.id, CheckId::Kvm);
    }

    #[test]
    fn evaluate_kvm_when_missing_on_macos_fails_with_phase_2b_note() {
        let check = evaluate_kvm(&KvmStatus::Missing, "macos");
        assert_eq!(check.status, CheckStatus::Fail);
        assert_eq!(
            check.summary,
            "KVM is not available: sandbox adapters are unavailable on this host"
        );
        assert!(check.explanation.contains("Phase 2b"));
        assert!(check.explanation.contains("127.0.0.1"));
    }

    #[test]
    fn evaluate_kvm_when_missing_on_linux_mentions_gvisor() {
        let check = evaluate_kvm(&KvmStatus::Missing, "linux");
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check.explanation.contains("gVisor"));
    }

    #[test]
    fn evaluate_kvm_when_not_accessible_mentions_kvm_group() {
        let status = KvmStatus::NotAccessible {
            reason: "denied".to_owned(),
        };
        let check = evaluate_kvm(&status, "linux");
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check.summary.contains("denied"));
        assert!(check.explanation.contains("kvm group"));
    }
}
