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
    /// The device exists but this user may not open it.
    PermissionDenied,
    /// The device exists but cannot be opened for another reason.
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
        Err(error) => match error.kind() {
            ErrorKind::NotFound => KvmStatus::Missing,
            ErrorKind::PermissionDenied => KvmStatus::PermissionDenied,
            _ => KvmStatus::NotAccessible {
                reason: error.to_string(),
            },
        },
    }
}

/// Facts about the host that change the KVM advice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct KvmContext<'host> {
    /// Operating system name, as in `std::env::consts::OS`.
    pub host_os: &'host str,
    /// True when Luigi runs inside a container.
    pub in_container: bool,
}

/// Turns a KVM status into a check result.
///
/// KVM only exists on Linux, so on other systems a missing device is a warning: the platform
/// check already explains what those hosts can run.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::kvm::{evaluate_kvm, KvmContext, KvmStatus};
/// use luigi_sandbox::preflight::report::CheckStatus;
/// let linux = KvmContext { host_os: "linux", in_container: false };
/// assert_eq!(evaluate_kvm(&KvmStatus::Available, linux).status, CheckStatus::Pass);
/// assert_eq!(evaluate_kvm(&KvmStatus::Missing, linux).status, CheckStatus::Fail);
/// ```
#[must_use]
pub fn evaluate_kvm(status: &KvmStatus, context: KvmContext<'_>) -> PreflightCheck {
    const REQUIREMENT: &str =
        "Read and write access to /dev/kvm (Linux with hardware virtualization).";
    match status {
        KvmStatus::Available => PreflightCheck::pass(CheckId::Kvm, "KVM is available"),
        KvmStatus::Missing if context.host_os != "linux" => PreflightCheck::problem(
            CheckId::Kvm,
            CheckStatus::Warn,
            "KVM does not exist on this system",
            REQUIREMENT,
            "Nothing to do for demo targets. For sandbox runs, use a Linux host or VM.",
        ),
        KvmStatus::Missing if context.in_container => PreflightCheck::problem(
            CheckId::Kvm,
            CheckStatus::Fail,
            "KVM is not available inside this container",
            REQUIREMENT,
            "Start the container with --device /dev/kvm, or run Luigi on the host.",
        ),
        KvmStatus::Missing => PreflightCheck::problem(
            CheckId::Kvm,
            CheckStatus::Fail,
            "KVM not found",
            REQUIREMENT,
            "Enable virtualization (VT-x/AMD-V) in firmware and load the kvm module. On a VM or \
             cloud instance, enable nested virtualization or use a bare-metal instance.",
        ),
        KvmStatus::PermissionDenied => PreflightCheck::problem(
            CheckId::Kvm,
            CheckStatus::Fail,
            "KVM exists, but this user may not use it",
            REQUIREMENT,
            "Run `sudo usermod -aG kvm $USER`, then log out and back in. Do not run Luigi as root.",
        ),
        KvmStatus::NotAccessible { reason } => PreflightCheck::problem(
            CheckId::Kvm,
            CheckStatus::Fail,
            format!("KVM could not be opened: {reason}"),
            REQUIREMENT,
            "Check that no other hypervisor holds KVM, then run `luigi doctor` again.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    const LINUX: KvmContext<'static> = KvmContext {
        host_os: "linux",
        in_container: false,
    };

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
    fn probe_kvm_device_when_mode_is_zero_returns_permission_denied() {
        let file = tempfile::NamedTempFile::new().unwrap();
        std::fs::set_permissions(file.path(), std::fs::Permissions::from_mode(0o000)).unwrap();
        assert_eq!(probe_kvm_device(file.path()), KvmStatus::PermissionDenied);
    }

    #[test]
    fn probe_kvm_device_when_path_is_a_directory_returns_not_accessible() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            probe_kvm_device(dir.path()),
            KvmStatus::NotAccessible { .. }
        ));
    }

    #[test]
    fn evaluate_kvm_when_available_passes() {
        let check = evaluate_kvm(&KvmStatus::Available, LINUX);
        assert_eq!(check.status, CheckStatus::Pass);
        assert_eq!(check.id, CheckId::Kvm);
        assert_eq!(check.fix, None);
    }

    #[test]
    fn evaluate_kvm_when_missing_on_macos_warns() {
        let context = KvmContext {
            host_os: "macos",
            in_container: false,
        };
        let check = evaluate_kvm(&KvmStatus::Missing, context);
        assert_eq!(check.status, CheckStatus::Warn);
        assert_eq!(check.summary, "KVM does not exist on this system");
    }

    #[test]
    fn evaluate_kvm_when_missing_in_container_suggests_device_flag() {
        let context = KvmContext {
            host_os: "linux",
            in_container: true,
        };
        let check = evaluate_kvm(&KvmStatus::Missing, context);
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check.fix.unwrap().contains("--device /dev/kvm"));
    }

    #[test]
    fn evaluate_kvm_when_missing_on_linux_mentions_nested_virtualization() {
        let check = evaluate_kvm(&KvmStatus::Missing, LINUX);
        assert_eq!(check.status, CheckStatus::Fail);
        assert_eq!(check.summary, "KVM not found");
        assert!(check.fix.unwrap().contains("nested virtualization"));
    }

    #[test]
    fn evaluate_kvm_when_permission_denied_mentions_kvm_group() {
        let check = evaluate_kvm(&KvmStatus::PermissionDenied, LINUX);
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check.fix.unwrap().contains("usermod -aG kvm"));
    }

    #[test]
    fn evaluate_kvm_when_not_accessible_includes_reason() {
        let status = KvmStatus::NotAccessible {
            reason: "device busy".to_owned(),
        };
        let check = evaluate_kvm(&status, LINUX);
        assert_eq!(check.status, CheckStatus::Fail);
        assert_eq!(check.summary, "KVM could not be opened: device busy");
    }
}
