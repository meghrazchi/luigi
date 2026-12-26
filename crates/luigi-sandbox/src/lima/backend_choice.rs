//! Which backend runs inside Luigi's Lima VM (ADR-0080 g, ADR-0070 b).
//!
//! With `LUIGI_SANDBOX_BACKEND=auto`, Firecracker when the Mac has nested virtualization and the
//! running VM shows `/dev/kvm`, else gVisor. A backend the person names is used only when it is
//! available, never replaced. `loopback` needs no VM, so it is not a Lima backend.

use luigi_core::execution::sandbox_backend::{
    BackendRequest, BackendSelectionError, SandboxBackend,
};

use super::host_facts::NestedVirtualization;

/// Whether this build has the gVisor backend to run inside the VM.
///
/// It is `false` until the gVisor adapter (ADR-0070) is part of the build; the gVisor-in-Lima choice then fails with
/// [`LimaBackendError::GvisorNotInBuild`].
pub const GVISOR_IN_THIS_BUILD: bool = false;

/// Why no backend can be chosen inside the VM, with what to do next.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::lima::backend_choice::LimaBackendError;
///
/// let error = LimaBackendError::GvisorNotInBuild { why: "Apple M1 is older than M3".to_owned() };
/// assert!(error.to_string().contains("not available in this build"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LimaBackendError {
    /// The choice is gVisor, and this build has no gVisor backend.
    #[error(
        "{why}, so the backend inside the Lima VM would be gVisor, but the gVisor backend is not \
         available in this build; update Luigi to a version with the gVisor backend, or use a Mac \
         with Apple M3 or later on macOS 15 or later to run Firecracker inside the VM"
    )]
    GvisorNotInBuild {
        /// Why the choice is gVisor.
        why: String,
    },
    /// Firecracker was named and cannot run inside the VM.
    #[error(
        "Firecracker cannot run inside the Lima VM ({reason}), and Luigi never replaces a backend \
         you named; set LUIGI_SANDBOX_BACKEND=auto to let Luigi choose"
    )]
    FirecrackerUnavailable {
        /// Why.
        reason: String,
    },
    /// Loopback was named; it needs no VM.
    #[error(
        "the loopback backend runs on the Mac itself and needs no Lima VM; set \
         LUIGI_SANDBOX_BACKEND=auto to use the Lima VM"
    )]
    LoopbackNeedsNoVm,
    /// `LUIGI_SANDBOX_BACKEND` is not a backend.
    #[error(transparent)]
    InvalidRequest(#[from] BackendSelectionError),
}

/// Why Firecracker cannot run inside the VM, or `None` when it can. `guest_kvm` is `None` when
/// the VM is not running, so `/dev/kvm` was not checked; nested virtualization decides then.
fn firecracker_blocker(nested: &NestedVirtualization, guest_kvm: Option<bool>) -> Option<String> {
    match (nested, guest_kvm) {
        (NestedVirtualization::Unavailable { reason }, _) => {
            Some(format!("no nested virtualization: {reason}"))
        }
        (NestedVirtualization::Available, Some(false)) => {
            Some("the Lima VM shows no /dev/kvm".to_owned())
        }
        (NestedVirtualization::Available, _) => None,
    }
}

/// Chooses the backend inside the VM.
///
/// # Errors
///
/// [`LimaBackendError`] when the choice is gVisor and `is_gvisor_in_build` is false, when a
/// named backend is not available, and for `loopback`.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::sandbox_backend::{BackendRequest, SandboxBackend};
/// use luigi_sandbox::lima::{backend_choice::choose_lima_backend, host_facts::NestedVirtualization};
///
/// let newer_mac = NestedVirtualization::Available;
/// assert_eq!(
///     choose_lima_backend(BackendRequest::Auto, &newer_mac, Some(true), false)?,
///     SandboxBackend::Firecracker
/// );
/// let older_mac = NestedVirtualization::Unavailable { reason: "Apple M1 is older than M3".to_owned() };
/// assert_eq!(choose_lima_backend(BackendRequest::Auto, &older_mac, None, true)?, SandboxBackend::Gvisor);
/// assert!(choose_lima_backend(BackendRequest::Auto, &older_mac, None, false).is_err());
/// # Ok::<(), luigi_sandbox::lima::backend_choice::LimaBackendError>(())
/// ```
pub fn choose_lima_backend(
    request: BackendRequest,
    nested: &NestedVirtualization,
    guest_kvm: Option<bool>,
    is_gvisor_in_build: bool,
) -> Result<SandboxBackend, LimaBackendError> {
    let blocker = firecracker_blocker(nested, guest_kvm);
    let gvisor = |why: String| {
        if is_gvisor_in_build {
            Ok(SandboxBackend::Gvisor)
        } else {
            Err(LimaBackendError::GvisorNotInBuild { why })
        }
    };
    match (request, blocker) {
        (BackendRequest::Named(SandboxBackend::Loopback), _) => {
            Err(LimaBackendError::LoopbackNeedsNoVm)
        }
        (BackendRequest::Named(SandboxBackend::Gvisor), _) => {
            gvisor("LUIGI_SANDBOX_BACKEND names gVisor".to_owned())
        }
        (BackendRequest::Named(SandboxBackend::Firecracker), Some(reason)) => {
            Err(LimaBackendError::FirecrackerUnavailable { reason })
        }
        (BackendRequest::Auto, Some(reason)) => gvisor(reason),
        (BackendRequest::Auto | BackendRequest::Named(SandboxBackend::Firecracker), None) => {
            Ok(SandboxBackend::Firecracker)
        }
    }
}

/// [`choose_lima_backend`] for the value of `LUIGI_SANDBOX_BACKEND`, with this build's gVisor.
///
/// # Errors
///
/// [`LimaBackendError::InvalidRequest`] for a value that is not a backend, and the errors of
/// [`choose_lima_backend`].
///
/// # Examples
///
/// ```
/// use luigi_core::execution::sandbox_backend::SandboxBackend;
/// use luigi_sandbox::lima::{backend_choice::choose_from_value, host_facts::NestedVirtualization};
///
/// let newer_mac = NestedVirtualization::Available;
/// assert_eq!(choose_from_value(None, &newer_mac, Some(true))?, SandboxBackend::Firecracker);
/// assert!(choose_from_value(Some("kata"), &newer_mac, Some(true)).is_err());
/// # Ok::<(), luigi_sandbox::lima::backend_choice::LimaBackendError>(())
/// ```
pub fn choose_from_value(
    value: Option<&str>,
    nested: &NestedVirtualization,
    guest_kvm: Option<bool>,
) -> Result<SandboxBackend, LimaBackendError> {
    let request = BackendRequest::from_environment_value(value)?;
    choose_lima_backend(request, nested, guest_kvm, GVISOR_IN_THIS_BUILD)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn older_mac() -> NestedVirtualization {
        NestedVirtualization::Unavailable {
            reason: "Apple M1 is older than M3".to_owned(),
        }
    }

    #[test]
    fn choose_auto_without_kvm_in_the_vm_falls_back_to_gvisor_or_says_it_is_missing() {
        let available = NestedVirtualization::Available;

        let in_build = choose_lima_backend(BackendRequest::Auto, &available, Some(false), true);
        let not_in_build =
            choose_lima_backend(BackendRequest::Auto, &available, Some(false), false);

        assert_eq!(in_build, Ok(SandboxBackend::Gvisor));
        assert_eq!(
            not_in_build,
            Err(LimaBackendError::GvisorNotInBuild {
                why: "the Lima VM shows no /dev/kvm".to_owned()
            })
        );
    }

    #[test]
    fn choose_auto_on_an_older_mac_without_gvisor_names_the_reason_and_the_next_step() {
        let error =
            choose_lima_backend(BackendRequest::Auto, &older_mac(), None, false).unwrap_err();

        let message = error.to_string();
        assert!(message.starts_with("no nested virtualization: Apple M1 is older than M3"));
        assert!(message.contains("the gVisor backend is not available in this build"));
        assert!(message.contains("update Luigi"));
    }

    #[test]
    fn choose_a_named_backend_never_replaces_it() {
        let named = BackendRequest::Named;
        let available = NestedVirtualization::Available;

        let firecracker_on_m1 =
            choose_lima_backend(named(SandboxBackend::Firecracker), &older_mac(), None, true);
        let firecracker_on_m4 =
            choose_lima_backend(named(SandboxBackend::Firecracker), &available, None, true);
        let gvisor_on_m4 =
            choose_lima_backend(named(SandboxBackend::Gvisor), &available, Some(true), true);
        let gvisor_missing =
            choose_lima_backend(named(SandboxBackend::Gvisor), &available, Some(true), false);
        let loopback = choose_lima_backend(named(SandboxBackend::Loopback), &available, None, true);

        assert!(matches!(
            firecracker_on_m1,
            Err(LimaBackendError::FirecrackerUnavailable { ref reason }) if reason.contains("M1")
        ));
        assert!(
            firecracker_on_m1
                .unwrap_err()
                .to_string()
                .contains("never replaces")
        );
        assert_eq!(firecracker_on_m4, Ok(SandboxBackend::Firecracker));
        assert_eq!(gvisor_on_m4, Ok(SandboxBackend::Gvisor));
        assert!(matches!(
            gvisor_missing,
            Err(LimaBackendError::GvisorNotInBuild { .. })
        ));
        assert_eq!(loopback, Err(LimaBackendError::LoopbackNeedsNoVm));
        assert!(
            loopback
                .unwrap_err()
                .to_string()
                .contains("needs no Lima VM")
        );
    }

    #[test]
    fn choose_from_value_reads_the_variable_and_uses_this_build() {
        let unknown = choose_from_value(Some("kata"), &NestedVirtualization::Available, None);
        let on_m1 = choose_from_value(Some("auto"), &older_mac(), None);

        assert!(matches!(unknown, Err(LimaBackendError::InvalidRequest(_))));
        assert_eq!(on_m1.is_ok(), GVISOR_IN_THIS_BUILD);
    }
}
