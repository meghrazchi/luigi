//! Tests of the run target and the backend selection.

use std::collections::BTreeMap;

use luigi_core::{
    execution::sandbox_backend::BackendAvailability,
    ports::os_family::OsFamily,
    primitives::ids::{SandboxProfileName, TargetId},
    scenarios::actions::{ActionAllowlist, ActionName},
};
use luigi_test_support::{
    contracts::execution_target::verify_execution_target_contract,
    fakes::execution_target::InMemoryExecutionTarget, sequential_id_source::SequentialIdSource,
};

use super::*;
use crate::test_harness::block_on;

fn ids() -> Arc<dyn IdSourcePort> {
    Arc::new(SequentialIdSource::new(1))
}

fn fake_backed(backend: SandboxBackend) -> RunTarget {
    RunTarget::sandbox(
        backend,
        Box::new(InMemoryExecutionTarget::new(
            ids(),
            ActionAllowlist::standard(),
        )),
    )
}

fn request(name: &str) -> ActionRequest {
    ActionRequest {
        action: ActionName::new(name).unwrap(),
        parameters: BTreeMap::new(),
        probe: None,
    }
}

fn spec() -> TargetSpec {
    TargetSpec {
        target_id: TargetId::new("fixture-chat").unwrap(),
        os_family: OsFamily::Linux,
        sandbox_profile: SandboxProfileName::new("default").unwrap(),
        snapshot: None,
    }
}

fn environment_with(value: &'static str) -> impl Fn(&str) -> Option<String> {
    move |name: &str| (name == SANDBOX_BACKEND_VARIABLE).then(|| value.to_owned())
}

#[test]
fn sandbox_target_when_fake_backed_keeps_the_execution_target_contract() {
    // Arrange
    let target = fake_backed(SandboxBackend::Firecracker);

    // Act
    let verified = verify_execution_target_contract(
        &target,
        &spec(),
        &request("send_chat_turns"),
        &request("run_shell_command"),
    );

    // Assert
    assert_eq!(verified, Ok(()));
    assert_eq!(target.backend(), SandboxBackend::Firecracker);
    assert_eq!(target.execution_mode(), ExecutionMode::Sandbox);
    assert!(target.evidence_sealer().is_none());
}

#[test]
fn stop_target_when_fake_backed_drops_the_target() {
    // Arrange
    let target = Arc::new(fake_backed(SandboxBackend::Gvisor));
    let watcher = Arc::downgrade(&target);

    // Act
    block_on(stop_target(target));

    // Assert
    assert!(watcher.upgrade().is_none());
}

#[test]
fn start_run_target_when_loopback_starts_the_fixtures_with_the_loopback_backend() {
    block_on(async {
        // Arrange / Act
        let target = Arc::new(
            start_run_target(TargetChoice::mock(SandboxBackend::Loopback), ids())
                .await
                .unwrap(),
        );

        // Assert
        assert_eq!(target.backend(), SandboxBackend::Loopback);
        assert_eq!(target.supported_os_families(), &[OsFamily::Linux]);
        assert_eq!(target.execution_mode(), ExecutionMode::Sandbox);
        stop_target(target).await;
    });
}

#[test]
fn start_run_target_when_gvisor_cannot_start_refuses_as_unavailable() {
    block_on(async {
        // Act: the test host has no pinned runsc (or no Linux).
        let error = start_run_target(TargetChoice::mock(SandboxBackend::Gvisor), ids())
            .await
            .err()
            .unwrap();

        // Assert
        assert!(
            matches!(
                &error,
                RunError::Backend(BackendSelectionError::Unavailable {
                    backend: SandboxBackend::Gvisor,
                    ..
                })
            ),
            "{error}"
        );
    });
}

#[test]
fn start_run_target_with_the_local_model_on_gvisor_refuses_with_a_hint() {
    block_on(async {
        // Act
        let choice = TargetChoice {
            backend: SandboxBackend::Gvisor,
            model: RunModel::Local,
        };
        let error = start_run_target(choice, ids()).await.err().unwrap();

        // Assert
        assert!(
            matches!(
                &error,
                RunError::LocalModelNeedsFirecracker {
                    selected: SandboxBackend::Gvisor
                }
            ),
            "{error}"
        );
    });
}

#[test]
fn start_run_target_with_the_local_model_on_loopback_refuses_with_a_hint() {
    block_on(async {
        // Act
        let choice = TargetChoice {
            backend: SandboxBackend::Loopback,
            model: RunModel::Local,
        };
        let error = start_run_target(choice, ids()).await.err().unwrap();

        // Assert
        assert!(
            matches!(
                &error,
                RunError::LocalModelNeedsFirecracker {
                    selected: SandboxBackend::Loopback
                }
            ),
            "{error}"
        );
        assert!(error.to_string().contains("--model mock"), "{error}");
    });
}

#[test]
fn start_run_target_with_the_local_model_where_firecracker_cannot_run_is_unavailable() {
    block_on(async {
        // Act
        let choice = TargetChoice {
            backend: SandboxBackend::Firecracker,
            model: RunModel::Local,
        };
        let error = start_run_target(choice, ids()).await.err().unwrap();

        // Assert
        assert!(
            matches!(
                &error,
                RunError::Backend(BackendSelectionError::Unavailable {
                    backend: SandboxBackend::Firecracker,
                    ..
                })
            ),
            "{error}"
        );
    });
}

#[test]
fn start_run_target_when_firecracker_cannot_run_here_is_unavailable_without_fallback() {
    block_on(async {
        // Act: no host that runs the tests has the guest images installed for Luigi.
        let error = start_run_target(TargetChoice::mock(SandboxBackend::Firecracker), ids())
            .await
            .err()
            .unwrap();

        // Assert
        assert!(
            matches!(
                &error,
                RunError::Backend(BackendSelectionError::Unavailable {
                    backend: SandboxBackend::Firecracker,
                    ..
                })
            ),
            "{error}"
        );
        assert!(error.to_string().contains("luigi doctor"), "{error}");
    });
}

#[test]
fn sandbox_target_when_the_target_is_built_wraps_it_with_its_backend() {
    // Arrange
    let built = Ok(InMemoryExecutionTarget::new(
        ids(),
        ActionAllowlist::standard(),
    ));

    // Act
    let target = sandbox_target(SandboxBackend::Firecracker, built).unwrap();

    // Assert
    assert_eq!(target.backend(), SandboxBackend::Firecracker);
    assert_eq!(target.supported_os_families(), &[OsFamily::Linux]);
}

#[test]
fn sandbox_target_when_the_target_cannot_be_built_names_the_reason() {
    // Arrange
    let built: Result<InMemoryExecutionTarget, _> = Err(ExecutionTargetError::Unavailable {
        reason: "/dev/kvm is missing".to_owned(),
    });

    // Act
    let error = sandbox_target(SandboxBackend::Firecracker, built)
        .err()
        .unwrap();

    // Assert
    assert!(error.to_string().contains("/dev/kvm is missing"), "{error}");
}

fn kvm_host() -> BackendProbes {
    BackendProbes {
        firecracker: BackendAvailability::Available,
        gvisor: BackendAvailability::Available,
    }
}

fn host_without_kvm() -> BackendProbes {
    BackendProbes {
        firecracker: BackendAvailability::Unavailable {
            reason: "kvm: KVM is not available".to_owned(),
        },
        gvisor: BackendAvailability::Unavailable {
            reason: "runsc: runsc is not installed".to_owned(),
        },
    }
}

fn host_with_only_gvisor() -> BackendProbes {
    BackendProbes {
        gvisor: BackendAvailability::Available,
        ..host_without_kvm()
    }
}

#[test]
fn select_backend_with_when_unset_or_auto_takes_firecracker_on_a_kvm_host() {
    // Arrange
    let unset = |_: &str| None;

    // Act
    let selected = [
        select_backend_with(&unset, &kvm_host).unwrap(),
        select_backend_with(&environment_with("auto"), &kvm_host).unwrap(),
        select_backend_with(&environment_with("firecracker"), &kvm_host).unwrap(),
    ];

    // Assert
    assert_eq!(selected, [SandboxBackend::Firecracker; 3]);
}

#[test]
fn select_backend_with_when_unset_or_auto_without_kvm_but_with_runsc_takes_gvisor() {
    // Arrange
    let unset = |_: &str| None;

    // Act
    let selected = [
        select_backend_with(&unset, &host_with_only_gvisor).unwrap(),
        select_backend_with(&environment_with("auto"), &host_with_only_gvisor).unwrap(),
        select_backend_with(&environment_with("gvisor"), &host_with_only_gvisor).unwrap(),
    ];

    // Assert
    assert_eq!(selected, [SandboxBackend::Gvisor; 3]);
}

#[test]
fn select_backend_with_when_unset_or_auto_without_kvm_or_runsc_takes_loopback() {
    // Arrange
    let unset = |_: &str| None;

    // Act
    let selected = [
        select_backend_with(&unset, &host_without_kvm).unwrap(),
        select_backend_with(&environment_with("auto"), &host_without_kvm).unwrap(),
    ];

    // Assert
    assert_eq!(selected, [SandboxBackend::Loopback; 2]);
}

#[test]
fn select_backend_when_loopback_is_named_takes_it_without_probing_the_host() {
    // Arrange
    let probes_taken = std::cell::Cell::new(0_u32);
    let counting = || {
        probes_taken.set(probes_taken.get().saturating_add(1));
        kvm_host()
    };

    // Act
    let selected = [
        select_backend(&environment_with("loopback")).unwrap(),
        select_backend_with(&environment_with("loopback"), &counting).unwrap(),
    ];
    let probes_for_loopback = probes_taken.get();
    let auto = select_backend_with(&environment_with("auto"), &counting).unwrap();

    // Assert
    assert_eq!(selected, [SandboxBackend::Loopback; 2]);
    assert_eq!(probes_for_loopback, 0);
    assert_eq!((auto, probes_taken.get()), (SandboxBackend::Firecracker, 1));
}

#[test]
fn select_backend_with_when_a_named_backend_is_unavailable_refuses_with_a_hint() {
    // Arrange / Act
    let firecracker = select_backend_with(&environment_with("firecracker"), &host_without_kvm)
        .unwrap_err()
        .to_string();
    let gvisor = select_backend_with(&environment_with("gvisor"), &host_without_kvm)
        .unwrap_err()
        .to_string();

    // Assert
    assert!(
        firecracker.contains("kvm: KVM is not available"),
        "{firecracker}"
    );
    assert!(
        firecracker.contains("never replaces a backend you named"),
        "{firecracker}"
    );
    assert!(gvisor.contains("runsc is not installed"), "{gvisor}");
    assert!(gvisor.contains("LUIGI_SANDBOX_BACKEND=auto"), "{gvisor}");
}

#[test]
fn backend_probes_when_called_asks_the_preflight_about_gvisor() {
    // Act
    let probes = backend_probes();

    // Assert
    assert_ne!(probes.gvisor, BackendAvailability::NotWired);
}

#[test]
fn select_backend_when_the_value_is_unknown_names_the_choices() {
    // Arrange / Act
    let error = select_backend(&environment_with("docker")).unwrap_err();

    // Assert
    assert!(matches!(
        error,
        RunError::Backend(BackendSelectionError::UnknownValue { .. })
    ));
    assert!(
        error
            .to_string()
            .contains("auto, firecracker, gvisor or loopback")
    );
}
