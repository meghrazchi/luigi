//! Tests of the run target and the backend selection.

use std::collections::BTreeMap;

use luigi_core::{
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
            start_run_target(SandboxBackend::Loopback, ids())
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
fn start_run_target_when_the_backend_is_not_wired_refuses_without_fallback() {
    block_on(async {
        for backend in [SandboxBackend::Firecracker, SandboxBackend::Gvisor] {
            // Act
            let error = start_run_target(backend, ids()).await.err().unwrap();

            // Assert
            assert!(
                matches!(
                    &error,
                    RunError::Backend(BackendSelectionError::NotWired { backend: refused })
                        if *refused == backend
                ),
                "{error}"
            );
        }
    });
}

#[test]
fn select_backend_when_unset_auto_or_loopback_takes_loopback() {
    // Arrange
    let unset = |_: &str| None;

    // Act
    let selected = [
        select_backend(&unset).unwrap(),
        select_backend(&environment_with("auto")).unwrap(),
        select_backend(&environment_with("loopback")).unwrap(),
    ];

    // Assert
    assert_eq!(selected, [SandboxBackend::Loopback; 3]);
}

#[test]
fn select_backend_when_an_unwired_backend_is_named_refuses_with_a_hint() {
    // Arrange / Act
    let errors = ["firecracker", "gvisor"].map(|value| {
        select_backend(&environment_with(value))
            .unwrap_err()
            .to_string()
    });

    // Assert
    for message in errors {
        assert!(message.contains("not wired into runs yet"), "{message}");
        assert!(message.contains("LUIGI_SANDBOX_BACKEND=auto"), "{message}");
    }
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
