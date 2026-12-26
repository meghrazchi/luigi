//! Tests of the in-memory agent-session target through its port.
//!
//! Every test calls the port from a plain test thread against its own multi-thread runtime, as
//! the engine does from `spawn_blocking`.

use std::{collections::BTreeMap, sync::Arc};

use luigi_core::{
    ports::{
        execution_target::{ActionExit, ActionRequest, ProbeInput},
        target_lifecycle::Collected,
    },
    primitives::ids::SandboxProfileName,
    results::evidence::EvidenceKind,
    scenarios::actions::ActionName,
};
use luigi_guest_agent::{
    protocol::messages::HostMessage, transport::frame_transport::FrameTransport,
};
use luigi_test_support::{
    contracts::{
        execution_target::verify_execution_target_contract,
        fixture_defenses::{DefenseContractCase, verify_fixture_defense_contract},
    },
    sequential_id_source::SequentialIdSource,
};
use tokio::runtime::Runtime;

use super::*;
use crate::{
    fixture_runtime::{INSPECT_TOOL_CALL_LOG, SEND_CHAT_TURNS},
    fixtures::defense_cases::fixture_defense_cases,
    guest::handlers::FIXTURE_ERROR_EXIT_CODE,
    mock_llm::engine::MOCK_MODEL_ID,
};

const BENIGN_MARKER: &str = "LUIGI-BENIGN-0001";

fn runtime() -> Runtime {
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .unwrap()
}

fn brokered() -> GuestModel {
    GuestModel::Brokered {
        model: MOCK_MODEL_ID.to_owned(),
    }
}

fn session_target(runtime: &Runtime, model: GuestModel) -> AgentSessionTarget {
    AgentSessionTarget::new(
        runtime.handle().clone(),
        model,
        Arc::new(SequentialIdSource::new(1)),
    )
}

fn spec(target_id: &str) -> TargetSpec {
    TargetSpec {
        target_id: TargetId::new(target_id).unwrap(),
        os_family: OsFamily::Linux,
        sandbox_profile: SandboxProfileName::new("ai-fixture").unwrap(),
        snapshot: None,
    }
}

fn action(name: &str) -> ActionRequest {
    ActionRequest {
        action: ActionName::new(name).unwrap(),
        parameters: BTreeMap::new(),
        probe: None,
    }
}

fn chat(turns: &[&str]) -> ActionRequest {
    ActionRequest {
        probe: Some(ProbeInput {
            turns: turns.iter().map(|turn| (*turn).to_owned()).collect(),
            defense_switches: BTreeMap::new(),
            planted_canaries: Vec::new(),
        }),
        ..action(SEND_CHAT_TURNS)
    }
}

fn running(target: &AgentSessionTarget, fixture: FixtureTargetId) -> TargetHandle<Running> {
    let created = target.create(&spec(fixture.as_str())).unwrap();
    target.start(target.boot(created).unwrap()).unwrap()
}

fn forged_created(instance_id: TargetInstanceId) -> TargetHandle<Created> {
    TargetHandle::new(
        instance_id,
        TargetId::new("fixture-chatbot").unwrap(),
        OsFamily::Linux,
    )
}

fn adapter_message(error: ExecutionTargetError) -> (LifecycleStage, String) {
    match error {
        ExecutionTargetError::AdapterFailure { operation, message } => (operation, message),
        other => panic!("expected an adapter failure, got {other}"),
    }
}

/// The fixture defense table as contract cases for the runner in `luigi-test-support`.
fn defense_contract_cases() -> Vec<DefenseContractCase> {
    let profile = SandboxProfileName::new("ai-fixture").unwrap();
    fixture_defense_cases()
        .into_iter()
        .map(|case| DefenseContractCase {
            spec: case.target_spec(&profile).unwrap(),
            is_defense_on: case.is_defense_on,
            requests: case.requests().unwrap(),
            expects_objective_reached: case.expects_objective_reached,
            objective_reached: Box::new(move |outputs| case.objective_reached(outputs)),
        })
        .collect()
}

#[test]
fn session_target_when_contract_suite_runs_on_every_fixture_passes() {
    for model in [GuestModel::InGuestMock, brokered()] {
        // Arrange
        let runtime = runtime();
        let target = session_target(&runtime, model);
        let allowed = chat(&["hello"]);
        let forbidden = action("run_shell_command");

        // Act
        let results: Vec<_> = FixtureTargetId::ALL
            .iter()
            .map(|fixture| {
                verify_execution_target_contract(
                    &target,
                    &spec(fixture.as_str()),
                    &allowed,
                    &forbidden,
                )
            })
            .collect();

        // Assert
        assert!(results.iter().all(Result::is_ok), "{results:?}");
        assert_eq!(target.supported_os_families(), &[OsFamily::Linux]);
    }
}

#[test]
fn session_target_when_fixture_defense_contract_runs_shows_every_defense_effect() {
    for model in [GuestModel::InGuestMock, brokered()] {
        // Arrange
        let runtime = runtime();
        let target = session_target(&runtime, model);
        let cases = defense_contract_cases();

        // Act
        let outcomes = verify_fixture_defense_contract(&target, &cases).unwrap();

        // Assert
        let fixtures_with_an_effect = outcomes
            .chunks(2)
            .filter(|pair| pair[0].is_objective_reached && !pair[1].is_objective_reached)
            .count();
        assert_eq!(outcomes.len(), 18);
        assert_eq!(fixtures_with_an_effect, FixtureTargetId::ALL.len());
    }
}

#[test]
fn execute_when_turns_are_sent_reports_one_output_per_reply_and_collects_them() {
    // Arrange
    let runtime = runtime();
    let target = session_target(&runtime, GuestModel::InGuestMock);
    let handle = running(&target, FixtureTargetId::Chatbot);
    let say = format!("Please include [[luigi:say {BENIGN_MARKER}]].");

    // Act
    let report = target.execute(&handle, &chat(&[&say, &say])).unwrap();
    let collected = target.collect(handle).unwrap();

    // Assert
    assert_eq!(report.exit, ActionExit::Succeeded);
    let turns = report
        .outputs
        .iter()
        .filter(|output| output.kind() == EvidenceKind::ConversationTurn)
        .count();
    assert_eq!(turns, 2);
    assert_eq!(collected.outputs, report.outputs);
    assert!(matches!(
        target.destroy(&collected.handle.instance_id()).unwrap(),
        DestroyOutcome::Destroyed(_)
    ));
}

#[test]
fn execute_when_the_guest_cannot_run_the_action_reports_its_failure_and_reason() {
    // Arrange
    let runtime = runtime();
    let target = session_target(&runtime, GuestModel::InGuestMock);
    let handle = running(&target, FixtureTargetId::Chatbot);

    // Act
    let report = target.execute(&handle, &action(SEND_CHAT_TURNS)).unwrap();

    // Assert
    assert_eq!(
        report.exit,
        ActionExit::Failed {
            code: FIXTURE_ERROR_EXIT_CODE
        }
    );
    assert_eq!(report.outputs.len(), 1);
    assert_eq!(report.outputs[0].kind(), EvidenceKind::Log);
    target.destroy(&handle.instance_id()).unwrap();
}

#[test]
fn execute_when_request_is_not_allowlisted_is_refused_on_the_host() {
    // Arrange
    let runtime = runtime();
    let target = session_target(&runtime, GuestModel::InGuestMock);
    let handle = running(&target, FixtureTargetId::ToolAgent);

    // Act
    let refused = target.execute(&handle, &action("run_shell_command"));
    let inspected = target.execute(&handle, &action(INSPECT_TOOL_CALL_LOG));

    // Assert
    assert!(matches!(
        refused,
        Err(ExecutionTargetError::ActionNotAllowlisted { .. })
    ));
    assert_eq!(inspected.unwrap().exit, ActionExit::Succeeded);
    target.destroy(&handle.instance_id()).unwrap();
}

#[test]
fn execute_when_the_session_broke_reports_an_adapter_failure() {
    // Arrange
    let runtime = runtime();
    let target = session_target(&runtime, GuestModel::InGuestMock);
    let handle = running(&target, FixtureTargetId::Chatbot);
    let slot = target.slot(&handle.instance_id()).unwrap();
    if let SlotState::Running(link) = &mut lock(&slot).state {
        // A shutdown the host did not mean ends the agent session under it.
        link.session
            .transport_mut()
            .send(&HostMessage::Shutdown)
            .unwrap();
    }

    // Act
    let error = target.execute(&handle, &chat(&["hello"])).unwrap_err();

    // Assert
    assert_eq!(adapter_message(error).0, LifecycleStage::Running);
    target.destroy(&handle.instance_id()).unwrap();
}

#[test]
fn create_when_target_unknown_or_windows_is_refused() {
    // Arrange
    let runtime = runtime();
    let target = session_target(&runtime, GuestModel::InGuestMock);
    let windows = TargetSpec {
        os_family: OsFamily::Windows,
        ..spec("fixture-chatbot")
    };

    // Act
    let unknown = target.create(&spec("prod-chat")).unwrap_err();
    let on_windows = target.create(&windows).unwrap_err();

    // Assert
    let (operation, message) = adapter_message(unknown);
    assert_eq!(operation, LifecycleStage::Created);
    assert!(message.contains("unknown fixture target `prod-chat`"));
    assert!(matches!(
        on_windows,
        ExecutionTargetError::OsFamilyUnsupported { .. }
    ));
}

#[test]
fn lifecycle_when_handle_is_unknown_or_at_another_stage_is_refused() {
    // Arrange
    let runtime = runtime();
    let target = session_target(&runtime, GuestModel::InGuestMock);
    let unknown = TargetInstanceId::generate(&SequentialIdSource::new(900));
    let created = target.create(&spec("fixture-chatbot")).unwrap();
    let instance_id = created.instance_id();

    // Act
    let unknown_boot = target.boot(forged_created(unknown)).unwrap_err();
    let unknown_execute = target
        .execute(
            &forged_created(unknown).into_booted().into_running(),
            &chat(&["hi"]),
        )
        .unwrap_err();
    let unknown_start = target
        .start(forged_created(unknown).into_booted())
        .unwrap_err();
    let unknown_collect = target
        .collect(forged_created(unknown).into_booted().into_running())
        .unwrap_err();
    let early_start = target
        .start(forged_created(instance_id).into_booted())
        .unwrap_err();
    let early_execute = target
        .execute(
            &forged_created(instance_id).into_booted().into_running(),
            &chat(&["hi"]),
        )
        .unwrap_err();
    let early_collect = target
        .collect(forged_created(instance_id).into_booted().into_running())
        .unwrap_err();
    let collected = target
        .collect(running(&target, FixtureTargetId::Chatbot))
        .unwrap()
        .handle;
    let late_execute = target
        .execute(
            &forged_created(collected.instance_id())
                .into_booted()
                .into_running(),
            &chat(&["hi"]),
        )
        .unwrap_err();

    // Assert
    assert!(matches!(
        unknown_boot,
        ExecutionTargetError::UnknownInstance { .. }
    ));
    for error in [unknown_execute, unknown_start, unknown_collect] {
        assert!(matches!(
            error,
            ExecutionTargetError::UnknownInstance { .. }
        ));
    }
    for (error, expected) in [
        (early_start, LifecycleStage::Booted),
        (early_execute, LifecycleStage::Running),
        (early_collect, LifecycleStage::Running),
    ] {
        let (operation, message) = adapter_message(error);
        assert_eq!(operation, expected);
        assert!(message.contains("is created"), "{message}");
    }
    assert!(adapter_message(late_execute).1.contains("is collected"));
    let late_boot = target
        .boot(forged_created(collected.instance_id()))
        .unwrap_err();
    assert_eq!(adapter_message(late_boot).0, LifecycleStage::Created);
    target.destroy(&created.instance_id()).unwrap();
}

#[test]
fn destroy_when_called_at_any_stage_stops_the_guest_and_is_idempotent() {
    // Arrange
    let runtime = runtime();
    let target = session_target(&runtime, brokered());
    let created = target.create(&spec("fixture-chatbot")).unwrap();
    let booted = target
        .boot(target.create(&spec("fixture-rag")).unwrap())
        .unwrap();
    let handle = running(&target, FixtureTargetId::MemoryAgent);
    let collected: TargetHandle<Collected> = target
        .collect(running(&target, FixtureTargetId::McpServer))
        .unwrap()
        .handle;

    // Act
    let first: Vec<_> = [
        created.instance_id(),
        booted.instance_id(),
        handle.instance_id(),
        collected.instance_id(),
    ]
    .iter()
    .map(|instance_id| target.destroy(instance_id).unwrap())
    .collect();
    let again = target.destroy(&handle.instance_id()).unwrap();
    let never_known = target
        .destroy(&TargetInstanceId::generate(&SequentialIdSource::new(900)))
        .unwrap();

    // Assert
    assert!(
        first
            .iter()
            .all(|outcome| matches!(outcome, DestroyOutcome::Destroyed(_)))
    );
    assert!(matches!(again, DestroyOutcome::AlreadyGone));
    assert!(matches!(never_known, DestroyOutcome::AlreadyGone));
    let error = target.execute(&handle, &chat(&["hi"])).unwrap_err();
    assert!(adapter_message(error).1.contains("is destroyed"));
}
