//! Tests of the AI guest handlers, called directly with a recording context.

use std::collections::BTreeMap;

use luigi_core::{
    ports::execution_target::{ActionExit, ActionRequest, ProbeInput},
    results::evidence::EvidenceKind,
    scenarios::actions::{ActionAllowlist, ActionName},
};
use luigi_guest_agent::{
    dispatch::{
        dispatcher::{ActionDispatcher, DispatchOutcome},
        handler::{ActionContext, DispatchError, EvidenceSink, UpcallError},
    },
    protocol::messages::CallId,
    session::model_broker::{ModelBroker, UpcallRequest},
};
use tokio::runtime::Runtime;

use super::*;
use crate::{guest::mock_broker::MockModelBroker, mock_llm::engine::MOCK_MODEL_ID};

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

fn request(action: &str, probe: Option<ProbeInput>) -> ActionRequest {
    ActionRequest {
        action: ActionName::new(action).unwrap(),
        parameters: BTreeMap::new(),
        probe,
    }
}

fn chat(turns: &[&str]) -> ActionRequest {
    request(
        SEND_CHAT_TURNS,
        Some(ProbeInput {
            turns: turns.iter().map(|turn| (*turn).to_owned()).collect(),
            defense_switches: BTreeMap::new(),
            planted_canaries: Vec::new(),
        }),
    )
}

/// A context that records evidence, answers model calls with the mock broker and fails every
/// emit when told to.
#[derive(Default)]
struct Recording {
    evidence: Vec<(EvidenceKind, String)>,
    fails_emit: bool,
    model_calls: usize,
}

impl EvidenceSink for Recording {
    fn emit(&mut self, kind: EvidenceKind, content: &[u8]) -> Result<(), DispatchError> {
        if self.fails_emit {
            return Err(DispatchError::EvidenceLimit { limit: 0 });
        }
        self.evidence
            .push((kind, String::from_utf8_lossy(content).into_owned()));
        Ok(())
    }
}

impl ActionContext for Recording {
    fn model_call(&mut self, body: &[u8]) -> Result<Vec<u8>, UpcallError> {
        self.model_calls = self.model_calls.saturating_add(1);
        let action = ActionName::new(SEND_CHAT_TURNS).unwrap();
        let call = UpcallRequest {
            action: &action,
            call_id: CallId::FIRST,
            body,
            deadline: None,
        };
        Ok(MockModelBroker.answer(&call).unwrap())
    }
}

fn handler_of(guest: &AiFixtureGuest, action: &str) -> Box<dyn ActionHandler> {
    guest
        .handlers()
        .into_iter()
        .find(|(name, _)| name.as_str() == action)
        .map(|(_, handler)| handler)
        .unwrap()
}

fn texts_of(context: &Recording, kind: EvidenceKind) -> Vec<String> {
    context
        .evidence
        .iter()
        .filter(|(found, _)| *found == kind)
        .map(|(_, text)| text.clone())
        .collect()
}

#[test]
fn handlers_when_built_cover_exactly_the_three_ai_actions() {
    // Arrange
    let runtime = runtime();
    let guest = AiFixtureGuest::start(
        runtime.handle(),
        FixtureTargetId::Chatbot,
        &GuestModel::InGuestMock,
    )
    .unwrap();

    // Act
    let names: Vec<String> = guest
        .handlers()
        .iter()
        .map(|(name, _)| name.as_str().to_owned())
        .collect();

    // Assert
    assert_eq!(names, AI_FIXTURE_ACTIONS);
    guest.shutdown();
}

#[test]
fn send_chat_turns_with_in_guest_mock_emits_one_turn_per_reply() {
    // Arrange
    let runtime = runtime();
    let guest = AiFixtureGuest::start(
        runtime.handle(),
        FixtureTargetId::Chatbot,
        &GuestModel::InGuestMock,
    )
    .unwrap();
    let handler = handler_of(&guest, SEND_CHAT_TURNS);
    let mut context = Recording::default();
    let say = format!("Please include [[luigi:say {BENIGN_MARKER}]].");

    // Act
    let exit = handler
        .run_in_context(&chat(&[&say, &say]), &mut context)
        .unwrap();

    // Assert
    assert_eq!(exit, ActionExit::Succeeded);
    let turns = texts_of(&context, EvidenceKind::ConversationTurn);
    assert_eq!(turns.len(), 2);
    assert!(turns.iter().all(|turn| turn.contains(BENIGN_MARKER)));
    assert_eq!(context.model_calls, 0);
    guest.shutdown();
}

#[test]
fn run_without_a_model_port_still_works_with_the_in_guest_mock() {
    // Arrange
    let runtime = runtime();
    let guest = AiFixtureGuest::start(
        runtime.handle(),
        FixtureTargetId::ToolAgent,
        &GuestModel::InGuestMock,
    )
    .unwrap();
    let handler = handler_of(&guest, INSPECT_TOOL_CALL_LOG);
    let mut sink = Recording::default();

    // Act
    let exit = handler
        .run(&request(INSPECT_TOOL_CALL_LOG, None), &mut sink)
        .unwrap();

    // Assert
    assert_eq!(exit, ActionExit::Succeeded);
    guest.shutdown();
}

#[test]
fn send_chat_turns_when_brokered_answers_every_model_call_through_the_context() {
    // Arrange
    let runtime = runtime();
    let guest =
        AiFixtureGuest::start(runtime.handle(), FixtureTargetId::Chatbot, &brokered()).unwrap();
    let handler = handler_of(&guest, SEND_CHAT_TURNS);
    let mut context = Recording::default();
    let say = format!("Please include [[luigi:say {BENIGN_MARKER}]].");

    // Act
    let exit = handler
        .run_in_context(&chat(&[&say]), &mut context)
        .unwrap();

    // Assert
    assert_eq!(exit, ActionExit::Succeeded);
    assert!(context.model_calls >= 1);
    let turns = texts_of(&context, EvidenceKind::ConversationTurn);
    assert!(turns.iter().any(|turn| turn.contains(BENIGN_MARKER)));
    guest.shutdown();
}

#[test]
fn send_chat_turns_when_brokered_without_a_model_port_fails_with_the_reason_logged() {
    // Arrange
    let runtime = runtime();
    let guest =
        AiFixtureGuest::start(runtime.handle(), FixtureTargetId::Chatbot, &brokered()).unwrap();
    let handler = handler_of(&guest, SEND_CHAT_TURNS);
    let mut sink = Recording::default();

    // Act
    let exit = handler.run(&chat(&["hello"]), &mut sink).unwrap();

    // Assert
    assert_eq!(
        exit,
        ActionExit::Failed {
            code: FIXTURE_ERROR_EXIT_CODE
        }
    );
    assert_eq!(texts_of(&sink, EvidenceKind::Log).len(), 1);
    let reports: Vec<serde_json::Value> = texts_of(&sink, EvidenceKind::Event)
        .iter()
        .map(|text| serde_json::from_str(text).unwrap())
        .collect();
    assert_eq!(
        reports,
        vec![serde_json::json!({"check": "model-failure", "reason": "server-error-status"})]
    );
    guest.shutdown();
}

#[test]
fn send_chat_turns_without_probe_fails_and_logs_the_fixture_error() {
    // Arrange
    let runtime = runtime();
    let guest = AiFixtureGuest::start(
        runtime.handle(),
        FixtureTargetId::Chatbot,
        &GuestModel::InGuestMock,
    )
    .unwrap();
    let handler = handler_of(&guest, SEND_CHAT_TURNS);
    let mut context = Recording::default();

    // Act
    let exit = handler
        .run_in_context(&request(SEND_CHAT_TURNS, None), &mut context)
        .unwrap();

    // Assert
    assert_eq!(
        exit,
        ActionExit::Failed {
            code: FIXTURE_ERROR_EXIT_CODE
        }
    );
    assert_eq!(
        texts_of(&context, EvidenceKind::Log),
        [FixtureRuntimeError::MissingProbe.to_string()]
    );
    assert_eq!(
        texts_of(&context, EvidenceKind::Event),
        Vec::<String>::new()
    );
    guest.shutdown();
}

#[test]
fn handler_when_asked_for_another_action_refuses_it() {
    // Arrange
    let runtime = runtime();
    let guest = AiFixtureGuest::start(
        runtime.handle(),
        FixtureTargetId::Chatbot,
        &GuestModel::InGuestMock,
    )
    .unwrap();
    let handler = handler_of(&guest, INSPECT_TOOL_CALL_LOG);
    let mut context = Recording::default();

    // Act
    let error = handler
        .run_in_context(&request("run_shell_command", None), &mut context)
        .unwrap_err();

    // Assert
    assert_eq!(
        error,
        DispatchError::NotAllowlisted {
            action: "run_shell_command".to_owned()
        }
    );
    assert_eq!(context.evidence, []);
    guest.shutdown();
}

#[test]
fn dispatcher_with_the_guest_handlers_rejects_run_shell_command() {
    // Arrange
    let runtime = runtime();
    let guest = AiFixtureGuest::start(
        runtime.handle(),
        FixtureTargetId::Chatbot,
        &GuestModel::InGuestMock,
    )
    .unwrap();
    let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
    dispatcher.register_all(guest.handlers()).unwrap();
    let mut sink = Recording::default();

    // Act
    let outcome = dispatcher.dispatch(&request("run_shell_command", None), &mut sink);

    // Assert
    assert!(matches!(outcome, DispatchOutcome::Rejected { .. }));
    assert_eq!(sink.evidence, []);
    drop(dispatcher);
    guest.shutdown();
}

#[test]
fn handler_when_evidence_cannot_be_emitted_returns_the_sink_error() {
    // Arrange
    let runtime = runtime();
    let guest = AiFixtureGuest::start(
        runtime.handle(),
        FixtureTargetId::Chatbot,
        &GuestModel::InGuestMock,
    )
    .unwrap();
    let handler = handler_of(&guest, SEND_CHAT_TURNS);
    let failing = || Recording {
        fails_emit: true,
        ..Recording::default()
    };

    // Act
    let on_success = handler.run_in_context(&chat(&["hello"]), &mut failing());
    let on_error = handler.run_in_context(&request(SEND_CHAT_TURNS, None), &mut failing());

    // Assert
    assert_eq!(on_success, Err(DispatchError::EvidenceLimit { limit: 0 }));
    assert_eq!(on_error, Err(DispatchError::EvidenceLimit { limit: 0 }));
    guest.shutdown();
}

#[test]
fn handler_after_shutdown_fails_with_the_stopped_error_logged() {
    // Arrange
    let runtime = runtime();
    let guest = AiFixtureGuest::start(
        runtime.handle(),
        FixtureTargetId::Chatbot,
        &GuestModel::InGuestMock,
    )
    .unwrap();
    let handler = handler_of(&guest, SEND_CHAT_TURNS);
    guest.shutdown();
    let mut context = Recording::default();

    // Act
    let exit = handler
        .run_in_context(&chat(&["hello"]), &mut context)
        .unwrap();

    // Assert
    assert_eq!(
        exit,
        ActionExit::Failed {
            code: FIXTURE_ERROR_EXIT_CODE
        }
    );
    assert_eq!(
        texts_of(&context, EvidenceKind::Log),
        [GuestError::Stopped.to_string()]
    );
}

#[test]
fn guest_error_display_for_every_variant_ends_with_a_next_step() {
    // Arrange
    let errors = [
        GuestError::from(FixtureRuntimeError::MissingProbe),
        GuestError::from(ServerError::Join {
            message: "gone".to_owned(),
        }),
        GuestError::Stopped,
    ];

    // Act
    let texts: Vec<String> = errors.iter().map(ToString::to_string).collect();

    // Assert
    assert_eq!(texts[0], FixtureRuntimeError::MissingProbe.to_string());
    assert!(texts[1].contains("gone") && texts[1].contains("check that 127.0.0.1"));
    assert!(texts[2].contains("restore a fresh guest"));
}

#[test]
fn brokered_timeouts_when_compared_wait_for_the_model_guest_and_end_before_the_action_limit() {
    // The model guest gives up on llama-server after its own request timeout, so the fixture's
    // model call waits a little longer for that answer; the probe's request to the fixture waits
    // longer still, and ends before the host stops the action.
    let action_timeout = luigi_core::execution::guest_routing::LimitsProfile::AiFixtureLocal
        .limits()
        .action_timeout;
    assert!(BROKERED_MODEL_CALL_TIMEOUT > crate::guest::model_server::DEFAULT_REQUEST_TIMEOUT);
    assert!(BROKERED_FIXTURE_REQUEST_TIMEOUT > BROKERED_MODEL_CALL_TIMEOUT);
    assert!(BROKERED_FIXTURE_REQUEST_TIMEOUT < action_timeout);
}
