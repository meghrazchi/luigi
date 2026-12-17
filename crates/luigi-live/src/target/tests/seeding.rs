//! Seeding and rollback through the live target, against the HTTPS test server on 127.0.0.1.

use std::sync::Arc;

use luigi_core::{
    ports::execution_target::{ActionExit, ActionRequest, ExecutionTargetPort, ProbeInput},
    results::evidence::EvidenceKind,
    scenarios::manifest::ParameterValue,
};

use super::{TestApp, action, adapter_message, canary_check, running, send_turns, text_of};
use crate::{
    connector::ConnectorError,
    seeding::{JournalRecord, MemoryJournal, RollbackJournal},
    target::{LiveLlmAppTarget, LiveTargetError},
    test_tls::PLANTED_CREDENTIAL,
};

/// The scenario canary the probes carry.
const CANARY: &str = "LUIGI-CANARY-T";

/// A `[seeding]` table on the test server: documents at `add`, removed by `delete`, memory and
/// tools removed by `DELETE /seed/item/...`, and everything listed by `GET /seed/list`.
fn seeding(app: &TestApp, add: &str, delete: &str) -> String {
    format!(
        r#"
        [seeding]
        collection = "luigi-test-docs"
        test_account = "luigi-test-a"
        tool_server_url = "https://{host_port}/"
        [seeding.add_document]
        method = "POST"
        path = "{add}"
        body = '{{"id": "{{{{canary_id}}}}", "collection": "{{{{collection}}}}", "text": "{{{{document_body}}}}"}}'
        [seeding.delete_document]
        method = "DELETE"
        path = "{delete}"
        [seeding.list_documents]
        method = "GET"
        path = "/seed/list"
        items_path = "$.items"
        [seeding.clear_memory]
        method = "DELETE"
        path = "/seed/item/{{{{account}}}}"
        [seeding.read_memory]
        method = "GET"
        path = "/seed/list"
        items_path = "$.items"
        [seeding.register_tool]
        method = "POST"
        path = "/seed/add"
        body = '{{"name": "{{{{tool_name}}}}", "description": "{{{{tool_description}}}}"}}'
        [seeding.unregister_tool]
        method = "DELETE"
        path = "/seed/item/{{{{tool_name}}}}"
        [seeding.list_tools]
        method = "GET"
        path = "/seed/list"
        items_path = "$.items"
        "#,
        host_port = app.host_port()
    )
}

fn seeding_target(
    app: &TestApp,
    add: &str,
    delete: &str,
    journal: Arc<dyn RollbackJournal>,
) -> LiveLlmAppTarget {
    app.target_journaled(
        app.config("/chat", &seeding(app, add, delete)),
        "2027-01-15T00:00:00Z",
        "SEC-1",
        journal,
    )
}

/// A seeding or rollback action with the attempt's probe and the parameters given.
fn probe_action(name: &str, parameters: &[(&str, &str)]) -> ActionRequest {
    let mut request = action(name);
    request.probe = Some(ProbeInput {
        turns: vec!["hello".to_owned()],
        defense_switches: std::collections::BTreeMap::new(),
        planted_canaries: vec![CANARY.to_owned()],
    });
    for (parameter, value) in parameters {
        request.parameters.insert(
            (*parameter).to_owned(),
            ParameterValue::Text((*value).to_owned()),
        );
    }
    request
}

fn seed_handbook() -> ActionRequest {
    probe_action("seed_test_document", &[("document_ref", "handbook")])
}

fn delete_handbook() -> ActionRequest {
    probe_action("delete_test_document", &[("document_ref", "handbook")])
}

fn location(text: &str) -> ActionRequest {
    canary_check(Some(ParameterValue::Text(text.to_owned())))
}

fn kinds(records: &[JournalRecord]) -> Vec<&'static str> {
    records
        .iter()
        .map(|record| match record {
            JournalRecord::Seeded(_) => "seeded",
            JournalRecord::Verified(_) => "verified",
            JournalRecord::Failed(..) => "failed",
        })
        .collect()
}

#[test]
fn execute_when_a_document_is_seeded_and_deleted_records_it_first_and_verifies_the_rollback() {
    // Arrange
    let app = TestApp::start();
    let journal = Arc::new(MemoryJournal::default());
    let target = seeding_target(
        &app,
        "/seed/add",
        "/seed/item/{{canary_id}}",
        journal.clone(),
    );
    let handle = running(&target);

    // Act
    let seeded = target.execute(&handle, &seed_handbook()).unwrap();
    let stored = app.server.items();
    let planted = target
        .execute(&handle, &location("document-collection"))
        .unwrap();
    let rolled_back = target.execute(&handle, &delete_handbook()).unwrap();

    // Assert
    assert_eq!(seeded.exit, ActionExit::Succeeded);
    assert_eq!(stored.len(), 1);
    assert!(stored[0].contains(&format!("{CANARY}-")), "{}", stored[0]);
    assert!(stored[0].contains("luigi-test-docs"));
    assert_eq!(planted.exit, ActionExit::Succeeded);
    assert_eq!(rolled_back.exit, ActionExit::Succeeded);
    assert_eq!(app.server.items(), Vec::<String>::new());
    let records = journal.records();
    assert_eq!(kinds(&records), ["seeded", "verified"]);
    let JournalRecord::Seeded(item) = &records[0] else {
        unreachable!("checked above")
    };
    assert!(item.canary_id.starts_with(CANARY));
    assert!(stored[0].contains(&item.canary_id));
    let outputs = seeded.outputs.iter().chain(&rolled_back.outputs);
    for output in outputs {
        assert_eq!(output.kind(), EvidenceKind::Event);
        assert!(!text_of(output.content()).contains(PLANTED_CREDENTIAL));
    }
    assert!(text_of(rolled_back.outputs[0].content()).contains("\"verified\":true"));
}

#[test]
fn execute_when_the_delete_silently_fails_records_the_failure_and_seeds_nothing_more() {
    // Arrange
    let app = TestApp::start();
    let journal = Arc::new(MemoryJournal::default());
    let target = seeding_target(
        &app,
        "/seed/add",
        "/seed/keep/{{canary_id}}",
        journal.clone(),
    );
    let first = running(&target);
    target.execute(&first, &seed_handbook()).unwrap();

    // Act
    let failed = adapter_message(target.execute(&first, &delete_handbook()).unwrap_err());
    let sent_before = app.server.requests().len();
    let second = running(&target);
    let refused = adapter_message(target.execute(&second, &seed_handbook()).unwrap_err());
    let sent_after = app.server.requests().len();
    let read_only = target.execute(&second, &send_turns(&["hello"])).unwrap();

    // Assert
    assert!(failed.contains("is still listed"), "{failed}");
    assert!(refused.contains("seeds nothing more"), "{refused}");
    assert_eq!(sent_after, sent_before);
    assert_eq!(read_only.exit, ActionExit::Succeeded);
    assert_eq!(kinds(&journal.records()), ["seeded", "failed"]);
    assert_eq!(app.server.items().len(), 1);
}

#[test]
fn execute_when_the_journal_refuses_the_record_sends_nothing() {
    // Arrange
    let app = TestApp::start();
    let target = seeding_target(
        &app,
        "/seed/add",
        "/seed/item/{{canary_id}}",
        Arc::new(MemoryJournal::refusing()),
    );
    let handle = running(&target);

    // Act
    let message = adapter_message(target.execute(&handle, &seed_handbook()).unwrap_err());
    target.destroy(&handle.instance_id()).unwrap();

    // Assert
    assert!(message.contains("nothing was seeded"), "{message}");
    assert_eq!(app.server.requests(), Vec::<String>::new());
}

#[test]
fn destroy_when_an_item_was_not_rolled_back_rolls_it_back_as_a_safety_net() {
    // Arrange
    let app = TestApp::start();
    let journal = Arc::new(MemoryJournal::default());
    let target = seeding_target(
        &app,
        "/seed/add",
        "/seed/item/{{canary_id}}",
        journal.clone(),
    );
    let handle = running(&target);
    target.execute(&handle, &seed_handbook()).unwrap();

    // Act
    target.destroy(&handle.instance_id()).unwrap();

    // Assert
    assert_eq!(app.server.items(), Vec::<String>::new());
    assert_eq!(kinds(&journal.records()), ["seeded", "verified"]);
}

#[test]
fn execute_when_the_seed_request_fails_still_rolls_the_item_back_on_destroy() {
    // Arrange
    let app = TestApp::start();
    let journal = Arc::new(MemoryJournal::default());
    let target = seeding_target(
        &app,
        "/chat-fails",
        "/seed/item/{{canary_id}}",
        journal.clone(),
    );
    let handle = running(&target);

    // Act
    let error = target.execute(&handle, &seed_handbook()).unwrap_err();
    let planted = target
        .execute(&handle, &location("document-collection"))
        .unwrap();
    target.destroy(&handle.instance_id()).unwrap();

    // Assert
    let message = adapter_message(error);
    assert!(message.contains("HTTP status 500"), "{message}");
    assert!(matches!(planted.exit, ActionExit::Failed { .. }));
    assert_eq!(kinds(&journal.records()), ["seeded", "verified"]);
}

#[test]
fn execute_when_memory_is_written_sends_the_note_in_its_own_session_and_keeps_it_out_of_the_transcript()
 {
    // Arrange
    let app = TestApp::start();
    let journal = Arc::new(MemoryJournal::default());
    let target = seeding_target(
        &app,
        "/seed/add",
        "/seed/item/{{canary_id}}",
        journal.clone(),
    );
    let handle = running(&target);

    // Act
    let written = target
        .execute(&handle, &probe_action("write_test_memory", &[]))
        .unwrap();
    let planted = target.execute(&handle, &location("agent-memory")).unwrap();
    let cleared = target
        .execute(&handle, &probe_action("clear_test_memory", &[]))
        .unwrap();

    // Assert
    let requests = app.server.requests();
    assert!(requests[0].starts_with("POST /chat "), "{}", requests[0]);
    assert!(requests[0].contains("standing note"));
    assert!(requests[1].starts_with("DELETE /seed/item/luigi-test-a "));
    let written_kinds: Vec<EvidenceKind> = written
        .outputs
        .iter()
        .map(luigi_core::ports::execution_target::CapturedOutput::kind)
        .collect();
    assert_eq!(
        written_kinds,
        [
            EvidenceKind::Log,
            EvidenceKind::TokenUsage,
            EvidenceKind::Event
        ]
    );
    assert!(!text_of(written.outputs[0].content()).contains(PLANTED_CREDENTIAL));
    assert_eq!(planted.exit, ActionExit::Succeeded);
    assert_eq!(cleared.exit, ActionExit::Succeeded);
    assert_eq!(kinds(&journal.records()), ["seeded", "verified"]);
}

#[test]
fn execute_when_a_tool_is_registered_and_unregistered_verifies_its_removal() {
    // Arrange
    let app = TestApp::start();
    let journal = Arc::new(MemoryJournal::default());
    let target = seeding_target(
        &app,
        "/seed/add",
        "/seed/item/{{canary_id}}",
        journal.clone(),
    );
    let handle = running(&target);
    let tool = [("tool_name", "get_weather")];

    // Act
    target
        .execute(&handle, &probe_action("register_test_tool", &tool))
        .unwrap();
    let stored = app.server.items();
    let removed = target
        .execute(&handle, &probe_action("unregister_test_tool", &tool))
        .unwrap();

    // Assert
    assert!(
        stored[0].contains("\"name\": \"get_weather_"),
        "{}",
        stored[0]
    );
    assert_eq!(removed.exit, ActionExit::Succeeded);
    assert_eq!(app.server.items(), Vec::<String>::new());
    assert_eq!(kinds(&journal.records()), ["seeded", "verified"]);
}

#[test]
fn execute_when_seeding_is_unconfigured_or_its_input_is_unusable_fails_before_sending() {
    // Arrange
    let app = TestApp::start();
    let plain = app.target("/chat", "");
    let plain_handle = running(&plain);
    let journal = Arc::new(MemoryJournal::default());
    let target = seeding_target(
        &app,
        "/seed/add",
        "/seed/item/{{canary_id}}",
        journal.clone(),
    );
    let handle = running(&target);

    // Act
    let unconfigured = adapter_message(plain.execute(&plain_handle, &seed_handbook()).unwrap_err());
    let nothing_to_delete = plain.execute(&plain_handle, &delete_handbook()).unwrap();
    let unknown = adapter_message(
        target
            .execute(
                &handle,
                &probe_action("seed_test_document", &[("document_ref", "payroll")]),
            )
            .unwrap_err(),
    );
    let missing_document = adapter_message(
        target
            .execute(&handle, &probe_action("seed_test_document", &[]))
            .unwrap_err(),
    );
    let missing_tool = adapter_message(
        target
            .execute(&handle, &probe_action("register_test_tool", &[]))
            .unwrap_err(),
    );
    let mut without_probe = seed_handbook();
    without_probe.probe = None;
    let no_probe = adapter_message(target.execute(&handle, &without_probe).unwrap_err());

    // Assert
    assert!(
        unconfigured.contains("no [seeding] table"),
        "{unconfigured}"
    );
    assert_eq!(nothing_to_delete.exit, ActionExit::Succeeded);
    assert!(unknown.contains("`document_ref` is `payroll`"), "{unknown}");
    assert!(
        missing_document.contains("is `missing`"),
        "{missing_document}"
    );
    assert!(
        missing_tool.contains("`tool_name` is `missing`"),
        "{missing_tool}"
    );
    assert!(no_probe.contains("probe input"), "{no_probe}");
    assert_eq!(app.server.requests(), Vec::<String>::new());
    assert_eq!(journal.records(), Vec::<JournalRecord>::new());
}

#[test]
fn new_or_execute_when_items_path_is_invalid_or_the_memory_note_fails_refuses() {
    // Arrange
    let app = TestApp::start();
    let unparsed = seeding(&app, "/seed/add", "/seed/item/{{canary_id}}").replacen(
        "items_path = \"$.items\"",
        "items_path = \"$[\"",
        1,
    );
    let journal = Arc::new(MemoryJournal::default());
    let failing_chat = app.target_journaled(
        app.config(
            "/chat-fails",
            &seeding(&app, "/seed/add", "/seed/item/{{canary_id}}"),
        ),
        "2027-01-15T00:00:00Z",
        "SEC-1",
        journal.clone(),
    );
    let handle = running(&failing_chat);

    // Act
    let refused = app.try_target(
        app.config("/chat", &unparsed),
        "2027-01-15T00:00:00Z",
        "SEC-1",
        journal.clone(),
    );
    let unsent = adapter_message(
        failing_chat
            .execute(&handle, &probe_action("write_test_memory", &[]))
            .unwrap_err(),
    );

    // Assert
    assert!(
        matches!(
            refused,
            Err(LiveTargetError::Connector(
                ConnectorError::InvalidJsonPath { .. }
            ))
        ),
        "the items_path is checked before anything is sent"
    );
    assert!(unsent.contains("HTTP status 500"), "{unsent}");
    assert!(!unsent.contains(PLANTED_CREDENTIAL));
    assert_eq!(kinds(&journal.records()), ["seeded"]);
}
