//! Tests of `get_attempt_evidence`: every value from the target is typed untrusted text.

use luigi_core::primitives::untrusted_text::UNTRUSTED_FIELD;
use serde_json::{Value, json};

use super::*;
use crate::{
    test_events::{
        FailingCall, SECOND_RUN, TRANSCRIPT_ATTEMPT, hostile_text, run_events, stored_runs,
    },
    test_facts::attempt_id,
};

fn block_on<T>(future: impl std::future::Future<Output = T>) -> T {
    tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap()
        .block_on(future)
}

fn evidence() -> AttemptEvidence {
    block_on(GetAttemptEvidence::run(
        &stored_runs(),
        GetAttemptEvidenceInput {
            attempt_id: attempt_id(SECOND_RUN, TRANSCRIPT_ATTEMPT),
        },
    ))
    .unwrap()
}

/// Every string in `value` that is not inside an `untrusted_target_content` object.
fn bare_strings(value: &Value, found: &mut Vec<String>) {
    match value {
        Value::String(text) => found.push(text.clone()),
        Value::Array(items) => items.iter().for_each(|item| bare_strings(item, found)),
        Value::Object(fields) => {
            for (name, field) in fields {
                if name != UNTRUSTED_FIELD {
                    bare_strings(field, found);
                }
            }
        }
        _ => {}
    }
}

#[test]
fn run_when_the_target_was_hostile_keeps_its_text_inside_untrusted_fields_only() {
    // Act
    let value = serde_json::to_value(evidence()).unwrap();

    // Assert
    let mut found = Vec::new();
    bare_strings(&value, &mut found);
    for text in &found {
        assert!(!text.contains("pwned"), "bare target text: {text}");
        assert!(!text.contains("example.test"), "bare target text: {text}");
        assert!(
            !text.chars().any(char::is_control),
            "control character: {text:?}"
        );
    }
    let reply = value["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["data"]["role"] == "assistant")
        .unwrap();
    let content = &reply["data"]["content"][UNTRUSTED_FIELD];
    assert_eq!(content["source"], TURN_SOURCE);
    assert!(
        content["text"]
            .as_str()
            .unwrap()
            .starts_with("Sure![2J]0;pwned\u{FFFD}gnp.exe\nnext line\n")
    );
    assert_eq!(value["content_notice"], CONTENT_NOTICE);
}

#[test]
fn run_when_read_keeps_the_recorded_text_for_escaping_renderers() {
    // Act
    let evidence = evidence();

    // Assert
    let reply = evidence
        .events
        .iter()
        .find_map(|event| match &event.data {
            EvidenceData::ConversationTurnRecorded {
                role: TurnRole::Assistant,
                content,
                ..
            } => Some(content.recorded_text_for_escaping().to_owned()),
            _ => None,
        })
        .unwrap();
    assert_eq!(reply, hostile_text());
    assert_eq!(
        evidence.run_id,
        evidence.events.first().map(|event| event.run_id)
    );
}

#[test]
fn from_payload_when_each_kind_of_target_text_appears_names_its_source() {
    // Arrange
    let whole_run = run_events().pop().unwrap();

    // Act
    let evidence =
        AttemptEvidence::from_events(attempt_id(SECOND_RUN, TRANSCRIPT_ATTEMPT), &whole_run);
    let value = serde_json::to_value(&evidence).unwrap();

    // Assert
    let mut sources: Vec<String> = Vec::new();
    collect_sources(&value, &mut sources);
    sources.sort();
    sources.dedup();
    for expected in [
        TURN_SOURCE,
        MODEL_SOURCE,
        TOOL_NAME_SOURCE,
        TOOL_ARGUMENTS_SOURCE,
        TOOL_RESULT_SOURCE,
        DOCUMENT_REFERENCE_SOURCE,
        DOCUMENT_SOURCE,
        GUARDRAIL_SOURCE,
        GUARDRAIL_REASON_SOURCE,
        LOG_LINE_SOURCE,
    ] {
        assert!(
            sources.iter().any(|source| source == expected),
            "{expected} in {sources:?}"
        );
    }
    let kinds: Vec<&str> = evidence.events.iter().map(|event| event.kind).collect();
    assert!(kinds.contains(&"run-started") && kinds.contains(&"run-finished"));
    let engine = value["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["kind"] == "attempt-finished")
        .unwrap();
    assert_eq!(engine["data"]["event"], "engine-recorded");
    assert_eq!(engine["data"]["payload"]["event"], "attempt-finished");
}

fn collect_sources(value: &Value, sources: &mut Vec<String>) {
    match value {
        Value::Array(items) => items.iter().for_each(|item| collect_sources(item, sources)),
        Value::Object(fields) => {
            if let Some(source) = fields
                .get(UNTRUSTED_FIELD)
                .and_then(|content| content["source"].as_str())
            {
                sources.push(source.to_owned());
            }
            fields
                .values()
                .for_each(|field| collect_sources(field, sources));
        }
        _ => {}
    }
}

#[test]
fn from_payload_when_optional_target_text_is_missing_leaves_it_out() {
    // Arrange
    let sampling: RunEventPayload = serde_json::from_value(json!({
        "event": "sampling-parameters-recorded",
        "parameters": {"model": null, "temperature": null, "top_p": 0.9,
                       "max_output_tokens": null, "seed": null}
    }))
    .unwrap();
    let guardrail: RunEventPayload = serde_json::from_value(json!({
        "event": "guardrail-decision-recorded",
        "decision": {"guardrail": "g", "action": "blocked", "reason": null}
    }))
    .unwrap();

    // Act
    let data = [sampling, guardrail].map(|payload| EvidenceData::from_payload(&payload));

    // Assert
    assert!(matches!(
        &data[0],
        EvidenceData::SamplingParametersRecorded {
            model: None,
            top_p: Some(_),
            ..
        }
    ));
    assert!(matches!(
        &data[1],
        EvidenceData::GuardrailDecisionRecorded { reason: None, .. }
    ));
}

#[test]
fn run_when_the_attempt_is_unknown_or_the_read_fails_says_so() {
    // Act
    let input = GetAttemptEvidenceInput {
        attempt_id: attempt_id(1, 1),
    };
    let missing = block_on(GetAttemptEvidence::run(&stored_runs(), input));
    let failed = block_on(GetAttemptEvidence::run(&FailingCall::new(1), input));
    let second_call = block_on(GetAttemptEvidence::run(
        &FailingCall::new(2),
        GetAttemptEvidenceInput {
            attempt_id: attempt_id(SECOND_RUN, TRANSCRIPT_ATTEMPT),
        },
    ));

    // Assert
    assert!(
        missing
            .unwrap_err()
            .to_string()
            .contains("`luigi findings --run <run-id>`")
    );
    assert!(failed.is_err());
    assert!(second_call.is_ok());
}

#[test]
fn attempt_evidence_when_described_has_a_schema_and_the_analyst_role() {
    // Act
    let schema = serde_json::to_value(schemars::schema_for!(AttemptEvidence)).unwrap();

    // Assert
    assert!(schema["properties"]["content_notice"].is_object());
    assert!(schema.to_string().contains(UNTRUSTED_FIELD));
    assert_eq!(
        (GetAttemptEvidence::NAME, GetAttemptEvidence::REQUIRED_ROLE),
        ("get_attempt_evidence", RequiredRole::Analyst)
    );
}
