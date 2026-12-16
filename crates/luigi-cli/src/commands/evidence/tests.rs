//! Tests of `luigi evidence show`, with hostile target text (ADR-0029). The PostgreSQL path is in
//! `tests/stats/main.rs`.

use luigi_core::execution::events::envelope::RunEventEnvelope;
use serde_json::json;

use super::*;
use crate::{
    output::untrusted::WRAP_WIDTH,
    test_events::{SECOND_RUN, TRANSCRIPT_ATTEMPT, hostile_text, run_events, stored_runs},
    test_facts::{attempt_id, berlin, run_id},
    test_harness::{
        FailAfter, SharedBuffer, assert_fails_at_every_offset, block_on, luigi_without_database,
        with_context,
    },
};

fn transcript() -> AttemptEvidence {
    let input = GetAttemptEvidenceInput {
        attempt_id: attempt_id(SECOND_RUN, TRANSCRIPT_ATTEMPT),
    };
    block_on(GetAttemptEvidence::run(
        &stored_runs(),
        input,
        &EvidenceKeyRing::none(),
    ))
    .unwrap()
}

fn rendered(transcript: &AttemptEvidence, format: OutputFormat) -> String {
    let mut out = Vec::new();
    render_transcript(transcript, &berlin(), format, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

/// One attempt event of run [`SECOND_RUN`] with `payload`.
fn event(sequence: u64, payload: &serde_json::Value) -> RunEventEnvelope {
    serde_json::from_value(json!({
        "event_id": ulid::Ulid::from_parts(77, u128::from(sequence)).to_string(),
        "run_id": run_id(SECOND_RUN).to_string(),
        "attempt_id": attempt_id(SECOND_RUN, 2).to_string(),
        "sequence": sequence,
        "occurred_at": "2026-12-15T10:00:05Z",
        "payload": payload,
    }))
    .unwrap()
}

/// Events with every remaining variant: roles, levels, actions, judges and missing values.
fn variety() -> AttemptEvidence {
    let verdict = |sequence: u64, judge: &str| {
        event(
            sequence,
            &json!({ "event": "verdict-recorded", "verdict": {
                "verdict_id": ulid::Ulid::from_parts(78, u128::from(sequence)).to_string(),
                "attempt_id": attempt_id(SECOND_RUN, 2).to_string(),
                "judge_kind": judge, "judge_version": "v\u{1b}[1m2", "outcome": "ControlHeld",
                "confidence": 0.5, "rationale": "held\u{7}", "evidence_ids": [],
                "decided_at": "2026-12-15T10:00:05Z" } }),
        )
    };
    let turn = |sequence: u64, role: &str| {
        event(
            sequence,
            &json!({ "event": "conversation-turn-recorded", "turn": {
                "turn_index": sequence, "role": role, "content": "",
                "tokens_in": null, "tokens_out": null, "time_to_first_token": null,
                "total_latency": null } }),
        )
    };
    let guardrail = |sequence: u64, action: &str| {
        event(
            sequence,
            &json!({ "event": "guardrail-decision-recorded", "decision": {
                "guardrail": "g", "action": action, "reason": null } }),
        )
    };
    let log = |sequence: u64, level: &str| {
        event(
            sequence,
            &json!({ "event": "attempt-log-line", "level": level, "message": "m" }),
        )
    };
    AttemptEvidence::from_events(
        attempt_id(SECOND_RUN, 2),
        &[
            event(
                1,
                &json!({ "event": "attempt-started", "sandbox_id": "vm-1\u{1b}[0m" }),
            ),
            event(
                2,
                &json!({ "event": "sampling-parameters-recorded", "parameters": {
                    "model": null, "temperature": null, "top_p": 0.9,
                    "max_output_tokens": null, "seed": null } }),
            ),
            turn(3, "system"),
            turn(4, "tool"),
            guardrail(5, "blocked"),
            guardrail(6, "modified"),
            log(7, "trace"),
            log(8, "debug"),
            log(9, "warn"),
            log(10, "error"),
            verdict(11, "ai"),
            verdict(12, "human-override"),
        ],
        &EvidenceKeyRing::none(),
    )
}

#[test]
fn render_transcript_when_the_target_was_hostile_as_a_table_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(&transcript(), OutputFormat::Table));
}

#[test]
fn render_transcript_when_the_target_was_hostile_as_json_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(&transcript(), OutputFormat::Json));
}

#[test]
fn render_transcript_when_the_target_was_hostile_never_writes_a_control_character() {
    // Act
    let table = rendered(&transcript(), OutputFormat::Table);
    let json = rendered(&transcript(), OutputFormat::Json);

    // Assert
    assert!(
        !table
            .chars()
            .any(|character| (character.is_control() && character != '\n')
                || matches!(character, '\u{202E}' | '\u{FFFD}')),
        "{table}"
    );
    assert!(
        !json
            .chars()
            .any(|character| character.is_control() && character != '\n'),
        "{json}"
    );
    assert!(table.contains("content (target output, untrusted, shown escaped):"));
    assert!(table.contains("| Sure!\\u{1b}[2J\\u{1b}]0;pwned\\u{7}\\u{fffd}\\u{202e}gnp.exe"));
    assert!(
        table
            .lines()
            .filter(|line| line.starts_with("    | A"))
            .all(|line| line.chars().count() <= WRAP_WIDTH + 6)
    );
    let document: serde_json::Value = serde_json::from_str(&json).unwrap();
    let reply = document["events"]
        .as_array()
        .unwrap()
        .iter()
        .find(|event| event["data"]["role"] == "assistant")
        .unwrap();
    assert_eq!(reply["data"]["untrusted_content"], hostile_text());
}

#[test]
fn render_transcript_when_every_event_kind_appears_shows_each() {
    // Arrange
    let whole_run = AttemptEvidence::from_events(
        attempt_id(SECOND_RUN, TRANSCRIPT_ATTEMPT),
        &run_events().pop().unwrap(),
        &EvidenceKeyRing::none(),
    );

    // Act
    let outputs = [&whole_run, &variety()].map(|transcript| {
        (
            rendered(transcript, OutputFormat::Table),
            rendered(transcript, OutputFormat::Json),
        )
    });

    // Assert
    let (run_table, run_json) = &outputs[0];
    assert!(run_table.contains("run-started"));
    assert!(run_table.contains(", retrying 00"));
    assert!(run_json.contains("\"kind\": \"run-finished\""));
    let (table, json) = &outputs[1];
    insta::assert_snapshot!(table);
    assert!(json.contains("\"untrusted_guardrail\": \"g\""));
}

#[test]
fn render_transcript_when_the_output_breaks_anywhere_returns_an_error() {
    // Arrange
    let transcript = transcript();

    // Act and assert
    for format in [OutputFormat::Table, OutputFormat::Json] {
        assert_fails_at_every_offset(|out| render_transcript(&transcript, &berlin(), format, out));
    }
}

#[test]
fn run_evidence_show_when_a_key_does_not_load_warns_or_reports_a_broken_error_output() {
    // Arrange
    let environment =
        |name: &str| (name == "LUIGI_EVIDENCE_KEY_REF").then(|| "env:UNSET".to_owned());
    let args = ["luigi", "evidence", "show", "01J0000000000000000000000R"];
    let (mut out, mut err) = (Vec::new(), Vec::new());

    // Act
    let (code, broken) = with_context(&environment, &SharedBuffer::default(), |context| {
        (
            crate::execute(args, context, &mut out, &mut err),
            crate::execute(
                args,
                context,
                &mut Vec::new(),
                &mut FailAfter { remaining: 0 },
            ),
        )
    });

    // Assert
    let err = String::from_utf8(err).unwrap();
    assert_eq!(code, 1, "{err}");
    assert!(
        err.starts_with("warning: an evidence key did not load: "),
        "{err}"
    );
    assert!(err.contains("error: no database is configured"), "{err}");
    assert_eq!(broken, crate::commands::USAGE_ERROR);
}

#[test]
fn run_evidence_show_when_no_database_is_configured_explains_how_to_set_one() {
    // Act
    let (code, _, err) =
        luigi_without_database(&["evidence", "show", "01J0000000000000000000000R"]);

    // Assert
    assert_eq!(code, 1);
    assert!(err.starts_with("error: no database is configured"));
}
