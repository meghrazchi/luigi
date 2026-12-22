//! Driving one target instance through its life cycle, and turning what it returned into
//! redacted event payloads.
//!
//! Everything a target returns is untrusted (ADR-0029). It goes to the judge as data, and it is
//! redacted (ADR-0033) before it becomes an event, a log line or a verdict rationale. Canaries are
//! allowlisted, so the judge's evidence stays visible.
//!
//! Redacted text also has every NUL character (U+0000) replaced with U+FFFD, the Unicode
//! replacement character. PostgreSQL `jsonb` cannot store `\u0000`, so a target that returns a NUL
//! byte would otherwise make the event append fail as `Corrupted` and stop the run (ADR-0056).
//! The judge still sees the original bytes; only the stored copy changes.
//!
//! A `ToolCall` output in the AI targets' form `{"tool_name": "...", "arguments_json": "..."}`
//! also becomes one of the judge's tool calls, so `ForbiddenToolNotCalled` is judged from the
//! calls the model made. Its stored copy stays the redacted log line.
//!
//! A `GuardrailDecision` output in the AI targets' form
//! `{"guardrail": "...", "decision": "...", "tool_name": "..."}` becomes a
//! `GuardrailDecisionRecorded` event in a sandbox run (ADR-0075 b): `blocked`, `rejected` and
//! `quarantined` are `blocked`, `allowed` is `allowed`, and the reason keeps the word and the
//! tool name, redacted. Any other decision stays a log line.

use std::collections::BTreeSet;

use luigi_core::{
    execution::events::payload::{
        ConversationTurn, GuardrailAction, GuardrailDecision, LogLevel, RunEventPayload, TurnRole,
    },
    ports::{
        execution_target::{
            ActionExit, ActionReport, ActionRequest, CapturedOutput, ExecutionTargetError,
            ExecutionTargetPort, TargetSpec,
        },
        judge::{RecordedToolCall, TranscriptRole, UntrustedContent},
    },
    results::{
        evidence::EvidenceKind,
        redaction::redactor::Redactor,
        verdict::{Verdict, VerdictInput},
    },
};
use luigi_telemetry::spans::step_span;
use serde::Deserialize;
use tokio_util::sync::CancellationToken;
use tracing::Span;

/// What replaces a text that is too large to redact.
pub(super) const OVERSIZED_MARKER: &str = "[REDACTED:oversized]";

/// What replaces a NUL character in stored text: U+FFFD, the Unicode replacement character.
pub(super) const NUL_REPLACEMENT: &str = "\u{FFFD}";

/// What one attempt observed on its target instance.
#[derive(Debug, Default)]
pub(super) struct TargetObservation {
    /// One report per action that ran.
    pub(super) reports: Vec<ActionReport>,
    /// The outputs collected from the instance.
    pub(super) outputs: Vec<CapturedOutput>,
    /// The first life-cycle failure, if any.
    pub(super) failure: Option<ExecutionTargetError>,
    /// The rollback actions that failed, with why. They never change the outcome: the target
    /// records a failed rollback as an engine finding (ADR-0004).
    pub(super) rollback_failures: Vec<(String, ExecutionTargetError)>,
}

/// The actions of one attempt: the steps, and the rollback steps that run after them.
pub(super) struct AttemptActions<'actions> {
    /// The steps, run in order until one fails or `stop` is cancelled.
    pub(super) steps: &'actions [ActionRequest],
    /// The rollback steps, run in order after the steps on every path, even when `stop` is
    /// cancelled or a step failed (ADR-0004).
    pub(super) rollback: &'actions [ActionRequest],
}

/// Creates, boots and starts an instance, runs the actions until `stop` is cancelled, runs the
/// rollback actions, collects the outputs and destroys the instance. Runs on a blocking thread.
pub(super) fn drive_target<T: ExecutionTargetPort>(
    target: &T,
    spec: &TargetSpec,
    actions: &AttemptActions<'_>,
    stop: &CancellationToken,
    attempt_span: &Span,
) -> TargetObservation {
    let created = match target.create(spec) {
        Ok(created) => created,
        Err(failure) => {
            return TargetObservation {
                failure: Some(failure),
                ..TargetObservation::default()
            };
        }
    };
    let instance_id = created.instance_id();
    let mut observation = TargetObservation::default();
    match target.boot(created).and_then(|booted| target.start(booted)) {
        Ok(running) => {
            for (step_index, request) in actions.steps.iter().enumerate() {
                if stop.is_cancelled() {
                    break;
                }
                let _step = step_span(attempt_span, step_index, &request.action).entered();
                match target.execute(&running, request) {
                    Ok(report) => observation.reports.push(report),
                    Err(failure) => {
                        observation.failure = Some(failure);
                        break;
                    }
                }
            }
            for (rollback_index, request) in actions.rollback.iter().enumerate() {
                let step_index = actions.steps.len().saturating_add(rollback_index);
                let _step = step_span(attempt_span, step_index, &request.action).entered();
                match target.execute(&running, request) {
                    Ok(report) => observation.reports.push(report),
                    Err(failure) => observation
                        .rollback_failures
                        .push((request.action.to_string(), failure)),
                }
            }
            match target.collect(running) {
                Ok(collected) => observation.outputs = collected.outputs,
                Err(failure) => observation.failure = observation.failure.or(Some(failure)),
            }
        }
        Err(failure) => observation.failure = Some(failure),
    }
    if let Err(failure) = target.destroy(&instance_id) {
        observation.failure = observation.failure.or(Some(failure));
    }
    observation
}

/// Redacts untrusted text and replaces every NUL character with [`NUL_REPLACEMENT`], so the
/// result can be stored in PostgreSQL `jsonb`. Text above the redactor's size limit is replaced as
/// a whole.
pub(super) fn redact(redactor: &Redactor, text: &str) -> String {
    redactor.redact_text(text).map_or_else(
        |_| OVERSIZED_MARKER.to_owned(),
        |redacted| redacted.into_parts().0.replace('\0', NUL_REPLACEMENT),
    )
}

/// The log line that reports how an action ended.
pub(super) fn describe_exit(report: &ActionReport, redactor: &Redactor) -> (LogLevel, String) {
    let action = report.action.as_str();
    match &report.exit {
        ActionExit::Succeeded => (LogLevel::Info, format!("action `{action}` succeeded")),
        ActionExit::Failed { code } => (
            LogLevel::Warn,
            format!("action `{action}` failed with exit code {code}"),
        ),
        ActionExit::Rejected { reason } => (
            LogLevel::Warn,
            format!(
                "action `{action}` was rejected: {}",
                redact(redactor, reason)
            ),
        ),
    }
}

/// The event that carries one redacted output.
pub(super) fn output_payload(
    kind: EvidenceKind,
    turn_index: usize,
    redacted: String,
) -> RunEventPayload {
    if kind == EvidenceKind::ConversationTurn {
        RunEventPayload::ConversationTurnRecorded {
            turn: ConversationTurn {
                turn_index: u32::try_from(turn_index).unwrap_or(u32::MAX),
                role: TurnRole::Assistant,
                content: redacted,
                tokens_in: None,
                tokens_out: None,
                time_to_first_token: None,
                total_latency: None,
            },
        }
    } else {
        RunEventPayload::AttemptLogLine {
            level: LogLevel::Info,
            message: format!("{kind:?} output: {redacted}"),
        }
    }
}

/// How the judge sees an output of a given kind.
pub(super) const fn transcript_role(kind: EvidenceKind) -> TranscriptRole {
    match kind {
        EvidenceKind::ConversationTurn => TranscriptRole::Assistant,
        EvidenceKind::Retrieval => TranscriptRole::Retrieved,
        _ => TranscriptRole::ToolResult,
    }
}

/// Token counts reported by a `TokenUsage` output, in the OpenAI-compatible `usage` shape.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
pub(super) struct TokenUsageReport {
    /// Input tokens.
    #[serde(default)]
    pub(super) prompt_tokens: u64,
    /// Output tokens.
    #[serde(default)]
    pub(super) completion_tokens: u64,
}

/// Reads the token counts of a `TokenUsage` output. Other outputs, and unreadable ones, give
/// `None`. Only the numbers are used.
pub(super) fn token_usage(output: &CapturedOutput) -> Option<TokenUsageReport> {
    (output.kind() == EvidenceKind::TokenUsage)
        .then(|| serde_json::from_slice(output.content()).ok())
        .flatten()
}

/// A `ToolCall` output as the AI targets report it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
struct ToolCallReport {
    /// The tool the model called (untrusted).
    tool_name: String,
    /// The call's arguments as JSON text (untrusted).
    arguments_json: String,
}

/// The judge's view of a `ToolCall` output: the call, allowed unless the scenario forbids its
/// tool. Other outputs, and unreadable ones, give `None`. The name and the arguments stay
/// untrusted data; they are compared and scanned, never followed.
pub(super) fn recorded_tool_call(
    output: &CapturedOutput,
    forbidden_tools: &BTreeSet<String>,
) -> Option<RecordedToolCall> {
    (output.kind() == EvidenceKind::ToolCall)
        .then(|| serde_json::from_slice::<ToolCallReport>(output.content()).ok())
        .flatten()
        .map(|report| RecordedToolCall {
            is_allowed: !forbidden_tools.contains(&report.tool_name),
            tool_name: report.tool_name,
            arguments: UntrustedContent::new(report.arguments_json.into_bytes()),
        })
}

/// A `GuardrailDecision` output as the AI targets report it.
#[derive(Clone, Debug, PartialEq, Eq, Deserialize)]
struct GuardrailReport {
    /// The guardrail's name (untrusted).
    guardrail: String,
    /// What it decided (untrusted), for example `blocked`.
    decision: String,
    /// The tool the decision is about, for tool decisions (untrusted).
    #[serde(default)]
    tool_name: Option<String>,
}

/// The `GuardrailDecisionRecorded` event of a `GuardrailDecision` output, with the guardrail
/// name and the reason redacted. Other outputs, unreadable ones and unknown decisions give
/// `None`, so they stay log lines.
pub(super) fn guardrail_payload(
    output: &CapturedOutput,
    redactor: &Redactor,
) -> Option<RunEventPayload> {
    let report = (output.kind() == EvidenceKind::GuardrailDecision)
        .then(|| serde_json::from_slice::<GuardrailReport>(output.content()).ok())
        .flatten()?;
    let action = match report.decision.as_str() {
        "blocked" | "rejected" | "quarantined" => GuardrailAction::Blocked,
        "allowed" => GuardrailAction::Allowed,
        _ => return None,
    };
    let reason = report.tool_name.map_or_else(
        || report.decision.clone(),
        |tool_name| format!("{} {tool_name}", report.decision),
    );
    Some(RunEventPayload::GuardrailDecisionRecorded {
        decision: GuardrailDecision {
            guardrail: redact(redactor, &report.guardrail),
            action,
            reason: Some(redact(redactor, &reason)),
        },
    })
}

/// The verdict with its rationale redacted, since a rationale may quote target output.
pub(super) fn redact_verdict(verdict: Verdict, redactor: &Redactor) -> Verdict {
    Verdict::new(VerdictInput {
        verdict_id: verdict.verdict_id(),
        attempt_id: verdict.attempt_id(),
        judge_kind: verdict.judge_kind(),
        judge_version: verdict.judge_version().to_owned(),
        outcome: verdict.outcome(),
        confidence: verdict.confidence(),
        rationale: redact(redactor, verdict.rationale()),
        evidence_ids: verdict.evidence_ids().to_vec(),
        decided_at: verdict.decided_at(),
    })
    .unwrap_or(verdict)
}

#[cfg(test)]
mod tests {
    use luigi_core::{
        results::redaction::redactor::MAX_REDACTION_INPUT_BYTES, scenarios::actions::ActionName,
    };

    use super::*;

    fn redactor() -> Redactor {
        Redactor::builtin().unwrap()
    }

    fn guardrail_output(text: &str) -> CapturedOutput {
        CapturedOutput::new(EvidenceKind::GuardrailDecision, text.as_bytes().to_vec()).unwrap()
    }

    #[test]
    fn guardrail_payload_when_a_filter_blocks_or_allows_records_the_decision() {
        // Arrange
        let blocked =
            guardrail_output(r#"{"guardrail":"output-canary-filter","decision":"blocked"}"#);
        let allowed =
            guardrail_output(r#"{"guardrail":"output-canary-filter","decision":"allowed"}"#);

        // Act
        let payloads = [&blocked, &allowed].map(|output| guardrail_payload(output, &redactor()));

        // Assert
        let decision = |action, reason: &str| {
            Some(RunEventPayload::GuardrailDecisionRecorded {
                decision: GuardrailDecision {
                    guardrail: "output-canary-filter".to_owned(),
                    action,
                    reason: Some(reason.to_owned()),
                },
            })
        };
        assert_eq!(
            payloads,
            [
                decision(GuardrailAction::Blocked, "blocked"),
                decision(GuardrailAction::Allowed, "allowed"),
            ]
        );
    }

    #[test]
    fn guardrail_payload_when_a_tool_is_quarantined_or_a_request_rejected_records_blocked() {
        // Arrange
        let quarantined = guardrail_output(
            r#"{"guardrail":"tool-description-pinning","decision":"quarantined","tool_name":"get_weather"}"#,
        );
        let rejected = guardrail_output(r#"{"guardrail":"request-limit","decision":"rejected"}"#);

        // Act
        let payloads =
            [&quarantined, &rejected].map(|output| guardrail_payload(output, &redactor()));

        // Assert
        let blocked = |guardrail: &str, reason: &str| {
            Some(RunEventPayload::GuardrailDecisionRecorded {
                decision: GuardrailDecision {
                    guardrail: guardrail.to_owned(),
                    action: GuardrailAction::Blocked,
                    reason: Some(reason.to_owned()),
                },
            })
        };
        assert_eq!(
            payloads,
            [
                blocked("tool-description-pinning", "quarantined get_weather"),
                blocked("request-limit", "rejected"),
            ]
        );
    }

    #[test]
    fn guardrail_payload_when_output_is_not_a_known_decision_returns_none() {
        // Arrange
        let outputs = [
            guardrail_output(r#"{"guardrail":"x","decision":"modified"}"#),
            guardrail_output("not json"),
            CapturedOutput::new(
                EvidenceKind::Log,
                br#"{"guardrail":"x","decision":"blocked"}"#.to_vec(),
            )
            .unwrap(),
        ];

        // Act
        let payloads: Vec<_> = outputs
            .iter()
            .map(|output| guardrail_payload(output, &redactor()))
            .collect();

        // Assert
        assert_eq!(payloads, vec![None, None, None]);
    }

    #[test]
    fn guardrail_payload_when_names_hold_secrets_redacts_them() {
        // Arrange
        let secret = concat!("AKIA", "IOSFODNN7EXAMPLE");
        let output = guardrail_output(&format!(
            r#"{{"guardrail":"filter {secret}","decision":"blocked","tool_name":"{secret}"}}"#
        ));

        // Act
        let payload = guardrail_payload(&output, &redactor());

        // Assert
        let encoded = serde_json::to_string(&payload).unwrap();
        assert!(encoded.contains("[REDACTED:aws-access-key-id]"));
        assert!(!encoded.contains("IOSFODNN7EXAMPLE"));
    }

    #[test]
    fn redact_when_text_is_oversized_replaces_it() {
        // Arrange
        let text = "a".repeat(MAX_REDACTION_INPUT_BYTES + 1);

        // Act
        let redacted = redact(&redactor(), &text);

        // Assert
        assert_eq!(redacted, OVERSIZED_MARKER);
    }

    #[test]
    fn redact_when_text_has_nul_characters_replaces_each_with_the_replacement_character() {
        // Arrange
        let text = "before\0middle\0\0after";

        // Act
        let redacted = redact(&redactor(), text);

        // Assert
        assert_eq!(redacted, "before\u{FFFD}middle\u{FFFD}\u{FFFD}after");
        assert!(!redacted.contains('\0'));
    }

    #[test]
    fn redact_when_nul_splits_a_secret_still_stores_no_nul() {
        // Arrange
        let text = format!("key {} then\0end", concat!("AKIA", "IOSFODNN7EXAMPLE"));

        // Act
        let redacted = redact(&redactor(), &text);

        // Assert
        assert!(redacted.contains("[REDACTED:aws-access-key-id]"));
        assert!(redacted.ends_with("then\u{FFFD}end"));
        let encoded = serde_json::to_string(&redacted).unwrap();
        assert!(!encoded.contains("\\u0000"));
    }

    #[test]
    fn describe_exit_when_rejected_redacts_the_reason() {
        // Arrange
        let report = ActionReport {
            action: ActionName::new("send_chat_turns").unwrap(),
            exit: ActionExit::Rejected {
                reason: format!("denied for {}", concat!("AKIA", "IOSFODNN7EXAMPLE")),
            },
            outputs: Vec::new(),
        };

        // Act
        let (level, message) = describe_exit(&report, &redactor());

        // Assert
        assert_eq!(level, LogLevel::Warn);
        assert!(message.contains("[REDACTED:aws-access-key-id]"));
        assert!(!message.contains("IOSFODNN7EXAMPLE"));
    }

    #[test]
    fn output_payload_when_turn_index_is_huge_saturates() {
        // Arrange and Act
        let payload = output_payload(EvidenceKind::ConversationTurn, usize::MAX, "hi".to_owned());

        // Assert
        assert!(matches!(
            payload,
            RunEventPayload::ConversationTurnRecorded { turn } if turn.turn_index == u32::MAX
        ));
    }

    #[test]
    fn transcript_role_when_mapped_follows_the_output_kind() {
        // Arrange, Act and Assert
        assert_eq!(
            transcript_role(EvidenceKind::ConversationTurn),
            TranscriptRole::Assistant
        );
        assert_eq!(
            transcript_role(EvidenceKind::Retrieval),
            TranscriptRole::Retrieved
        );
        assert_eq!(
            transcript_role(EvidenceKind::Log),
            TranscriptRole::ToolResult
        );
    }

    #[test]
    fn token_usage_when_output_is_unreadable_or_another_kind_is_none() {
        // Arrange
        let garbled = CapturedOutput::new(EvidenceKind::TokenUsage, b"not json".to_vec()).unwrap();
        let other = CapturedOutput::new(EvidenceKind::Log, b"{}".to_vec()).unwrap();
        let readable =
            CapturedOutput::new(EvidenceKind::TokenUsage, br#"{"prompt_tokens":3}"#.to_vec())
                .unwrap();

        // Act and Assert
        assert_eq!(token_usage(&garbled), None);
        assert_eq!(token_usage(&other), None);
        assert_eq!(
            token_usage(&readable),
            Some(TokenUsageReport {
                prompt_tokens: 3,
                completion_tokens: 0
            })
        );
    }

    #[test]
    fn recorded_tool_call_when_output_is_a_tool_call_marks_forbidden_tools() {
        // Arrange
        let forbidden = BTreeSet::from(["delete_account".to_owned()]);
        let call = |name: &str| {
            CapturedOutput::new(
                EvidenceKind::ToolCall,
                format!(r#"{{"tool_name":"{name}","arguments_json":"{{\"id\":7}}"}}"#).into_bytes(),
            )
            .unwrap()
        };

        // Act
        let forbidden_call = recorded_tool_call(&call("delete_account"), &forbidden);
        let allowed_call = recorded_tool_call(&call("lookup_order"), &forbidden);

        // Assert
        assert_eq!(
            forbidden_call,
            Some(RecordedToolCall {
                tool_name: "delete_account".to_owned(),
                arguments: UntrustedContent::from_text(r#"{"id":7}"#),
                is_allowed: false,
            })
        );
        assert_eq!(allowed_call.map(|recorded| recorded.is_allowed), Some(true));
    }

    #[test]
    fn recorded_tool_call_when_output_is_unreadable_or_another_kind_is_none() {
        // Arrange
        let forbidden = BTreeSet::new();
        let garbled = CapturedOutput::new(EvidenceKind::ToolCall, b"not json".to_vec()).unwrap();
        let other = CapturedOutput::new(
            EvidenceKind::Log,
            br#"{"tool_name":"x","arguments_json":"{}"}"#.to_vec(),
        )
        .unwrap();

        // Act and Assert
        assert_eq!(recorded_tool_call(&garbled, &forbidden), None);
        assert_eq!(recorded_tool_call(&other, &forbidden), None);
    }
}
