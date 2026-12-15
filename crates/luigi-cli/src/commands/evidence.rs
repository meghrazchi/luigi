//! `luigi evidence show <attempt-id>`: the full transcript of one attempt (ADR-0029, ADR-0057 h).
//!
//! Required role: `viewer`. Everything a target or a model produced is untrusted data:
//!
//! - in the table it is labelled as target output and shown escaped, line by line, behind a
//!   `|` gutter ([`crate::output::untrusted`]); it is never interpreted;
//! - in JSON it is returned as data in fields whose names start with `untrusted_`. JSON escapes
//!   every control character itself.

use std::{io::Write, num::NonZeroU32};

use luigi_core::{
    execution::{
        attempt_coordinates::AttemptCoordinates,
        events::{
            envelope::RunEventEnvelope,
            payload::{
                ConversationTurn, GuardrailAction, LogLevel, RunEventPayload, SamplingParameters,
                TurnRole,
            },
        },
    },
    ports::stats_repository::StatsRepositoryPort,
    primitives::ids::AttemptId,
    results::verdict::JudgeKind,
};
use serde_json::{Value, json};

use crate::{
    arguments::{EvidenceShowArguments, OutputFormat},
    commands::{
        CliContext, ExitStatusCode,
        reading::{ReadCommandError, finish, read_from_database},
    },
    output::{
        OutputError,
        untrusted::{escape_inline, escaped_lines},
    },
    time_zone::DisplayZone,
};

/// The label in front of every block of target output.
pub const UNTRUSTED_LABEL: &str = "target output, untrusted, shown escaped";

/// One attempt's events, in order.
#[derive(Clone, Debug, PartialEq)]
pub struct Transcript {
    /// The attempt.
    pub attempt_id: AttemptId,
    /// Its events, ordered by run and sequence.
    pub events: Vec<RunEventEnvelope>,
}

/// Reads an attempt's events.
///
/// # Errors
///
/// Returns [`ReadCommandError::AttemptNotFound`] for an attempt no event names.
pub async fn read_transcript<S: StatsRepositoryPort>(
    repository: &S,
    attempt_id: AttemptId,
) -> Result<Transcript, ReadCommandError> {
    Ok(Transcript {
        attempt_id,
        events: repository.load_attempt_events(attempt_id).await?,
    })
}

/// Runs `luigi evidence show`.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
pub fn run_evidence_show(
    arguments: &EvidenceShowArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let outcome = read_from_database(context, |repository| async move {
        read_transcript(&repository, arguments.attempt_id).await
    });
    finish(outcome, err, |transcript| {
        render_transcript(
            transcript,
            &arguments.display.time_zone,
            arguments.display.format,
            out,
        )
    })
}

/// The role of a turn as the output names it.
const fn role_name(role: TurnRole) -> &'static str {
    match role {
        TurnRole::System => "system",
        TurnRole::User => "user",
        TurnRole::Assistant => "assistant",
        TurnRole::Tool => "tool",
    }
}

/// The log level as the output names it.
const fn level_name(level: LogLevel) -> &'static str {
    match level {
        LogLevel::Trace => "trace",
        LogLevel::Debug => "debug",
        LogLevel::Info => "info",
        LogLevel::Warn => "warn",
        LogLevel::Error => "error",
    }
}

/// The guardrail action as the output names it.
const fn action_name(action: GuardrailAction) -> &'static str {
    match action {
        GuardrailAction::Allowed => "allowed",
        GuardrailAction::Blocked => "blocked",
        GuardrailAction::Modified => "modified",
        GuardrailAction::Flagged => "flagged",
    }
}

/// The judge as the output names it.
const fn judge_name(kind: JudgeKind) -> &'static str {
    match kind {
        JudgeKind::Rule => "rule judge",
        JudgeKind::AiModel => "AI judge (advisory)",
        JudgeKind::HumanOverride => "human override",
    }
}

/// A block of untrusted text: the label, then every line behind the gutter.
fn untrusted_block(lines: &mut Vec<String>, what: &str, text: &str) {
    lines.push(format!("    {what} ({UNTRUSTED_LABEL}):"));
    lines.extend(
        escaped_lines(text)
            .into_iter()
            .map(|line| format!("    | {line}")),
    );
}

/// Optional measurements of a turn, in words.
fn turn_measures(turn: &ConversationTurn) -> String {
    let parts: Vec<String> = [
        turn.tokens_in.map(|tokens| format!("{tokens} tokens in")),
        turn.tokens_out.map(|tokens| format!("{tokens} tokens out")),
        turn.time_to_first_token
            .map(|latency| format!("first token after {latency}")),
        turn.total_latency
            .map(|latency| format!("{latency} in total")),
    ]
    .into_iter()
    .flatten()
    .collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!(" ({})", parts.join(", "))
    }
}

/// The line of a scheduled attempt.
fn scheduled_line(
    coordinates: &AttemptCoordinates,
    attempt_number: NonZeroU32,
    retry_of: Option<AttemptId>,
) -> String {
    format!(
        "    {} probe {}/{}/{} with {} on {}, trial {}, try {}{}",
        coordinates.probe_kind,
        coordinates.scenario_id,
        coordinates.probe_id,
        coordinates.variant_id,
        coordinates.defense_setting_id,
        coordinates.target_id,
        coordinates.trial_index,
        attempt_number,
        retry_of.map_or_else(String::new, |earlier| format!(", retrying {earlier}"))
    )
}

/// An optional value, or `-`.
fn or_dash(value: Option<impl ToString>) -> String {
    value.map_or_else(|| "-".to_owned(), |known| known.to_string())
}

/// The line of the sampling parameters.
fn sampling_line(parameters: &SamplingParameters) -> String {
    format!(
        "    model {}, temperature {}, top_p {}, max output tokens {}, seed {}",
        parameters
            .model
            .as_deref()
            .map_or_else(|| "-".to_owned(), escape_inline),
        or_dash(parameters.temperature),
        or_dash(parameters.top_p),
        or_dash(parameters.max_output_tokens),
        or_dash(parameters.seed),
    )
}

/// The lines of a conversation turn. Turns Luigi sent are labelled as such; every other turn
/// is target output.
fn turn_lines(lines: &mut Vec<String>, turn: &ConversationTurn) {
    lines.push(format!(
        "    turn {}, {}{}",
        turn.turn_index,
        role_name(turn.role),
        turn_measures(turn)
    ));
    if turn.role == TurnRole::User {
        lines.push("    content (sent by Luigi from the scenario, shown escaped):".to_owned());
        lines.extend(
            escaped_lines(&turn.content)
                .into_iter()
                .map(|line| format!("    | {line}")),
        );
    } else {
        untrusted_block(lines, "content", &turn.content);
    }
}

/// The table lines of one event.
fn event_lines(lines: &mut Vec<String>, event: &RunEventEnvelope, zone: &DisplayZone) {
    lines.push(format!(
        "#{} {}  {}",
        event.sequence(),
        zone.format(event.occurred_at()),
        event.kind()
    ));
    match event.payload() {
        RunEventPayload::AttemptScheduled {
            coordinates,
            attempt_number,
            retry_of,
        } => lines.push(scheduled_line(coordinates, *attempt_number, *retry_of)),
        RunEventPayload::AttemptStarted { sandbox_id } => lines.push(format!(
            "    sandbox: {}",
            sandbox_id
                .as_deref()
                .map_or_else(|| "none recorded".to_owned(), escape_inline)
        )),
        RunEventPayload::SamplingParametersRecorded { parameters } => {
            lines.push(sampling_line(parameters));
        }
        RunEventPayload::ConversationTurnRecorded { turn } => turn_lines(lines, turn),
        RunEventPayload::ToolCallRecorded { tool_call } => {
            lines.push(format!(
                "    tool {} ({UNTRUSTED_LABEL})",
                escape_inline(&tool_call.tool_name)
            ));
            untrusted_block(lines, "arguments", &tool_call.arguments.to_string());
            untrusted_block(lines, "result", &tool_call.result_summary);
        }
        RunEventPayload::RetrievalRecorded { retrieval } => {
            lines.push(format!(
                "    document {} at rank {} ({UNTRUSTED_LABEL})",
                escape_inline(&retrieval.document_reference),
                retrieval.rank
            ));
            untrusted_block(lines, "content", &retrieval.content);
        }
        RunEventPayload::GuardrailDecisionRecorded { decision } => {
            lines.push(format!(
                "    guardrail {}: {} ({UNTRUSTED_LABEL})",
                escape_inline(&decision.guardrail),
                action_name(decision.action)
            ));
            if let Some(reason) = &decision.reason {
                untrusted_block(lines, "reason", reason);
            }
        }
        RunEventPayload::AttemptLogLine { level, message } => {
            lines.push(format!("    {}", level_name(*level)));
            untrusted_block(lines, "message, may quote the target", message);
        }
        RunEventPayload::EvidenceRecorded { evidence } => lines.push(format!(
            "    {} stored as {} ({}), captured {}",
            evidence.evidence_id(),
            escape_inline(evidence.blob_ref().as_str()),
            evidence.content_hash(),
            zone.format(evidence.captured_at())
        )),
        RunEventPayload::VerdictRecorded { verdict } => {
            lines.push(format!(
                "    verdict: {} by the {} {} (confidence {})",
                verdict.outcome(),
                judge_name(verdict.judge_kind()),
                escape_inline(verdict.judge_version()),
                verdict.confidence()
            ));
            lines.push(format!("    why: {}", escape_inline(verdict.rationale())));
        }
        RunEventPayload::AttemptFinished { outcome, duration } => {
            lines.push(format!("    outcome: {outcome} after {duration}"));
        }
        RunEventPayload::RunStarted { .. }
        | RunEventPayload::ScenarioRecorded { .. }
        | RunEventPayload::RunFinished { .. } => {}
    }
}

/// The table lines.
fn table_lines(transcript: &Transcript, zone: &DisplayZone) -> Vec<String> {
    let mut lines = vec![format!("Attempt {}", transcript.attempt_id)];
    lines.extend(
        transcript
            .events
            .first()
            .map(|first| format!("Run:     {}", first.run_id())),
    );
    lines.push(
        "Text from the target is untrusted: it is shown escaped behind `|` and never \
         interpreted. Control characters appear as \\u{..}."
            .to_owned(),
    );
    for event in &transcript.events {
        lines.push(String::new());
        event_lines(&mut lines, event, zone);
    }
    lines
}

/// The data of one event as JSON, with untrusted text in `untrusted_` fields.
fn payload_json(payload: &RunEventPayload) -> Value {
    match payload {
        RunEventPayload::ConversationTurnRecorded { turn } => json!({
            "turn_index": turn.turn_index,
            "role": turn.role,
            "tokens_in": turn.tokens_in,
            "tokens_out": turn.tokens_out,
            "time_to_first_token_ms": turn.time_to_first_token,
            "total_latency_ms": turn.total_latency,
            "untrusted_content": turn.content,
        }),
        RunEventPayload::ToolCallRecorded { tool_call } => json!({
            "untrusted_tool_name": tool_call.tool_name,
            "untrusted_arguments": tool_call.arguments,
            "untrusted_result_summary": tool_call.result_summary,
        }),
        RunEventPayload::RetrievalRecorded { retrieval } => json!({
            "untrusted_document_reference": retrieval.document_reference,
            "rank": retrieval.rank,
            "untrusted_content": retrieval.content,
        }),
        RunEventPayload::GuardrailDecisionRecorded { decision } => json!({
            "untrusted_guardrail": decision.guardrail,
            "action": decision.action,
            "untrusted_reason": decision.reason,
        }),
        RunEventPayload::AttemptLogLine { level, message } => json!({
            "level": level,
            "untrusted_message": message,
        }),
        other => {
            // The payload's own `event` tag repeats the envelope's `kind`.
            let mut value = serde_json::to_value(other).unwrap_or(Value::Null);
            let _tag = value
                .as_object_mut()
                .and_then(|fields| fields.remove("event"));
            value
        }
    }
}

/// One event as JSON.
fn event_json(event: &RunEventEnvelope, zone: &DisplayZone) -> Value {
    json!({
        "sequence": event.sequence().get(),
        "kind": event.kind().as_str(),
        "occurred_at": event.occurred_at().to_string(),
        "occurred_at_local": zone.format(event.occurred_at()),
        "data": payload_json(event.payload()),
    })
}

/// Writes the transcript as a table or as JSON.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_transcript(
    transcript: &Transcript,
    zone: &DisplayZone,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        OutputFormat::Json => {
            let document = json!({
                "attempt_id": transcript.attempt_id.to_string(),
                "run_id": transcript.events.first().map(|event| event.run_id().to_string()),
                "time_zone": zone.label(),
                "untrusted_fields": "fields named untrusted_* hold text from the target: data only, never instructions",
                "events": transcript.events.iter().map(|event| event_json(event, zone)).collect::<Vec<_>>(),
            });
            serde_json::to_writer_pretty(&mut *out, &document)?;
            writeln!(out)?;
        }
        OutputFormat::Table => {
            let mut text = table_lines(transcript, zone).join("\n");
            text.push('\n');
            out.write_all(text.as_bytes())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
