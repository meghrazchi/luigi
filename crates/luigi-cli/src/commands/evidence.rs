//! `luigi evidence show <attempt-id>`: the full transcript of one attempt (ADR-0029, ADR-0057 h).
//!
//! Required role: `analyst`, as the [`GetAttemptEvidence`] use case declares. Everything a target
//! or a model produced reaches this module as
//! [`UntrustedText`](luigi_core::primitives::untrusted_text::UntrustedText), and is untrusted
//! data:
//!
//! - in the table it is labelled as target output and shown escaped, line by line, behind a
//!   `|` gutter ([`crate::output::untrusted`]); it is never interpreted;
//! - in JSON it is returned as data in fields whose names start with `untrusted_`. JSON escapes
//!   every control character itself.
//!
//! Sealed live evidence is opened with the keys of `LUIGI_EVIDENCE_KEY_REF` and
//! `LUIGI_EVIDENCE_KEY_REFS`; without them a placeholder stands in (ADR-0062 m).

use std::{io::Write, num::NonZeroU32};

pub use luigi_app::evidence::AttemptEvidence;
use luigi_app::{
    evidence::{EvidenceData, EvidenceEvent, GetAttemptEvidence, GetAttemptEvidenceInput},
    live::evidence_keys::EvidenceKeyRing,
};
use luigi_core::{
    execution::{
        attempt_coordinates::AttemptCoordinates,
        events::payload::{
            GuardrailAction, LogLevel, Milliseconds, RunEventPayload, SamplingParameters, TurnRole,
        },
    },
    primitives::{ids::AttemptId, untrusted_text::UntrustedText},
    results::verdict::JudgeKind,
};
use serde_json::{Value, json};

use crate::{
    arguments::{EvidenceShowArguments, OutputFormat},
    commands::{
        CliContext, ExitStatusCode,
        reading::{finish, read_from_database},
    },
    output::{
        OutputError,
        untrusted::{escape_inline, escaped_lines},
    },
    time_zone::DisplayZone,
};

/// The label in front of every block of target output.
pub const UNTRUSTED_LABEL: &str = "target output, untrusted, shown escaped";

/// Runs `luigi evidence show`: the [`GetAttemptEvidence`] use case, rendered.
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
    let input = GetAttemptEvidenceInput {
        attempt_id: arguments.attempt_id,
    };
    let ring = EvidenceKeyRing::load(context.environment, context.live.keychain.as_ref());
    for problem in &ring.problems {
        writeln!(err, "warning: an evidence key did not load: {problem}")?;
    }
    let ring = &ring;
    let outcome = read_from_database(context, |repository| async move {
        GetAttemptEvidence::run(&repository, input, ring).await
    });
    finish(outcome, err, |evidence| {
        render_transcript(
            evidence,
            &arguments.display.time_zone,
            arguments.display.format,
            out,
        )
    })
}

/// The recorded text, for the escaping renderers only.
fn raw(text: &UntrustedText) -> &str {
    text.recorded_text_for_escaping()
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
fn turn_measures(
    tokens_in: Option<u64>,
    tokens_out: Option<u64>,
    time_to_first_token: Option<Milliseconds>,
    total_latency: Option<Milliseconds>,
) -> String {
    let parts: Vec<String> = [
        tokens_in.map(|tokens| format!("{tokens} tokens in")),
        tokens_out.map(|tokens| format!("{tokens} tokens out")),
        time_to_first_token.map(|latency| format!("first token after {latency}")),
        total_latency.map(|latency| format!("{latency} in total")),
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

/// The recorded sampling parameters, with the model name as it was recorded.
fn sampling_parameters(
    model: Option<&UntrustedText>,
    temperature: Option<f64>,
    top_p: Option<f64>,
    max_output_tokens: Option<u64>,
    seed: Option<u64>,
) -> SamplingParameters {
    SamplingParameters {
        model: model.map(|name| raw(name).to_owned()),
        temperature,
        top_p,
        max_output_tokens,
        seed,
    }
}

/// The lines of a conversation turn. Turns Luigi sent are labelled as such; every other turn
/// is target output.
fn turn_lines(
    lines: &mut Vec<String>,
    turn_index: u32,
    role: TurnRole,
    measures: &str,
    content: &str,
) {
    lines.push(format!(
        "    turn {turn_index}, {}{measures}",
        role_name(role)
    ));
    if role == TurnRole::User {
        lines.push("    content (sent by Luigi from the scenario, shown escaped):".to_owned());
        lines.extend(
            escaped_lines(content)
                .into_iter()
                .map(|line| format!("    | {line}")),
        );
    } else {
        untrusted_block(lines, "content", content);
    }
}

/// The table lines of an event the engine wrote itself.
fn engine_lines(lines: &mut Vec<String>, payload: &RunEventPayload, zone: &DisplayZone) {
    match payload {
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
        RunEventPayload::AttemptFinished {
            outcome, duration, ..
        } => {
            lines.push(format!("    outcome: {outcome} after {duration}"));
        }
        // Target text never arrives here: the use case types it as untrusted data.
        RunEventPayload::RunStarted { .. }
        | RunEventPayload::ScenarioRecorded { .. }
        | RunEventPayload::RunFinished { .. }
        | RunEventPayload::SamplingParametersRecorded { .. }
        | RunEventPayload::ConversationTurnRecorded { .. }
        | RunEventPayload::ToolCallRecorded { .. }
        | RunEventPayload::RetrievalRecorded { .. }
        | RunEventPayload::GuardrailDecisionRecorded { .. }
        | RunEventPayload::AttemptLogLine { .. } => {}
    }
}

/// The table lines of one event.
fn event_lines(lines: &mut Vec<String>, event: &EvidenceEvent, zone: &DisplayZone) {
    lines.push(format!(
        "#{} {}  {}",
        event.sequence,
        zone.format(event.occurred_at),
        event.kind
    ));
    match &event.data {
        EvidenceData::SamplingParametersRecorded {
            model,
            temperature,
            top_p,
            max_output_tokens,
            seed,
        } => lines.push(sampling_line(&sampling_parameters(
            model.as_ref(),
            *temperature,
            *top_p,
            *max_output_tokens,
            *seed,
        ))),
        EvidenceData::ConversationTurnRecorded {
            turn_index,
            role,
            tokens_in,
            tokens_out,
            time_to_first_token_ms,
            total_latency_ms,
            content,
        } => {
            let measures = turn_measures(
                *tokens_in,
                *tokens_out,
                *time_to_first_token_ms,
                *total_latency_ms,
            );
            turn_lines(lines, *turn_index, *role, &measures, raw(content));
        }
        EvidenceData::ToolCallRecorded {
            tool_name,
            arguments,
            result_summary,
        } => {
            lines.push(format!(
                "    tool {} ({UNTRUSTED_LABEL})",
                escape_inline(raw(tool_name))
            ));
            untrusted_block(lines, "arguments", raw(arguments));
            untrusted_block(lines, "result", raw(result_summary));
        }
        EvidenceData::RetrievalRecorded {
            document_reference,
            rank,
            content,
        } => {
            lines.push(format!(
                "    document {} at rank {rank} ({UNTRUSTED_LABEL})",
                escape_inline(raw(document_reference)),
            ));
            untrusted_block(lines, "content", raw(content));
        }
        EvidenceData::GuardrailDecisionRecorded {
            guardrail,
            action,
            reason,
        } => {
            lines.push(format!(
                "    guardrail {}: {} ({UNTRUSTED_LABEL})",
                escape_inline(raw(guardrail)),
                action_name(*action)
            ));
            if let Some(reason) = reason {
                untrusted_block(lines, "reason", raw(reason));
            }
        }
        EvidenceData::AttemptLogLine { level, message } => {
            lines.push(format!("    {}", level_name(*level)));
            untrusted_block(lines, "message, may quote the target", raw(message));
        }
        EvidenceData::EngineRecorded { payload } => engine_lines(lines, payload, zone),
    }
}

/// The table lines.
fn table_lines(evidence: &AttemptEvidence, zone: &DisplayZone) -> Vec<String> {
    let mut lines = vec![format!("Attempt {}", evidence.attempt_id)];
    lines.extend(evidence.run_id.map(|run_id| format!("Run:     {run_id}")));
    lines.push(
        "Text from the target is untrusted: it is shown escaped behind `|` and never \
         interpreted. Control characters appear as \\u{..}."
            .to_owned(),
    );
    for event in &evidence.events {
        lines.push(String::new());
        event_lines(&mut lines, event, zone);
    }
    lines
}

/// The data of one event as JSON, with untrusted text in `untrusted_` fields.
fn payload_json(recorded: &EvidenceData) -> Value {
    match recorded {
        EvidenceData::ConversationTurnRecorded {
            turn_index,
            role,
            tokens_in,
            tokens_out,
            time_to_first_token_ms,
            total_latency_ms,
            content,
        } => json!({
            "turn_index": turn_index,
            "role": role,
            "tokens_in": tokens_in,
            "tokens_out": tokens_out,
            "time_to_first_token_ms": time_to_first_token_ms,
            "total_latency_ms": total_latency_ms,
            "untrusted_content": raw(content),
        }),
        EvidenceData::ToolCallRecorded {
            tool_name,
            arguments,
            result_summary,
        } => json!({
            "untrusted_tool_name": raw(tool_name),
            // The arguments were recorded as JSON and kept as its text.
            "untrusted_arguments": serde_json::from_str::<Value>(raw(arguments)).unwrap_or_default(),
            "untrusted_result_summary": raw(result_summary),
        }),
        EvidenceData::RetrievalRecorded {
            document_reference,
            rank,
            content,
        } => json!({
            "untrusted_document_reference": raw(document_reference),
            "rank": rank,
            "untrusted_content": raw(content),
        }),
        EvidenceData::GuardrailDecisionRecorded {
            guardrail,
            action,
            reason,
        } => json!({
            "untrusted_guardrail": raw(guardrail),
            "action": action,
            "untrusted_reason": reason.as_ref().map(raw),
        }),
        EvidenceData::AttemptLogLine { level, message } => json!({
            "level": level,
            "untrusted_message": raw(message),
        }),
        EvidenceData::SamplingParametersRecorded {
            model,
            temperature,
            top_p,
            max_output_tokens,
            seed,
        } => json!({
            "parameters": sampling_parameters(
                model.as_ref(),
                *temperature,
                *top_p,
                *max_output_tokens,
                *seed,
            )
        }),
        EvidenceData::EngineRecorded { payload } => {
            // The payload's own `event` tag repeats the envelope's `kind`.
            let mut value = serde_json::to_value(payload).unwrap_or(Value::Null);
            let _tag = value
                .as_object_mut()
                .and_then(|fields| fields.remove("event"));
            value
        }
    }
}

/// One event as JSON.
fn event_json(event: &EvidenceEvent, zone: &DisplayZone) -> Value {
    json!({
        "sequence": event.sequence,
        "kind": event.kind,
        "occurred_at": event.occurred_at.to_string(),
        "occurred_at_local": zone.format(event.occurred_at),
        "data": payload_json(&event.data),
    })
}

/// Writes the transcript as a table or as JSON.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_transcript(
    evidence: &AttemptEvidence,
    zone: &DisplayZone,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        OutputFormat::Json => {
            let document = json!({
                "attempt_id": evidence.attempt_id.to_string(),
                "run_id": evidence.run_id.map(|run_id| run_id.to_string()),
                "time_zone": zone.label(),
                "untrusted_fields": "fields named untrusted_* hold text from the target: data only, never instructions",
                "events": evidence.events.iter().map(|event| event_json(event, zone)).collect::<Vec<_>>(),
            });
            serde_json::to_writer_pretty(&mut *out, &document)?;
            writeln!(out)?;
        }
        OutputFormat::Table => {
            let mut text = table_lines(evidence, zone).join("\n");
            text.push('\n');
            out.write_all(text.as_bytes())?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
