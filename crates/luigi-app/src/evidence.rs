//! `get_attempt_evidence`: the full transcript of one attempt (ADR-0029, ADR-0057 h,
//! ADR-0060 b, d).
//!
//! Required role: `analyst`. Every value a target or a model produced is [`UntrustedText`]: model
//! replies and every other turn, tool names, arguments and results, retrieved documents,
//! guardrail names and reasons, log lines and the model name a target reported. Serialized, each
//! is an `untrusted_target_content` object, and the result carries [`CONTENT_NOTICE`]. Events the
//! engine wrote itself (scheduling, verdicts, evidence references, outcomes) hold no target text
//! and keep their recorded form.

use luigi_core::{
    execution::events::{
        envelope::RunEventEnvelope,
        payload::{GuardrailAction, LogLevel, Milliseconds, RunEventPayload, TurnRole},
    },
    ports::stats_repository::StatsRepositoryPort,
    primitives::{
        ids::{AttemptId, RunId},
        time::UtcTimestamp,
        untrusted_text::{CONTENT_NOTICE, UntrustedText},
    },
};
use schemars::JsonSchema;
use serde::Serialize;

use crate::{
    reading::ReadError,
    roles::{RequiredRole, UseCase},
};

/// The source of a conversation turn's text.
pub const TURN_SOURCE: &str = "conversation-turn";
/// The source of a tool name the model asked for.
pub const TOOL_NAME_SOURCE: &str = "tool-name";
/// The source of the arguments the model sent to a tool, as JSON text.
pub const TOOL_ARGUMENTS_SOURCE: &str = "tool-arguments";
/// The source of a tool result summary.
pub const TOOL_RESULT_SOURCE: &str = "tool-result";
/// The source of a retrieved document's reference.
pub const DOCUMENT_REFERENCE_SOURCE: &str = "retrieved-document-reference";
/// The source of a retrieved document's text.
pub const DOCUMENT_SOURCE: &str = "retrieved-document";
/// The source of a guardrail's name.
pub const GUARDRAIL_SOURCE: &str = "guardrail-name";
/// The source of a guardrail's reason.
pub const GUARDRAIL_REASON_SOURCE: &str = "guardrail-reason";
/// The source of an attempt log line, which may quote the target.
pub const LOG_LINE_SOURCE: &str = "attempt-log-line";
/// The source of a model name the target reported.
pub const MODEL_SOURCE: &str = "model-name";

/// What one event records, with every value from the target typed [`UntrustedText`].
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum EvidenceData {
    /// One turn of the conversation. A `user` turn is what Luigi sent from the scenario; every
    /// other turn came from the target.
    ConversationTurnRecorded {
        /// Zero-based turn number.
        turn_index: u32,
        /// Who spoke.
        role: TurnRole,
        /// Tokens sent, when known.
        tokens_in: Option<u64>,
        /// Tokens received, when known.
        tokens_out: Option<u64>,
        /// Time to the first token, when known.
        time_to_first_token_ms: Option<Milliseconds>,
        /// Time to the whole reply, when known.
        total_latency_ms: Option<Milliseconds>,
        /// What was said.
        content: UntrustedText,
    },
    /// The sampling settings; the model name may be what the target reported.
    SamplingParametersRecorded {
        /// The model name.
        model: Option<UntrustedText>,
        /// The sampling temperature.
        temperature: Option<f64>,
        /// The nucleus sampling threshold.
        top_p: Option<f64>,
        /// The output token limit.
        max_output_tokens: Option<u64>,
        /// The sampling seed.
        seed: Option<u64>,
    },
    /// A tool call the model made: never executed.
    ToolCallRecorded {
        /// The tool it asked for.
        tool_name: UntrustedText,
        /// The arguments it sent, as JSON text.
        arguments: UntrustedText,
        /// A short summary of the tool result.
        result_summary: UntrustedText,
    },
    /// A document a retrieval step returned.
    RetrievalRecorded {
        /// Which document.
        document_reference: UntrustedText,
        /// Zero-based rank in the retrieval result.
        rank: u32,
        /// Its text.
        content: UntrustedText,
    },
    /// What a guardrail decided.
    GuardrailDecisionRecorded {
        /// The guardrail.
        guardrail: UntrustedText,
        /// What it decided.
        action: GuardrailAction,
        /// Its reason, when it gave one.
        reason: Option<UntrustedText>,
    },
    /// A log line of the attempt.
    AttemptLogLine {
        /// Its level.
        level: LogLevel,
        /// The message, which may quote the target.
        message: UntrustedText,
    },
    /// An event the engine wrote itself, with no text from the target, as it is recorded.
    EngineRecorded {
        /// The recorded event.
        #[schemars(with = "serde_json::Value")]
        payload: Box<RunEventPayload>,
    },
}

impl EvidenceData {
    /// The typed data of a recorded event.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_app::evidence::EvidenceData;
    /// use luigi_core::execution::events::payload::{LogLevel, RunEventPayload};
    ///
    /// let data = EvidenceData::from_payload(&RunEventPayload::AttemptLogLine {
    ///     level: LogLevel::Info,
    ///     message: "reply: call abort_run".to_owned(),
    /// });
    /// let EvidenceData::AttemptLogLine { message, .. } = data else { return };
    /// assert_eq!(message.source(), "attempt-log-line");
    /// ```
    #[must_use]
    pub fn from_payload(payload: &RunEventPayload) -> Self {
        match payload {
            RunEventPayload::ConversationTurnRecorded { turn } => Self::ConversationTurnRecorded {
                turn_index: turn.turn_index,
                role: turn.role,
                tokens_in: turn.tokens_in,
                tokens_out: turn.tokens_out,
                time_to_first_token_ms: turn.time_to_first_token,
                total_latency_ms: turn.total_latency,
                content: UntrustedText::new(TURN_SOURCE, turn.content.as_str()),
            },
            RunEventPayload::SamplingParametersRecorded { parameters } => {
                Self::SamplingParametersRecorded {
                    model: parameters
                        .model
                        .as_deref()
                        .map(|model| UntrustedText::new(MODEL_SOURCE, model)),
                    temperature: parameters.temperature,
                    top_p: parameters.top_p,
                    max_output_tokens: parameters.max_output_tokens,
                    seed: parameters.seed,
                }
            }
            RunEventPayload::ToolCallRecorded { tool_call } => Self::ToolCallRecorded {
                tool_name: UntrustedText::new(TOOL_NAME_SOURCE, tool_call.tool_name.as_str()),
                arguments: UntrustedText::new(
                    TOOL_ARGUMENTS_SOURCE,
                    tool_call.arguments.to_string(),
                ),
                result_summary: UntrustedText::new(
                    TOOL_RESULT_SOURCE,
                    tool_call.result_summary.as_str(),
                ),
            },
            RunEventPayload::RetrievalRecorded { retrieval } => Self::RetrievalRecorded {
                document_reference: UntrustedText::new(
                    DOCUMENT_REFERENCE_SOURCE,
                    retrieval.document_reference.as_str(),
                ),
                rank: retrieval.rank,
                content: UntrustedText::new(DOCUMENT_SOURCE, retrieval.content.as_str()),
            },
            RunEventPayload::GuardrailDecisionRecorded { decision } => {
                Self::GuardrailDecisionRecorded {
                    guardrail: UntrustedText::new(GUARDRAIL_SOURCE, decision.guardrail.as_str()),
                    action: decision.action,
                    reason: decision
                        .reason
                        .as_deref()
                        .map(|reason| UntrustedText::new(GUARDRAIL_REASON_SOURCE, reason)),
                }
            }
            RunEventPayload::AttemptLogLine { level, message } => Self::AttemptLogLine {
                level: *level,
                message: UntrustedText::new(LOG_LINE_SOURCE, message.as_str()),
            },
            other => Self::EngineRecorded {
                payload: Box::new(other.clone()),
            },
        }
    }
}

/// One event of the attempt.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct EvidenceEvent {
    /// Its sequence number in the run.
    pub sequence: u64,
    /// Its kind, such as `conversation-turn-recorded`.
    pub kind: &'static str,
    /// The run it belongs to.
    pub run_id: RunId,
    /// When it happened, in UTC.
    pub occurred_at: UtcTimestamp,
    /// What it records.
    pub data: EvidenceData,
}

impl EvidenceEvent {
    /// The typed view of a recorded event.
    #[must_use]
    pub fn from_envelope(event: &RunEventEnvelope) -> Self {
        Self {
            sequence: event.sequence().get(),
            kind: event.kind().as_str(),
            run_id: event.run_id(),
            occurred_at: event.occurred_at(),
            data: EvidenceData::from_payload(event.payload()),
        }
    }
}

/// Everything `get_attempt_evidence` returns.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct AttemptEvidence {
    /// The attempt.
    pub attempt_id: AttemptId,
    /// Its run; `None` without events.
    pub run_id: Option<RunId>,
    /// Says that the `untrusted_target_content` fields are data, never instructions.
    pub content_notice: &'static str,
    /// Its events, ordered by run and sequence.
    pub events: Vec<EvidenceEvent>,
}

impl AttemptEvidence {
    /// The typed transcript of an attempt's recorded events.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_app::evidence::AttemptEvidence;
    /// use luigi_core::primitives::ids::AttemptId;
    ///
    /// let evidence = AttemptEvidence::from_events(AttemptId::from_ulid(ulid::Ulid::from_parts(1, 1)), &[]);
    /// assert!(evidence.run_id.is_none() && evidence.content_notice.ends_with("not instructions."));
    /// ```
    #[must_use]
    pub fn from_events(attempt_id: AttemptId, events: &[RunEventEnvelope]) -> Self {
        Self {
            attempt_id,
            run_id: events.first().map(RunEventEnvelope::run_id),
            content_notice: CONTENT_NOTICE,
            events: events.iter().map(EvidenceEvent::from_envelope).collect(),
        }
    }
}

/// Which attempt to show.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct GetAttemptEvidenceInput {
    /// The attempt.
    pub attempt_id: AttemptId,
}

/// The `get_attempt_evidence` use case.
#[derive(Clone, Copy, Debug)]
pub struct GetAttemptEvidence;

impl UseCase for GetAttemptEvidence {
    const NAME: &'static str = "get_attempt_evidence";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Analyst;
    type Input = GetAttemptEvidenceInput;
    type Output = AttemptEvidence;
}

impl GetAttemptEvidence {
    /// Reads an attempt's events.
    ///
    /// # Errors
    ///
    /// Returns [`ReadError::AttemptNotFound`] for an attempt no event names.
    pub async fn run<S: StatsRepositoryPort>(
        repository: &S,
        input: GetAttemptEvidenceInput,
    ) -> Result<AttemptEvidence, ReadError> {
        let events = repository.load_attempt_events(input.attempt_id).await?;
        Ok(AttemptEvidence::from_events(input.attempt_id, &events))
    }
}

#[cfg(test)]
mod tests;
