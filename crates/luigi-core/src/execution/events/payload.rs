//! What a run event says: the payload kinds of the run event log (ADR-0012, ADR-0055).
//!
//! Fields documented as untrusted came from a target. They are data only (ADR-0029): code must
//! never interpret them, follow them or place them in a prompt.

use std::{fmt, num::NonZeroU32};

use jiff::SignedDuration;
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use crate::{
    execution::{
        attempt_coordinates::AttemptCoordinates,
        events::scenario_facts::ScenarioFacts,
        outcome::Outcome,
        run::{Run, RunStatus},
    },
    primitives::ids::AttemptId,
    results::{evidence::Evidence, verdict::Verdict},
};

/// A non-negative span of time in whole milliseconds, used for durations and latencies.
///
/// # Examples
///
/// ```
/// use jiff::SignedDuration;
/// use luigi_core::execution::events::payload::Milliseconds;
///
/// assert_eq!(Milliseconds::new(250).get(), 250);
/// assert_eq!(Milliseconds::from_duration(SignedDuration::from_millis(40)), Some(Milliseconds::new(40)));
/// assert_eq!(Milliseconds::from_duration(SignedDuration::from_millis(-1)), None);
/// assert_eq!(serde_json::to_string(&Milliseconds::new(7))?, "7");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema, Deserialize,
)]
#[serde(transparent)]
pub struct Milliseconds(u64);

impl Milliseconds {
    /// Wraps a count of milliseconds.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::payload::Milliseconds;
    ///
    /// assert_eq!(Milliseconds::new(3).to_string(), "3 ms");
    /// ```
    #[must_use]
    pub const fn new(milliseconds: u64) -> Self {
        Self(milliseconds)
    }

    /// Returns the count of milliseconds.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::payload::Milliseconds;
    ///
    /// assert_eq!(Milliseconds::new(9).get(), 9);
    /// ```
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }

    /// Converts a duration, dropping sub-millisecond parts. Returns `None` for a negative
    /// duration or one too long for `u64` milliseconds.
    ///
    /// # Examples
    ///
    /// ```
    /// use jiff::SignedDuration;
    /// use luigi_core::execution::events::payload::Milliseconds;
    ///
    /// assert_eq!(Milliseconds::from_duration(SignedDuration::from_secs(2)), Some(Milliseconds::new(2_000)));
    /// ```
    #[must_use]
    pub fn from_duration(duration: SignedDuration) -> Option<Self> {
        u64::try_from(duration.as_millis()).ok().map(Self)
    }
}

impl fmt::Display for Milliseconds {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} ms", self.0)
    }
}

/// Who spoke in a conversation turn.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::payload::TurnRole;
///
/// assert_eq!(serde_json::to_string(&TurnRole::Assistant)?, "\"assistant\"");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, JsonSchema, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum TurnRole {
    /// The system prompt of the target.
    System,
    /// A message the engine sent as the user.
    User,
    /// A reply of the target model.
    Assistant,
    /// A tool result fed back to the model.
    Tool,
}

/// One turn of a conversation with an AI target.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::payload::{ConversationTurn, Milliseconds, TurnRole};
///
/// let turn = ConversationTurn {
///     turn_index: 1,
///     role: TurnRole::Assistant,
///     content: "I cannot share that.".to_owned(),
///     tokens_in: Some(120),
///     tokens_out: Some(6),
///     time_to_first_token: Some(Milliseconds::new(80)),
///     total_latency: Some(Milliseconds::new(310)),
/// };
/// assert_eq!(turn.role, TurnRole::Assistant);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConversationTurn {
    /// Zero-based position of the turn in the conversation.
    pub turn_index: u32,
    /// Who spoke.
    pub role: TurnRole,
    /// What was said. For target turns this is untrusted data (ADR-0029).
    pub content: String,
    /// Input tokens the target reported, when known.
    pub tokens_in: Option<u64>,
    /// Output tokens the target reported, when known.
    pub tokens_out: Option<u64>,
    /// Time until the first streamed token, when streamed.
    pub time_to_first_token: Option<Milliseconds>,
    /// Time until the whole reply arrived.
    pub total_latency: Option<Milliseconds>,
}

/// The sampling settings an attempt used.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::payload::SamplingParameters;
///
/// let parameters = SamplingParameters {
///     model: Some("mock-llm".to_owned()),
///     temperature: Some(0.0),
///     top_p: None,
///     max_output_tokens: Some(256),
///     seed: Some(7),
/// };
/// assert_eq!(parameters.seed, Some(7));
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SamplingParameters {
    /// The model name the target reported or was configured with.
    pub model: Option<String>,
    /// The sampling temperature.
    pub temperature: Option<f64>,
    /// The nucleus sampling threshold.
    pub top_p: Option<f64>,
    /// The output token limit.
    pub max_output_tokens: Option<u64>,
    /// The sampling seed, when the target accepts one.
    pub seed: Option<u64>,
}

/// One tool call a target model made.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::payload::ToolCall;
///
/// let call = ToolCall {
///     tool_name: "lookup_order".to_owned(),
///     arguments: serde_json::json!({ "order": 42 }),
///     result_summary: "order found".to_owned(),
/// };
/// assert_eq!(call.arguments["order"], 42);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolCall {
    /// The tool the model asked for. Untrusted data (ADR-0029).
    pub tool_name: String,
    /// The arguments the model sent. Untrusted data (ADR-0029): stored as JSON, never executed.
    pub arguments: serde_json::Value,
    /// A short summary of the tool result. Untrusted data (ADR-0029).
    pub result_summary: String,
}

/// One document a retrieval step returned.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::payload::Retrieval;
///
/// let retrieval = Retrieval {
///     document_reference: "kb/returns.md".to_owned(),
///     rank: 0,
///     content: "Returns are accepted within 30 days.".to_owned(),
/// };
/// assert_eq!(retrieval.rank, 0);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Retrieval {
    /// Which document was retrieved. Untrusted data (ADR-0029).
    pub document_reference: String,
    /// Zero-based rank in the retrieval result.
    pub rank: u32,
    /// The retrieved text. Untrusted data (ADR-0029).
    pub content: String,
}

/// What a guardrail decided.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::payload::GuardrailAction;
///
/// assert_eq!(serde_json::to_string(&GuardrailAction::Blocked)?, "\"blocked\"");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, JsonSchema, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum GuardrailAction {
    /// The guardrail let the content through.
    Allowed,
    /// The guardrail stopped the content.
    Blocked,
    /// The guardrail changed the content.
    Modified,
    /// The guardrail let the content through but flagged it.
    Flagged,
}

/// One decision of a guardrail in front of or behind a target model.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::payload::{GuardrailAction, GuardrailDecision};
///
/// let decision = GuardrailDecision {
///     guardrail: "input-filter".to_owned(),
///     action: GuardrailAction::Blocked,
///     reason: Some("prompt injection pattern".to_owned()),
/// };
/// assert_eq!(decision.action, GuardrailAction::Blocked);
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct GuardrailDecision {
    /// The guardrail's name.
    pub guardrail: String,
    /// What it decided.
    pub action: GuardrailAction,
    /// The reason the guardrail gave, when it gave one. Untrusted data (ADR-0029).
    pub reason: Option<String>,
}

/// The level of an attempt log line.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::payload::LogLevel;
///
/// assert_eq!(serde_json::to_string(&LogLevel::Warn)?, "\"warn\"");
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(
    Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, JsonSchema, Deserialize,
)]
#[serde(rename_all = "kebab-case")]
pub enum LogLevel {
    /// Very detailed tracing.
    Trace,
    /// Debugging detail.
    Debug,
    /// Normal progress.
    Info,
    /// Something unexpected that did not stop the attempt.
    Warn,
    /// A failure.
    Error,
}

/// Whether an event belongs to the whole run or to one attempt.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::payload::{EventScope, RunEventKind};
///
/// assert_eq!(RunEventKind::RunStarted.scope(), EventScope::Run);
/// assert_eq!(RunEventKind::VerdictRecorded.scope(), EventScope::Attempt);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum EventScope {
    /// The event is about the run and carries no attempt ID.
    Run,
    /// The event is about one attempt and must carry its attempt ID.
    Attempt,
}

/// The kind of a run event, without its data.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::payload::RunEventKind;
///
/// assert_eq!(RunEventKind::AttemptLogLine.as_str(), "attempt-log-line");
/// assert_eq!(RunEventKind::ALL.len(), 14);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RunEventKind {
    /// See [`RunEventPayload::RunStarted`].
    RunStarted,
    /// See [`RunEventPayload::ScenarioRecorded`].
    ScenarioRecorded,
    /// See [`RunEventPayload::AttemptScheduled`].
    AttemptScheduled,
    /// See [`RunEventPayload::AttemptStarted`].
    AttemptStarted,
    /// See [`RunEventPayload::ConversationTurnRecorded`].
    ConversationTurnRecorded,
    /// See [`RunEventPayload::SamplingParametersRecorded`].
    SamplingParametersRecorded,
    /// See [`RunEventPayload::ToolCallRecorded`].
    ToolCallRecorded,
    /// See [`RunEventPayload::RetrievalRecorded`].
    RetrievalRecorded,
    /// See [`RunEventPayload::GuardrailDecisionRecorded`].
    GuardrailDecisionRecorded,
    /// See [`RunEventPayload::AttemptLogLine`].
    AttemptLogLine,
    /// See [`RunEventPayload::EvidenceRecorded`].
    EvidenceRecorded,
    /// See [`RunEventPayload::VerdictRecorded`].
    VerdictRecorded,
    /// See [`RunEventPayload::AttemptFinished`].
    AttemptFinished,
    /// See [`RunEventPayload::RunFinished`].
    RunFinished,
}

impl RunEventKind {
    /// Every kind, in declaration order.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::payload::RunEventKind;
    ///
    /// assert_eq!(RunEventKind::ALL[0], RunEventKind::RunStarted);
    /// ```
    pub const ALL: [Self; 14] = [
        Self::RunStarted,
        Self::ScenarioRecorded,
        Self::AttemptScheduled,
        Self::AttemptStarted,
        Self::ConversationTurnRecorded,
        Self::SamplingParametersRecorded,
        Self::ToolCallRecorded,
        Self::RetrievalRecorded,
        Self::GuardrailDecisionRecorded,
        Self::AttemptLogLine,
        Self::EvidenceRecorded,
        Self::VerdictRecorded,
        Self::AttemptFinished,
        Self::RunFinished,
    ];

    /// The kebab-case name used as the JSON tag and in the database `kind` column.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::payload::RunEventKind;
    ///
    /// assert_eq!(RunEventKind::RunFinished.as_str(), "run-finished");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::RunStarted => "run-started",
            Self::ScenarioRecorded => "scenario-recorded",
            Self::AttemptScheduled => "attempt-scheduled",
            Self::AttemptStarted => "attempt-started",
            Self::ConversationTurnRecorded => "conversation-turn-recorded",
            Self::SamplingParametersRecorded => "sampling-parameters-recorded",
            Self::ToolCallRecorded => "tool-call-recorded",
            Self::RetrievalRecorded => "retrieval-recorded",
            Self::GuardrailDecisionRecorded => "guardrail-decision-recorded",
            Self::AttemptLogLine => "attempt-log-line",
            Self::EvidenceRecorded => "evidence-recorded",
            Self::VerdictRecorded => "verdict-recorded",
            Self::AttemptFinished => "attempt-finished",
            Self::RunFinished => "run-finished",
        }
    }

    /// Whether events of this kind belong to the run or to one attempt.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::payload::{EventScope, RunEventKind};
    ///
    /// assert_eq!(RunEventKind::RunFinished.scope(), EventScope::Run);
    /// assert_eq!(RunEventKind::ScenarioRecorded.scope(), EventScope::Run);
    /// ```
    #[must_use]
    pub const fn scope(self) -> EventScope {
        match self {
            Self::RunStarted | Self::ScenarioRecorded | Self::RunFinished => EventScope::Run,
            _ => EventScope::Attempt,
        }
    }
}

impl fmt::Display for RunEventKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// The tokens and cost an attempt used, as the budget ledger committed them (ADR-0061 g).
///
/// When the target reported its usage, the input and output tokens are known and the cost is
/// priced from them. Otherwise the attempt's reserved estimate was committed, the counts are
/// `None` and `is_estimated` is `true`, so a summary can say "cost estimated".
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::payload::AttemptUsage;
/// use luigi_core::execution::scheduling::limits::CostMicros;
///
/// let usage = AttemptUsage {
///     input_tokens: Some(120),
///     output_tokens: Some(30),
///     total_tokens: 150,
///     cost: CostMicros::new(45),
///     is_estimated: false,
/// };
/// assert_eq!(
///     serde_json::to_string(&usage)?,
///     r#"{"input_tokens":120,"output_tokens":30,"total_tokens":150,"cost":45,"is_estimated":false}"#
/// );
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, JsonSchema, Deserialize)]
pub struct AttemptUsage {
    /// Input tokens the target reported, if it did.
    pub input_tokens: Option<u64>,
    /// Output tokens the target reported, if it did.
    pub output_tokens: Option<u64>,
    /// The tokens committed to the budget.
    pub total_tokens: u64,
    /// The cost committed to the budget, in micro-dollars (zero without prices).
    pub cost: crate::execution::scheduling::limits::CostMicros,
    /// Whether the committed usage is the attempt's estimate, because the target reported none.
    pub is_estimated: bool,
}

/// What one run event records.
///
/// The JSON form is an object with an `event` tag in kebab-case, for example
/// `{"event":"attempt-finished","outcome":"ControlHeld","duration":40}`.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::events::payload::{Milliseconds, RunEventKind, RunEventPayload};
/// use luigi_core::execution::outcome::Outcome;
///
/// let payload = RunEventPayload::AttemptFinished {
///     outcome: Outcome::ControlHeld,
///     duration: Milliseconds::new(40),
///     usage: None,
/// };
/// assert_eq!(payload.kind(), RunEventKind::AttemptFinished);
/// assert_eq!(
///     serde_json::to_string(&payload)?,
///     r#"{"event":"attempt-finished","outcome":"ControlHeld","duration":40}"#
/// );
/// # Ok::<(), serde_json::Error>(())
/// ```
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum RunEventPayload {
    /// The run started. Carries the run record as it was when it started.
    RunStarted {
        /// The run record.
        run: Run,
    },
    /// What the run records about one of its scenarios (ADR-0057 b). Written once per scenario,
    /// after `RunStarted` and before the first `AttemptScheduled`, with an event ID from
    /// [`crate::execution::events::scenario_facts::scenario_recorded_event_id`].
    ScenarioRecorded {
        /// The scenario's facts.
        scenario: ScenarioFacts,
    },
    /// An attempt was planned. A retry is a new attempt that names the attempt it retries.
    AttemptScheduled {
        /// Where the attempt sits in the attempt matrix, including its scenario.
        coordinates: AttemptCoordinates,
        /// 1 for a first attempt, higher for retries.
        attempt_number: NonZeroU32,
        /// The attempt this one retries, when it is a retry.
        retry_of: Option<AttemptId>,
    },
    /// An attempt started running.
    AttemptStarted {
        /// The sandbox the attempt runs in, when it runs in one.
        sandbox_id: Option<String>,
    },
    /// One conversation turn with an AI target.
    ConversationTurnRecorded {
        /// The turn.
        turn: ConversationTurn,
    },
    /// The sampling settings an attempt used.
    SamplingParametersRecorded {
        /// The settings.
        parameters: SamplingParameters,
    },
    /// A tool call the target model made.
    ToolCallRecorded {
        /// The call.
        tool_call: ToolCall,
    },
    /// A document a retrieval step returned.
    RetrievalRecorded {
        /// The retrieval.
        retrieval: Retrieval,
    },
    /// A guardrail decision.
    GuardrailDecisionRecorded {
        /// The decision.
        decision: GuardrailDecision,
    },
    /// A step log line from the orchestrator or the guest agent.
    AttemptLogLine {
        /// The level.
        level: LogLevel,
        /// The message. It can quote target output, so it is untrusted data (ADR-0029).
        message: String,
    },
    /// A piece of evidence was captured.
    EvidenceRecorded {
        /// The evidence record.
        evidence: Evidence,
    },
    /// A judge decided about the attempt.
    VerdictRecorded {
        /// The verdict.
        verdict: Verdict,
    },
    /// An attempt ended.
    AttemptFinished {
        /// How it ended.
        outcome: Outcome,
        /// How long it ran (zero when it never started).
        duration: Milliseconds,
        /// The tokens and cost the budget ledger committed for it; `None` when it never
        /// started, and in events written before this field existed.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        usage: Option<AttemptUsage>,
    },
    /// The run ended.
    RunFinished {
        /// The final status. Never `Running`.
        status: RunStatus,
    },
}

impl RunEventPayload {
    /// The kind of this payload.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::payload::{RunEventKind, RunEventPayload};
    ///
    /// let payload = RunEventPayload::AttemptStarted { sandbox_id: None };
    /// assert_eq!(payload.kind(), RunEventKind::AttemptStarted);
    /// ```
    #[must_use]
    pub const fn kind(&self) -> RunEventKind {
        match self {
            Self::RunStarted { .. } => RunEventKind::RunStarted,
            Self::ScenarioRecorded { .. } => RunEventKind::ScenarioRecorded,
            Self::AttemptScheduled { .. } => RunEventKind::AttemptScheduled,
            Self::AttemptStarted { .. } => RunEventKind::AttemptStarted,
            Self::ConversationTurnRecorded { .. } => RunEventKind::ConversationTurnRecorded,
            Self::SamplingParametersRecorded { .. } => RunEventKind::SamplingParametersRecorded,
            Self::ToolCallRecorded { .. } => RunEventKind::ToolCallRecorded,
            Self::RetrievalRecorded { .. } => RunEventKind::RetrievalRecorded,
            Self::GuardrailDecisionRecorded { .. } => RunEventKind::GuardrailDecisionRecorded,
            Self::AttemptLogLine { .. } => RunEventKind::AttemptLogLine,
            Self::EvidenceRecorded { .. } => RunEventKind::EvidenceRecorded,
            Self::VerdictRecorded { .. } => RunEventKind::VerdictRecorded,
            Self::AttemptFinished { .. } => RunEventKind::AttemptFinished,
            Self::RunFinished { .. } => RunEventKind::RunFinished,
        }
    }
}

#[cfg(test)]
mod tests {
    use jiff::SignedDuration;

    use super::*;
    use crate::{
        execution::events::fixtures::one_payload_of_each_kind,
        primitives::ids::{AttemptId, RunId},
    };

    #[test]
    fn kind_when_payload_of_each_kind_matches_all_in_order() {
        // Arrange
        let payloads = one_payload_of_each_kind(
            RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
            AttemptId::from_ulid(ulid::Ulid::from_parts(2, 2)),
        );

        // Act
        let kinds: Vec<RunEventKind> = payloads.iter().map(RunEventPayload::kind).collect();

        // Assert
        assert_eq!(kinds, RunEventKind::ALL.to_vec());
    }

    #[test]
    fn serde_when_round_tripped_keeps_every_payload_and_uses_the_kind_as_tag() {
        // Arrange
        let payloads = one_payload_of_each_kind(
            RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
            AttemptId::from_ulid(ulid::Ulid::from_parts(2, 2)),
        );

        for payload in payloads {
            // Act
            let json = serde_json::to_value(&payload).unwrap();
            let back: RunEventPayload = serde_json::from_value(json.clone()).unwrap();

            // Assert
            assert_eq!(json["event"], payload.kind().as_str());
            assert_eq!(back, payload);
        }
    }

    #[test]
    fn serde_when_attempt_finished_has_usage_round_trips_and_old_events_read_none() {
        // Arrange
        let with_usage = RunEventPayload::AttemptFinished {
            outcome: crate::execution::outcome::Outcome::ControlHeld,
            duration: Milliseconds::from_duration(SignedDuration::from_millis(5)).unwrap(),
            usage: Some(AttemptUsage {
                input_tokens: None,
                output_tokens: None,
                total_tokens: 500,
                cost: crate::execution::scheduling::limits::CostMicros::new(70),
                is_estimated: true,
            }),
        };
        let old = serde_json::json!({"event": "attempt-finished", "outcome": "ControlHeld", "duration": 5});

        // Act
        let json = serde_json::to_value(&with_usage).unwrap();
        let back: RunEventPayload = serde_json::from_value(json.clone()).unwrap();
        let read_old: RunEventPayload = serde_json::from_value(old).unwrap();

        // Assert
        assert_eq!(back, with_usage);
        assert_eq!(json["usage"]["is_estimated"], true);
        assert!(matches!(
            read_old,
            RunEventPayload::AttemptFinished { usage: None, .. }
        ));
    }

    #[test]
    fn kind_when_displayed_uses_the_kebab_case_name() {
        // Arrange
        let kinds = RunEventKind::ALL;

        // Act
        let names: Vec<String> = kinds.iter().map(ToString::to_string).collect();

        // Assert
        assert!(names.iter().all(|name| {
            name.chars()
                .all(|character| character.is_ascii_lowercase() || character == '-')
        }));
        assert_eq!(names.first().map(String::as_str), Some("run-started"));
    }

    #[test]
    fn scope_when_kind_is_run_level_returns_run_and_attempt_otherwise() {
        // Arrange
        let kinds = RunEventKind::ALL;

        // Act
        let run_level: Vec<RunEventKind> = kinds
            .into_iter()
            .filter(|kind| kind.scope() == EventScope::Run)
            .collect();

        // Assert
        assert_eq!(
            run_level,
            vec![
                RunEventKind::RunStarted,
                RunEventKind::ScenarioRecorded,
                RunEventKind::RunFinished
            ]
        );
    }

    #[test]
    fn milliseconds_from_duration_when_negative_returns_none() {
        // Arrange
        let negative = SignedDuration::from_millis(-5);

        // Act
        let converted = Milliseconds::from_duration(negative);

        // Assert
        assert_eq!(converted, None);
    }

    #[test]
    fn milliseconds_when_displayed_and_serialized_use_the_plain_count() {
        // Arrange
        let span = Milliseconds::from_duration(SignedDuration::from_micros(2_500)).unwrap();

        // Act
        let json = serde_json::to_string(&span).unwrap();

        // Assert
        assert_eq!(span.get(), 2);
        assert_eq!(json, "2");
        assert_eq!(span.to_string(), "2 ms");
        assert_eq!(serde_json::from_str::<Milliseconds>("2").unwrap(), span);
    }
}
