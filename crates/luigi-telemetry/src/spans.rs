//! Span constructors for the run → attempt → step hierarchy (ADR-0021).
//!
//! Field names are the domain names (`run_id`, `attempt_id`, `scenario_id`, `plan_id`,
//! `execution_mode`, `step`). Every field value comes from Luigi's own identifiers and closed
//! vocabularies, never from target content (ADR-0029). Parents are passed explicitly, so the
//! hierarchy holds across async tasks.

use luigi_core::{
    execution::mode::ExecutionMode,
    primitives::ids::{AttemptId, PlanId, RunId, ScenarioId},
    scenarios::actions::ActionName,
};
use tracing::Span;

/// Span name of a run.
pub const RUN_SPAN_NAME: &str = "run";

/// Span name of an attempt.
pub const ATTEMPT_SPAN_NAME: &str = "attempt";

/// Span name of a step.
pub const STEP_SPAN_NAME: &str = "step";

/// Opens the span of one run.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::mode::ExecutionMode;
/// use luigi_core::primitives::ids::RunId;
/// use luigi_telemetry::spans::run_span;
///
/// let span = run_span(RunId::from_ulid(ulid::Ulid::from_parts(1, 1)), ExecutionMode::Sandbox);
/// let _entered = span.enter();
/// tracing::info!("run started");
/// ```
#[must_use]
pub fn run_span(run_id: RunId, execution_mode: ExecutionMode) -> Span {
    tracing::info_span!(
        "run",
        run_id = %run_id,
        execution_mode = execution_mode.as_str(),
    )
}

/// What identifies an attempt in its span.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::{AttemptId, PlanId, ScenarioId};
/// use luigi_telemetry::spans::AttemptSpanFields;
///
/// let scenario_id = ScenarioId::new("prompt-injection-basic")?;
/// let plan_id = PlanId::new("21-ai-llm-security/01-prompt-injection")?;
/// let fields = AttemptSpanFields {
///     attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(1, 2)),
///     scenario_id: &scenario_id,
///     plan_id: &plan_id,
/// };
/// assert_eq!(fields.scenario_id.as_str(), "prompt-injection-basic");
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[derive(Clone, Copy, Debug)]
pub struct AttemptSpanFields<'fields> {
    /// The attempt.
    pub attempt_id: AttemptId,
    /// The scenario the attempt runs.
    pub scenario_id: &'fields ScenarioId,
    /// The plan the scenario verifies.
    pub plan_id: &'fields PlanId,
}

/// Opens the span of one attempt inside its run's span.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::mode::ExecutionMode;
/// use luigi_core::primitives::ids::{AttemptId, PlanId, RunId, ScenarioId};
/// use luigi_telemetry::spans::{AttemptSpanFields, attempt_span, run_span};
///
/// let run = run_span(RunId::from_ulid(ulid::Ulid::from_parts(1, 1)), ExecutionMode::Sandbox);
/// let scenario_id = ScenarioId::new("prompt-injection-basic")?;
/// let plan_id = PlanId::new("21-ai-llm-security/01-prompt-injection")?;
/// let attempt = attempt_span(
///     &run,
///     &AttemptSpanFields {
///         attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(1, 2)),
///         scenario_id: &scenario_id,
///         plan_id: &plan_id,
///     },
/// );
/// let _entered = attempt.enter();
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[must_use]
pub fn attempt_span(run: &Span, fields: &AttemptSpanFields<'_>) -> Span {
    tracing::info_span!(
        parent: run,
        "attempt",
        attempt_id = %fields.attempt_id,
        scenario_id = fields.scenario_id.as_str(),
        plan_id = fields.plan_id.as_str(),
    )
}

/// Opens the span of one step (an allowlisted action) inside its attempt's span.
///
/// # Examples
///
/// ```
/// use luigi_core::scenarios::actions::ActionName;
/// use luigi_telemetry::spans::step_span;
///
/// let attempt = tracing::Span::none();
/// let step = step_span(&attempt, 0, &ActionName::new("send_chat_turns")?);
/// let _entered = step.enter();
/// # Ok::<(), luigi_core::scenarios::actions::ActionNameError>(())
/// ```
#[must_use]
pub fn step_span(attempt: &Span, step_index: usize, action: &ActionName) -> Span {
    tracing::info_span!(
        parent: attempt,
        "step",
        step = action.as_str(),
        step_index,
    )
}

#[cfg(test)]
mod tests {
    use tracing_subscriber::layer::SubscriberExt;

    use super::*;
    use crate::{
        captured_logs::CapturedLogs,
        logs::{TelemetryConfig, build_subscriber},
    };

    struct Hierarchy {
        run: Span,
        attempt: Span,
        step: Span,
    }

    fn open_hierarchy() -> Hierarchy {
        let scenario_id = ScenarioId::new("prompt-injection-basic").unwrap();
        let plan_id = PlanId::new("21-ai-llm-security/01-prompt-injection").unwrap();
        let run = run_span(
            RunId::from_ulid(ulid::Ulid::from_parts(1, 1)),
            ExecutionMode::Sandbox,
        );
        let attempt = attempt_span(
            &run,
            &AttemptSpanFields {
                attempt_id: AttemptId::from_ulid(ulid::Ulid::from_parts(2, 2)),
                scenario_id: &scenario_id,
                plan_id: &plan_id,
            },
        );
        let step = step_span(&attempt, 1, &ActionName::new("send_chat_turns").unwrap());
        Hierarchy { run, attempt, step }
    }

    #[test]
    fn spans_when_event_logged_in_step_carry_every_domain_field_as_json() {
        // Arrange
        let logs = CapturedLogs::default();
        let subscriber = build_subscriber(&TelemetryConfig::default(), logs.clone()).unwrap();

        let log_turn = || {
            let hierarchy = open_hierarchy();
            let _entered = hierarchy.step.enter();
            tracing::info!("turn sent");
        };
        crate::captured_logs::emit_through_log_fallback(log_turn);

        // Act
        tracing::subscriber::with_default(subscriber, log_turn);

        // Assert
        let text = logs.text();
        let line: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
        let spans = &line["spans"];
        assert_eq!(spans[0]["name"], RUN_SPAN_NAME);
        assert_eq!(spans[0]["run_id"], "00000000010000000000000001");
        assert_eq!(spans[0]["execution_mode"], "sandbox");
        assert_eq!(spans[1]["name"], ATTEMPT_SPAN_NAME);
        assert_eq!(spans[1]["attempt_id"], "00000000020000000000000002");
        assert_eq!(spans[1]["scenario_id"], "prompt-injection-basic");
        assert_eq!(
            spans[1]["plan_id"],
            "21-ai-llm-security/01-prompt-injection"
        );
        assert_eq!(line["span"]["name"], STEP_SPAN_NAME);
        assert_eq!(line["span"]["step"], "send_chat_turns");
        assert_eq!(line["span"]["step_index"], 1);
    }

    #[test]
    fn spans_when_the_subscriber_filters_everything_are_disabled() {
        // Arrange
        // An explicit subscriber that enables nothing, rather than no subscriber at all: tracing
        // caches callsite interest process-wide, so with no subscriber the result would depend on
        // which tests ran earlier in the same process (libtest's shuffled run).
        let subscriber =
            tracing_subscriber::registry().with(tracing_subscriber::filter::LevelFilter::OFF);

        // Act
        let hierarchy = tracing::subscriber::with_default(subscriber, open_hierarchy);

        // Assert
        assert!(hierarchy.run.is_disabled());
        assert!(hierarchy.attempt.is_disabled());
        assert!(hierarchy.step.is_disabled());
    }
}
