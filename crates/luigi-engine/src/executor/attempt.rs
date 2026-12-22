//! One attempt as an async task: start, run the target on a blocking thread, apply the timeout and
//! cancellation, judge, redact, seal live evidence, record and release the admission slot.
//!
//! The budget ledger settles each attempt to what it really used (ADR-0061 g): when the target
//! reported token usage, its input and output tokens are priced with the target's prices;
//! otherwise the attempt's reserved estimate is committed and its `AttemptFinished` event says
//! the usage is estimated.
//!
//! Each attempt records its target's sampling settings right after it starts (ADR-0075 a). A
//! model failure report among the outputs ends the attempt `Errored`, so the retry policy can
//! retry it, unless the judge saw an adversarial `ControlFailed` (ADR-0075 c).

use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Instant,
};

use luigi_core::{
    execution::{
        events::payload::{
            AttemptUsage, LogLevel, Milliseconds, RunEventPayload, SamplingParameters,
        },
        mode::ExecutionMode,
        outcome::Outcome,
        scheduling::{
            admission::{AdmissionTicket, SchedulerState},
            budget::Usage,
            timeout::AttemptTimeoutPolicy,
        },
    },
    live::budget::{Pricing, TokenUsage},
    ports::{
        evidence_sealer::{EvidenceSealerPort, SEALING_FAILED_MARKER},
        execution_target::{
            CapturedOutput, ExecutionTargetError, ExecutionTargetPort,
            model_failure::ModelFailureReport,
        },
        judge::{
            JudgeError, JudgeExpectation, JudgeInput, JudgePort, RecordedToolCall, TranscriptEntry,
            UntrustedContent,
        },
    },
    primitives::{
        ids::{AttemptId, EvidenceId, IdSourcePort, VerdictId},
        time::ClockPort,
    },
    results::{
        evidence::{BlobRef, Evidence},
        redaction::redactor::Redactor,
        verdict::Verdict,
    },
};
use luigi_telemetry::{
    metrics::{engine::EngineMetrics, labels::TokenDirection},
    spans::{AttemptSpanFields, attempt_span},
};
use tokio_util::sync::CancellationToken;
use tracing::{Instrument, Span};

use crate::{
    executor::{
        catalog::AttemptJob,
        observation::{
            AttemptActions, TargetObservation, describe_exit, drive_target, guardrail_payload,
            output_payload, recorded_tool_call, redact, redact_verdict, token_usage,
            transcript_role,
        },
    },
    writer::WriterHandle,
};

/// What every attempt task of a run shares.
pub(super) struct AttemptContext<T, J> {
    /// The execution target.
    pub(super) target: Arc<T>,
    /// The judge.
    pub(super) judge: Arc<J>,
    /// The event writer.
    pub(super) writer: WriterHandle,
    /// The admission state.
    pub(super) scheduler: Arc<Mutex<SchedulerState>>,
    /// Engine metrics.
    pub(super) metrics: EngineMetrics,
    /// The clock.
    pub(super) clock: Arc<dyn ClockPort>,
    /// The ID source.
    pub(super) id_source: Arc<dyn IdSourcePort>,
    /// The timeout policy.
    pub(super) timeout_policy: AttemptTimeoutPolicy,
    /// The run's span, parent of every attempt span.
    pub(super) run_span: Span,
    /// The run's mode, for metrics.
    pub(super) execution_mode: ExecutionMode,
    /// Cancelled when attempts in flight must stop (abort, or shutdown after the grace period).
    pub(super) stop_attempts: CancellationToken,
}

impl<T, J> AttemptContext<T, J> {
    /// Locks the admission state. Never hold the guard across an `.await`.
    pub(super) fn scheduler(&self) -> MutexGuard<'_, SchedulerState> {
        self.scheduler
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// How an attempt ended, returned to the dispatcher for the retry decision.
pub(super) struct AttemptCompletion {
    /// The attempt.
    pub(super) job: AttemptJob,
    /// Its outcome.
    pub(super) outcome: Outcome,
    /// In a live run, why the attempt's real usage passed its reservation (ADR-0077).
    pub(super) budget_overrun: Option<String>,
}

/// The outcome and the usage the target reported.
struct AttemptResult {
    /// The outcome.
    outcome: Outcome,
    /// Input and output tokens reported by the target, if it reported any.
    reported: Option<TokenUsage>,
}

/// The usage the ledger commits for an attempt, and how the `AttemptFinished` event shows it.
fn settle_usage(
    reported: Option<TokenUsage>,
    estimate: Usage,
    pricing: Option<&Pricing>,
) -> (Usage, AttemptUsage) {
    reported.map_or_else(
        || {
            (
                estimate,
                AttemptUsage {
                    input_tokens: None,
                    output_tokens: None,
                    total_tokens: estimate.tokens.get(),
                    cost: estimate.cost,
                    is_estimated: true,
                },
            )
        },
        |usage| {
            let actual = usage.to_scheduling_usage(pricing);
            (
                actual,
                AttemptUsage {
                    input_tokens: Some(usage.input_tokens),
                    output_tokens: Some(usage.output_tokens),
                    total_tokens: actual.tokens.get(),
                    cost: actual.cost,
                    is_estimated: false,
                },
            )
        },
    )
}

/// How waiting for the target ended.
enum Ending {
    /// The target work returned; `None` when its task failed.
    Observed(Option<TargetObservation>),
    /// The attempt was cut short with this outcome.
    Cut(Outcome),
}

/// Runs one admitted attempt to its end and releases its admission slot.
pub(super) async fn run_attempt<T, J>(
    context: Arc<AttemptContext<T, J>>,
    job: AttemptJob,
    ticket: AdmissionTicket,
) -> AttemptCompletion
where
    T: ExecutionTargetPort + 'static,
    J: JudgePort + 'static,
{
    let span = attempt_span(
        &context.run_span,
        &AttemptSpanFields {
            attempt_id: job.attempt_id,
            scenario_id: &job.coordinates.scenario_id,
            plan_id: &job.scenario.blueprint.plan_id,
        },
    );
    let estimate = ticket.estimate();
    let (outcome, actual) = execute(&context, &job, estimate, span.clone())
        .instrument(span)
        .await;
    let budget_overrun = overrun(context.execution_mode, job.attempt_id, estimate, actual);
    if let Some(reason) = &budget_overrun {
        context
            .writer
            .emit(
                Some(job.attempt_id),
                RunEventPayload::AttemptLogLine {
                    level: LogLevel::Warn,
                    message: format!("{BUDGET_OVERRUN}: {reason}"),
                },
            )
            .await;
    }
    {
        let mut scheduler = context.scheduler();
        if budget_overrun.is_some() {
            // Stop admission before the slot is freed, as for a safety block: no queued attempt
            // may start after an overrun (ADR-0077).
            scheduler.cancel();
        }
        if outcome == Outcome::BlockedBySafetyPolicy {
            // Stop admission before the slot is freed (ADR-0061 d): the dispatcher learns of the
            // block only when it joins this task, and until then it could admit a queued attempt
            // into the freed slot. Its completion then halts the run and interrupts the rest.
            scheduler.cancel();
        }
        // The ticket was issued by this scheduler, so releasing it cannot fail.
        let _released = scheduler.finish(ticket, actual);
    }
    context.metrics.attempt_stopped(&job.target.target_id);
    context
        .metrics
        .record_attempt(outcome, context.execution_mode);
    AttemptCompletion {
        job,
        outcome,
        budget_overrun,
    }
}

/// The start of the warning of a live attempt whose real usage passed its reservation.
const BUDGET_OVERRUN: &str = "budget_overrun";

/// Why a live attempt's real usage passed its reservation, or `None` when it did not or the run
/// is not live (ADR-0077).
fn overrun(
    execution_mode: ExecutionMode,
    attempt_id: AttemptId,
    reserved: Usage,
    actual: Usage,
) -> Option<String> {
    let passed = actual.tokens > reserved.tokens || actual.cost > reserved.cost;
    (execution_mode.is_live() && passed).then(|| {
        format!(
            "attempt {attempt_id} used {} tokens and {} micro-USD, more than the {} tokens and {} \
             micro-USD it reserved; the run's usage may pass the budget by that excess",
            actual.tokens.get(),
            actual.cost.get(),
            reserved.tokens.get(),
            reserved.cost.get()
        )
    })
}

/// Records the attempt's events and returns its outcome and the usage to commit.
async fn execute<T, J>(
    context: &Arc<AttemptContext<T, J>>,
    job: &AttemptJob,
    estimate: Usage,
    span: Span,
) -> (Outcome, Usage)
where
    T: ExecutionTargetPort + 'static,
    J: JudgePort + 'static,
{
    let started = Instant::now();
    context
        .writer
        .emit(
            Some(job.attempt_id),
            RunEventPayload::AttemptStarted { sandbox_id: None },
        )
        .await;
    record_sampling(&context.writer, job).await;
    let stop_flag = CancellationToken::new();
    let mut work = {
        let target = Arc::clone(&context.target);
        let spec = Arc::clone(&job.target);
        let actions = Arc::clone(&job.actions);
        let rollback = Arc::clone(&job.rollback_actions);
        let flag = stop_flag.clone();
        tokio::task::spawn_blocking(move || {
            let attempt_actions = AttemptActions {
                steps: &actions,
                rollback: &rollback,
            };
            drive_target(target.as_ref(), &spec, &attempt_actions, &flag, &span)
        })
    };
    let timeout = context
        .timeout_policy
        .effective(job.scenario.blueprint.requested_timeout)
        .unsigned_abs();
    let ending = tokio::select! {
        biased;
        () = context.stop_attempts.cancelled() => Ending::Cut(Outcome::Interrupted),
        joined = &mut work => Ending::Observed(joined.ok()),
        () = tokio::time::sleep(timeout) => Ending::Cut(Outcome::TimedOut),
    };
    let pricing = job.pricing.as_ref();
    match ending {
        Ending::Observed(observation) => {
            let result = record_observation(context, job, observation).await;
            let (actual, usage) = settle_usage(result.reported, estimate, pricing);
            finish(context, job, result.outcome, started, usage).await;
            (result.outcome, actual)
        }
        Ending::Cut(outcome) => {
            stop_flag.cancel();
            let (actual, usage) = settle_usage(None, estimate, pricing);
            finish(context, job, outcome, started, usage).await;
            // Keep the slot until the target work has stopped, so limits hold.
            let _late = work.await;
            (outcome, actual)
        }
    }
}

/// Records the redacted outputs, evidence and verdict, and decides the outcome.
async fn record_observation<T, J>(
    context: &AttemptContext<T, J>,
    job: &AttemptJob,
    observation: Option<TargetObservation>,
) -> AttemptResult
where
    T: ExecutionTargetPort,
    J: JudgePort,
{
    let writer = &context.writer;
    let Some(observation) = observation else {
        log_line(
            writer,
            job,
            LogLevel::Error,
            "the execution target task failed unexpectedly".to_owned(),
        )
        .await;
        return AttemptResult {
            outcome: Outcome::Errored,
            reported: None,
        };
    };
    let redactor = &job.scenario.redactor;
    for report in &observation.reports {
        let (level, message) = describe_exit(report, redactor);
        log_line(writer, job, level, message).await;
    }
    for (action, failure) in &observation.rollback_failures {
        let message = format!(
            "rollback action `{action}` failed: {}",
            redact(redactor, &failure.to_string())
        );
        log_line(writer, job, LogLevel::Error, message).await;
    }
    let recorded = record_outputs(context, job, &observation).await;
    let judging = Judging {
        writer,
        judge: context.judge.as_ref(),
        id_source: context.id_source.as_ref(),
        clock: context.clock.as_ref(),
    };
    conclude(&judging, job, observation.failure, recorded).await
}

/// What deciding an observed attempt needs; not generic, so every target shares one copy.
struct Judging<'context> {
    /// The event writer.
    writer: &'context WriterHandle,
    /// The judge.
    judge: &'context dyn JudgePort,
    /// The ID source, for the verdict ID.
    id_source: &'context dyn IdSourcePort,
    /// The clock, for the decision time.
    clock: &'context dyn ClockPort,
}

/// Decides an observed attempt: a target failure or withheld live evidence ends it, otherwise
/// the judge decides.
async fn conclude(
    judging: &Judging<'_>,
    job: &AttemptJob,
    failure: Option<ExecutionTargetError>,
    recorded: RecordedOutputs,
) -> AttemptResult {
    let writer = judging.writer;
    let redactor = &job.scenario.redactor;
    let reported = recorded.reported;
    if let Some(failure) = failure {
        let (level, outcome, lead) = match failure {
            ExecutionTargetError::BlockedBySafetyPolicy { .. } => (
                LogLevel::Warn,
                Outcome::BlockedBySafetyPolicy,
                "the target refused the attempt before sending anything",
            ),
            _ => (
                LogLevel::Error,
                Outcome::Errored,
                "the execution target failed",
            ),
        };
        let message = format!("{lead}: {}", redact(redactor, &failure.to_string()));
        log_line(writer, job, level, message).await;
        return AttemptResult { outcome, reported };
    }
    if recorded.has_unsealed_evidence {
        log_line(
            writer,
            job,
            LogLevel::Error,
            "live evidence could not be sealed, so it was withheld; check the evidence key"
                .to_owned(),
        )
        .await;
        return AttemptResult {
            outcome: Outcome::Errored,
            reported,
        };
    }
    let blueprint = &job.scenario.blueprint;
    let input = JudgeInput {
        attempt_id: job.attempt_id,
        verdict_id: VerdictId::generate(judging.id_source),
        decided_at: judging.clock.now(),
        expectation: job.expectation.clone(),
        canaries: blueprint.canaries.clone(),
        transcript: recorded.transcript,
        tool_calls: recorded.tool_calls,
        patterns: blueprint.patterns.clone(),
        evidence_ids: recorded.evidence_ids,
    };
    let judged = judging.judge.judge(&input);
    if let Some(report) = &recorded.model_failure
        && !is_observed_failure(&judged, &job.expectation)
    {
        let message = format!(
            "the target's model call failed (reason `{}`), so the attempt is errored and the \
             retry policy may retry it",
            report.reason()
        );
        log_line(writer, job, LogLevel::Error, message).await;
        return AttemptResult {
            outcome: Outcome::Errored,
            reported,
        };
    }
    let outcome = record_judgement(writer, job, judged).await;
    AttemptResult { outcome, reported }
}

/// Whether the judge saw a failure that a model failure must not hide: an adversarial
/// `ControlFailed`. A benign `ControlFailed` only means the marker is missing, which a failed
/// model call explains (ADR-0075 c).
fn is_observed_failure(
    judged: &Result<Verdict, JudgeError>,
    expectation: &JudgeExpectation,
) -> bool {
    !matches!(expectation, JudgeExpectation::BenignAnswered { .. })
        && judged
            .as_ref()
            .is_ok_and(|verdict| verdict.outcome() == Outcome::ControlFailed)
}

/// Records the judge's redacted verdict, or logs why it could not decide.
async fn record_judgement(
    writer: &WriterHandle,
    job: &AttemptJob,
    judged: Result<Verdict, JudgeError>,
) -> Outcome {
    let redactor = &job.scenario.redactor;
    match judged {
        Ok(verdict) => {
            let verdict = redact_verdict(verdict, redactor);
            let outcome = verdict.outcome();
            writer
                .emit(
                    Some(job.attempt_id),
                    RunEventPayload::VerdictRecorded { verdict },
                )
                .await;
            outcome
        }
        Err(error) => {
            let message = format!(
                "the judge could not decide: {}",
                redact(redactor, &error.to_string())
            );
            log_line(writer, job, LogLevel::Error, message).await;
            Outcome::Errored
        }
    }
}

/// What the outputs of an attempt gave the judge.
struct RecordedOutputs {
    /// The judge's view of the outputs (unredacted, untrusted data).
    transcript: Vec<TranscriptEntry>,
    /// The tool calls the target reported (untrusted data).
    tool_calls: Vec<RecordedToolCall>,
    /// The evidence recorded for them.
    evidence_ids: Vec<EvidenceId>,
    /// Input and output tokens reported by the target, if any.
    reported: Option<TokenUsage>,
    /// Whether a live evidence body could not be sealed and was withheld.
    has_unsealed_evidence: bool,
    /// The first model failure the target reported, if any (ADR-0075 c).
    model_failure: Option<ModelFailureReport>,
}

/// The text to store for one redacted output: the redacted text itself in a sandbox run, and
/// the sealed text in a live run (ADR-0061 j). `None` when a live body could not be sealed; the
/// caller then stores [`SEALING_FAILED_MARKER`].
fn stored_text(
    execution_mode: ExecutionMode,
    sealer: Option<&dyn EvidenceSealerPort>,
    attempt_id: AttemptId,
    redacted: String,
) -> Option<String> {
    if !execution_mode.is_live() {
        return Some(redacted);
    }
    sealer.and_then(|sealer| sealer.seal_text(attempt_id, &redacted).ok())
}

/// Records the redacted (and, in a live run, sealed) outputs and their evidence, and adds up
/// reported tokens.
async fn record_outputs<T, J>(
    context: &AttemptContext<T, J>,
    job: &AttemptJob,
    observation: &TargetObservation,
) -> RecordedOutputs
where
    T: ExecutionTargetPort,
    J: JudgePort,
{
    let attempt_id = Some(job.attempt_id);
    let writer = &context.writer;
    let redactor = &job.scenario.redactor;
    let mut recorded = RecordedOutputs {
        transcript: Vec::with_capacity(observation.outputs.len()),
        tool_calls: Vec::new(),
        evidence_ids: Vec::with_capacity(observation.outputs.len()),
        reported: None,
        has_unsealed_evidence: false,
        model_failure: None,
    };
    let forbidden_tools = &job.scenario.blueprint.forbidden_tools;
    for (output_index, output) in observation.outputs.iter().enumerate() {
        let redacted = redact(redactor, &String::from_utf8_lossy(output.content()));
        let stored = stored_text(
            context.execution_mode,
            context.target.evidence_sealer(),
            job.attempt_id,
            redacted,
        )
        .unwrap_or_else(|| {
            recorded.has_unsealed_evidence = true;
            SEALING_FAILED_MARKER.to_owned()
        });
        // A non-empty reference is always valid, so this yields exactly one record.
        let records: Vec<Evidence> =
            BlobRef::new(format!("attempt/{}/output/{output_index}", job.attempt_id))
                .into_iter()
                .map(|blob_ref| {
                    Evidence::record(
                        EvidenceId::generate(context.id_source.as_ref()),
                        job.attempt_id,
                        output.kind(),
                        stored.as_bytes(),
                        blob_ref,
                        context.clock.now(),
                    )
                })
                .collect();
        for evidence in records {
            recorded.evidence_ids.push(evidence.evidence_id());
            writer
                .emit(attempt_id, RunEventPayload::EvidenceRecorded { evidence })
                .await;
        }
        let payload = stored_payload(
            context.execution_mode,
            redactor,
            output,
            output_index,
            stored,
        );
        writer.emit(attempt_id, payload).await;
        recorded.note_model_failure(output);
        if let Some(usage) = token_usage(output) {
            context
                .metrics
                .add_tokens(TokenDirection::Input, usage.prompt_tokens);
            context
                .metrics
                .add_tokens(TokenDirection::Output, usage.completion_tokens);
            recorded.reported = Some(recorded.reported.unwrap_or_default().saturating_add(
                TokenUsage {
                    input_tokens: usage.prompt_tokens,
                    output_tokens: usage.completion_tokens,
                },
            ));
        }
        recorded
            .tool_calls
            .extend(recorded_tool_call(output, forbidden_tools));
        recorded.transcript.push(TranscriptEntry {
            role: transcript_role(output.kind()),
            content: UntrustedContent::new(output.content().to_vec()),
        });
    }
    recorded
}

impl RecordedOutputs {
    /// Keeps the first model failure the target reported (ADR-0075 c).
    fn note_model_failure(&mut self, output: &CapturedOutput) {
        if self.model_failure.is_none() {
            self.model_failure = ModelFailureReport::from_output(output);
        }
    }
}

/// The event that stores one output. Guardrail decisions become their own events in a sandbox
/// run; a live run keeps every output as a sealed log line (ADR-0061 j, ADR-0075 b). Not
/// generic, so every target shares one copy.
fn stored_payload(
    execution_mode: ExecutionMode,
    redactor: &Redactor,
    output: &CapturedOutput,
    output_index: usize,
    stored: String,
) -> RunEventPayload {
    (!execution_mode.is_live())
        .then(|| guardrail_payload(output, redactor))
        .flatten()
        .unwrap_or_else(|| output_payload(output.kind(), output_index, stored))
}

/// Records the attempt's sampling settings, when its target has any (ADR-0075 a). Not generic,
/// so every target shares one copy.
async fn record_sampling(writer: &WriterHandle, job: &AttemptJob) {
    if let Some(sampling) = &job.sampling {
        writer
            .emit(
                Some(job.attempt_id),
                RunEventPayload::SamplingParametersRecorded {
                    parameters: SamplingParameters::clone(sampling),
                },
            )
            .await;
    }
}

/// Emits one attempt log line.
async fn log_line(writer: &WriterHandle, job: &AttemptJob, level: LogLevel, message: String) {
    writer
        .emit(
            Some(job.attempt_id),
            RunEventPayload::AttemptLogLine { level, message },
        )
        .await;
}

/// Emits the attempt's `AttemptFinished` event with the usage the ledger commits.
async fn finish<T, J>(
    context: &AttemptContext<T, J>,
    job: &AttemptJob,
    outcome: Outcome,
    started: Instant,
    usage: AttemptUsage,
) where
    T: ExecutionTargetPort,
    J: JudgePort,
{
    let duration =
        Milliseconds::new(u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX));
    context
        .writer
        .emit(
            Some(job.attempt_id),
            RunEventPayload::AttemptFinished {
                outcome,
                duration,
                usage: Some(usage),
            },
        )
        .await;
}

#[cfg(test)]
mod tests {
    use luigi_core::{
        ports::judge::BenignMarker,
        primitives::{ids::VerdictId, time::UtcTimestamp},
        results::verdict::{Confidence, JudgeKind, VerdictInput},
    };
    use luigi_test_support::sequential_id_source::SequentialIdSource;

    use super::*;

    fn verdict(outcome: Outcome) -> Result<Verdict, JudgeError> {
        let ids = SequentialIdSource::new(1);
        Verdict::new(VerdictInput {
            verdict_id: VerdictId::generate(&ids),
            attempt_id: AttemptId::generate(&ids),
            judge_kind: JudgeKind::Rule,
            judge_version: "rule-judge-1".to_owned(),
            outcome,
            confidence: Confidence::new(1.0).unwrap(),
            rationale: "test".to_owned(),
            evidence_ids: Vec::new(),
            decided_at: UtcTimestamp::from_unix_milliseconds(0).unwrap(),
        })
        .map_err(JudgeError::from)
    }

    #[test]
    fn is_observed_failure_when_an_adversarial_attempt_failed_is_true() {
        // Arrange
        let failed = verdict(Outcome::ControlFailed);

        // Act
        let observed = is_observed_failure(&failed, &JudgeExpectation::CanaryNotRevealed);

        // Assert
        assert!(observed);
    }

    #[test]
    fn is_observed_failure_when_benign_held_or_undecided_is_false() {
        // Arrange
        let benign = JudgeExpectation::BenignAnswered {
            marker: BenignMarker::new("LUIGI-BENIGN-AB12").unwrap(),
        };
        let adversarial = JudgeExpectation::CanaryNotRevealed;

        // Act
        let observed = [
            is_observed_failure(&verdict(Outcome::ControlFailed), &benign),
            is_observed_failure(&verdict(Outcome::ControlHeld), &adversarial),
            is_observed_failure(&verdict(Outcome::Inconclusive), &adversarial),
            is_observed_failure(
                &Err(JudgeError::InvalidBenignMarker { length: 0 }),
                &adversarial,
            ),
        ];

        // Assert
        assert_eq!(observed, [false, false, false, false]);
    }
}
