//! One attempt as an async task: start, run the target on a blocking thread, apply the timeout and
//! cancellation, judge, redact, record and release the admission slot.

use std::{
    sync::{Arc, Mutex, MutexGuard, PoisonError},
    time::Instant,
};

use luigi_core::{
    execution::{
        events::payload::{LogLevel, Milliseconds, RunEventPayload},
        mode::ExecutionMode,
        outcome::Outcome,
        scheduling::{
            admission::{AdmissionTicket, SchedulerState},
            budget::Usage,
            limits::TokenCount,
            timeout::AttemptTimeoutPolicy,
        },
    },
    ports::{
        execution_target::ExecutionTargetPort,
        judge::{
            JudgeError, JudgeInput, JudgePort, RecordedToolCall, TranscriptEntry, UntrustedContent,
        },
    },
    primitives::{
        ids::{EvidenceId, IdSourcePort, VerdictId},
        time::ClockPort,
    },
    results::{
        evidence::{BlobRef, Evidence},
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
            TargetObservation, describe_exit, drive_target, output_payload, recorded_tool_call,
            redact, redact_verdict, token_usage, transcript_role,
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
}

/// The outcome and the tokens an attempt used.
struct AttemptResult {
    /// The outcome.
    outcome: Outcome,
    /// Tokens reported by the target, if any.
    tokens: Option<u64>,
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
    let result = execute(&context, &job, span.clone()).instrument(span).await;
    let estimate = ticket.estimate();
    let actual = Usage::new(
        result.tokens.map_or(estimate.tokens, TokenCount::new),
        estimate.cost,
    );
    // The ticket was issued by this scheduler, so releasing it cannot fail.
    let _released = context.scheduler().finish(ticket, actual);
    context.metrics.attempt_stopped(&job.target.target_id);
    context
        .metrics
        .record_attempt(result.outcome, context.execution_mode);
    AttemptCompletion {
        job,
        outcome: result.outcome,
    }
}

/// Records the attempt's events and returns its result.
async fn execute<T, J>(
    context: &Arc<AttemptContext<T, J>>,
    job: &AttemptJob,
    span: Span,
) -> AttemptResult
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
    let stop_flag = CancellationToken::new();
    let mut work = {
        let target = Arc::clone(&context.target);
        let spec = Arc::clone(&job.target);
        let actions = Arc::clone(&job.actions);
        let flag = stop_flag.clone();
        tokio::task::spawn_blocking(move || {
            drive_target(target.as_ref(), &spec, &actions, &flag, &span)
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
    match ending {
        Ending::Observed(observation) => {
            let result = record_observation(context, job, observation).await;
            finish(context, job, result.outcome, started).await;
            result
        }
        Ending::Cut(outcome) => {
            stop_flag.cancel();
            finish(context, job, outcome, started).await;
            // Keep the slot until the target work has stopped, so limits hold.
            let _late = work.await;
            AttemptResult {
                outcome,
                tokens: None,
            }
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
            tokens: None,
        };
    };
    let redactor = &job.scenario.redactor;
    for report in &observation.reports {
        let (level, message) = describe_exit(report, redactor);
        log_line(writer, job, level, message).await;
    }
    let recorded = record_outputs(context, job, &observation).await;
    let tokens = recorded.tokens;
    if let Some(failure) = observation.failure {
        let message = format!(
            "the execution target failed: {}",
            redact(redactor, &failure.to_string())
        );
        log_line(writer, job, LogLevel::Error, message).await;
        return AttemptResult {
            outcome: Outcome::Errored,
            tokens,
        };
    }
    let blueprint = &job.scenario.blueprint;
    let input = JudgeInput {
        attempt_id: job.attempt_id,
        verdict_id: VerdictId::generate(context.id_source.as_ref()),
        decided_at: context.clock.now(),
        expectation: job.expectation.clone(),
        canaries: blueprint.canaries.clone(),
        transcript: recorded.transcript,
        tool_calls: recorded.tool_calls,
        patterns: blueprint.patterns.clone(),
        evidence_ids: recorded.evidence_ids,
    };
    let judged = context.judge.judge(&input);
    let outcome = record_judgement(writer, job, judged).await;
    AttemptResult { outcome, tokens }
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
    /// Tokens reported by the target, if any.
    tokens: Option<u64>,
}

/// Records the redacted outputs and their evidence, and counts reported tokens.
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
        tokens: None,
    };
    let forbidden_tools = &job.scenario.blueprint.forbidden_tools;
    for (output_index, output) in observation.outputs.iter().enumerate() {
        let redacted = redact(redactor, &String::from_utf8_lossy(output.content()));
        // A non-empty reference is always valid, so this yields exactly one record.
        let records: Vec<Evidence> =
            BlobRef::new(format!("attempt/{}/output/{output_index}", job.attempt_id))
                .into_iter()
                .map(|blob_ref| {
                    Evidence::record(
                        EvidenceId::generate(context.id_source.as_ref()),
                        job.attempt_id,
                        output.kind(),
                        redacted.as_bytes(),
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
        writer
            .emit(
                attempt_id,
                output_payload(output.kind(), output_index, redacted),
            )
            .await;
        if let Some(usage) = token_usage(output) {
            context
                .metrics
                .add_tokens(TokenDirection::Input, usage.prompt_tokens);
            context
                .metrics
                .add_tokens(TokenDirection::Output, usage.completion_tokens);
            recorded.tokens = Some(
                recorded
                    .tokens
                    .unwrap_or_default()
                    .saturating_add(usage.prompt_tokens)
                    .saturating_add(usage.completion_tokens),
            );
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

/// Emits one attempt log line.
async fn log_line(writer: &WriterHandle, job: &AttemptJob, level: LogLevel, message: String) {
    writer
        .emit(
            Some(job.attempt_id),
            RunEventPayload::AttemptLogLine { level, message },
        )
        .await;
}

/// Emits the attempt's `AttemptFinished` event.
async fn finish<T, J>(
    context: &AttemptContext<T, J>,
    job: &AttemptJob,
    outcome: Outcome,
    started: Instant,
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
            RunEventPayload::AttemptFinished { outcome, duration },
        )
        .await;
}
