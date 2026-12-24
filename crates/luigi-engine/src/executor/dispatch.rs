//! The dispatcher: admits queued attempts in fair order, runs them as tasks, schedules retries,
//! and handles abort and graceful shutdown.
//!
//! Two events stop a run's admission for good (ADR-0061 d, g): a budget the ledger cannot
//! reserve from, and an attempt the target blocked by its safety policy (for example a closed
//! live scope window). Every attempt that has not started then ends `Interrupted` with a log line
//! that starts with its reason (`budget_reached` or `safety_stop`); attempts in flight finish, and
//! their retries are not scheduled. A blocked attempt cancels admission itself before it frees
//! its slot, so no queued attempt can take that slot before the dispatcher sees the block. In a
//! live run, an attempt whose real usage passed its reservation (a budget overrun) halts the run
//! the same way, with the `budget_reached` reason (ADR-0077).
//!
//! A retry waits for the retry policy's back-off, or longer when the target asks for a longer
//! wait (an HTTP `Retry-After`); when the wait asked for is longer than the time left, the
//! attempt is not retried and its log says why (`retry_refused`, ADR-0077).

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    sync::Arc,
    time::Duration,
};

use luigi_core::{
    execution::{
        attempt::AttemptStatus,
        events::payload::{LogLevel, Milliseconds, RunEventPayload},
        outcome::Outcome,
        scheduling::{
            admission::{AdmissionDecision, AdmissionTicket, RefusalReason, outcome_on_cancel},
            retry::{NoRetryReason, RetryDecision, RetryPolicy},
        },
    },
    ports::{execution_target::ExecutionTargetPort, judge::JudgePort},
    primitives::{
        ids::{AttemptId, TargetId},
        time::UtcTimestamp,
    },
};
use tokio::{task::JoinSet, time::Instant};

use crate::{
    control::RunControl,
    executor::{
        attempt::{AttemptCompletion, AttemptContext, run_attempt},
        catalog::AttemptJob,
    },
};

/// The reason, at the start of its log line, that an attempt ended `Interrupted` because the
/// budget is spent (ADR-0061 g).
const BUDGET_REACHED: &str = "budget_reached";

/// The reason, at the start of its log line, that an attempt ended `Interrupted` because an
/// earlier attempt was blocked by the safety policy (ADR-0061 d).
const SAFETY_STOP: &str = "safety_stop";

/// The start of the log line of an attempt that is not retried because the target asked for a
/// wait longer than the time left (ADR-0077).
const RETRY_REFUSED: &str = "retry_refused";

/// How many queued attempts one admission pass looks at, so a saturated target does not block
/// attempts for other targets.
const ADMISSION_SCAN_WINDOW: usize = 64;

/// The shortest wait for the rate limiter, so a clock that lags tokio time cannot spin.
const MIN_RATE_WAIT: Duration = Duration::from_millis(1);

/// How the dispatcher stopped.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum RunEnding {
    /// Every attempt ran to its end.
    Drained,
    /// The run was aborted, or the writer stopped.
    Aborted,
    /// A graceful shutdown stopped the run.
    ShutDown,
}

/// Drives the attempts of one run.
pub(super) struct Dispatcher<T, J> {
    /// What attempt tasks share.
    context: Arc<AttemptContext<T, J>>,
    /// Attempts ready to run, in fair order.
    queue: VecDeque<AttemptJob>,
    /// Retries waiting for their back-off, by ready time and insertion number.
    delayed: BTreeMap<(Instant, u64), AttemptJob>,
    /// Retries delayed so far, to keep keys unique.
    delayed_count: u64,
    /// Attempt tasks in flight.
    in_flight: JoinSet<AttemptCompletion>,
    /// The retry policy.
    retry_policy: RetryPolicy,
    /// Whether admission stopped for good: the budget is spent or a safety block happened.
    is_halted: bool,
}

impl<T, J> Dispatcher<T, J>
where
    T: ExecutionTargetPort + 'static,
    J: JudgePort + 'static,
{
    /// A dispatcher for `queue`.
    pub(super) fn new(
        context: Arc<AttemptContext<T, J>>,
        queue: VecDeque<AttemptJob>,
        retry_policy: RetryPolicy,
    ) -> Self {
        Self {
            context,
            queue,
            delayed: BTreeMap::new(),
            delayed_count: 0,
            in_flight: JoinSet::new(),
            retry_policy,
            is_halted: false,
        }
    }

    /// Runs until every attempt has ended, or until an abort, a shutdown or a writer failure.
    pub(super) async fn run(mut self, control: &RunControl) -> RunEnding {
        loop {
            self.release_due_retries();
            if control.is_aborted() || self.context.writer.is_stopped() {
                return self.abort().await;
            }
            if control.is_shutting_down() {
                return self.shut_down(control).await;
            }
            let rate_wait = self.admit().await;
            self.context
                .metrics
                .set_queue_depth(self.queue.len().saturating_add(self.delayed.len()));
            if self.queue.is_empty() && self.delayed.is_empty() && self.in_flight.is_empty() {
                return RunEnding::Drained;
            }
            let wake_at = rate_wait
                .into_iter()
                .chain(self.delayed.keys().next().map(|(ready_at, _)| *ready_at))
                .min();
            tokio::select! {
                biased;
                () = control.abort_token().cancelled() => {}
                () = control.shutdown_token().cancelled() => {}
                () = self.context.writer.stopped() => {}
                Some(joined) = self.in_flight.join_next(), if !self.in_flight.is_empty() => {
                    // An attempt task never panics; a failed join has nothing to retry.
                    let completions: Vec<AttemptCompletion> = joined.into_iter().collect();
                    for completion in completions {
                        self.schedule_retry(completion).await;
                    }
                }
                () = tokio::time::sleep_until(wake_at.unwrap_or_else(Instant::now)),
                    if wake_at.is_some() => {}
            }
        }
    }

    /// Admits as many queued attempts as the scheduler allows, skips refused ones, and returns
    /// when the rate limiter next allows an attempt, if it is what holds attempts back.
    async fn admit(&mut self) -> Option<Instant> {
        let now = self.context.clock.now();
        let mut blocked: BTreeSet<TargetId> = BTreeSet::new();
        let mut earliest: Option<UtcTimestamp> = None;
        let mut refused = Vec::new();
        let mut kept = VecDeque::with_capacity(self.queue.len());
        let mut scanned = 0_usize;
        while let Some(job) = self.queue.pop_front() {
            if scanned >= ADMISSION_SCAN_WINDOW {
                self.queue.push_front(job);
                break;
            }
            scanned = scanned.saturating_add(1);
            let target_id = job.target.target_id.clone();
            if blocked.contains(&target_id) {
                kept.push_back(job);
                continue;
            }
            let estimate = job.scenario.blueprint.usage_estimate;
            let decision = self.context.scheduler().admit(&target_id, estimate, now);
            match decision {
                AdmissionDecision::Admit(ticket) => self.launch(job, ticket),
                AdmissionDecision::WaitUntil(not_before) => {
                    earliest = earliest.into_iter().chain([not_before]).min();
                    blocked.insert(target_id);
                    kept.push_back(job);
                }
                // A cancelled scheduler means an attempt in flight was blocked by the safety
                // policy and stopped admission; the job waits until that attempt's completion
                // halts the run and ends it `Interrupted` with the `safety_stop` reason.
                AdmissionDecision::WaitForSlot
                | AdmissionDecision::Refuse(RefusalReason::Cancelled) => {
                    blocked.insert(target_id);
                    kept.push_back(job);
                }
                AdmissionDecision::Refuse(reason) => refused.push((job, reason)),
            }
        }
        kept.append(&mut self.queue);
        self.queue = kept;
        for (job, reason) in refused {
            let (outcome, message) = refusal(&reason);
            // No attempt can start after a refusal, so the run stops admitting for good.
            self.halt(&message).await;
            self.close_refused(job.attempt_id, outcome, &message).await;
        }
        earliest.map(|not_before| {
            let wait = not_before
                .duration_since(now)
                .unsigned_abs()
                .max(MIN_RATE_WAIT);
            Instant::now()
                .checked_add(wait)
                .unwrap_or_else(Instant::now)
        })
    }

    /// Starts an admitted attempt as a task.
    fn launch(&mut self, job: AttemptJob, ticket: AdmissionTicket) {
        self.context.metrics.attempt_started(&job.target.target_id);
        self.in_flight
            .spawn(run_attempt(Arc::clone(&self.context), job, ticket));
    }

    /// Records an attempt that never started as finished with `outcome`.
    async fn close_unstarted(&self, attempt_id: AttemptId, outcome: Outcome) {
        self.context
            .writer
            .emit(
                Some(attempt_id),
                RunEventPayload::AttemptFinished {
                    outcome,
                    duration: Milliseconds::new(0),
                    usage: None,
                },
            )
            .await;
        self.context
            .metrics
            .record_attempt(outcome, self.context.execution_mode);
    }

    /// Stops admission for good and ends every attempt that has not started `Interrupted` with
    /// `message` as its reason.
    async fn halt(&mut self, message: &str) {
        self.is_halted = true;
        self.context.scheduler().cancel();
        let waiting: Vec<AttemptJob> = std::mem::take(&mut self.queue)
            .into_iter()
            .chain(std::mem::take(&mut self.delayed).into_values())
            .collect();
        for job in waiting {
            self.interrupt_unstarted(job.attempt_id, message).await;
        }
    }

    /// Records an attempt that never started as `Interrupted`, with its reason.
    async fn interrupt_unstarted(&self, attempt_id: AttemptId, message: &str) {
        self.close_refused(attempt_id, Outcome::Interrupted, message)
            .await;
    }

    /// Records an attempt that never started with a warning and `outcome`.
    async fn close_refused(&self, attempt_id: AttemptId, outcome: Outcome, message: &str) {
        self.context
            .writer
            .emit(
                Some(attempt_id),
                RunEventPayload::AttemptLogLine {
                    level: LogLevel::Warn,
                    message: message.to_owned(),
                },
            )
            .await;
        self.close_unstarted(attempt_id, outcome).await;
    }

    /// Handles a finished attempt: a safety block halts the run, and a failure is retried as a
    /// new attempt after its back-off unless the run is halted.
    async fn schedule_retry(&mut self, completion: AttemptCompletion) {
        if completion.outcome == Outcome::BlockedBySafetyPolicy && !self.is_halted {
            let message = format!(
                "{SAFETY_STOP}: attempt {} was blocked by the safety policy, so no further \
                 attempt of this run starts; fix the scope or the authorization window and start \
                 a new run",
                completion.job.attempt_id
            );
            self.halt(&message).await;
        }
        if let Some(overrun) = &completion.budget_overrun
            && !self.is_halted
        {
            let message = format!(
                "{BUDGET_REACHED}: {overrun}, so no further attempt of this run starts; raise the \
                 budget or `max_output_tokens` margin in the target configuration (ADR-0077)"
            );
            self.halt(&message).await;
        }
        if self.is_halted {
            return;
        }
        let decision = self
            .retry_policy
            .decide(completion.outcome, completion.job.attempt_number)
            .honoring(self.context.target.requested_retry_wait());
        if let RetryDecision::NoRetry(NoRetryReason::WaitPastDeadline {
            requested,
            remaining,
        }) = decision
        {
            let message = format!(
                "{RETRY_REFUSED}: the target asked to wait {}s before its next request \
                 (Retry-After), longer than the {}s left, so attempt {} is not retried",
                requested.as_secs(),
                remaining.as_secs(),
                completion.job.attempt_id
            );
            self.context
                .writer
                .emit(
                    Some(completion.job.attempt_id),
                    RunEventPayload::AttemptLogLine {
                        level: LogLevel::Warn,
                        message,
                    },
                )
                .await;
        }
        if let RetryDecision::NewAttempt {
            attempt_number,
            delay,
        } = decision
        {
            let retry = completion.job.retry(
                AttemptId::generate(self.context.id_source.as_ref()),
                attempt_number,
            );
            self.context
                .writer
                .emit(Some(retry.attempt_id), retry.scheduled_payload())
                .await;
            let ready_at = Instant::now()
                .checked_add(delay.unsigned_abs())
                .unwrap_or_else(Instant::now);
            self.delayed_count = self.delayed_count.saturating_add(1);
            self.delayed.insert((ready_at, self.delayed_count), retry);
        }
    }

    /// Moves retries whose back-off has passed to the end of the queue.
    fn release_due_retries(&mut self) {
        let now = Instant::now();
        while let Some(entry) = self
            .delayed
            .first_entry()
            .filter(|entry| entry.key().0 <= now)
        {
            self.queue.push_back(entry.remove());
        }
    }

    /// Stops admission and records every attempt that has not started as `Interrupted`.
    async fn interrupt_waiting(&mut self) {
        self.context.scheduler().cancel();
        let waiting: Vec<AttemptJob> = std::mem::take(&mut self.queue)
            .into_iter()
            .chain(std::mem::take(&mut self.delayed).into_values())
            .collect();
        let outcome = outcome_on_cancel(AttemptStatus::Scheduled).unwrap_or(Outcome::Interrupted);
        for job in waiting {
            self.close_unstarted(job.attempt_id, outcome).await;
        }
    }

    /// Aborts: cancels the attempts in flight and records every unfinished attempt as
    /// `Interrupted`.
    async fn abort(mut self) -> RunEnding {
        self.context.stop_attempts.cancel();
        self.interrupt_waiting().await;
        drain(&mut self.in_flight).await;
        RunEnding::Aborted
    }

    /// Shuts down: lets attempts in flight finish within the grace period, then cancels them.
    async fn shut_down(mut self, control: &RunControl) -> RunEnding {
        self.interrupt_waiting().await;
        let grace = tokio::time::sleep(control.shutdown_grace());
        let ending = tokio::select! {
            biased;
            () = drain(&mut self.in_flight) => RunEnding::ShutDown,
            () = control.abort_token().cancelled() => RunEnding::Aborted,
            () = grace => RunEnding::ShutDown,
        };
        self.context.stop_attempts.cancel();
        drain(&mut self.in_flight).await;
        ending
    }
}

/// Waits for every task in the set; their results are not needed any more.
async fn drain(in_flight: &mut JoinSet<AttemptCompletion>) {
    while in_flight.join_next().await.is_some() {}
}

/// How a refused attempt ends, and the log line that says why: `Interrupted` for a spent budget
/// and `Skipped` for any other refusal. Every refusal halts the run.
fn refusal(reason: &RefusalReason) -> (Outcome, String) {
    match reason {
        RefusalReason::Budget(error) => (
            Outcome::Interrupted,
            format!(
                "{BUDGET_REACHED}: {error}; the run's budget is spent, so this attempt did not \
                 start; raise the budget in the target configuration or plan fewer attempts"
            ),
        ),
        other => (
            Outcome::Skipped,
            format!("the scheduler refused the attempt: {other:?}"),
        ),
    }
}

#[cfg(test)]
mod tests {
    use luigi_core::execution::{
        outcome::Outcome,
        scheduling::{admission::RefusalReason, budget::BudgetError},
    };

    use super::{BUDGET_REACHED, refusal};

    #[test]
    fn refusal_when_the_run_was_cancelled_skips_the_attempt() {
        // Arrange
        let reason = RefusalReason::Cancelled;

        // Act
        let (outcome, message) = refusal(&reason);

        // Assert
        assert_eq!(outcome, Outcome::Skipped);
        assert_eq!(message, "the scheduler refused the attempt: Cancelled");
    }

    #[test]
    fn refusal_when_the_budget_refuses_interrupts_the_attempt_and_says_why() {
        // Arrange
        let reason = RefusalReason::Budget(BudgetError::CounterOverflow);

        // Act
        let (outcome, message) = refusal(&reason);

        // Assert
        assert_eq!(outcome, Outcome::Interrupted);
        assert!(message.starts_with(BUDGET_REACHED), "{message}");
        assert!(
            message.contains("a usage counter would overflow"),
            "{message}"
        );
        assert!(message.contains("raise the budget"), "{message}");
    }
}
