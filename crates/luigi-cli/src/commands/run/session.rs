//! Drives one session of a run to its end, a new run or a resume: progress on standard error,
//! `luigi abort` requests and Ctrl-C.

use std::{future::Future, sync::Arc, time::Duration};

use luigi_core::{
    ports::{
        audit_log::AuditLogPort, execution_target::ExecutionTargetPort, judge::JudgePort,
        run_repository::RunRepositoryPort,
    },
    primitives::{ids::RunId, time::UtcTimestamp},
};
use luigi_engine::{
    control::RunControl,
    error::EngineError,
    executor::{ResumeRequest, RunExecutor, RunReport},
    plan::RunPlan,
};
use luigi_store::{abort::PgAbortRequests, error::StoreError};
use tokio::time::{Instant, MissedTickBehavior, interval};

use crate::{
    commands::InterruptFuture,
    output::run_report::StopReason,
    progress::{ObservedRepository, ProgressPrinter, RunTally},
};

/// How often the run checks for `luigi abort` requests.
pub const ABORT_POLL_INTERVAL: Duration = Duration::from_secs(1);

/// Where abort requests come from.
pub trait AbortRequests: Sync {
    /// Whether anyone asked to abort the run.
    fn is_abort_requested(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send;
}

/// The abort requests one session honors: those made at or after the session started.
///
/// A request left over from an earlier session, such as an abort of a crashed run that nothing
/// was driving, does not stop a later `luigi run resume` (ADR-0059).
pub struct SessionAbortRequests {
    /// The stored requests.
    pub requests: PgAbortRequests,
    /// When this session started.
    pub session_started_at: UtcTimestamp,
}

impl AbortRequests for SessionAbortRequests {
    fn is_abort_requested(
        &self,
        run_id: RunId,
    ) -> impl Future<Output = Result<bool, StoreError>> + Send {
        self.requests
            .is_abort_requested_since(run_id, self.session_started_at)
    }
}

/// What one session does: start a new run, or resume a stored one (ADR-0059).
#[derive(Clone, Debug)]
pub enum SessionWork {
    /// Executes a new run.
    Start(Box<RunPlan>),
    /// Resumes a stored run.
    Resume(Box<ResumeRequest>),
}

impl SessionWork {
    /// The run this session drives.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_cli::commands::run::session::SessionWork;
    ///
    /// # fn example(request: luigi_engine::executor::ResumeRequest) {
    /// let run_id = request.run_id;
    /// assert_eq!(SessionWork::Resume(Box::new(request)).run_id(), run_id);
    /// # }
    /// ```
    #[must_use]
    pub const fn run_id(&self) -> RunId {
        match self {
            Self::Start(plan) => plan.start.run_id,
            Self::Resume(request) => request.run_id,
        }
    }
}

/// What the driver watches besides the run.
pub struct SessionHooks<'hooks, P> {
    /// Where abort requests come from.
    pub abort_requests: &'hooks P,
    /// How often to check for them.
    pub abort_poll_interval: Duration,
    /// Ctrl-C.
    pub interrupt: InterruptFuture,
    /// The progress display; `None` writes no progress.
    pub progress: Option<ProgressPrinter>,
    /// Written once through the progress display when the run's start is stored, so the run
    /// ID it names can already be aborted.
    pub announcement: String,
}

/// How the session ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionEnd {
    /// The executor's report.
    pub report: RunReport,
    /// Why the run was stopped early, if it was.
    pub stopped_by: Option<StopReason>,
    /// How long the session ran.
    pub duration_milliseconds: u64,
}

/// Executes or resumes the run and watches progress, abort requests and Ctrl-C until it ends.
///
/// An abort request or Ctrl-C aborts the run through its [`RunControl`]: no new attempt starts,
/// the attempts in flight are cancelled, every unfinished attempt is recorded as `Interrupted`,
/// and the run ends `Aborted`. A failed abort check is ignored and tried again a second later.
/// Writing progress is best effort: a closed standard error never stops a run.
///
/// # Errors
///
/// Returns the executor's [`EngineError`].
pub async fn drive<R, T, J, A, P>(
    executor: &RunExecutor<ObservedRepository<R>, T, J, A>,
    work: SessionWork,
    tally: &Arc<RunTally>,
    hooks: SessionHooks<'_, P>,
) -> Result<SessionEnd, EngineError>
where
    R: RunRepositoryPort + 'static,
    T: ExecutionTargetPort + 'static,
    J: JudgePort + 'static,
    A: AuditLogPort,
    P: AbortRequests,
{
    let started = Instant::now();
    let run_id = work.run_id();
    let control = RunControl::default();
    let mut execution = Box::pin(async {
        match work {
            SessionWork::Start(plan) => executor.execute(*plan, &control).await,
            SessionWork::Resume(request) => executor.resume(*request, &control).await,
        }
    });
    let mut printer = hooks.progress;
    let mut progress_ticks = interval(
        printer
            .as_ref()
            .map_or(ABORT_POLL_INTERVAL, ProgressPrinter::interval),
    );
    progress_ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut abort_ticks = interval(hooks.abort_poll_interval);
    abort_ticks.set_missed_tick_behavior(MissedTickBehavior::Skip);
    let mut interrupt = hooks.interrupt;
    let mut is_interrupt_live = true;
    let mut stopped_by = None;
    let mut announcement = Some(hooks.announcement);
    let elapsed = || u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX);
    let report = loop {
        tokio::select! {
            biased;
            report = &mut execution => break report,
            signal = &mut interrupt, if is_interrupt_live => {
                is_interrupt_live = false;
                if signal.is_ok() && stopped_by.is_none() {
                    stopped_by = Some(StopReason::Interrupt);
                    control.abort();
                }
            }
            _ = abort_ticks.tick(), if stopped_by.is_none() => {
                let requested = hooks.abort_requests.is_abort_requested(run_id).await;
                if matches!(requested, Ok(true)) {
                    stopped_by = Some(StopReason::AbortRequest);
                    control.abort();
                }
            }
            _ = progress_ticks.tick(), if printer.is_some() => {
                // Nothing is shown before the run's start is stored: then its ID can be aborted.
                if let Some(progress) = printer.as_mut()
                    && tally.has_run_started()
                {
                    if let Some(text) = announcement.take() {
                        progress.announce(&text).ok();
                    }
                    progress.print(tally.progress(), elapsed()).ok();
                }
            }
        }
    };
    if let Some(progress) = printer.as_mut() {
        if let Some(text) = announcement.take() {
            progress.announce(&text).ok();
        }
        progress.print(tally.progress(), elapsed()).ok();
        progress.finish().ok();
    }
    report.map(|report| SessionEnd {
        report,
        stopped_by,
        duration_milliseconds: elapsed(),
    })
}

#[cfg(test)]
mod tests;
