//! The runs and resumes a long-lived server drives in the background (ADR-0060 c, h,
//! ADR-0065).
//!
//! The MCP server and the HTTP API prepare the work, hand it to the [`RunSupervisor`] and answer
//! as soon as the run's start is stored, with its run ID. The run goes on in a background task.
//! Its interrupt is a cancellation token: cancelling the request before the answer, an abort
//! from the server, or stopping the server aborts the run through its run control, as Ctrl-C
//! does in the CLI. Every attempt that has not finished is then recorded as `Interrupted` and
//! the run ends `Aborted`, so stopping a server never leaves a run `Running`.
//!
//! An adapter may pass its own [`RunObserver`] (the MCP server sends progress notifications);
//! the supervisor wraps it so the announcement always reaches the waiting request.

use std::{future::Future, time::Duration};

use luigi_core::execution::sandbox_backend::SandboxBackend;
use tokio::sync::oneshot;
use tokio_util::{sync::CancellationToken, task::TaskTracker};

use crate::{
    progress::ProgressCounts,
    resume_run::PreparedResume,
    run_category::PreparedRun,
    running::{
        RunError, RunHooks, RunResult, TargetStarter,
        session::{InterruptFuture, RunAnnouncement, RunObserver},
    },
};

/// How often a session without an adapter observer reports progress to the supervisor.
pub const DEFAULT_PROGRESS_INTERVAL: Duration = Duration::from_secs(1);

/// What a server drives in the background.
pub enum PreparedWork {
    /// A new sandbox run.
    Run(Box<PreparedRun>),
    /// A resume of an interrupted sandbox run.
    Resume(Box<PreparedResume>),
}

impl PreparedWork {
    /// The sandbox backend the run uses, so the start answer can show it (ADR-0068 f).
    #[must_use]
    pub const fn sandbox_backend(&self) -> SandboxBackend {
        match self {
            Self::Run(prepared) => prepared.sandbox_backend(),
            Self::Resume(prepared) => prepared.sandbox_backend(),
        }
    }

    /// Starts the run target, drives the run on the database and stops the target.
    async fn execute(
        self,
        start_target: &TargetStarter,
        hooks: RunHooks,
    ) -> Result<RunResult, RunError> {
        match self {
            Self::Run(prepared) => prepared.execute(start_target, hooks).await,
            Self::Resume(prepared) => Box::pin(prepared.execute(start_target, hooks)).await,
        }
    }
}

/// One run to start in the background.
pub struct Launch {
    /// What to drive.
    pub work: PreparedWork,
    /// Starts the run target of the selected backend.
    pub start_target: &'static TargetStarter,
    /// What the adapter wants to see of the session, if anything.
    pub observer: Option<Box<dyn RunObserver>>,
    /// Cancelled to abort the run: by the adapter or the server's shutdown.
    pub run_token: CancellationToken,
    /// Cancelled when the request that starts the run is cancelled before it is answered.
    pub request_token: CancellationToken,
}

/// How a start ended before the adapter answers.
#[derive(Debug)]
pub enum StartOutcome {
    /// The run's start is stored; it goes on in the background.
    Started(RunAnnouncement),
    /// The run ended or failed before its start was announced; `None` when its task ended
    /// without a result.
    Ended(Option<Box<Result<RunResult, RunError>>>),
}

/// The background runs of one server, and how to stop them all.
///
/// # Examples
///
/// ```
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
/// let supervisor = luigi_app::background::RunSupervisor::default();
/// runtime.block_on(supervisor.abort_all_and_wait());
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug, Default)]
pub struct RunSupervisor {
    shutdown: CancellationToken,
    tracker: TaskTracker,
}

impl RunSupervisor {
    /// A token for one run: cancelled when the server stops, or by itself.
    ///
    /// # Examples
    ///
    /// ```
    /// let supervisor = luigi_app::background::RunSupervisor::default();
    /// assert!(!supervisor.run_token().is_cancelled());
    /// ```
    #[must_use]
    pub fn run_token(&self) -> CancellationToken {
        self.shutdown.child_token()
    }

    /// Runs `task` in the background; [`Self::abort_all_and_wait`] waits for it too.
    pub fn track(&self, task: impl Future<Output = ()> + Send + 'static) {
        self.tracker.spawn(task);
    }

    /// Aborts every background run and waits until each has recorded its end.
    pub async fn abort_all_and_wait(&self) {
        self.shutdown.cancel();
        self.tracker.close();
        self.tracker.wait().await;
    }

    /// Starts the run in a background task and waits until its start is stored, it fails, or
    /// the request is cancelled (which aborts it).
    pub async fn start(&self, launch: Launch) -> StartOutcome {
        let Launch {
            work,
            start_target,
            observer,
            run_token,
            request_token,
        } = launch;
        let (announced_sender, announced) = oneshot::channel();
        let (ended_sender, ended) = oneshot::channel();
        let hooks = RunHooks {
            interrupt: interrupt_on(run_token.clone()),
            observer: Some(Box::new(AnnouncingObserver {
                announced: Some(announced_sender),
                inner: observer,
            })),
        };
        self.tracker.spawn(async move {
            let result = work.execute(start_target, hooks).await;
            ended_sender.send(result).ok();
        });
        await_start(announced, ended, &request_token, &run_token).await
    }
}

/// Waits until the run's start is announced, the run ends first, or the request is cancelled
/// (which cancels the run and waits for it to end).
async fn await_start(
    announced: oneshot::Receiver<RunAnnouncement>,
    ended: oneshot::Receiver<Result<RunResult, RunError>>,
    request_token: &CancellationToken,
    run_token: &CancellationToken,
) -> StartOutcome {
    let announcement = tokio::select! {
        biased;
        announcement = announced => announcement.ok(),
        () = request_token.cancelled() => {
            run_token.cancel();
            None
        }
    };
    match announcement {
        Some(announcement) => StartOutcome::Started(announcement),
        None => StartOutcome::Ended(ended.await.ok().map(Box::new)),
    }
}

/// Resolves when `token` is cancelled.
fn interrupt_on(token: CancellationToken) -> InterruptFuture {
    Box::pin(async move {
        token.cancelled_owned().await;
        Ok(())
    })
}

/// Sends the announcement to the waiting request, and passes everything on to the adapter's
/// observer.
struct AnnouncingObserver {
    announced: Option<oneshot::Sender<RunAnnouncement>>,
    inner: Option<Box<dyn RunObserver>>,
}

impl RunObserver for AnnouncingObserver {
    fn progress_interval(&self) -> Duration {
        self.inner
            .as_ref()
            .map_or(DEFAULT_PROGRESS_INTERVAL, |inner| inner.progress_interval())
    }

    fn run_announced(&mut self, announcement: &RunAnnouncement) {
        if let Some(sender) = self.announced.take() {
            sender.send(*announcement).ok();
        }
        if let Some(inner) = self.inner.as_mut() {
            inner.run_announced(announcement);
        }
    }

    fn progress_changed(&mut self, counts: ProgressCounts, elapsed_milliseconds: u64) {
        if let Some(inner) = self.inner.as_mut() {
            inner.progress_changed(counts, elapsed_milliseconds);
        }
    }

    fn session_ended(&mut self) {
        if let Some(inner) = self.inner.as_mut() {
            inner.session_ended();
        }
    }
}

#[cfg(test)]
mod tests;
