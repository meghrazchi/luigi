//! The runs and resumes the server drives in the background (ADR-0060 c, h).
//!
//! `run_scenarios` and `resume_run` with `dry_run = false` prepare the work, hand it to the
//! [`RunSupervisor`] and answer as soon as the run's start is stored, with its run ID. The run
//! goes on in a background task. Its progress becomes MCP progress notifications on the
//! request's progress token, and its interrupt is a cancellation token: cancelling the request
//! (before or after the answer) or stopping the server aborts the run through its run control,
//! as Ctrl-C does in the CLI. Every attempt that has not finished is then recorded as
//! `Interrupted` and the run ends `Aborted`, so stopping the server never leaves a run
//! `Running`.

use std::time::Duration;

use luigi_app::{
    progress::ProgressCounts,
    resume_run::PreparedResume,
    run_category::PreparedRun,
    running::{
        RunError, RunHooks, RunResult, TargetStarter,
        session::{InterruptFuture, RunAnnouncement, RunObserver},
    },
};
use luigi_core::primitives::ids::RunId;
use rmcp::{
    Peer, RoleServer,
    model::{ProgressNotificationParam, ProgressToken},
};
use tokio::sync::{mpsc, oneshot};
use tokio_util::{sync::CancellationToken, task::TaskTracker};

/// How often a running session reports progress.
pub const PROGRESS_INTERVAL: Duration = Duration::from_secs(1);

/// How many progress notifications may wait to be sent; newer ones are dropped while it is full.
const PROGRESS_BUFFER: usize = 16;

/// What the server drives in the background.
pub enum PreparedWork {
    /// A new sandbox run.
    Run(Box<PreparedRun>),
    /// A resume of an interrupted sandbox run.
    Resume(Box<PreparedResume>),
}

impl PreparedWork {
    /// Starts the fixtures, drives the run on the database and stops the fixtures.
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

/// Where progress notifications go: the client and the token of its request.
pub struct ProgressTarget {
    /// The client.
    pub peer: Peer<RoleServer>,
    /// The progress token the request carried.
    pub token: ProgressToken,
}

/// One run to start in the background.
pub struct Launch {
    /// What to drive.
    pub work: PreparedWork,
    /// Starts the loopback fixtures.
    pub start_target: &'static TargetStarter,
    /// Where progress goes, when the request asked for it.
    pub progress: Option<ProgressTarget>,
    /// Cancelled to abort the run: by a cancelled request or the server's shutdown.
    pub run_token: CancellationToken,
    /// Cancelled when the request that starts the run is cancelled before it is answered.
    pub request_token: CancellationToken,
}

/// How a start ended before the tool answers.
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
/// let supervisor = luigi_mcp::background::RunSupervisor::default();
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
    #[must_use]
    pub fn run_token(&self) -> CancellationToken {
        self.shutdown.child_token()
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
            progress,
            run_token,
            request_token,
        } = launch;
        let (announced_sender, announced) = oneshot::channel();
        let (ended_sender, ended) = oneshot::channel();
        let progress = progress.map(|target| {
            let (sender, receiver) = mpsc::channel(PROGRESS_BUFFER);
            self.tracker.spawn(forward_progress(target.peer, receiver));
            (target.token, sender)
        });
        let hooks = RunHooks {
            interrupt: interrupt_on(run_token.clone()),
            observer: Some(Box::new(McpObserver {
                announced: Some(announced_sender),
                progress,
                run_id: None,
                last_finished: None,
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

/// Sends the progress notifications in order, until the run's session ends.
async fn forward_progress(
    peer: Peer<RoleServer>,
    mut updates: mpsc::Receiver<ProgressNotificationParam>,
) {
    while let Some(update) = updates.recv().await {
        // Best effort: a client that went away does not stop the run.
        peer.notify_progress(update).await.ok();
    }
}

/// A count as a progress number. Counts above `u32::MAX` are shown as `u32::MAX`.
fn progress_number(count: u64) -> f64 {
    f64::from(u32::try_from(count).unwrap_or(u32::MAX))
}

/// What the MCP server sees of a session: the announcement for the tool's answer, and progress
/// notifications when the request asked for them.
struct McpObserver {
    announced: Option<oneshot::Sender<RunAnnouncement>>,
    progress: Option<(ProgressToken, mpsc::Sender<ProgressNotificationParam>)>,
    run_id: Option<RunId>,
    last_finished: Option<u64>,
}

impl RunObserver for McpObserver {
    fn progress_interval(&self) -> Duration {
        PROGRESS_INTERVAL
    }

    fn run_announced(&mut self, announcement: &RunAnnouncement) {
        self.run_id = Some(announcement.run_id());
        if let Some(sender) = self.announced.take() {
            sender.send(*announcement).ok();
        }
    }

    fn progress_changed(&mut self, counts: ProgressCounts, _elapsed_milliseconds: u64) {
        // The progress number must grow with every notification, so only new finishes count.
        let is_new = self
            .last_finished
            .is_none_or(|finished| counts.finished > finished);
        if let (true, Some((token, sender)), Some(run_id)) =
            (is_new, self.progress.as_ref(), self.run_id)
        {
            self.last_finished = Some(counts.finished);
            let update =
                ProgressNotificationParam::new(token.clone(), progress_number(counts.finished))
                    .with_total(progress_number(counts.scheduled))
                    .with_message(format!(
                        "run {run_id}: {} of {} scheduled attempts finished, {} in flight",
                        counts.finished, counts.scheduled, counts.in_flight
                    ));
            sender.try_send(update).ok();
        }
    }

    fn session_ended(&mut self) {
        self.progress = None;
    }
}

#[cfg(test)]
mod tests;
