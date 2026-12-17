//! The progress notifications of runs the server drives in the background (ADR-0060 c, h).
//!
//! `run_scenarios` and `resume_run` with `dry_run = false` hand the prepared work to the shared
//! [`RunSupervisor`](luigi_app::background::RunSupervisor) of `luigi-app` and answer as soon as
//! the run's start is stored. This module turns the session's progress into MCP progress
//! notifications on the request's progress token.

use std::time::Duration;

use luigi_app::{
    background::RunSupervisor,
    progress::ProgressCounts,
    running::session::{RunAnnouncement, RunObserver},
};
use luigi_core::primitives::ids::RunId;
use rmcp::{
    Peer, RoleServer,
    model::{ProgressNotificationParam, ProgressToken},
};
use tokio::sync::mpsc;

/// How often a running session reports progress.
pub const PROGRESS_INTERVAL: Duration = Duration::from_secs(1);

/// How many progress notifications may wait to be sent; newer ones are dropped while it is full.
const PROGRESS_BUFFER: usize = 16;

/// Where progress notifications go: the client and the token of its request.
pub struct ProgressTarget {
    /// The client.
    pub peer: Peer<RoleServer>,
    /// The progress token the request carried.
    pub token: ProgressToken,
}

/// The observer of a session whose request asked for progress: it forwards notifications to the
/// client in a task the supervisor tracks.
#[must_use]
pub fn progress_observer(
    supervisor: &RunSupervisor,
    target: ProgressTarget,
) -> Box<dyn RunObserver> {
    let (sender, receiver) = mpsc::channel(PROGRESS_BUFFER);
    supervisor.track(forward_progress(target.peer, receiver));
    Box::new(McpObserver {
        progress: Some((target.token, sender)),
        run_id: None,
        last_finished: None,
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

/// What the MCP server sees of a session: progress notifications for the request.
struct McpObserver {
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
