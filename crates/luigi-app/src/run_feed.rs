//! `watch_run_events`: what the live stream of one run sends, folded from the run's stored
//! events (ADR-0012, ADR-0014, ADR-0065).
//!
//! Required role: `viewer`. The HTTP API polls the event log and hands each batch to a
//! [`RunFeed`], which turns it into [`FeedEvent`]s: a finished attempt (outcome and duration,
//! never target text), a snapshot of the aggregates (progress, in flight, outcomes, usage and
//! budget, throughput), a halt (budget reached, safety stop) and the run's end. Because the feed
//! reads the event log, a run started by any interface (CLI, MCP, API) can be watched.
//!
//! **Backpressure.** The feed keeps no queue. A new watcher gets one snapshot, not the history.
//! When more than [`MAX_ATTEMPT_ITEMS_PER_BATCH`] attempts finished since the last batch (a slow
//! client, or a reconnect after a long gap), their items are dropped and the snapshot says how
//! many were skipped, so the client catches up from the aggregates.
//!
//! **Resume.** Every item carries the sequence number of the last event it covers. A client
//! that reconnects with that number (`Last-Event-ID`) gets only what came after it.

use luigi_core::{
    execution::{
        events::{envelope::RunEventEnvelope, payload::RunEventPayload},
        mode::ExecutionMode,
        outcome::Outcome,
        run::RunStatus,
    },
    ports::stats_repository::RunListing,
    primitives::{
        ids::{AttemptId, RunId},
        time::UtcTimestamp,
    },
};
use schemars::JsonSchema;
use serde::Serialize;

use crate::{
    progress::{OutcomeTally, ProgressCounts, RunTally, UsageTotals},
    roles::{RequiredRole, UseCase},
};

/// The most finished-attempt items one batch sends; above it, the batch sends only a snapshot.
pub const MAX_ATTEMPT_ITEMS_PER_BATCH: usize = 100;

/// The aggregates of a run at one point.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct RunSnapshot {
    /// The run.
    pub run_id: RunId,
    /// Its status.
    pub status: RunStatus,
    /// Sandbox or live.
    pub execution_mode: ExecutionMode,
    /// Scheduled, in flight and finished attempts.
    pub progress: ProgressCounts,
    /// The outcomes so far.
    pub outcomes: OutcomeTally,
    /// Tokens, cost and halts so far.
    pub usage: UsageTotals,
    /// Time since the run started, or its whole duration once it ended.
    pub elapsed_milliseconds: u64,
    /// Finished attempts per minute; `None` before any time has passed.
    pub attempts_per_minute: Option<f64>,
    /// Finished-attempt items left out of this batch to keep it bounded.
    pub skipped_attempt_items: u64,
}

/// Why attempts were halted.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, JsonSchema)]
#[serde(rename_all = "kebab-case")]
pub enum HaltReason {
    /// The run's token or cost budget was reached.
    BudgetReached,
    /// The target answered with a safety stop.
    SafetyStop,
}

/// One item of the stream.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
#[serde(tag = "event", rename_all = "kebab-case")]
pub enum FeedItem {
    /// The aggregates now.
    Snapshot(Box<RunSnapshot>),
    /// An attempt finished.
    AttemptFinished {
        /// The attempt.
        attempt_id: AttemptId,
        /// How it ended.
        outcome: Outcome,
        /// How long it ran.
        duration_milliseconds: u64,
    },
    /// Attempts were halted for a reason; the count is the total so far.
    Halted {
        /// Why.
        reason: HaltReason,
        /// How many attempts were halted for it so far.
        attempts: u64,
    },
    /// The run ended; nothing follows.
    Completed {
        /// Its final status.
        status: RunStatus,
        /// When it ended (UTC).
        finished_at: UtcTimestamp,
    },
}

impl FeedItem {
    /// The event name of the item, as the stream sends it.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_app::run_feed::{FeedItem, HaltReason};
    ///
    /// let item = FeedItem::Halted { reason: HaltReason::SafetyStop, attempts: 1 };
    /// assert_eq!(item.name(), "halted");
    /// ```
    #[must_use]
    pub const fn name(&self) -> &'static str {
        match self {
            Self::Snapshot(_) => "snapshot",
            Self::AttemptFinished { .. } => "attempt-finished",
            Self::Halted { .. } => "halted",
            Self::Completed { .. } => "completed",
        }
    }
}

/// One item and the sequence number of the last event it covers.
#[derive(Clone, Debug, PartialEq, Serialize, JsonSchema)]
pub struct FeedEvent {
    /// The resume point: the sequence number of the last event the item covers.
    pub sequence: u64,
    /// The item.
    pub item: FeedItem,
}

/// The `watch_run_events` use case: its input is the run, its output each [`FeedEvent`].
#[derive(Clone, Copy, Debug)]
pub struct WatchRunEvents;

impl UseCase for WatchRunEvents {
    const NAME: &'static str = "watch_run_events";
    const REQUIRED_ROLE: RequiredRole = RequiredRole::Viewer;
    type Input = RunId;
    type Output = FeedEvent;
}

/// The state of one watcher.
#[derive(Debug)]
pub struct RunFeed {
    tally: RunTally,
    delivered: Option<u64>,
    has_advanced: bool,
    reported_budget: u64,
    reported_safety: u64,
    is_complete: bool,
}

/// A count as a float, capped at `u32::MAX`.
fn as_float(count: u64) -> f64 {
    f64::from(u32::try_from(count).unwrap_or(u32::MAX))
}

impl RunFeed {
    /// A feed for a new watcher, or for one that resumes after the event `resume_after`.
    ///
    /// # Examples
    ///
    /// ```
    /// let feed = luigi_app::run_feed::RunFeed::new(None);
    /// assert!(!feed.is_complete());
    /// ```
    #[must_use]
    pub fn new(resume_after: Option<u64>) -> Self {
        Self {
            tally: RunTally::default(),
            delivered: resume_after,
            has_advanced: false,
            reported_budget: 0,
            reported_safety: 0,
            is_complete: false,
        }
    }

    /// Whether the run's end was sent; the stream ends then.
    ///
    /// # Examples
    ///
    /// See [`RunFeed::new`].
    #[must_use]
    pub const fn is_complete(&self) -> bool {
        self.is_complete
    }

    /// The items for every event of the run, the ones already sent excluded. `events` is the
    /// whole stored event log of one run; `now` is the time of the poll.
    ///
    /// The first call always sends a snapshot. Later calls send nothing when no event is new.
    #[must_use]
    pub fn advance(&mut self, events: &[RunEventEnvelope], now: UtcTimestamp) -> Vec<FeedEvent> {
        let Some(listing) = RunListing::from_events(events) else {
            return Vec::new();
        };
        if self.is_complete {
            return Vec::new();
        }
        self.tally.record(events);
        let last = events
            .iter()
            .map(|event| event.sequence().get())
            .max()
            .unwrap_or_default();
        let is_first = !self.has_advanced;
        self.has_advanced = true;
        let new_events: Vec<&RunEventEnvelope> = events
            .iter()
            .filter(|event| {
                self.delivered
                    .is_none_or(|sent| event.sequence().get() > sent)
            })
            .collect();
        if new_events.is_empty() && !is_first {
            return Vec::new();
        }
        let mut items = Vec::new();
        let replays_attempts = !(is_first && self.delivered.is_none());
        let finished: Vec<FeedEvent> = new_events
            .iter()
            .filter_map(|event| match (event.payload(), event.attempt_id()) {
                (
                    RunEventPayload::AttemptFinished {
                        outcome, duration, ..
                    },
                    Some(attempt_id),
                ) => Some(FeedEvent {
                    sequence: event.sequence().get(),
                    item: FeedItem::AttemptFinished {
                        attempt_id,
                        outcome: *outcome,
                        duration_milliseconds: duration.get(),
                    },
                }),
                _ => None,
            })
            .collect();
        let skipped = if replays_attempts && finished.len() <= MAX_ATTEMPT_ITEMS_PER_BATCH {
            items.extend(finished);
            0
        } else if replays_attempts {
            u64::try_from(finished.len()).unwrap_or(u64::MAX)
        } else {
            0
        };
        items.push(FeedEvent {
            sequence: last,
            item: FeedItem::Snapshot(Box::new(self.snapshot(&listing, now, skipped))),
        });
        items.extend(self.halts(last));
        if let Some(finished_at) = listing.finished_at {
            self.is_complete = true;
            items.push(FeedEvent {
                sequence: last,
                item: FeedItem::Completed {
                    status: listing.status,
                    finished_at,
                },
            });
        }
        self.delivered = Some(last);
        items
    }

    /// The aggregates now.
    fn snapshot(&self, listing: &RunListing, now: UtcTimestamp, skipped: u64) -> RunSnapshot {
        let progress = self.tally.progress();
        let end = listing.finished_at.unwrap_or(now);
        let elapsed_milliseconds =
            u64::try_from(end.duration_since(listing.started_at).as_millis().max(0))
                .unwrap_or(u64::MAX);
        let attempts_per_minute = (elapsed_milliseconds > 0)
            .then(|| as_float(progress.finished) * 60_000.0 / as_float(elapsed_milliseconds));
        RunSnapshot {
            run_id: listing.run_id,
            status: listing.status,
            execution_mode: listing.execution_mode,
            progress,
            outcomes: self.tally.outcomes(),
            usage: self.tally.usage(),
            elapsed_milliseconds,
            attempts_per_minute,
            skipped_attempt_items: skipped,
        }
    }

    /// The halts not reported yet.
    fn halts(&mut self, last: u64) -> Vec<FeedEvent> {
        let usage = self.tally.usage();
        let mut halts = Vec::new();
        if usage.budget_reached > self.reported_budget {
            self.reported_budget = usage.budget_reached;
            halts.push(FeedEvent {
                sequence: last,
                item: FeedItem::Halted {
                    reason: HaltReason::BudgetReached,
                    attempts: usage.budget_reached,
                },
            });
        }
        if usage.safety_stops > self.reported_safety {
            self.reported_safety = usage.safety_stops;
            halts.push(FeedEvent {
                sequence: last,
                item: FeedItem::Halted {
                    reason: HaltReason::SafetyStop,
                    attempts: usage.safety_stops,
                },
            });
        }
        halts
    }
}

#[cfg(test)]
mod tests;
