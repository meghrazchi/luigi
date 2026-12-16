//! The batched event writer (ADR-0047, ADR-0055).
//!
//! Attempts hand events to a [`WriterHandle`]. The handle sends them over a bounded channel to one
//! writer task, so a full channel makes senders wait, which slows the scheduler down instead of
//! growing a queue without limit. The writer task seals each event with the run's next sequence
//! number, so the stored order is the order the writer received them, and appends batches of up
//! to `max_batch_events` events, or whatever has arrived when the linger time has passed.
//!
//! A batch that fails with `Unavailable` is retried unchanged with back-off. Appends are
//! idempotent by event ID, so a replayed batch never stores an event twice. No event is dropped:
//! if retries run out, the writer stops, later events are refused, and [`EventWriter::finish`]
//! returns the error. Everything acknowledged before that is stored, and the run stays
//! unfinished, so reconciliation and resume pick it up.
//!
//! The writer folds every acknowledged event into a [`RunProgress`], so the executor can check
//! that every scheduled attempt is persisted as finished before it completes a run.

use std::{
    num::NonZeroUsize,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use luigi_core::{
    execution::events::{
        envelope::RunEventEnvelope, payload::RunEventPayload, progress::RunProgress,
        sequencer::RunEventSequencer,
    },
    ports::run_repository::{MAX_APPEND_BATCH_EVENTS, RunRepositoryError, RunRepositoryPort},
    primitives::{
        ids::{AttemptId, EventId, IdSourcePort, RunId},
        time::{ClockPort, UtcTimestamp},
    },
};
use luigi_telemetry::metrics::engine::EngineMetrics;
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
    time::Instant,
};

use crate::{backoff::StorageBackoff, error::WriterError};

/// The default number of events the channel holds before senders wait.
pub const DEFAULT_CHANNEL_CAPACITY: NonZeroUsize = NonZeroUsize::MIN.saturating_add(8_191);

/// The default largest batch: the repository limit.
pub const DEFAULT_MAX_BATCH_EVENTS: NonZeroUsize =
    NonZeroUsize::MIN.saturating_add(MAX_APPEND_BATCH_EVENTS.saturating_sub(1));

/// The default time the first event of a batch waits for more events.
pub const DEFAULT_LINGER: Duration = Duration::from_millis(5);

/// How the writer batches and retries.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroUsize;
/// use std::time::Duration;
///
/// use luigi_engine::backoff::StorageBackoff;
/// use luigi_engine::writer::WriterConfig;
///
/// let config = WriterConfig::new(
///     NonZeroUsize::MIN,
///     NonZeroUsize::MIN.saturating_add(9),
///     Duration::from_millis(1),
///     StorageBackoff::DEFAULT,
/// )?;
/// assert_eq!(config.max_batch_events().get(), 10);
/// # Ok::<(), luigi_engine::error::WriterError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WriterConfig {
    channel_capacity: NonZeroUsize,
    max_batch_events: NonZeroUsize,
    linger: Duration,
    backoff: StorageBackoff,
}

impl WriterConfig {
    /// Makes a writer configuration.
    ///
    /// # Errors
    ///
    /// Returns [`WriterError::BatchTooLarge`] when `max_batch_events` is above
    /// [`MAX_APPEND_BATCH_EVENTS`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroUsize;
    /// use std::time::Duration;
    ///
    /// use luigi_engine::backoff::StorageBackoff;
    /// use luigi_engine::writer::WriterConfig;
    ///
    /// let too_large = NonZeroUsize::MIN.saturating_add(5_000);
    /// let result = WriterConfig::new(NonZeroUsize::MIN, too_large, Duration::ZERO, StorageBackoff::DEFAULT);
    /// assert!(result.is_err());
    /// ```
    pub const fn new(
        channel_capacity: NonZeroUsize,
        max_batch_events: NonZeroUsize,
        linger: Duration,
        backoff: StorageBackoff,
    ) -> Result<Self, WriterError> {
        if max_batch_events.get() > MAX_APPEND_BATCH_EVENTS {
            return Err(WriterError::BatchTooLarge {
                requested: max_batch_events.get(),
                limit: MAX_APPEND_BATCH_EVENTS,
            });
        }
        Ok(Self {
            channel_capacity,
            max_batch_events,
            linger,
            backoff,
        })
    }

    /// How many events the channel holds before senders wait.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_engine::writer::{DEFAULT_CHANNEL_CAPACITY, WriterConfig};
    ///
    /// assert_eq!(WriterConfig::default().channel_capacity(), DEFAULT_CHANNEL_CAPACITY);
    /// ```
    #[must_use]
    pub const fn channel_capacity(&self) -> NonZeroUsize {
        self.channel_capacity
    }

    /// The largest batch appended at once.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_engine::writer::{DEFAULT_MAX_BATCH_EVENTS, WriterConfig};
    ///
    /// assert_eq!(WriterConfig::default().max_batch_events(), DEFAULT_MAX_BATCH_EVENTS);
    /// ```
    #[must_use]
    pub const fn max_batch_events(&self) -> NonZeroUsize {
        self.max_batch_events
    }

    /// How long the first event of a batch waits for more events.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_engine::writer::{DEFAULT_LINGER, WriterConfig};
    ///
    /// assert_eq!(WriterConfig::default().linger(), DEFAULT_LINGER);
    /// ```
    #[must_use]
    pub const fn linger(&self) -> Duration {
        self.linger
    }

    /// The back-off for an unavailable repository.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_engine::backoff::StorageBackoff;
    /// use luigi_engine::writer::WriterConfig;
    ///
    /// assert_eq!(WriterConfig::default().backoff(), StorageBackoff::DEFAULT);
    /// ```
    #[must_use]
    pub const fn backoff(&self) -> StorageBackoff {
        self.backoff
    }
}

impl Default for WriterConfig {
    fn default() -> Self {
        Self {
            channel_capacity: DEFAULT_CHANNEL_CAPACITY,
            max_batch_events: DEFAULT_MAX_BATCH_EVENTS,
            linger: DEFAULT_LINGER,
            backoff: StorageBackoff::DEFAULT,
        }
    }
}

/// The shared counters behind [`WriterStats`].
#[derive(Debug, Default)]
struct Counters {
    /// Events handed to the writer.
    scheduled: AtomicU64,
    /// Events the repository acknowledged.
    persisted: AtomicU64,
}

/// Live counters of the writer: events handed to it and events the repository acknowledged.
///
/// # Examples
///
/// See [`EventWriter::spawn`].
#[derive(Clone, Debug, Default)]
pub struct WriterStats {
    counters: Arc<Counters>,
}

impl WriterStats {
    /// Events handed to the writer so far.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_engine::writer::WriterStats;
    ///
    /// assert_eq!(WriterStats::default().scheduled_events(), 0);
    /// ```
    #[must_use]
    pub fn scheduled_events(&self) -> u64 {
        self.counters.scheduled.load(Ordering::Acquire)
    }

    /// Events the repository has acknowledged so far.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_engine::writer::WriterStats;
    ///
    /// assert_eq!(WriterStats::default().persisted_events(), 0);
    /// ```
    #[must_use]
    pub fn persisted_events(&self) -> u64 {
        self.counters.persisted.load(Ordering::Acquire)
    }
}

/// What the repository has acknowledged, from the writer's [`RunProgress`].
///
/// # Examples
///
/// ```
/// use luigi_engine::writer::PersistedProgress;
///
/// let progress = PersistedProgress {
///     persisted_events: 4,
///     scheduled_attempts: 1,
///     finished_attempts: 1,
///     all_attempts_persisted: true,
/// };
/// assert!(progress.all_attempts_persisted);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PersistedProgress {
    /// Events acknowledged by this writer.
    pub persisted_events: u64,
    /// Attempts with a stored `AttemptScheduled` event, including earlier sessions of the run.
    pub scheduled_attempts: usize,
    /// Attempts with a stored `AttemptFinished` event, including earlier sessions of the run.
    pub finished_attempts: usize,
    /// Whether every planned and scheduled attempt is stored as finished.
    pub all_attempts_persisted: bool,
}

/// Where a writer starts: a new run, or the stored state of a run being resumed.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::RunId;
/// use luigi_engine::writer::WriterStart;
///
/// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, 1));
/// assert_eq!(WriterStart::new_run(run_id).run_id(), run_id);
/// ```
#[derive(Clone, Debug)]
pub struct WriterStart {
    sequencer: RunEventSequencer,
    progress: RunProgress,
}

impl WriterStart {
    /// A run with no stored events.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::RunId;
    /// use luigi_engine::writer::WriterStart;
    ///
    /// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, 2));
    /// assert_eq!(WriterStart::new_run(run_id).run_id(), run_id);
    /// ```
    #[must_use]
    pub const fn new_run(run_id: RunId) -> Self {
        Self {
            sequencer: RunEventSequencer::new(run_id),
            progress: RunProgress::new(run_id),
        }
    }

    /// A run whose stored events were folded into `progress`; new events continue after its
    /// last sequence number.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::events::progress::RunProgress;
    /// use luigi_core::primitives::ids::RunId;
    /// use luigi_engine::writer::WriterStart;
    ///
    /// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, 3));
    /// assert_eq!(WriterStart::resume(RunProgress::new(run_id)).run_id(), run_id);
    /// ```
    #[must_use]
    pub const fn resume(progress: RunProgress) -> Self {
        Self {
            sequencer: RunEventSequencer::resume_after(progress.run_id(), progress.last_sequence()),
            progress,
        }
    }

    /// The run the writer writes.
    ///
    /// # Examples
    ///
    /// See [`WriterStart::new_run`].
    #[must_use]
    pub const fn run_id(&self) -> RunId {
        self.sequencer.run_id()
    }
}

/// The ports the writer handle uses to stamp events.
///
/// # Examples
///
/// See [`EventWriter::spawn`].
#[derive(Clone)]
pub struct EventStamps {
    /// Source of event IDs.
    pub id_source: Arc<dyn IdSourcePort>,
    /// Source of `occurred_at`.
    pub clock: Arc<dyn ClockPort>,
}

/// An event before the writer seals it.
struct PendingEvent {
    /// Its ID, fixed before sending so a replay stays idempotent.
    event_id: EventId,
    /// The attempt it belongs to, if any.
    attempt_id: Option<AttemptId>,
    /// When it happened.
    occurred_at: UtcTimestamp,
    /// What happened.
    payload: RunEventPayload,
}

/// A message to the writer task.
enum WriterCommand {
    /// Seal and store an event.
    Event(Box<PendingEvent>),
    /// Store everything received so far, then answer.
    Flush(oneshot::Sender<PersistedProgress>),
    /// Store everything received so far, then stop.
    Close,
}

/// A cheap, cloneable sender of run events.
///
/// # Examples
///
/// See [`EventWriter::spawn`].
#[derive(Clone)]
pub struct WriterHandle {
    sender: mpsc::Sender<WriterCommand>,
    stamps: EventStamps,
    stats: WriterStats,
}

impl WriterHandle {
    /// Hands one event to the writer, waiting while the channel is full.
    ///
    /// When the writer has stopped, the event is refused; the cause is reported by
    /// [`EventWriter::finish`], and [`WriterHandle::is_stopped`] turns true.
    ///
    /// # Examples
    ///
    /// See [`EventWriter::spawn`].
    pub async fn emit(&self, attempt_id: Option<AttemptId>, payload: RunEventPayload) {
        let event_id = EventId::generate(self.stamps.id_source.as_ref());
        self.emit_with_id(event_id, attempt_id, payload).await;
    }

    /// Hands one event with a chosen, derived event ID to the writer, like
    /// [`WriterHandle::emit`]. Used for events whose ID must be the same on every write, such as
    /// `ScenarioRecorded` (ADR-0057 b).
    ///
    /// # Examples
    ///
    /// See [`EventWriter::spawn`].
    pub async fn emit_with_id(
        &self,
        event_id: EventId,
        attempt_id: Option<AttemptId>,
        payload: RunEventPayload,
    ) {
        let pending = PendingEvent {
            event_id,
            attempt_id,
            occurred_at: self.stamps.clock.now(),
            payload,
        };
        self.stats.counters.scheduled.fetch_add(1, Ordering::AcqRel);
        let _accepted = self
            .sender
            .send(WriterCommand::Event(Box::new(pending)))
            .await;
    }

    /// Waits until every event sent before this call is stored, and returns the progress, or
    /// `None` when the writer has stopped.
    ///
    /// # Examples
    ///
    /// See [`EventWriter::spawn`].
    pub async fn flush(&self) -> Option<PersistedProgress> {
        let (reply, answer) = oneshot::channel();
        self.sender.send(WriterCommand::Flush(reply)).await.ok()?;
        answer.await.ok()
    }

    /// Whether the writer has stopped and refuses events.
    ///
    /// # Examples
    ///
    /// See [`EventWriter::spawn`].
    #[must_use]
    pub fn is_stopped(&self) -> bool {
        self.sender.is_closed()
    }

    /// Completes when the writer has stopped.
    pub(crate) async fn stopped(&self) {
        self.sender.closed().await;
    }

    /// The writer's counters.
    ///
    /// # Examples
    ///
    /// See [`EventWriter::spawn`].
    #[must_use]
    pub fn stats(&self) -> WriterStats {
        self.stats.clone()
    }
}

/// The writer task and a handle to it.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
///
/// use luigi_core::execution::events::payload::RunEventPayload;
/// use luigi_core::execution::run::RunStatus;
/// use luigi_core::primitives::ids::RunId;
/// use luigi_core::primitives::time::UtcTimestamp;
/// use luigi_engine::writer::{EventStamps, EventWriter, WriterConfig, WriterStart};
/// use luigi_telemetry::metrics::engine::EngineMetrics;
/// use luigi_test_support::fakes::run_repository::InMemoryRunRepository;
/// use luigi_test_support::fixed_clock::FixedClock;
/// use luigi_test_support::sequential_id_source::SequentialIdSource;
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
/// runtime.block_on(async {
///     let repository = Arc::new(InMemoryRunRepository::new());
///     let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, 1));
///     let stamps = EventStamps {
///         id_source: Arc::new(SequentialIdSource::new(1)),
///         clock: Arc::new(FixedClock::new(UtcTimestamp::from_unix_milliseconds(0)?)),
///     };
///     let mut registry = prometheus_client::registry::Registry::default();
///     let writer = EventWriter::spawn(
///         Arc::clone(&repository),
///         WriterStart::new_run(run_id),
///         WriterConfig::default(),
///         stamps,
///         EngineMetrics::register(&mut registry),
///     );
///     let handle = writer.handle();
///     handle.emit(None, RunEventPayload::RunFinished { status: RunStatus::Aborted }).await;
///     let flushed = handle.flush().await;
///     assert_eq!(flushed.map(|progress| progress.persisted_events), Some(1));
///     assert!(!handle.is_stopped());
///     assert_eq!(handle.stats().scheduled_events(), 1);
///     writer.finish().await?;
///     assert_eq!(repository.stored_event_count(), 1);
///     Ok(())
/// })
/// # }
/// ```
pub struct EventWriter {
    handle: WriterHandle,
    task: JoinHandle<Result<PersistedProgress, WriterError>>,
}

impl EventWriter {
    /// Spawns the writer task on the current tokio runtime.
    ///
    /// # Examples
    ///
    /// See [`EventWriter`].
    #[must_use]
    pub fn spawn<R: RunRepositoryPort + 'static>(
        repository: Arc<R>,
        start: WriterStart,
        config: WriterConfig,
        stamps: EventStamps,
        metrics: EngineMetrics,
    ) -> Self {
        let (sender, receiver) = mpsc::channel(config.channel_capacity.get());
        let stats = WriterStats::default();
        let task = WriterTask {
            repository,
            receiver,
            sequencer: start.sequencer,
            progress: start.progress,
            batch: Vec::with_capacity(config.max_batch_events.get()),
            config,
            metrics,
            stats: stats.clone(),
        };
        Self {
            handle: WriterHandle {
                sender,
                stamps,
                stats,
            },
            task: tokio::spawn(task.run()),
        }
    }

    /// A handle to send events with.
    ///
    /// # Examples
    ///
    /// See [`EventWriter`].
    #[must_use]
    pub fn handle(&self) -> WriterHandle {
        self.handle.clone()
    }

    /// Stores everything sent so far, stops the writer and returns the final progress.
    ///
    /// # Errors
    ///
    /// Returns the error that stopped the writer: [`WriterError::Repository`] when retries ran
    /// out or the repository refused a batch, [`WriterError::Event`] when an event could not be
    /// sealed, and [`WriterError::Stopped`] when the task ended unexpectedly.
    ///
    /// # Examples
    ///
    /// See [`EventWriter`].
    pub async fn finish(self) -> Result<PersistedProgress, WriterError> {
        let _closing = self.handle.sender.send(WriterCommand::Close).await;
        self.task.await.unwrap_or(Err(WriterError::Stopped))
    }
}

/// What the writer task does after one received message.
struct WriterStep {
    /// Store the batch now.
    should_persist: bool,
    /// Answer a flush after storing.
    reply: Option<oneshot::Sender<PersistedProgress>>,
    /// Stop after storing.
    should_stop: bool,
}

/// The writer task's state.
struct WriterTask<R> {
    repository: Arc<R>,
    receiver: mpsc::Receiver<WriterCommand>,
    sequencer: RunEventSequencer,
    progress: RunProgress,
    batch: Vec<RunEventEnvelope>,
    config: WriterConfig,
    metrics: EngineMetrics,
    stats: WriterStats,
}

impl<R: RunRepositoryPort> WriterTask<R> {
    /// Receives, seals, batches and stores events until it is closed or fails.
    async fn run(mut self) -> Result<PersistedProgress, WriterError> {
        let mut linger_deadline = Instant::now();
        loop {
            let step = tokio::select! {
                biased;
                command = self.receiver.recv() => self.accept(command, &mut linger_deadline)?,
                () = tokio::time::sleep_until(linger_deadline), if !self.batch.is_empty() => {
                    WriterStep { should_persist: true, reply: None, should_stop: false }
                }
            };
            if step.should_persist {
                self.persist().await?;
            }
            if let Some(reply) = step.reply {
                let _delivered = reply.send(self.snapshot());
            }
            if step.should_stop {
                return Ok(self.snapshot());
            }
        }
    }

    /// Handles one received message.
    fn accept(
        &mut self,
        command: Option<WriterCommand>,
        linger_deadline: &mut Instant,
    ) -> Result<WriterStep, WriterError> {
        Ok(match command {
            Some(WriterCommand::Event(pending)) => {
                if self.batch.is_empty() {
                    *linger_deadline = Instant::now()
                        .checked_add(self.config.linger)
                        .unwrap_or_else(Instant::now);
                }
                self.batch.push(self.sequencer.seal(
                    pending.event_id,
                    pending.attempt_id,
                    pending.occurred_at,
                    pending.payload,
                )?);
                WriterStep {
                    should_persist: self.batch.len() >= self.config.max_batch_events.get(),
                    reply: None,
                    should_stop: false,
                }
            }
            Some(WriterCommand::Flush(reply)) => WriterStep {
                should_persist: true,
                reply: Some(reply),
                should_stop: false,
            },
            Some(WriterCommand::Close) | None => WriterStep {
                should_persist: true,
                reply: None,
                should_stop: true,
            },
        })
    }

    /// Appends the batch, retrying while the repository is unavailable, then folds it into the
    /// progress.
    async fn persist(&mut self) -> Result<(), WriterError> {
        if self.batch.is_empty() {
            return Ok(());
        }
        let batch = std::mem::replace(
            &mut self.batch,
            Vec::with_capacity(self.config.max_batch_events.get()),
        );
        let started = std::time::Instant::now();
        let repository = &self.repository;
        self.config
            .backoff
            .retry(RunRepositoryError::is_retryable, || {
                repository.append_events(batch.clone())
            })
            .await?;
        self.metrics.observe_writer_batch(started.elapsed());
        for envelope in &batch {
            // The sequencer seals every event with this run's ID, so folding cannot fail.
            let _folded = self.progress.apply(envelope);
        }
        let stored = u64::try_from(batch.len()).unwrap_or(u64::MAX);
        let persisted = self
            .stats
            .counters
            .persisted
            .fetch_add(stored, Ordering::AcqRel)
            .saturating_add(stored);
        self.metrics
            .set_writer_lag(self.stats.scheduled_events(), persisted);
        Ok(())
    }

    /// The progress as acknowledged so far.
    fn snapshot(&self) -> PersistedProgress {
        PersistedProgress {
            persisted_events: self.stats.persisted_events(),
            scheduled_attempts: self.progress.scheduled_count(),
            finished_attempts: self.progress.finished_count(),
            all_attempts_persisted: self.progress.all_attempts_persisted(),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroUsize;

    use luigi_core::execution::{
        events::{envelope::RunEventError, payload::Milliseconds},
        outcome::Outcome,
        run::RunStatus,
    };
    use luigi_test_support::{
        fakes::run_repository::InMemoryRunRepository, fixed_clock::FixedClock,
        sequential_id_source::SequentialIdSource,
    };
    use prometheus_client::registry::Registry;

    use super::*;

    fn run_id() -> RunId {
        RunId::from_ulid(ulid::Ulid::from_parts(3, 3))
    }

    fn stamps() -> EventStamps {
        EventStamps {
            id_source: Arc::new(SequentialIdSource::new(9)),
            clock: Arc::new(FixedClock::new(
                UtcTimestamp::from_unix_milliseconds(0).unwrap(),
            )),
        }
    }

    fn spawn(repository: &Arc<InMemoryRunRepository>, config: WriterConfig) -> EventWriter {
        EventWriter::spawn(
            Arc::clone(repository),
            WriterStart::new_run(run_id()),
            config,
            stamps(),
            EngineMetrics::register(&mut Registry::default()),
        )
    }

    fn config(capacity: usize, batch: usize, retries: u32) -> WriterConfig {
        WriterConfig::new(
            NonZeroUsize::new(capacity).unwrap(),
            NonZeroUsize::new(batch).unwrap(),
            Duration::from_millis(1),
            StorageBackoff::new(Duration::from_millis(1), Duration::from_millis(2), retries),
        )
        .unwrap()
    }

    fn finished_run() -> RunEventPayload {
        RunEventPayload::RunFinished {
            status: RunStatus::Interrupted,
        }
    }

    #[test]
    fn config_when_built_returns_the_given_settings() {
        // Arrange
        let backoff = StorageBackoff::new(Duration::from_millis(1), Duration::from_millis(2), 3);

        // Act
        let built = config(4, 2, 3);

        // Assert
        assert_eq!(built.channel_capacity().get(), 4);
        assert_eq!(built.max_batch_events().get(), 2);
        assert_eq!(built.linger(), Duration::from_millis(1));
        assert_eq!(built.backoff(), backoff);
    }

    #[test]
    fn config_when_batch_exceeds_the_append_limit_is_refused() {
        // Arrange
        let too_many = NonZeroUsize::new(MAX_APPEND_BATCH_EVENTS.saturating_add(1)).unwrap();

        // Act
        let result = WriterConfig::new(
            NonZeroUsize::MIN,
            too_many,
            Duration::from_millis(1),
            StorageBackoff::DEFAULT,
        );

        // Assert
        assert!(matches!(result, Err(WriterError::BatchTooLarge { .. })));
    }

    #[tokio::test]
    async fn emit_when_batches_fill_persists_every_event() {
        // Arrange
        let repository = Arc::new(InMemoryRunRepository::new());
        let writer = spawn(&repository, config(2, 3, 0));
        let handle = writer.handle();

        // Act
        for _ in 0..10 {
            handle.emit(None, finished_run()).await;
        }
        let progress = writer.finish().await.unwrap();

        // Assert
        assert_eq!(progress.persisted_events, 10);
        assert_eq!(repository.stored_event_count(), 10);
        assert_eq!(handle.stats().persisted_events(), 10);
        assert_eq!(handle.stats().scheduled_events(), 10);
    }

    #[tokio::test(start_paused = true)]
    async fn emit_when_linger_passes_persists_a_partial_batch() {
        // Arrange
        let repository = Arc::new(InMemoryRunRepository::new());
        let writer = spawn(&repository, config(8, 100, 0));
        let handle = writer.handle();

        // Act
        handle.emit(None, finished_run()).await;
        tokio::time::sleep(Duration::from_millis(20)).await;

        // Assert
        assert_eq!(repository.stored_event_count(), 1);
        assert_eq!(writer.finish().await.unwrap().persisted_events, 1);
    }

    #[tokio::test]
    async fn persist_when_repository_recovers_stores_events_once() {
        // Arrange
        let repository = Arc::new(InMemoryRunRepository::new());
        repository.fail_next_calls(3);
        let writer = spawn(&repository, config(8, 2, 5));
        let handle = writer.handle();

        // Act
        for _ in 0..4 {
            handle.emit(None, finished_run()).await;
        }
        let progress = writer.finish().await.unwrap();

        // Assert
        assert_eq!(progress.persisted_events, 4);
        assert_eq!(repository.stored_event_count(), 4);
    }

    #[tokio::test]
    async fn persist_when_retries_run_out_stops_the_writer_with_the_error() {
        // Arrange
        let repository = Arc::new(InMemoryRunRepository::new());
        repository.fail_next_calls(10);
        let writer = spawn(&repository, config(8, 1, 1));
        let handle = writer.handle();

        // Act
        handle.emit(None, finished_run()).await;
        handle.stopped().await;
        let flushed = handle.flush().await;
        handle.emit(None, finished_run()).await;
        let result = writer.finish().await;

        // Assert
        assert!(handle.is_stopped());
        assert_eq!(flushed, None);
        assert!(matches!(
            result,
            Err(WriterError::Repository(
                RunRepositoryError::Unavailable { .. }
            ))
        ));
        assert_eq!(repository.stored_event_count(), 0);
    }

    #[tokio::test]
    async fn accept_when_event_is_invalid_stops_the_writer() {
        // Arrange
        let repository = Arc::new(InMemoryRunRepository::new());
        let writer = spawn(&repository, WriterConfig::default());
        let handle = writer.handle();

        // Act
        handle
            .emit(
                None,
                RunEventPayload::AttemptFinished {
                    outcome: Outcome::Errored,
                    duration: Milliseconds::new(0),
                    usage: None,
                },
            )
            .await;
        let result = writer.finish().await;

        // Assert
        assert!(matches!(
            result,
            Err(WriterError::Event(RunEventError::MissingAttemptId { .. }))
        ));
    }

    #[tokio::test]
    async fn flush_when_writer_dropped_the_reply_returns_none() {
        // Arrange
        let (sender, mut receiver) = mpsc::channel(1);
        let handle = WriterHandle {
            sender,
            stamps: stamps(),
            stats: WriterStats::default(),
        };
        let answering = tokio::spawn(async move {
            drop(receiver.recv().await);
        });

        // Act
        let flushed = handle.flush().await;

        // Assert
        assert_eq!(flushed, None);
        answering.await.unwrap();
    }

    #[tokio::test]
    async fn run_when_every_handle_is_dropped_stops_cleanly() {
        // Arrange
        let repository = Arc::new(InMemoryRunRepository::new());
        let EventWriter { handle, task } = spawn(&repository, WriterConfig::default());

        // Act
        handle.emit(None, finished_run()).await;
        drop(handle);
        let progress = task.await.unwrap().unwrap();

        // Assert
        assert_eq!(progress.persisted_events, 1);
    }

    #[tokio::test]
    async fn finish_when_task_was_cancelled_reports_stopped() {
        // Arrange
        let repository = Arc::new(InMemoryRunRepository::new());
        let writer = spawn(&repository, WriterConfig::default());
        writer.task.abort();

        // Act
        let result = writer.finish().await;

        // Assert
        assert_eq!(result, Err(WriterError::Stopped));
    }

    #[test]
    fn start_when_resumed_continues_after_the_last_sequence() {
        // Arrange
        let progress = RunProgress::new(run_id());

        // Act
        let start = WriterStart::resume(progress);

        // Assert
        assert_eq!(start.run_id(), run_id());
        assert_eq!(start.sequencer.last_issued(), None);
    }
}
