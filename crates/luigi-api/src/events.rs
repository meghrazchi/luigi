//! `GET /runs/{run_id}/events`: server-sent events of one run (ADR-0014, ADR-0065).
//!
//! The stream reads the run's stored events every poll interval and hands them to a
//! [`RunFeed`]: `snapshot` (progress, in flight, outcomes, usage and budget, throughput),
//! `attempt-finished`, `halted` and `completed`, after which the stream ends. Each event's
//! `id` is the sequence number of the last stored event it covers; a client that reconnects
//! with `Last-Event-ID` gets only what came after it. An idle stream sends a comment every
//! keep-alive interval.
//!
//! **Bounded and pull-based.** The stream holds at most one batch and reads the database only
//! when the client has taken the previous one, so a slow client slows its own stream and
//! nothing queues up; a batch with too many finished attempts becomes one snapshot that says
//! how many items were skipped. At most [`MAX_EVENT_STREAMS`](crate::state::MAX_EVENT_STREAMS)
//! streams are open at once; one more answers 429. No event holds text from a target.
#![expect(
    clippy::missing_errors_doc,
    reason = "every handler answers its errors as problem details, described in the OpenAPI document"
)]

use std::{collections::VecDeque, convert::Infallible, sync::Arc};

use axum::{
    extract::State,
    http::HeaderMap,
    response::{
        IntoResponse,
        sse::{Event, KeepAlive, Sse},
    },
};
use futures_util::stream::{self, Stream};
use luigi_app::{
    reading::now,
    run_feed::{FeedEvent, RunFeed},
    runs::{GetRun, GetRunInput},
    stores::Stores,
};
use luigi_core::{ports::run_repository::RunRepositoryPort, primitives::ids::RunId};
use tokio::sync::OwnedSemaphorePermit;

use crate::{
    extract::ApiPath,
    handlers::{Answer, Shared, connect},
    problem::{INVALID_REQUEST, Problem, TOO_MANY_STREAMS},
    state::ApiState,
};

/// The header a reconnecting client sends.
pub const LAST_EVENT_ID: &str = "last-event-id";

/// The event name of a stream that cannot go on.
pub const STREAM_ERROR_EVENT: &str = "stream-error";

/// The sequence number to resume after, from `Last-Event-ID`.
///
/// # Errors
///
/// A [`Problem`] when the header is not a sequence number.
pub fn resume_after(headers: &HeaderMap) -> Result<Option<u64>, Problem> {
    headers
        .get(LAST_EVENT_ID)
        .map(|value| {
            value
                .to_str()
                .ok()
                .and_then(|text| text.trim().parse::<u64>().ok())
                .ok_or_else(|| {
                    Problem::new(
                        INVALID_REQUEST,
                        "Last-Event-ID must be the id of an event this stream sent (a sequence \
                         number); reconnect without it to start from a snapshot",
                    )
                })
        })
        .transpose()
}

/// One feed event as a server-sent event.
pub fn sse_event(event: &FeedEvent) -> Event {
    Event::default()
        .id(event.sequence.to_string())
        .event(event.item.name())
        .data(serde_json::to_string(&event.item).unwrap_or_default())
}

/// The event that ends a stream that cannot read the run any more.
fn error_event(problem: &Problem) -> Event {
    Event::default()
        .event(STREAM_ERROR_EVENT)
        .data(serde_json::to_string(problem).unwrap_or_default())
}

/// The state of one open stream.
struct Watch<S> {
    state: Shared<S>,
    run_id: RunId,
    feed: RunFeed,
    pending: VecDeque<Event>,
    is_first_read: bool,
    is_done: bool,
    /// Held while the stream is open.
    _permit: OwnedSemaphorePermit,
}

impl<S: Stores> Watch<S> {
    /// Reads the run's events once and queues what the feed makes of them.
    async fn read(&mut self) {
        let loaded = match connect(&self.state).await {
            Ok(connected) => connected
                .runs
                .load_run_events(self.run_id)
                .await
                .map_err(|error| {
                    Problem::from_read(&luigi_app::reading::ReadError::Stats(
                        luigi_core::ports::stats_repository::StatsRepositoryError::Unavailable {
                            reason: error.to_string(),
                        },
                    ))
                }),
            Err(problem) => Err(problem),
        };
        match loaded {
            Ok(events) => {
                let batch = self.feed.advance(&events, now());
                self.pending.extend(batch.iter().map(sse_event));
                self.is_done = self.feed.is_complete();
            }
            Err(problem) => {
                self.pending.push_back(error_event(&problem));
                self.is_done = true;
            }
        }
    }

    /// The next event, reading the run when nothing is queued; `None` once the run ended.
    async fn next(mut self) -> Option<(Result<Event, Infallible>, Self)> {
        loop {
            if let Some(event) = self.pending.pop_front() {
                return Some((Ok(event), self));
            }
            if self.is_done || self.state.stopping.is_cancelled() {
                return None;
            }
            if !self.is_first_read {
                tokio::select! {
                    () = tokio::time::sleep(self.state.timing.poll_interval) => {}
                    () = self.state.stopping.cancelled() => return None,
                }
            }
            self.is_first_read = false;
            self.read().await;
        }
    }
}

/// A place among the open streams, or the refusal when they are all taken.
fn open_stream<S>(state: &ApiState<S>) -> Result<OwnedSemaphorePermit, Problem> {
    Arc::clone(&state.streams)
        .try_acquire_owned()
        .map_err(|_full| {
            Problem::new(
                TOO_MANY_STREAMS,
                "the server already holds its most event streams; nothing was opened",
            )
        })
}

/// The stream of one run's events.
fn run_stream<S: Stores>(watch: Watch<S>) -> impl Stream<Item = Result<Event, Infallible>> {
    stream::unfold(watch, Watch::next)
}

/// `GET /runs/{run_id}/events`.
pub async fn watch_run_events<S: Stores>(
    State(state): State<Shared<S>>,
    ApiPath(run_id): ApiPath<RunId>,
    headers: HeaderMap,
) -> Answer {
    let resume = resume_after(&headers)?;
    {
        let connected = connect(&state).await?;
        GetRun::run(connected.runs, GetRunInput { run_id })
            .await
            .map_err(Problem::from)?;
    }
    let keep_alive = KeepAlive::new().interval(state.timing.keep_alive);
    let watch = Watch {
        _permit: open_stream(&state)?,
        state,
        run_id,
        feed: RunFeed::new(resume),
        pending: VecDeque::new(),
        is_first_read: true,
        is_done: false,
    };
    Ok(Sse::new(run_stream(watch))
        .keep_alive(keep_alive)
        .into_response())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    fn headers(value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(LAST_EVENT_ID, value.parse().unwrap());
        headers
    }

    #[test]
    fn resume_after_when_absent_starts_from_a_snapshot() {
        assert_eq!(resume_after(&HeaderMap::new()).unwrap(), None);
        assert_eq!(resume_after(&headers(" 12 ")).unwrap(), Some(12));
    }

    proptest! {
        #[test]
        fn resume_after_when_given_a_number_reads_it(sequence in any::<u64>()) {
            prop_assert_eq!(resume_after(&headers(&sequence.to_string())).unwrap(), Some(sequence));
        }

        #[test]
        fn resume_after_when_given_text_refuses_it(text in "[a-z][a-z0-9 -]{0,20}") {
            prop_assert_eq!(resume_after(&headers(&text)).unwrap_err().status, 400);
        }
    }
}
