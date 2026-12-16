//! Request pacing: the target's `requests_per_second` across every request (ADR-0061 g).
//!
//! The engine's admission token bucket limits how often an attempt starts. One attempt can send
//! several turns, so the live adapter also paces each request: a [`RequestPacer`] hands out send
//! times at least one interval apart, shared by every instance and attempt of a target. It uses
//! tokio time, so a paused test clock drives it.

use std::time::Duration;

use luigi_core::live::budget::LiveBudget;
use tokio::{sync::Mutex, time::Instant};

/// Nanoseconds in a second, times 1000 for the milli-requests of [`LiveBudget`].
const NANOS_PER_MILLI_REQUEST: u64 = 1_000_000_000_000;

/// Spaces requests at least one interval apart, across every task that shares it.
///
/// # Examples
///
/// ```
/// use luigi_core::live::budget::LiveBudget;
/// use luigi_live::pacing::RequestPacer;
///
/// // The default budget allows one request per second.
/// let pacer = RequestPacer::for_budget(&LiveBudget::default());
/// assert_eq!(pacer.interval(), std::time::Duration::from_secs(1));
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
/// runtime.block_on(pacer.wait_turn()); // the first request goes at once
/// # Ok::<(), std::io::Error>(())
/// ```
#[derive(Debug)]
pub struct RequestPacer {
    interval: Duration,
    next_slot: Mutex<Option<Instant>>,
}

impl RequestPacer {
    /// A pacer for `milli_requests_per_second` (1000 is one request per second). Zero is
    /// treated as one milli-request per second, the slowest pace.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use luigi_live::pacing::RequestPacer;
    ///
    /// assert_eq!(RequestPacer::new(2_000).interval(), Duration::from_millis(500));
    /// assert_eq!(RequestPacer::new(0).interval(), Duration::from_secs(1_000));
    /// ```
    #[must_use]
    pub fn new(milli_requests_per_second: u32) -> Self {
        let rate = u64::from(milli_requests_per_second.max(1));
        Self {
            interval: Duration::from_nanos(NANOS_PER_MILLI_REQUEST.div_ceil(rate)),
            next_slot: Mutex::new(None),
        }
    }

    /// A pacer for the target's budget.
    ///
    /// # Examples
    ///
    /// See [`RequestPacer`].
    #[must_use]
    pub fn for_budget(budget: &LiveBudget) -> Self {
        Self::new(budget.milli_requests_per_second())
    }

    /// The shortest time between two requests.
    ///
    /// # Examples
    ///
    /// See [`RequestPacer::new`].
    #[must_use]
    pub const fn interval(&self) -> Duration {
        self.interval
    }

    /// Waits until this caller may send its next request. The first caller goes at once; each
    /// later caller gets the next free slot, one interval after the one before.
    ///
    /// # Examples
    ///
    /// See [`RequestPacer`].
    pub async fn wait_turn(&self) {
        let slot = {
            let mut next_slot = self.next_slot.lock().await;
            let now = Instant::now();
            let slot = next_slot.map_or(now, |next| next.max(now));
            *next_slot = Some(slot.checked_add(self.interval).unwrap_or(slot));
            slot
        };
        tokio::time::sleep_until(slot).await;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use super::*;

    #[tokio::test(start_paused = true)]
    async fn wait_turn_when_many_tasks_share_the_pacer_spaces_them_one_interval_apart() {
        // Arrange
        let pacer = Arc::new(RequestPacer::new(4_000));
        let start = Instant::now();

        // Act
        let tasks: Vec<_> = (0..5)
            .map(|_| {
                let pacer = Arc::clone(&pacer);
                tokio::spawn(async move {
                    pacer.wait_turn().await;
                    Instant::now()
                })
            })
            .collect();
        let mut times = Vec::new();
        for task in tasks {
            times.push(task.await.unwrap().duration_since(start));
        }
        times.sort();

        // Assert
        let expected: Vec<Duration> = (0..5_u32)
            .map(|step| Duration::from_millis(250).saturating_mul(step))
            .collect();
        assert_eq!(times, expected);
    }

    #[tokio::test(start_paused = true)]
    async fn wait_turn_when_the_pacer_was_idle_sends_at_once() {
        // Arrange
        let pacer = RequestPacer::new(1_000);
        pacer.wait_turn().await;
        tokio::time::sleep(Duration::from_secs(5)).await;
        let before = Instant::now();

        // Act
        pacer.wait_turn().await;

        // Assert
        assert_eq!(Instant::now(), before);
    }

    #[test]
    fn for_budget_when_budget_sets_a_rate_uses_its_interval() {
        // Arrange
        let budget = LiveBudget::default();

        // Act
        let pacer = RequestPacer::for_budget(&budget);

        // Assert
        assert_eq!(pacer.interval(), Duration::from_secs(1));
    }
}
