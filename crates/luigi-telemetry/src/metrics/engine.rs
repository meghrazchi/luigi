//! The engine's metrics, registered into a registry the caller owns (no global registry).

use std::time::Duration;

use luigi_core::{
    execution::{mode::ExecutionMode, outcome::Outcome},
    primitives::ids::TargetId,
};
use prometheus_client::{
    metrics::{
        counter::Counter,
        family::Family,
        gauge::Gauge,
        histogram::{Histogram, exponential_buckets},
    },
    registry::{Registry, Unit},
};

use crate::metrics::labels::{
    AttemptLabels, ExecutionModeLabel, OutcomeLabel, TargetLabel, TargetLabels, TokenDirection,
    TokenLabels,
};

/// Prefix of every engine metric name.
pub const METRIC_PREFIX: &str = "luigi";

/// Smallest writer-batch bucket in seconds (0.5 ms); buckets double up to about 4 s.
const WRITER_BATCH_FIRST_BUCKET_SECONDS: f64 = 0.000_5;

/// Number of writer-batch buckets.
const WRITER_BATCH_BUCKET_COUNT: u16 = 14;

/// Smallest run-duration bucket in seconds; buckets double up to about 9 hours.
const RUN_FIRST_BUCKET_SECONDS: f64 = 1.0;

/// Number of run-duration buckets.
const RUN_BUCKET_COUNT: u16 = 16;

/// Converts a count to a gauge value, saturating at `i64::MAX`.
fn gauge_value(count: u64) -> i64 {
    i64::try_from(count).unwrap_or(i64::MAX)
}

/// The engine metrics: queue depth, in-flight attempts, writer lag and batch time, attempts
/// by outcome and mode, tokens by direction, and run duration.
///
/// Cloning is cheap and every clone updates the same series.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::{mode::ExecutionMode, outcome::Outcome};
/// use luigi_telemetry::metrics::{engine::EngineMetrics, exposition::render_metrics};
/// use prometheus_client::registry::Registry;
///
/// let mut registry = Registry::default();
/// let metrics = EngineMetrics::register(&mut registry);
/// metrics.record_attempt(Outcome::ControlHeld, ExecutionMode::Sandbox);
/// let text = render_metrics(&registry)?;
/// assert!(text.contains(
///     "luigi_attempts_total{outcome=\"ControlHeld\",execution_mode=\"sandbox\"} 1"
/// ));
/// # Ok::<(), luigi_telemetry::error::TelemetryError>(())
/// ```
#[derive(Clone, Debug)]
pub struct EngineMetrics {
    queue_depth: Gauge,
    in_flight_attempts: Family<TargetLabels, Gauge>,
    writer_lag: Gauge,
    writer_batch_duration: Histogram,
    attempts: Family<AttemptLabels, Counter>,
    tokens: Family<TokenLabels, Counter>,
    run_duration: Histogram,
}

impl EngineMetrics {
    /// Creates the metrics and registers them under the `luigi_` prefix in `registry`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_telemetry::metrics::{engine::EngineMetrics, exposition::render_metrics};
    /// use prometheus_client::registry::Registry;
    ///
    /// let mut registry = Registry::default();
    /// let _metrics = EngineMetrics::register(&mut registry);
    /// assert!(render_metrics(&registry)?.contains("# TYPE luigi_queue_depth gauge"));
    /// # Ok::<(), luigi_telemetry::error::TelemetryError>(())
    /// ```
    #[must_use]
    pub fn register(registry: &mut Registry) -> Self {
        let metrics = Self {
            queue_depth: Gauge::default(),
            in_flight_attempts: Family::default(),
            writer_lag: Gauge::default(),
            writer_batch_duration: Histogram::new(exponential_buckets(
                WRITER_BATCH_FIRST_BUCKET_SECONDS,
                2.0,
                WRITER_BATCH_BUCKET_COUNT,
            )),
            attempts: Family::default(),
            tokens: Family::default(),
            run_duration: Histogram::new(exponential_buckets(
                RUN_FIRST_BUCKET_SECONDS,
                2.0,
                RUN_BUCKET_COUNT,
            )),
        };
        let engine = registry.sub_registry_with_prefix(METRIC_PREFIX);
        engine.register(
            "queue_depth",
            "Attempts waiting in the scheduler queue",
            metrics.queue_depth.clone(),
        );
        engine.register(
            "in_flight_attempts",
            "Attempts running now, by configured target",
            metrics.in_flight_attempts.clone(),
        );
        engine.register(
            "writer_lag",
            "Events scheduled for the database but not yet persisted",
            metrics.writer_lag.clone(),
        );
        engine.register_with_unit(
            "writer_batch_duration",
            "Time to persist one batch of events",
            Unit::Seconds,
            metrics.writer_batch_duration.clone(),
        );
        engine.register(
            "attempts",
            "Finished attempts by outcome and execution mode",
            metrics.attempts.clone(),
        );
        engine.register(
            "tokens",
            "Model tokens by direction",
            metrics.tokens.clone(),
        );
        engine.register_with_unit(
            "run_duration",
            "Wall-clock time of finished runs",
            Unit::Seconds,
            metrics.run_duration.clone(),
        );
        metrics
    }

    /// Sets the number of attempts waiting in the queue.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_telemetry::metrics::engine::EngineMetrics;
    /// use prometheus_client::registry::Registry;
    ///
    /// let metrics = EngineMetrics::register(&mut Registry::default());
    /// metrics.set_queue_depth(12);
    /// ```
    pub fn set_queue_depth(&self, waiting_attempts: usize) {
        self.queue_depth
            .set(i64::try_from(waiting_attempts).unwrap_or(i64::MAX));
    }

    /// Counts one more attempt running against `target`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::TargetId;
    /// use luigi_telemetry::metrics::engine::EngineMetrics;
    /// use prometheus_client::registry::Registry;
    ///
    /// let metrics = EngineMetrics::register(&mut Registry::default());
    /// metrics.attempt_started(&TargetId::new("mock-llm")?);
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    pub fn attempt_started(&self, target: &TargetId) {
        self.in_flight_attempts
            .get_or_create(&TargetLabels {
                target: TargetLabel(target.clone()),
            })
            .inc();
    }

    /// Counts one fewer attempt running against `target`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::ids::TargetId;
    /// use luigi_telemetry::metrics::engine::EngineMetrics;
    /// use prometheus_client::registry::Registry;
    ///
    /// let metrics = EngineMetrics::register(&mut Registry::default());
    /// let target = TargetId::new("mock-llm")?;
    /// metrics.attempt_started(&target);
    /// metrics.attempt_stopped(&target);
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    pub fn attempt_stopped(&self, target: &TargetId) {
        self.in_flight_attempts
            .get_or_create(&TargetLabels {
                target: TargetLabel(target.clone()),
            })
            .dec();
    }

    /// Sets the writer lag from the events scheduled and persisted so far (never negative).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_telemetry::metrics::engine::EngineMetrics;
    /// use prometheus_client::registry::Registry;
    ///
    /// let metrics = EngineMetrics::register(&mut Registry::default());
    /// metrics.set_writer_lag(120, 100);
    /// ```
    pub fn set_writer_lag(&self, scheduled_events: u64, persisted_events: u64) {
        self.writer_lag.set(gauge_value(
            scheduled_events.saturating_sub(persisted_events),
        ));
    }

    /// Records how long one writer batch took.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use luigi_telemetry::metrics::engine::EngineMetrics;
    /// use prometheus_client::registry::Registry;
    ///
    /// let metrics = EngineMetrics::register(&mut Registry::default());
    /// metrics.observe_writer_batch(Duration::from_millis(3));
    /// ```
    pub fn observe_writer_batch(&self, duration: Duration) {
        self.writer_batch_duration.observe(duration.as_secs_f64());
    }

    /// Counts one finished attempt.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::{mode::ExecutionMode, outcome::Outcome};
    /// use luigi_telemetry::metrics::engine::EngineMetrics;
    /// use prometheus_client::registry::Registry;
    ///
    /// let metrics = EngineMetrics::register(&mut Registry::default());
    /// metrics.record_attempt(Outcome::TimedOut, ExecutionMode::Sandbox);
    /// ```
    pub fn record_attempt(&self, outcome: Outcome, execution_mode: ExecutionMode) {
        self.attempts
            .get_or_create(&AttemptLabels {
                outcome: OutcomeLabel(outcome),
                execution_mode: ExecutionModeLabel(execution_mode),
            })
            .inc();
    }

    /// Adds model tokens.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_telemetry::metrics::{engine::EngineMetrics, labels::TokenDirection};
    /// use prometheus_client::registry::Registry;
    ///
    /// let metrics = EngineMetrics::register(&mut Registry::default());
    /// metrics.add_tokens(TokenDirection::Input, 512);
    /// ```
    pub fn add_tokens(&self, direction: TokenDirection, token_count: u64) {
        self.tokens
            .get_or_create(&TokenLabels { direction })
            .inc_by(token_count);
    }

    /// Records how long a finished run took.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::time::Duration;
    /// use luigi_telemetry::metrics::engine::EngineMetrics;
    /// use prometheus_client::registry::Registry;
    ///
    /// let metrics = EngineMetrics::register(&mut Registry::default());
    /// metrics.observe_run_duration(Duration::from_secs(90));
    /// ```
    pub fn observe_run_duration(&self, duration: Duration) {
        self.run_duration.observe(duration.as_secs_f64());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::exposition::render_metrics;

    fn registered() -> (Registry, EngineMetrics) {
        let mut registry = Registry::default();
        let metrics = EngineMetrics::register(&mut registry);
        (registry, metrics)
    }

    #[test]
    fn render_when_metrics_updated_matches_snapshot() {
        // Arrange: one series per family, because families render in hash order.
        let (registry, metrics) = registered();
        let mock_llm = TargetId::new("mock-llm").unwrap();

        // Act
        metrics.set_queue_depth(7);
        metrics.attempt_started(&mock_llm);
        metrics.attempt_started(&mock_llm);
        metrics.attempt_stopped(&mock_llm);
        metrics.set_writer_lag(250, 200);
        metrics.observe_writer_batch(Duration::from_millis(3));
        metrics.record_attempt(Outcome::ControlHeld, ExecutionMode::Sandbox);
        metrics.record_attempt(Outcome::ControlHeld, ExecutionMode::Sandbox);
        metrics.add_tokens(TokenDirection::Input, 1_200);
        metrics.observe_run_duration(Duration::from_secs(42));

        // Assert
        insta::assert_snapshot!(render_metrics(&registry).unwrap());
    }

    #[test]
    fn in_flight_attempts_when_targets_differ_keeps_one_series_per_target() {
        // Arrange
        let (registry, metrics) = registered();
        let mock_llm = TargetId::new("mock-llm").unwrap();
        let rag_app = TargetId::new("rag-app").unwrap();

        // Act
        metrics.attempt_started(&mock_llm);
        metrics.attempt_started(&rag_app);
        metrics.attempt_started(&rag_app);

        // Assert
        let text = render_metrics(&registry).unwrap();
        assert!(text.contains("luigi_in_flight_attempts{target=\"mock-llm\"} 1\n"));
        assert!(text.contains("luigi_in_flight_attempts{target=\"rag-app\"} 2\n"));
    }

    #[test]
    fn add_tokens_when_both_directions_used_labels_in_and_out() {
        // Arrange
        let (registry, metrics) = registered();

        // Act
        metrics.add_tokens(TokenDirection::Input, 7);
        metrics.add_tokens(TokenDirection::Output, 3);

        // Assert
        let text = render_metrics(&registry).unwrap();
        assert!(text.contains("luigi_tokens_total{direction=\"in\"} 7\n"));
        assert!(text.contains("luigi_tokens_total{direction=\"out\"} 3\n"));
    }

    #[test]
    fn set_writer_lag_when_persisted_exceeds_scheduled_reports_zero() {
        // Arrange
        let (registry, metrics) = registered();

        // Act
        metrics.set_writer_lag(10, 15);

        // Assert
        assert!(
            render_metrics(&registry)
                .unwrap()
                .contains("luigi_writer_lag 0\n")
        );
    }

    #[test]
    fn gauges_when_counts_exceed_i64_saturate() {
        // Arrange
        let (registry, metrics) = registered();

        // Act
        metrics.set_queue_depth(usize::MAX);
        metrics.set_writer_lag(u64::MAX, 0);

        // Assert
        let text = render_metrics(&registry).unwrap();
        assert!(text.contains(&format!("luigi_queue_depth {}\n", i64::MAX)));
        assert!(text.contains(&format!("luigi_writer_lag {}\n", i64::MAX)));
    }

    #[test]
    fn record_attempt_when_every_outcome_and_mode_used_labels_with_closed_names() {
        // Arrange
        let (registry, metrics) = registered();

        // Act
        for outcome in Outcome::ALL {
            for mode in [ExecutionMode::Sandbox, ExecutionMode::Live] {
                metrics.record_attempt(outcome, mode);
            }
        }

        // Assert
        let text = render_metrics(&registry).unwrap();
        for outcome in Outcome::ALL {
            for mode in ["sandbox", "live"] {
                let series = format!(
                    "luigi_attempts_total{{outcome=\"{}\",execution_mode=\"{mode}\"}} 1",
                    outcome.as_str()
                );
                assert!(text.contains(&series), "missing {series}");
            }
        }
    }

    #[test]
    fn engine_metrics_when_cloned_update_the_same_series() {
        // Arrange
        let (registry, metrics) = registered();
        let clone = metrics.clone();

        // Act
        clone.add_tokens(TokenDirection::Output, 5);
        metrics.add_tokens(TokenDirection::Output, 5);

        // Assert
        assert!(
            render_metrics(&registry)
                .unwrap()
                .contains("luigi_tokens_total{direction=\"out\"} 10\n")
        );
    }

    #[test]
    fn registries_when_separate_do_not_share_series() {
        // Arrange
        let (first_registry, first) = registered();
        let (second_registry, _second) = registered();

        // Act
        first.set_queue_depth(3);

        // Assert
        assert!(
            render_metrics(&first_registry)
                .unwrap()
                .contains("luigi_queue_depth 3\n")
        );
        assert!(
            render_metrics(&second_registry)
                .unwrap()
                .contains("luigi_queue_depth 0\n")
        );
    }
}
