//! Request metrics: a count per operation and status, and a latency histogram per operation
//! (ADR-0021, ADR-0065). Each server has its own registry, so parallel tests stay independent.

use std::{sync::Arc, time::Duration};

use luigi_telemetry::{error::TelemetryError, metrics::exposition::render_metrics};
use prometheus_client::{
    metrics::{
        counter::Counter,
        family::Family,
        histogram::{Histogram, exponential_buckets},
    },
    registry::Registry,
};

/// The labels of a request count: the operation ID and the status.
type RequestLabels = Vec<(&'static str, String)>;

/// The labels of a latency: the operation ID.
type OperationLabels = Vec<(&'static str, String)>;

/// A histogram family whose histograms all have the latency buckets.
type LatencyFamily = Family<OperationLabels, Histogram, fn() -> Histogram>;

/// The latency buckets: 1 ms to about 33 s.
fn latency_histogram() -> Histogram {
    Histogram::new(exponential_buckets(0.001, 2.0, 16))
}

/// The request metrics of one server.
#[derive(Clone)]
pub struct ApiMetrics {
    registry: Arc<Registry>,
    requests: Family<RequestLabels, Counter>,
    latency: LatencyFamily,
}

impl Default for ApiMetrics {
    fn default() -> Self {
        let mut registry = Registry::with_prefix("luigi_api");
        let requests = Family::<RequestLabels, Counter>::default();
        let latency = LatencyFamily::new_with_constructor(latency_histogram);
        registry.register(
            "requests",
            "HTTP API requests by operation and status",
            requests.clone(),
        );
        registry.register(
            "request_duration_seconds",
            "HTTP API request latency by operation",
            latency.clone(),
        );
        Self {
            registry: Arc::new(registry),
            requests,
            latency,
        }
    }
}

impl ApiMetrics {
    /// Counts one answered request of `operation` and its latency.
    pub fn record(&self, operation: &'static str, status: u16, elapsed: Duration) {
        self.requests
            .get_or_create(&vec![
                ("operation", operation.to_owned()),
                ("status", status.to_string()),
            ])
            .inc();
        self.latency
            .get_or_create(&vec![("operation", operation.to_owned())])
            .observe(elapsed.as_secs_f64());
    }

    /// The metrics as `OpenMetrics` text.
    ///
    /// # Errors
    ///
    /// The [`TelemetryError`] of a metric that cannot be written.
    pub fn render(&self) -> Result<String, TelemetryError> {
        render_metrics(&self.registry)
    }
}

impl std::fmt::Debug for ApiMetrics {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("ApiMetrics").finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn record_when_requests_are_answered_counts_them_by_operation_and_status() {
        // Arrange
        let metrics = ApiMetrics::default();

        // Act
        metrics.record("get_run", 200, Duration::from_millis(3));
        metrics.record("get_run", 200, Duration::from_millis(5));
        metrics.record("get_run", 404, Duration::from_millis(1));
        let text = metrics.render().unwrap();

        // Assert
        assert!(
            text.contains("luigi_api_requests_total{operation=\"get_run\",status=\"200\"} 2"),
            "{text}"
        );
        assert!(text.contains("luigi_api_request_duration_seconds_count{operation=\"get_run\"} 3"));
        assert_eq!(format!("{metrics:?}"), "ApiMetrics { .. }");
    }
}
