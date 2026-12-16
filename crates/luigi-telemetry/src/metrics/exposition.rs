//! Renders a registry as `OpenMetrics` text, the body of the `/metrics` endpoint.

use prometheus_client::{encoding::text::encode, registry::Registry};

use crate::error::TelemetryError;

/// Content type of the rendered text, for the `/metrics` response header.
pub const OPENMETRICS_CONTENT_TYPE: &str =
    "application/openmetrics-text; version=1.0.0; charset=utf-8";

/// Renders `registry` as `OpenMetrics` text, ending with `# EOF`.
///
/// # Errors
///
/// Returns [`TelemetryError::MetricsEncoding`] if a metric cannot be written.
///
/// # Examples
///
/// ```
/// use luigi_telemetry::metrics::exposition::render_metrics;
/// use prometheus_client::registry::Registry;
///
/// assert_eq!(render_metrics(&Registry::default())?, "# EOF\n");
/// # Ok::<(), luigi_telemetry::error::TelemetryError>(())
/// ```
pub fn render_metrics(registry: &Registry) -> Result<String, TelemetryError> {
    let mut text = String::new();
    encode(&mut text, registry)
        .map(|()| text)
        .map_err(TelemetryError::MetricsEncoding)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_metrics_when_registry_is_empty_writes_only_eof() {
        // Arrange
        let registry = Registry::default();

        // Act
        let text = render_metrics(&registry).unwrap();

        // Assert
        assert_eq!(text, "# EOF\n");
        assert!(OPENMETRICS_CONTENT_TYPE.starts_with("application/openmetrics-text"));
    }
}
