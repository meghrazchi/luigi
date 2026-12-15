//! Test-only log capture: a `MakeWriter` that appends every log line to a shared buffer.

#![allow(clippy::redundant_pub_crate)] // the shared test helper is crate-visible on purpose

use std::{
    io,
    sync::{Arc, Mutex},
};

use tracing_subscriber::fmt::MakeWriter;

/// A `MakeWriter` that appends every log line to a shared buffer.
#[derive(Clone, Default)]
pub(crate) struct CapturedLogs(Arc<Mutex<Vec<u8>>>);

impl CapturedLogs {
    /// Everything written so far.
    pub(crate) fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

impl io::Write for CapturedLogs {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'writer> MakeWriter<'writer> for CapturedLogs {
    type Writer = Self;

    fn make_writer(&'writer self) -> Self::Writer {
        self.clone()
    }
}

/// A `log` logger that accepts every record and drops it.
///
/// sqlx turns on the `log` feature of `tracing`, so in a workspace build every tracing macro also has a `log`
/// fallback for when no dispatcher is set. Its argument expressions run only when a logger accepts the record.
struct AcceptAllLogger;

impl log::Log for AcceptAllLogger {
    fn enabled(&self, _metadata: &log::Metadata<'_>) -> bool {
        true
    }

    fn log(&self, _record: &log::Record<'_>) {}

    fn flush(&self) {}
}

static ACCEPT_ALL_LOGGER: AcceptAllLogger = AcceptAllLogger;

/// Runs `emit` with no tracing dispatcher and an accept-all `log` logger, so the `log` fallback runs.
pub(crate) fn emit_through_log_fallback(emit: impl FnOnce()) {
    // Another test in the same process may have installed it already; either way it is installed.
    let _ignored = log::set_logger(&ACCEPT_ALL_LOGGER);
    log::set_max_level(log::LevelFilter::Trace);
    emit();
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    #[test]
    fn captured_logs_when_written_and_flushed_keeps_the_bytes() {
        // Arrange
        let mut logs = CapturedLogs::default();

        // Act
        logs.make_writer().write_all(b"line").unwrap();
        let flushed = logs.flush();

        // Assert
        assert!(flushed.is_ok());
        assert_eq!(logs.text(), "line");
    }

    #[test]
    fn accept_all_logger_when_asked_accepts_logs_and_flushes_every_record() {
        // Arrange
        let logger = AcceptAllLogger;
        let metadata = log::Metadata::builder().level(log::Level::Trace).build();

        // Act
        let is_enabled = log::Log::enabled(&logger, &metadata);
        log::Log::log(&logger, &log::Record::builder().metadata(metadata).build());
        log::Log::flush(&logger);

        // Assert
        assert!(is_enabled);
    }
}
