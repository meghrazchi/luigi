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
}
