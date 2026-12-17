//! Tests of the progress line, the progress printer and the announcements.

use luigi_app::progress::ProgressCounts;

use super::*;
use crate::test_harness::{FailAfter, SharedBuffer};

#[test]
fn progress_line_when_attempts_finished_shows_the_rate_in_tenths() {
    // Arrange
    let counts = ProgressCounts {
        scheduled: 40,
        in_flight: 8,
        finished: 12,
    };

    // Act
    let line = progress_line(counts, 4_000);

    // Assert
    assert_eq!(
        line,
        "Progress: 12/40 finished, 8 in flight, 20 waiting, 3.0 attempts/s"
    );
    assert_eq!(attempts_per_second_tenths(25, 0), 0);
    assert_eq!(attempts_per_second_tenths(25, 2_000), 125);
}

#[test]
fn progress_printer_when_on_a_terminal_redraws_one_line_and_closes_it() {
    // Arrange
    let buffer = SharedBuffer::default();
    let mut printer = ProgressPrinter::new(buffer.sink(true));

    // Act
    printer.print(ProgressCounts::default(), 0).unwrap();
    printer.announce("Run started.").unwrap();
    printer.print(ProgressCounts::default(), 0).unwrap();
    printer.finish().unwrap();
    printer.finish().unwrap();

    // Assert
    assert_eq!(printer.interval(), TERMINAL_PROGRESS_INTERVAL);
    let line = "Progress: 0/0 finished, 0 in flight, 0 waiting, 0.0 attempts/s";
    assert_eq!(
        buffer.text(),
        format!("\r{line}\x1b[K\nRun started.\n\r{line}\x1b[K\n")
    );
}

#[test]
fn progress_printer_when_writing_to_a_log_writes_whole_lines() {
    // Arrange
    let buffer = SharedBuffer::default();
    let mut printer = ProgressPrinter::new(buffer.sink(false));

    // Act
    printer.print(ProgressCounts::default(), 0).unwrap();
    printer.finish().unwrap();

    // Assert
    assert_eq!(printer.interval(), LOG_PROGRESS_INTERVAL);
    assert_eq!(
        buffer.text(),
        "Progress: 0/0 finished, 0 in flight, 0 waiting, 0.0 attempts/s\n"
    );
}

#[test]
fn progress_printer_when_the_stream_breaks_returns_the_error() {
    for remaining in [0, 1] {
        // Arrange
        let sink = |is_terminal| ProgressSink {
            writer: Box::new(FailAfter { remaining }),
            is_terminal,
        };
        let mut terminal = ProgressPrinter::new(sink(true));
        let mut log = ProgressPrinter::new(sink(false));

        // Act
        let terminal_print = terminal.print(ProgressCounts::default(), 0);
        let log_print = log.print(ProgressCounts::default(), 0);
        let closing = terminal.finish();
        let announced = log.announce("text");

        // Assert
        assert!(terminal_print.is_err() && log_print.is_err() && announced.is_err());
        assert!(closing.is_err());
    }
    let mut open = ProgressPrinter::new(ProgressSink {
        writer: Box::new(FailAfter { remaining: 1 }),
        is_terminal: true,
    });
    open.print(ProgressCounts::default(), 0).ok();
    assert!(open.announce("text").is_err());
}

#[test]
fn progress_sink_stderr_when_built_reports_whether_it_is_a_terminal() {
    let sink = ProgressSink::stderr();
    assert_eq!(sink.is_terminal, std::io::stderr().is_terminal());
}

#[test]
fn progress_printer_as_a_run_observer_announces_reports_and_closes_the_line() {
    // Arrange
    let buffer = SharedBuffer::default();
    let mut printer = ProgressPrinter::new(buffer.sink(true));
    let run_id = luigi_core::primitives::ids::RunId::from_ulid(ulid::Ulid::from_parts(1, 1));
    let observer: &mut dyn RunObserver = &mut printer;

    // Act
    observer.run_announced(&RunAnnouncement::Started {
        run_id,
        scheduled_attempts: 4,
    });
    observer.progress_changed(ProgressCounts::default(), 0);
    observer.session_ended();
    let mut broken = ProgressPrinter::new(ProgressSink {
        writer: Box::new(FailAfter { remaining: 0 }),
        is_terminal: true,
    });
    broken.run_announced(&RunAnnouncement::Started {
        run_id,
        scheduled_attempts: 4,
    });
    broken.progress_changed(ProgressCounts::default(), 0);
    broken.session_ended();

    // Assert
    assert_eq!(observer.progress_interval(), TERMINAL_PROGRESS_INTERVAL);
    let text = buffer.text();
    assert!(
        text.starts_with(&format!(
            "Run {run_id} started: 4 attempts, fixture targets on host loopback, no VM \
             isolation.\nStop it with Ctrl-C, or with \
             `luigi abort {run_id}` from another terminal.\n"
        )),
        "{text}"
    );
    assert!(text.ends_with("0.0 attempts/s\x1b[K\n"), "{text}");
}

#[test]
fn progress_printer_with_a_backend_announces_how_its_targets_run() {
    // Arrange
    let buffer = SharedBuffer::default();
    let mut printer =
        ProgressPrinter::new(buffer.sink(false)).with_backend(SandboxBackend::Firecracker);
    let run_id = luigi_core::primitives::ids::RunId::from_ulid(ulid::Ulid::from_parts(1, 1));

    // Act
    printer.run_announced(&RunAnnouncement::Started {
        run_id,
        scheduled_attempts: 2,
    });

    // Assert
    assert!(
        buffer.text().starts_with(&format!(
            "Run {run_id} started: 2 attempts, fixture targets in Firecracker guests, microVM \
             isolation."
        )),
        "{}",
        buffer.text()
    );
}

#[test]
fn progress_printer_with_a_live_banner_prefixes_every_line_and_names_the_live_target() {
    // Arrange
    let buffer = SharedBuffer::default();
    let mut printer = ProgressPrinter::new(buffer.sink(false))
        .with_banner("LIVE run against bot (staging)".into());
    let run_id = luigi_core::primitives::ids::RunId::from_ulid(ulid::Ulid::from_parts(1, 1));

    // Act
    printer.run_announced(&RunAnnouncement::Started {
        run_id,
        scheduled_attempts: 2,
    });
    printer.progress_changed(ProgressCounts::default(), 0);

    // Assert
    let text = buffer.text();
    assert!(
        text.starts_with(&format!(
            "LIVE run against bot (staging): Run {run_id} started: 2 attempts, {LIVE_ISOLATION_LABEL}."
        )),
        "{text}"
    );
    assert!(!text.contains("no VM isolation"), "{text}");
    assert!(
        text.ends_with("LIVE run against bot (staging): Progress: 0/0 finished, 0 in flight, 0 waiting, 0.0 attempts/s\n"),
        "{text}"
    );
}
