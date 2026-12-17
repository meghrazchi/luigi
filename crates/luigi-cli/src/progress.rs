//! Run progress on standard error: one line, redrawn on a terminal, whole lines in a log.
//!
//! The counts come from the run's tally in [`luigi_app::progress`]; this module only shows them.
//! [`ProgressPrinter`] is the CLI's [`RunObserver`].

use std::{
    io::{IsTerminal, Write},
    time::Duration,
};

use luigi_app::{
    progress::ProgressCounts,
    running::session::{RunAnnouncement, RunObserver},
};
use luigi_core::execution::sandbox_backend::SandboxBackend;

use crate::output::run_report::LIVE_ISOLATION_LABEL;

/// How often the progress line may be redrawn on a terminal.
pub const TERMINAL_PROGRESS_INTERVAL: Duration = Duration::from_millis(250);

/// How often a progress line is written when standard error is not a terminal.
pub const LOG_PROGRESS_INTERVAL: Duration = Duration::from_secs(2);

/// Attempts per second in tenths, from integers only.
///
/// # Examples
///
/// ```
/// use luigi_cli::progress::attempts_per_second_tenths;
///
/// assert_eq!(attempts_per_second_tenths(25, 2_000), 125);
/// assert_eq!(attempts_per_second_tenths(25, 0), 0);
/// ```
#[must_use]
pub fn attempts_per_second_tenths(finished: u64, elapsed_milliseconds: u64) -> u64 {
    finished
        .saturating_mul(10_000)
        .checked_div(elapsed_milliseconds)
        .unwrap_or_default()
}

/// The progress line.
///
/// # Examples
///
/// ```
/// use luigi_app::progress::ProgressCounts;
/// use luigi_cli::progress::progress_line;
///
/// let counts = ProgressCounts { scheduled: 40, in_flight: 8, finished: 12 };
/// assert_eq!(
///     progress_line(counts, 4_000),
///     "Progress: 12/40 finished, 8 in flight, 20 waiting, 3.0 attempts/s"
/// );
/// ```
#[must_use]
pub fn progress_line(counts: ProgressCounts, elapsed_milliseconds: u64) -> String {
    let tenths = attempts_per_second_tenths(counts.finished, elapsed_milliseconds);
    format!(
        "Progress: {}/{} finished, {} in flight, {} waiting, {}.{} attempts/s",
        counts.finished,
        counts.scheduled,
        counts.in_flight,
        counts.waiting(),
        tenths.checked_div(10).unwrap_or_default(),
        tenths.checked_rem(10).unwrap_or_default()
    )
}

/// Where progress goes, and whether it is a terminal that can redraw one line.
pub struct ProgressSink {
    /// The stream, standard error in production.
    pub writer: Box<dyn Write + Send>,
    /// Whether the stream is a terminal.
    pub is_terminal: bool,
}

impl ProgressSink {
    /// Standard error, redrawn in place when it is a terminal.
    ///
    /// # Examples
    ///
    /// ```
    /// let sink = luigi_cli::progress::ProgressSink::stderr();
    /// assert_eq!(sink.is_terminal, std::io::IsTerminal::is_terminal(&std::io::stderr()));
    /// ```
    #[must_use]
    pub fn stderr() -> Self {
        let stream = std::io::stderr();
        Self {
            is_terminal: stream.is_terminal(),
            writer: Box::new(stream),
        }
    }
}

/// Writes the progress line: redrawn in place on a terminal, as separate lines otherwise.
///
/// The printer owns its stream, so a run can write progress while it waits for the engine.
///
/// # Examples
///
/// ```
/// use luigi_app::progress::ProgressCounts;
/// use luigi_cli::progress::{ProgressPrinter, ProgressSink};
///
/// let mut printer = ProgressPrinter::new(ProgressSink { writer: Box::new(std::io::sink()), is_terminal: false });
/// printer.announce("Run started.")?;
/// printer.print(ProgressCounts::default(), 0)?;
/// printer.finish()?;
/// assert_eq!(
///     luigi_cli::progress::progress_line(ProgressCounts::default(), 0),
///     "Progress: 0/0 finished, 0 in flight, 0 waiting, 0.0 attempts/s"
/// );
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub struct ProgressPrinter {
    sink: ProgressSink,
    has_open_line: bool,
    banner: Option<String>,
    isolation: &'static str,
}

impl ProgressPrinter {
    /// A printer writing to `sink`, for a run on the loopback backend until
    /// [`Self::with_backend`] says otherwise.
    ///
    /// # Examples
    ///
    /// See [`ProgressPrinter`].
    #[must_use]
    pub const fn new(sink: ProgressSink) -> Self {
        Self {
            sink,
            has_open_line: false,
            banner: None,
            isolation: SandboxBackend::Loopback.isolation_label(),
        }
    }

    /// The same printer for a sandbox run on `backend`: the announcement says how its targets
    /// run (ADR-0068 f).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_cli::progress::{ProgressPrinter, ProgressSink};
    /// use luigi_core::execution::sandbox_backend::SandboxBackend;
    ///
    /// let sink = ProgressSink { writer: Box::new(std::io::sink()), is_terminal: false };
    /// let _printer = ProgressPrinter::new(sink).with_backend(SandboxBackend::Firecracker);
    /// ```
    #[must_use]
    pub fn with_backend(self, backend: SandboxBackend) -> Self {
        Self {
            isolation: backend.isolation_label(),
            ..self
        }
    }

    /// The same printer for a live run: every line starts with `banner`, such as
    /// `LIVE run against support-bot (staging)`, and the announcement names the live target
    /// instead of the fixtures (ADR-0061 i).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_cli::progress::{ProgressPrinter, ProgressSink};
    ///
    /// let sink = ProgressSink { writer: Box::new(std::io::sink()), is_terminal: false };
    /// let _printer = ProgressPrinter::new(sink).with_banner("LIVE run against bot (staging)".to_owned());
    /// ```
    #[must_use]
    pub fn with_banner(self, banner: String) -> Self {
        Self {
            banner: Some(banner),
            isolation: LIVE_ISOLATION_LABEL,
            ..self
        }
    }

    /// `text` behind the live banner, if there is one.
    fn bannered(&self, text: String) -> String {
        match &self.banner {
            Some(banner) => format!("{banner}: {text}"),
            None => text,
        }
    }

    /// How often [`Self::print`] should be called.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_cli::progress::{LOG_PROGRESS_INTERVAL, ProgressPrinter, ProgressSink};
    ///
    /// let printer = ProgressPrinter::new(ProgressSink { writer: Box::new(std::io::sink()), is_terminal: false });
    /// assert_eq!(printer.interval(), LOG_PROGRESS_INTERVAL);
    /// ```
    #[must_use]
    pub const fn interval(&self) -> Duration {
        if self.sink.is_terminal {
            TERMINAL_PROGRESS_INTERVAL
        } else {
            LOG_PROGRESS_INTERVAL
        }
    }

    /// Writes one message on its own line, ending a redrawn progress line first.
    ///
    /// # Errors
    ///
    /// Returns the write error.
    ///
    /// # Examples
    ///
    /// See [`ProgressPrinter`].
    pub fn announce(&mut self, text: &str) -> std::io::Result<()> {
        self.finish()?;
        writeln!(self.sink.writer, "{text}")?;
        self.sink.writer.flush()
    }

    /// Writes the current progress.
    ///
    /// # Errors
    ///
    /// Returns the write error.
    ///
    /// # Examples
    ///
    /// See [`ProgressPrinter`].
    pub fn print(
        &mut self,
        counts: ProgressCounts,
        elapsed_milliseconds: u64,
    ) -> std::io::Result<()> {
        let line = self.bannered(progress_line(counts, elapsed_milliseconds));
        if self.sink.is_terminal {
            self.has_open_line = true;
            write!(self.sink.writer, "\r{line}\x1b[K")?;
        } else {
            writeln!(self.sink.writer, "{line}")?;
        }
        self.sink.writer.flush()
    }

    /// Ends the redrawn line, so the next output starts on its own line.
    ///
    /// # Errors
    ///
    /// Returns the write error.
    ///
    /// # Examples
    ///
    /// See [`ProgressPrinter`].
    pub fn finish(&mut self) -> std::io::Result<()> {
        if self.has_open_line {
            self.has_open_line = false;
            writeln!(self.sink.writer)?;
        }
        Ok(())
    }
}

/// The line written once a run can be aborted: its ID, its size, how targets run and how to
/// stop it.
///
/// # Examples
///
/// ```
/// use luigi_app::running::session::RunAnnouncement;
/// use luigi_cli::progress::announcement_text;
/// use luigi_core::primitives::ids::RunId;
///
/// let run_id = RunId::from_ulid(ulid::Ulid::from_parts(1, 1));
/// let announcement = RunAnnouncement::Started { run_id, scheduled_attempts: 4 };
/// let text = announcement_text(&announcement, "fixture targets on host loopback, no VM isolation");
/// assert!(text.contains("started: 4 attempts, fixture targets on host loopback"));
/// ```
#[must_use]
pub fn announcement_text(announcement: &RunAnnouncement, isolation: &str) -> String {
    match *announcement {
        RunAnnouncement::Started {
            run_id,
            scheduled_attempts,
        } => format!(
            "Run {run_id} started: {scheduled_attempts} attempts, {isolation}.\nStop it \
             with Ctrl-C, or with `luigi abort {run_id}` from another terminal."
        ),
        RunAnnouncement::Resumed { run_id, counts } => format!(
            "Run {run_id} resumed: {} finished attempts kept, {} attempts run again, \
             {isolation}.\nStop it with Ctrl-C, or with `luigi abort {run_id}` from another \
             terminal.",
            counts.kept, counts.requeued
        ),
    }
}

/// The CLI shows a running session on standard error. Writing is best effort: a closed
/// standard error never stops a run.
impl RunObserver for ProgressPrinter {
    fn progress_interval(&self) -> Duration {
        self.interval()
    }

    fn run_announced(&mut self, announcement: &RunAnnouncement) {
        let text = self.bannered(announcement_text(announcement, self.isolation));
        self.announce(&text).ok();
    }

    fn progress_changed(&mut self, counts: ProgressCounts, elapsed_milliseconds: u64) {
        self.print(counts, elapsed_milliseconds).ok();
    }

    fn session_ended(&mut self) {
        self.finish().ok();
    }
}

#[cfg(test)]
mod tests;
