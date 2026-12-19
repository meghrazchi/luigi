//! The model guest's memory line (ADR-0074).
//!
//! Every [`MEMORY_REPORT_INTERVAL`] init writes the guest's memory from `/proc/meminfo` to the
//! console, numbers only, so a gate run shows whether the guest ran short of memory.
//!
//! The line holds four kernel counters in KiB and nothing else: no process names, no paths
//! and no text from a target. The OS glue reads the file and sleeps; this module only turns
//! the file into the line.

use std::{io, time::Duration};

/// How often the model guest writes its memory line.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::memory_report::MEMORY_REPORT_INTERVAL;
///
/// assert_eq!(MEMORY_REPORT_INTERVAL.as_secs(), 60);
/// ```
pub const MEMORY_REPORT_INTERVAL: Duration = Duration::from_secs(60);

/// The kernel file the line is read from.
///
/// # Examples
///
/// ```
/// assert_eq!(luigi_guest_agent::runtime::memory_report::MEMINFO_PATH, "/proc/meminfo");
/// ```
pub const MEMINFO_PATH: &str = "/proc/meminfo";

/// The start of every memory line, which the gate workflow searches for.
///
/// # Examples
///
/// ```
/// assert_eq!(luigi_guest_agent::runtime::memory_report::MEMORY_LINE_PREFIX, "luigi memory:");
/// ```
pub const MEMORY_LINE_PREFIX: &str = "luigi memory:";

/// The `/proc/meminfo` counters in the line, with the name each has there.
const COUNTERS: [(&str, &str); 4] = [
    ("total_kib", "MemTotal"),
    ("available_kib", "MemAvailable"),
    ("free_kib", "MemFree"),
    ("cached_kib", "Cached"),
];

/// Turns the text of `/proc/meminfo` into the memory line, without a line end.
///
/// A counter that is missing or not a plain number of kB is written as `unknown`.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::memory_report::memory_report_line;
///
/// let meminfo = "MemTotal: 1500000 kB\nMemFree: 200000 kB\nMemAvailable: 700000 kB\nCached: 400000 kB\n";
/// assert_eq!(
///     memory_report_line(meminfo),
///     "luigi memory: total_kib=1500000 available_kib=700000 free_kib=200000 cached_kib=400000"
/// );
/// ```
#[must_use]
pub fn memory_report_line(meminfo: &str) -> String {
    let fields: Vec<String> = COUNTERS
        .iter()
        .map(|(label, name)| {
            let value = counter_kib(meminfo, name)
                .map_or_else(|| "unknown".to_owned(), |kib| kib.to_string());
            format!("{label}={value}")
        })
        .collect();
    format!("{MEMORY_LINE_PREFIX} {}", fields.join(" "))
}

/// Reads `/proc/meminfo` once with `read` and writes the memory line to `output`.
///
/// When the file cannot be read the line says so, without the error's text.
///
/// # Errors
///
/// Returns the I/O error when `output` refuses the line.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::memory_report::report_memory;
///
/// let mut console = Vec::new();
/// report_memory(&mut || Err(std::io::Error::from(std::io::ErrorKind::NotFound)), &mut console)?;
/// assert_eq!(console, b"luigi memory: /proc/meminfo unreadable\n");
/// # Ok::<(), std::io::Error>(())
/// ```
pub fn report_memory(
    read: &mut dyn FnMut() -> io::Result<String>,
    output: &mut dyn io::Write,
) -> io::Result<()> {
    let line = read().map_or_else(
        |_| format!("{MEMORY_LINE_PREFIX} {MEMINFO_PATH} unreadable"),
        |meminfo| memory_report_line(&meminfo),
    );
    // One write per line, so the line is not split by other output on the console.
    output.write_all(format!("{line}\n").as_bytes())?;
    output.flush()
}

/// The value of `name` in KiB: the line `name: <digits> kB`.
fn counter_kib(meminfo: &str, name: &str) -> Option<u64> {
    meminfo.lines().find_map(|line| {
        let (key, rest) = line.split_once(':')?;
        if key != name {
            return None;
        }
        let digits = rest.trim().strip_suffix("kB")?.trim();
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        digits.parse().ok()
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const MEMINFO: &str = "MemTotal:        1494744 kB\n\
                           MemFree:          102400 kB\n\
                           MemAvailable:     512000 kB\n\
                           Buffers:            1024 kB\n\
                           Cached:           409600 kB\n\
                           SwapCached:            0 kB\n";

    #[test]
    fn memory_report_line_of_a_full_meminfo_lists_the_four_counters_in_kib() {
        assert_eq!(
            memory_report_line(MEMINFO),
            "luigi memory: total_kib=1494744 available_kib=512000 free_kib=102400 \
             cached_kib=409600"
        );
    }

    #[test]
    fn memory_report_line_writes_unknown_for_missing_or_odd_counters() {
        let odd = "MemTotal: 12 MB\nMemFree: kB\nMemAvailable: 1x2 kB\nSwapCached: 5 kB\n\
                   no colon here\n";

        assert_eq!(
            memory_report_line(odd),
            "luigi memory: total_kib=unknown available_kib=unknown free_kib=unknown \
             cached_kib=unknown"
        );
    }

    #[test]
    fn memory_report_line_writes_unknown_for_a_number_too_large_for_u64() {
        let huge = "MemTotal: 99999999999999999999999 kB\n";

        assert!(memory_report_line(huge).contains("total_kib=unknown"));
    }

    #[test]
    fn report_memory_writes_one_line_with_a_line_end() {
        let mut console = Vec::new();

        report_memory(&mut || Ok(MEMINFO.to_owned()), &mut console).unwrap();

        let text = String::from_utf8(console).unwrap();
        assert!(text.starts_with("luigi memory: total_kib=1494744 "));
        assert_eq!(text.matches('\n').count(), 1);
        assert!(text.ends_with('\n'));
    }

    #[test]
    fn report_memory_when_the_file_is_unreadable_says_so_without_the_error_text() {
        let mut console = Vec::new();

        report_memory(&mut || Err(io::Error::other("secret detail")), &mut console).unwrap();

        assert_eq!(console, b"luigi memory: /proc/meminfo unreadable\n");
    }

    struct RefusingOutput;

    impl io::Write for RefusingOutput {
        fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn report_memory_when_the_console_refuses_returns_the_error() {
        let result = report_memory(&mut || Ok(MEMINFO.to_owned()), &mut RefusingOutput);

        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::BrokenPipe);
    }

    #[test]
    fn refusing_output_flush_succeeds() {
        assert!(io::Write::flush(&mut RefusingOutput).is_ok());
    }
}
