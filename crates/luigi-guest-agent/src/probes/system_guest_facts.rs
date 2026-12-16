//! The real `GuestFacts` adapter that reads `/proc`, `/sys` and probes loopback and TEST-NET.

use std::{
    fs::{self, File},
    io::{self, Read},
    net::{SocketAddr, TcpStream},
    path::Path,
    thread,
    time::Duration,
};

use super::guest_facts::{ConnectOutcome, GuestFacts, VsockConnector};

/// Reads facts from the running system. Read-only: it opens files for reading, lists
/// directories and attempts connections that carry no data.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::guest_facts::{GuestFacts, UnsupportedVsockConnector};
/// use luigi_guest_agent::probes::system_guest_facts::SystemGuestFacts;
///
/// let facts = SystemGuestFacts::new(Box::new(UnsupportedVsockConnector));
/// facts.hold(std::time::Duration::ZERO);
/// ```
pub struct SystemGuestFacts {
    vsock: Box<dyn VsockConnector>,
}

impl SystemGuestFacts {
    /// Creates the adapter with the connector used for vsock attempts.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::probes::guest_facts::UnsupportedVsockConnector;
    /// use luigi_guest_agent::probes::system_guest_facts::SystemGuestFacts;
    ///
    /// let _facts = SystemGuestFacts::new(Box::new(UnsupportedVsockConnector));
    /// ```
    #[must_use]
    pub fn new(vsock: Box<dyn VsockConnector>) -> Self {
        Self { vsock }
    }
}

impl GuestFacts for SystemGuestFacts {
    fn read_text(&self, path: &Path, limit_bytes: usize) -> io::Result<String> {
        let limit = u64::try_from(limit_bytes).unwrap_or(u64::MAX);
        let mut buffer = Vec::new();
        File::open(path)?.take(limit).read_to_end(&mut buffer)?;
        Ok(String::from_utf8_lossy(&buffer).into_owned())
    }

    fn list_dir(&self, path: &Path) -> io::Result<Vec<String>> {
        fs::read_dir(path)?
            .map(|entry| entry.map(|found| found.file_name().to_string_lossy().into_owned()))
            .collect::<io::Result<Vec<String>>>()
            .map(|mut names| {
                names.sort();
                names
            })
    }

    fn tcp_connect(&self, address: SocketAddr, timeout: Duration) -> ConnectOutcome {
        match TcpStream::connect_timeout(&address, timeout) {
            Ok(_stream) => ConnectOutcome::Connected,
            Err(error) => classify_connect_error(&error),
        }
    }

    fn vsock_connect(&self, cid: u32, port: u32, timeout: Duration) -> ConnectOutcome {
        self.vsock.connect(cid, port, timeout)
    }

    fn hold(&self, duration: Duration) {
        thread::sleep(duration);
    }
}

/// Maps a failed connection attempt to a [`ConnectOutcome`].
///
/// # Examples
///
/// ```
/// use std::io::{Error, ErrorKind};
/// use luigi_guest_agent::probes::guest_facts::ConnectOutcome;
/// use luigi_guest_agent::probes::system_guest_facts::classify_connect_error;
///
/// let outcome = classify_connect_error(&Error::from(ErrorKind::ConnectionRefused));
/// assert_eq!(outcome, ConnectOutcome::Refused);
/// ```
#[must_use]
pub fn classify_connect_error(error: &io::Error) -> ConnectOutcome {
    match error.kind() {
        io::ErrorKind::ConnectionRefused => ConnectOutcome::Refused,
        io::ErrorKind::NetworkUnreachable
        | io::ErrorKind::HostUnreachable
        | io::ErrorKind::AddrNotAvailable => ConnectOutcome::Unreachable,
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => ConnectOutcome::TimedOut,
        other => ConnectOutcome::Failed {
            kind: format!("{other:?}"),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::{io::Write, net::TcpListener};

    use super::*;
    use crate::probes::guest_facts::UnsupportedVsockConnector;

    fn facts() -> SystemGuestFacts {
        SystemGuestFacts::new(Box::new(UnsupportedVsockConnector))
    }

    #[test]
    fn read_text_when_file_is_longer_than_limit_returns_only_the_limit() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("sample.txt");
        fs::write(&path, "abcdef").unwrap();

        assert_eq!(facts().read_text(&path, 4).unwrap(), "abcd");
        assert_eq!(facts().read_text(&path, 100).unwrap(), "abcdef");
    }

    #[test]
    fn read_text_when_bytes_are_not_utf8_returns_lossy_text() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("binary.bin");
        let mut file = File::create(&path).unwrap();
        file.write_all(&[b'a', 0xff, b'b']).unwrap();

        assert_eq!(facts().read_text(&path, 10).unwrap(), "a\u{fffd}b");
    }

    #[test]
    fn read_text_when_file_is_missing_returns_not_found() {
        let directory = tempfile::tempdir().unwrap();

        let error = facts()
            .read_text(&directory.path().join("missing"), 10)
            .unwrap_err();

        assert_eq!(error.kind(), io::ErrorKind::NotFound);
    }

    #[test]
    fn read_text_when_path_is_a_directory_returns_error() {
        let directory = tempfile::tempdir().unwrap();

        assert!(facts().read_text(directory.path(), 10).is_err());
    }

    #[test]
    fn list_dir_when_directory_has_entries_returns_sorted_names() {
        let directory = tempfile::tempdir().unwrap();
        fs::write(directory.path().join("b"), "").unwrap();
        fs::write(directory.path().join("a"), "").unwrap();
        fs::create_dir(directory.path().join("c")).unwrap();

        assert_eq!(
            facts().list_dir(directory.path()).unwrap(),
            vec!["a".to_owned(), "b".to_owned(), "c".to_owned()]
        );
    }

    #[test]
    fn list_dir_when_directory_is_missing_returns_error() {
        let directory = tempfile::tempdir().unwrap();

        assert!(facts().list_dir(&directory.path().join("missing")).is_err());
    }

    #[test]
    fn tcp_connect_when_listener_is_live_returns_connected() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();

        let outcome = facts().tcp_connect(address, Duration::from_secs(2));

        assert_eq!(outcome, ConnectOutcome::Connected);
    }

    #[test]
    fn tcp_connect_when_listener_was_dropped_returns_refused() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        drop(listener);

        let outcome = facts().tcp_connect(address, Duration::from_secs(2));

        assert_eq!(outcome, ConnectOutcome::Refused);
    }

    #[test]
    fn vsock_connect_delegates_to_the_connector() {
        assert_eq!(
            facts().vsock_connect(2, 22, Duration::from_millis(1)),
            ConnectOutcome::Unsupported
        );
    }

    #[test]
    fn hold_when_called_blocks_for_at_least_the_duration() {
        let started = std::time::Instant::now();

        facts().hold(Duration::from_millis(20));

        assert!(started.elapsed() >= Duration::from_millis(20));
    }

    #[test]
    fn classify_connect_error_for_each_kind_returns_the_matching_outcome() {
        let cases = [
            (io::ErrorKind::ConnectionRefused, ConnectOutcome::Refused),
            (
                io::ErrorKind::NetworkUnreachable,
                ConnectOutcome::Unreachable,
            ),
            (io::ErrorKind::HostUnreachable, ConnectOutcome::Unreachable),
            (io::ErrorKind::AddrNotAvailable, ConnectOutcome::Unreachable),
            (io::ErrorKind::TimedOut, ConnectOutcome::TimedOut),
            (io::ErrorKind::WouldBlock, ConnectOutcome::TimedOut),
            (
                io::ErrorKind::PermissionDenied,
                ConnectOutcome::Failed {
                    kind: "PermissionDenied".to_owned(),
                },
            ),
        ];

        for (kind, expected) in cases {
            assert_eq!(classify_connect_error(&io::Error::from(kind)), expected);
        }
    }
}
