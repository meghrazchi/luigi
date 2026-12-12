//! The `GuestFacts` port: read-only facts about the guest (interfaces, mounts, limits).

use std::{io, net::SocketAddr, path::Path, time::Duration};

/// How a connection attempt ended. A probe only connects; it never sends data.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::guest_facts::ConnectOutcome;
///
/// assert_ne!(ConnectOutcome::Connected, ConnectOutcome::Refused);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ConnectOutcome {
    /// The connection was established.
    Connected,
    /// The peer refused the connection.
    Refused,
    /// There is no route to the peer.
    Unreachable,
    /// The attempt timed out.
    TimedOut,
    /// The guest cannot attempt this kind of connection.
    Unsupported,
    /// The attempt failed for another reason.
    Failed {
        /// The name of the error kind.
        kind: String,
    },
}

/// Read-only access to the facts a probe checks.
///
/// # Examples
///
/// ```
/// use std::{io, net::SocketAddr, path::Path, time::Duration};
/// use luigi_guest_agent::probes::guest_facts::{ConnectOutcome, GuestFacts};
///
/// struct Silent;
///
/// impl GuestFacts for Silent {
///     fn read_text(&self, _path: &Path, _limit_bytes: usize) -> io::Result<String> {
///         Ok(String::new())
///     }
///     fn list_dir(&self, _path: &Path) -> io::Result<Vec<String>> {
///         Ok(Vec::new())
///     }
///     fn tcp_connect(&self, _address: SocketAddr, _timeout: Duration) -> ConnectOutcome {
///         ConnectOutcome::Unreachable
///     }
///     fn vsock_connect(&self, _cid: u32, _port: u32, _timeout: Duration) -> ConnectOutcome {
///         ConnectOutcome::Unsupported
///     }
///     fn hold(&self, _duration: Duration) {}
/// }
/// ```
pub trait GuestFacts: Send + Sync {
    /// Reads at most `limit_bytes` of a text file (lossy UTF-8).
    ///
    /// # Errors
    ///
    /// Returns the I/O error when the file cannot be read.
    fn read_text(&self, path: &Path, limit_bytes: usize) -> io::Result<String>;

    /// Lists the entry names of a directory, sorted.
    ///
    /// # Errors
    ///
    /// Returns the I/O error when the directory cannot be read.
    fn list_dir(&self, path: &Path) -> io::Result<Vec<String>>;

    /// Attempts a TCP connection and drops it at once.
    fn tcp_connect(&self, address: SocketAddr, timeout: Duration) -> ConnectOutcome;

    /// Attempts a vsock connection and drops it at once.
    fn vsock_connect(&self, cid: u32, port: u32, timeout: Duration) -> ConnectOutcome;

    /// Blocks for the duration.
    fn hold(&self, duration: Duration);
}

/// Attempts vsock connections for a [`GuestFacts`] adapter. The guest binary supplies the
/// real one; the library never calls the OS socket API for vsock.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use luigi_guest_agent::probes::guest_facts::{
///     ConnectOutcome, UnsupportedVsockConnector, VsockConnector,
/// };
///
/// let outcome = UnsupportedVsockConnector.connect(2, 22, Duration::from_secs(1));
/// assert_eq!(outcome, ConnectOutcome::Unsupported);
/// ```
pub trait VsockConnector: Send + Sync {
    /// Attempts one connection and drops it at once.
    fn connect(&self, cid: u32, port: u32, timeout: Duration) -> ConnectOutcome;
}

/// A connector for hosts without vsock: every attempt is [`ConnectOutcome::Unsupported`].
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::guest_facts::UnsupportedVsockConnector;
///
/// let _connector = UnsupportedVsockConnector;
/// ```
#[derive(Clone, Copy, Debug, Default)]
pub struct UnsupportedVsockConnector;

impl VsockConnector for UnsupportedVsockConnector {
    fn connect(&self, _cid: u32, _port: u32, _timeout: Duration) -> ConnectOutcome {
        ConnectOutcome::Unsupported
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsupported_vsock_connector_connect_always_returns_unsupported() {
        let connector = UnsupportedVsockConnector;

        assert_eq!(
            connector.connect(2, 22, Duration::from_millis(1)),
            ConnectOutcome::Unsupported
        );
        assert_eq!(
            UnsupportedVsockConnector.connect(0, 0, Duration::ZERO),
            ConnectOutcome::Unsupported
        );
    }
}
