//! What the shared session code needs from a backend's agent transport.
//!
//! Firecracker reaches the agent over a hybrid-vsock Unix socket; gVisor (2c-3) will reach it
//! over the standard input and output of `serve --stdio`. Both carry the same frames; they differ
//! only in how a stuck action is cut off and how writes are bounded.

use std::{io, net::Shutdown, os::unix::net::UnixStream, time::Duration};

use luigi_guest_agent::{
    protocol::messages::{GuestMessage, HostMessage},
    transport::{frame_transport::FrameTransport, stream_transport::StreamTransport},
};

/// Ends every pending and later read of a guest connection.
///
/// # Examples
///
/// ```
/// use std::{io::Read, os::unix::net::UnixStream};
/// use luigi_sandbox::guest_session::guest_transport::SessionInterrupt;
///
/// let (mut host, _guest) = UnixStream::pair()?;
/// host.try_clone()?.interrupt();
/// assert_eq!(host.read(&mut [0_u8; 1])?, 0);
/// # Ok::<(), std::io::Error>(())
/// ```
pub trait SessionInterrupt: Send {
    /// Cuts the connection off.
    fn interrupt(&self);
}

impl SessionInterrupt for UnixStream {
    fn interrupt(&self) {
        let _closed = self.shutdown(Shutdown::Both);
    }
}

/// A host-side agent transport the shared session code can drive.
///
/// # Examples
///
/// ```
/// use std::{os::unix::net::UnixStream, time::Duration};
/// use luigi_guest_agent::transport::hybrid_vsock::host_vsock_transport;
/// use luigi_sandbox::guest_session::guest_transport::GuestTransport;
///
/// let (host, _guest) = UnixStream::pair()?;
/// let transport = host_vsock_transport(host);
/// transport.limit_writes(Duration::from_secs(1));
/// assert!(transport.interrupter().is_ok());
/// # Ok::<(), std::io::Error>(())
/// ```
pub trait GuestTransport: FrameTransport<HostMessage, GuestMessage> + Send {
    /// A handle that cuts this connection off, for the action watchdog.
    ///
    /// # Errors
    ///
    /// Returns the I/O error when no such handle can be made; the action then does not run.
    fn interrupter(&self) -> io::Result<Box<dyn SessionInterrupt>>;

    /// Bounds every write by `budget`. Best effort: a transport may keep an earlier bound.
    fn limit_writes(&self, budget: Duration);
}

impl GuestTransport for StreamTransport<UnixStream, HostMessage, GuestMessage> {
    fn interrupter(&self) -> io::Result<Box<dyn SessionInterrupt>> {
        self.stream()
            .try_clone()
            .map(|clone| -> Box<dyn SessionInterrupt> { Box::new(clone) })
    }

    fn limit_writes(&self, budget: Duration) {
        // Cannot fail for a non-zero timeout on an open socket; if it did, the earlier finite
        // timeout stays and the watchdog still bounds the action.
        let _write = self.stream().set_write_timeout(Some(budget));
    }
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use luigi_guest_agent::transport::hybrid_vsock::host_vsock_transport;

    use super::*;

    #[test]
    fn interrupter_of_a_socket_transport_ends_reads_on_the_original() {
        let (host, _guest) = UnixStream::pair().unwrap();
        let transport = host_vsock_transport(host);

        transport.interrupter().unwrap().interrupt();

        let mut buffer = [0_u8; 1];
        let read = transport
            .stream()
            .try_clone()
            .unwrap()
            .read(&mut buffer)
            .unwrap();
        assert_eq!(read, 0);
    }

    #[test]
    fn limit_writes_sets_the_socket_write_timeout() {
        let (host, _guest) = UnixStream::pair().unwrap();
        let transport = host_vsock_transport(host);

        transport.limit_writes(Duration::from_millis(250));

        assert_eq!(
            transport.stream().write_timeout().unwrap(),
            Some(Duration::from_millis(250))
        );
    }
}
