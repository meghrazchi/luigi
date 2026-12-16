//! The egress connector: the only code in this crate that opens a socket (ADR-0061 e).
//!
//! For each request it checks the scheme and the allowlist, resolves the host once, refuses the
//! request if **any** resolved address is in a refused class, connects to a checked address,
//! runs TLS with SNI and certificate verification for the host name, and starts an HTTP/1.1
//! connection on that stream. It never reads proxy settings from the environment.
//!
//! Clippy's `disallowed_methods` (crate `clippy.toml`) forbids socket connects, TLS connects and
//! HTTP client constructors everywhere in this crate; this file allows them, call by call, with a
//! reason.

use std::{
    net::{IpAddr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use bytes::Bytes;
use http_body_util::Full;
use hyper::{
    Request, Response,
    body::Incoming,
    client::conn::http1::{Connection, SendRequest},
};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncRead, AsyncWrite},
    net::TcpStream,
    task::JoinHandle,
};
use tokio_rustls::TlsConnector;

use super::{
    address::classify_address,
    error::{EgressError, EgressSetupError},
    policy::EgressPolicy,
    resolver::EgressResolver,
    tls,
};

/// Where a request goes, taken from its absolute URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Destination {
    /// `true` for `https`, `false` for `http`.
    pub(super) is_https: bool,
    /// The normalized host (lowercase, IPv6 without brackets).
    pub(super) host: String,
    /// The port, explicit or the scheme default.
    pub(super) port: u16,
}

/// A byte stream the HTTP connection runs on: plain TCP or TLS over TCP.
pub(super) trait EgressIo: AsyncRead + AsyncWrite + Send + Unpin {}

impl<Stream: AsyncRead + AsyncWrite + Send + Unpin> EgressIo for Stream {}

/// A connection task that is stopped when this guard is dropped.
struct AbortOnDrop(JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// A response whose body is still being read. Dropping it stops the connection task.
pub(super) struct OpenResponse {
    pub(super) response: Response<Incoming>,
    _driver: AbortOnDrop,
}

/// Checks destinations and opens connections to them.
pub(super) struct Connector {
    policy: EgressPolicy,
    resolver: Arc<dyn EgressResolver>,
    tls: TlsConnector,
    connect_timeout: Duration,
}

impl Connector {
    pub(super) fn new(
        policy: EgressPolicy,
        resolver: Arc<dyn EgressResolver>,
        connect_timeout: Duration,
    ) -> Result<Self, EgressSetupError> {
        let config = tls::client_config(policy.extra_root_certificates_pem())?;
        Ok(Self {
            policy,
            resolver,
            tls: TlsConnector::from(Arc::new(config)),
            connect_timeout,
        })
    }

    pub(super) const fn policy(&self) -> &EgressPolicy {
        &self.policy
    }

    /// Checks the destination, then opens a TCP stream (and, for `https`, TLS over it) to a
    /// checked address, all within the connect timeout.
    pub(super) async fn connect(
        &self,
        destination: &Destination,
    ) -> Result<Box<dyn EgressIo>, EgressError> {
        let server_name = self.check_scope(destination)?;
        let addresses = self.resolve_checked(destination).await?;
        tokio::time::timeout(
            self.connect_timeout,
            self.establish(destination, server_name, &addresses),
        )
        .await
        .map_err(|_| EgressError::ConnectTimeout {
            host: destination.host.clone(),
            port: destination.port,
            timeout: self.connect_timeout,
        })?
    }

    /// Refuses plain HTTP (unless allowed) and destinations outside the allowlist, and returns
    /// the TLS server name of an allowed host.
    fn check_scope(&self, destination: &Destination) -> Result<ServerName<'static>, EgressError> {
        let host = destination.host.clone();
        let port = destination.port;
        if !destination.is_https && !self.policy.allow_plain_http() {
            return Err(EgressError::PlainHttpRefused { host, port });
        }
        let Some(server_name) = self.policy.server_name(&host) else {
            return Err(EgressError::HostNotInScope { host, port });
        };
        if !self.policy.allows(&host, port) {
            return Err(EgressError::PortNotInScope { host, port });
        }
        Ok(server_name.clone())
    }

    /// Resolves the host once and refuses it if any address is in a refused class.
    async fn resolve_checked(&self, destination: &Destination) -> Result<Vec<IpAddr>, EgressError> {
        let addresses = match destination.host.parse::<IpAddr>() {
            Ok(literal) => vec![literal],
            Err(_) => {
                self.resolver
                    .resolve(&destination.host, destination.port)
                    .await?
            }
        };
        if addresses.is_empty() {
            return Err(EgressError::NoAddresses {
                host: destination.host.clone(),
            });
        }
        for address in &addresses {
            let class = classify_address(*address);
            let is_allowed = !class.is_never_allowed()
                && (!class.is_private_network() || self.policy.allow_private_network());
            if !is_allowed {
                return Err(EgressError::AddressRefused {
                    host: destination.host.clone(),
                    address: *address,
                    class,
                });
            }
        }
        Ok(addresses)
    }

    /// Connects to the first checked address that accepts, then runs TLS for `https`.
    async fn establish(
        &self,
        destination: &Destination,
        server_name: ServerName<'static>,
        addresses: &[IpAddr],
    ) -> Result<Box<dyn EgressIo>, EgressError> {
        let tcp = connect_tcp(addresses, destination.port)
            .await
            .map_err(|error| EgressError::ConnectFailed {
                host: destination.host.clone(),
                port: destination.port,
                reason: error.to_string(),
            })?;
        if !destination.is_https {
            return Ok(Box::new(tcp));
        }
        #[allow(
            clippy::disallowed_methods,
            reason = "the egress connector is the one place that starts TLS: the destination was \
                      checked against the allowlist and every resolved address above"
        )]
        let handshake = self.tls.connect(server_name, tcp);
        let tls_stream = handshake.await.map_err(|error| EgressError::TlsHandshake {
            host: destination.host.clone(),
            reason: error.to_string(),
        })?;
        Ok(Box::new(tls_stream))
    }
}

/// Connects to each checked address in turn and returns the first connection.
async fn connect_tcp(addresses: &[IpAddr], port: u16) -> std::io::Result<TcpStream> {
    let mut outcome = Err(std::io::Error::from(std::io::ErrorKind::AddrNotAvailable));
    for address in addresses {
        #[allow(
            clippy::disallowed_methods,
            reason = "the egress connector is the one place that opens sockets: every address \
                      was checked by `resolve_checked` before this call"
        )]
        let attempt = TcpStream::connect(SocketAddr::new(*address, port));
        outcome = attempt.await;
        if outcome.is_ok() {
            break;
        }
    }
    outcome
}

/// Starts HTTP/1.1 on a checked stream, spawns the connection task and sends one request.
pub(super) async fn send_on(
    stream: Box<dyn EgressIo>,
    request: Request<Full<Bytes>>,
) -> Result<OpenResponse, hyper::Error> {
    #[allow(
        clippy::disallowed_methods,
        reason = "the egress connector is the one place that starts HTTP: the stream comes from \
                  `Connector::connect`, which checked the destination"
    )]
    let handshake = hyper::client::conn::http1::handshake(TokioIo::new(stream));
    send_after_handshake(handshake.await, request).await
}

/// What the HTTP/1.1 handshake returns: the request sender and the connection task.
type Handshake = (
    SendRequest<Full<Bytes>>,
    Connection<TokioIo<Box<dyn EgressIo>>, Full<Bytes>>,
);

/// Spawns the connection task and sends the request. hyper's handshake does not fail today;
/// its error type is kept, and passed through, for later versions.
async fn send_after_handshake(
    handshake: Result<Handshake, hyper::Error>,
    request: Request<Full<Bytes>>,
) -> Result<OpenResponse, hyper::Error> {
    let (mut sender, connection) = handshake?;
    let driver = AbortOnDrop(tokio::spawn(async move {
        // The outcome of the connection shows up in the response future.
        drop(connection.await);
    }));
    let response = sender.send_request(request).await?;
    Ok(OpenResponse {
        response,
        _driver: driver,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request() -> Request<Full<Bytes>> {
        Request::get("/").body(Full::new(Bytes::new())).unwrap()
    }

    async fn closed_stream_error() -> hyper::Error {
        let (client_end, server_end) = tokio::io::duplex(64);
        drop(server_end);
        send_on(Box::new(client_end), request())
            .await
            .err()
            .unwrap()
    }

    #[tokio::test]
    async fn send_on_when_peer_is_gone_returns_hyper_error() {
        let error = closed_stream_error().await;
        assert_ne!(error.to_string(), "");
    }

    #[tokio::test]
    async fn send_after_handshake_with_failed_handshake_passes_error_through() {
        let error = closed_stream_error().await;
        let expected = error.to_string();
        let result = send_after_handshake(Err(error), request()).await;
        assert_eq!(result.err().unwrap().to_string(), expected);
    }
}
