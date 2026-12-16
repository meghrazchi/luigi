//! Errors of the egress client. None contains a header value, a body or a credential.

use std::{net::IpAddr, time::Duration};

use super::{address::AddressClass, resolver::ResolveError};

/// Errors raised while building an [`EgressClient`](super::EgressClient).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EgressSetupError {
    /// The extra root certificates are not PEM certificates.
    #[error(
        "the target's `tls.ca_file` holds no usable PEM certificate ({reason}); point it at the \
         PEM file of the private CA that signed the app's certificate"
    )]
    InvalidExtraRoots {
        /// What was wrong.
        reason: String,
    },
    /// The TLS verifier could not be built from the trust store and extra roots.
    #[error(
        "could not set up TLS certificate verification: {reason}; check the operating system \
         trust store and the target's `tls.ca_file`"
    )]
    TlsSetup {
        /// What went wrong.
        reason: String,
    },
}

/// Errors raised by [`EgressClient::send`](super::EgressClient::send).
///
/// Each message says what was refused or failed and what to do next.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EgressError {
    /// The request URL is not an absolute `http` or `https` URL without user info.
    #[error(
        "the request URL is not usable: {problem}; use an absolute `https://host:port/path` URL \
         without user info in the target configuration"
    )]
    InvalidUrl {
        /// What is wrong with it.
        problem: &'static str,
    },
    /// The URL uses `http://` and the scope entry does not allow plain HTTP.
    #[error(
        "plain http to {host}:{port} is refused; use https, or set `allow_plain_http = true` in \
         the scope entry for an in-house staging app"
    )]
    PlainHttpRefused {
        /// The destination host.
        host: String,
        /// The destination port.
        port: u16,
    },
    /// The host is not in the scope entry.
    #[error(
        "{host}:{port} is outside the scope: the host is not in the scope entry's `hosts`; add \
         `{host}:{port}` to the scope file if this app is authorized, or fix the endpoint"
    )]
    HostNotInScope {
        /// The destination host.
        host: String,
        /// The destination port.
        port: u16,
    },
    /// The host is in the scope entry, but not with this port.
    #[error(
        "{host}:{port} is outside the scope: the host is listed, but not with port {port}; add \
         `{host}:{port}` to the scope file if this port is authorized, or fix the endpoint"
    )]
    PortNotInScope {
        /// The destination host.
        host: String,
        /// The destination port.
        port: u16,
    },
    /// Name resolution failed.
    #[error(transparent)]
    Resolve(#[from] ResolveError),
    /// The name resolved to no address.
    #[error("`{host}` resolved to no address; check the DNS record of the app")]
    NoAddresses {
        /// The host that was looked up.
        host: String,
    },
    /// A resolved address is in a refused class.
    #[error(
        "`{host}` resolves to {address}, a {class} address, which is refused; {hint}",
        hint = refused_address_hint(*class)
    )]
    AddressRefused {
        /// The host that was looked up.
        host: String,
        /// The refused address.
        address: IpAddr,
        /// Its class.
        class: AddressClass,
    },
    /// No checked address accepted a TCP connection.
    #[error(
        "could not connect to {host}:{port}: {reason}; check that the app is running and \
         reachable from this machine"
    )]
    ConnectFailed {
        /// The destination host.
        host: String,
        /// The destination port.
        port: u16,
        /// The last connection error.
        reason: String,
    },
    /// The TCP connection or TLS handshake took longer than the connect timeout.
    #[error(
        "connecting to {host}:{port} took longer than {timeout:?}; check that the app is \
         reachable, or raise the connect timeout"
    )]
    ConnectTimeout {
        /// The destination host.
        host: String,
        /// The destination port.
        port: u16,
        /// The connect timeout.
        timeout: Duration,
    },
    /// The TLS handshake failed, for example because the certificate is not trusted or does not
    /// match the host name.
    #[error(
        "the TLS handshake with {host} failed: {reason}; check the app's certificate, or set the \
         target's `tls.ca_file` to its private CA"
    )]
    TlsHandshake {
        /// The destination host.
        host: String,
        /// The TLS error.
        reason: String,
    },
    /// Sending the request or reading the response failed.
    #[error(
        "the HTTP exchange with {host} failed: {reason}; check that the endpoint speaks HTTP/1.1 \
         and stays up"
    )]
    Exchange {
        /// The destination host.
        host: String,
        /// The HTTP error.
        reason: String,
    },
    /// The app answered with a redirect. Redirects are never followed (ADR-0061 e).
    #[error(
        "the app answered with redirect status {status} to {location}; redirects are never \
         followed, so point the target configuration at the final URL",
        location = location_host.as_deref().unwrap_or("an unnamed location")
    )]
    Redirect {
        /// The 3xx status.
        status: u16,
        /// The host of the `Location` header, when it names one.
        location_host: Option<String>,
    },
    /// The response body is larger than the limit.
    #[error(
        "the response body is larger than {limit_bytes} bytes; ask the app for a shorter reply \
         or raise the response limit"
    )]
    ResponseTooLarge {
        /// The limit in bytes.
        limit_bytes: usize,
    },
    /// The whole request took longer than the total timeout.
    #[error(
        "the request to {host} took longer than {timeout:?}; check the app's latency, or raise \
         the total timeout"
    )]
    TotalTimeout {
        /// The destination host.
        host: String,
        /// The total timeout.
        timeout: Duration,
    },
}

const fn refused_address_hint(class: AddressClass) -> &'static str {
    if class.is_never_allowed() {
        "this class is never allowed; check the DNS record of the app"
    } else {
        "set `private_network = true` in the scope entry if this app is on an authorized private \
         network"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn address_refused_display_for_private_class_names_scope_flag() {
        let error = EgressError::AddressRefused {
            host: "app".to_owned(),
            address: "10.0.0.1".parse().unwrap(),
            class: AddressClass::PrivateRange,
        };
        assert!(error.to_string().contains("private_network = true"));
    }

    #[test]
    fn address_refused_display_for_metadata_says_never_allowed() {
        let error = EgressError::AddressRefused {
            host: "app".to_owned(),
            address: "169.254.169.254".parse().unwrap(),
            class: AddressClass::CloudMetadata,
        };
        assert!(error.to_string().contains("never allowed"));
    }

    #[test]
    fn redirect_display_without_location_host_says_unnamed() {
        let error = EgressError::Redirect {
            status: 302,
            location_host: None,
        };
        assert!(error.to_string().contains("an unnamed location"));
    }
}
