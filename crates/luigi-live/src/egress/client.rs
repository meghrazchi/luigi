//! The egress client: one checked HTTP request at a time (ADR-0061 e).

use std::{sync::Arc, time::Duration};

use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    HeaderMap, Request, StatusCode, Uri, Version,
    header::{self, HeaderValue},
};

use super::{
    connector::{Connector, Destination, send_on},
    error::{EgressError, EgressSetupError},
    policy::{EgressPolicy, normalize_host},
    resolver::EgressResolver,
};

/// Default TCP connect plus TLS handshake timeout.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Default timeout for a whole request, from resolution to the last body byte.
pub const DEFAULT_TOTAL_TIMEOUT: Duration = Duration::from_secs(60);

/// Default largest response body read: 1 MiB.
pub const DEFAULT_MAX_RESPONSE_BODY_BYTES: usize = 1024 * 1024;

/// Time and size limits of the egress client.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use luigi_live::egress::EgressLimits;
///
/// let limits = EgressLimits {
///     total_timeout: Duration::from_secs(30),
///     ..EgressLimits::default()
/// };
/// assert_eq!(limits.max_response_body_bytes, 1024 * 1024);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EgressLimits {
    /// Limit for the TCP connection and the TLS handshake together.
    pub connect_timeout: Duration,
    /// Limit for the whole request, from resolution to the last body byte.
    pub total_timeout: Duration,
    /// Largest response body read; a larger one is [`EgressError::ResponseTooLarge`].
    pub max_response_body_bytes: usize,
}

impl Default for EgressLimits {
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            total_timeout: DEFAULT_TOTAL_TIMEOUT,
            max_response_body_bytes: DEFAULT_MAX_RESPONSE_BODY_BYTES,
        }
    }
}

/// A fully read response. Any non-3xx status is returned; check [`Self::status`].
///
/// The body is untrusted target content (ADR-0029): treat it as data only.
///
/// # Examples
///
/// ```
/// use bytes::Bytes;
/// use hyper::{HeaderMap, StatusCode};
/// use luigi_live::egress::EgressResponse;
///
/// let response = EgressResponse::new(StatusCode::OK, HeaderMap::new(), Bytes::from_static(b"hi"));
/// assert_eq!(response.status(), StatusCode::OK);
/// assert_eq!(response.body().as_ref(), b"hi");
/// assert!(response.headers().is_empty());
/// let (_status, _headers, body) = response.into_parts();
/// assert_eq!(body.len(), 2);
/// ```
#[derive(Debug, Clone)]
pub struct EgressResponse {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

impl EgressResponse {
    /// Creates a response, for adapters and their tests.
    #[must_use]
    pub const fn new(status: StatusCode, headers: HeaderMap, body: Bytes) -> Self {
        Self {
            status,
            headers,
            body,
        }
    }

    /// Returns the status.
    #[must_use]
    pub const fn status(&self) -> StatusCode {
        self.status
    }

    /// Returns the response headers.
    #[must_use]
    pub const fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// Returns the body.
    #[must_use]
    pub const fn body(&self) -> &Bytes {
        &self.body
    }

    /// Splits the response into status, headers and body.
    #[must_use]
    pub fn into_parts(self) -> (StatusCode, HeaderMap, Bytes) {
        (self.status, self.headers, self.body)
    }
}

/// The only HTTP client for live traffic.
///
/// Every request is checked against the [`EgressPolicy`] and every resolved address is classified
/// before a socket is opened (see the [module docs](super)). Each request uses a new connection,
/// so no connection is ever reused for a different checked address.
///
/// # Examples
///
/// ```
/// use std::sync::Arc;
/// use luigi_live::egress::{
///     EgressClient, EgressError, EgressLimits, EgressPolicy, EgressPolicySettings, SystemResolver,
/// };
///
/// let policy = EgressPolicy::new(EgressPolicySettings {
///     endpoints: vec![("app.example.com".to_owned(), 443)],
///     ..EgressPolicySettings::default()
/// })
/// .unwrap();
/// let client = EgressClient::new(policy, Arc::new(SystemResolver), EgressLimits::default()).unwrap();
/// let request = hyper::Request::get("https://other.example.com/chat")
///     .body(bytes::Bytes::new())
///     .unwrap();
/// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
/// let error = runtime.block_on(client.send(request)).unwrap_err();
/// assert!(matches!(error, EgressError::HostNotInScope { .. }));
/// assert!(client.policy().allows("app.example.com", 443));
/// ```
pub struct EgressClient {
    connector: Connector,
    limits: EgressLimits,
}

impl EgressClient {
    /// Builds a client for one policy.
    ///
    /// # Errors
    ///
    /// Returns an [`EgressSetupError`] when the extra root certificates are unusable or the TLS
    /// verifier cannot be built.
    pub fn new(
        policy: EgressPolicy,
        resolver: Arc<dyn EgressResolver>,
        limits: EgressLimits,
    ) -> Result<Self, EgressSetupError> {
        Ok(Self {
            connector: Connector::new(policy, resolver, limits.connect_timeout)?,
            limits,
        })
    }

    /// Returns the policy the client enforces.
    #[must_use]
    pub const fn policy(&self) -> &EgressPolicy {
        self.connector.policy()
    }

    /// Returns the client's limits.
    #[must_use]
    pub const fn limits(&self) -> EgressLimits {
        self.limits
    }

    /// Sends one request to an absolute `https://` (or allowed `http://`) URL and reads the whole
    /// response.
    ///
    /// The `Host` header is set from the URL, the request goes out in origin form, and the
    /// response is never followed when it is a redirect.
    ///
    /// # Errors
    ///
    /// Returns an [`EgressError`] when the request is refused by the policy, when resolution,
    /// connection, TLS or the exchange fails, on a 3xx status, on a body over the limit, or when
    /// a timeout passes.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::sync::Arc;
    /// use luigi_live::egress::{
    ///     EgressClient, EgressError, EgressLimits, EgressPolicy, EgressPolicySettings, StaticResolver,
    /// };
    ///
    /// let policy = EgressPolicy::new(EgressPolicySettings {
    ///     endpoints: vec![("app.example.com".to_owned(), 443)],
    ///     ..EgressPolicySettings::default()
    /// })
    /// .unwrap();
    /// let resolver = StaticResolver::new().with_host("app.example.com", ["169.254.169.254".parse().unwrap()]);
    /// let client = EgressClient::new(policy, Arc::new(resolver), EgressLimits::default()).unwrap();
    /// let request = hyper::Request::get("https://app.example.com/").body(bytes::Bytes::new()).unwrap();
    /// let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap();
    /// let error = runtime.block_on(client.send(request)).unwrap_err();
    /// assert!(matches!(error, EgressError::AddressRefused { .. }));
    /// ```
    pub async fn send(&self, request: Request<Bytes>) -> Result<EgressResponse, EgressError> {
        let destination = destination_of(request.uri())?;
        let host = destination.host.clone();
        tokio::time::timeout(
            self.limits.total_timeout,
            self.send_checked(&destination, request),
        )
        .await
        .map_err(|_| EgressError::TotalTimeout {
            host,
            timeout: self.limits.total_timeout,
        })?
    }

    async fn send_checked(
        &self,
        destination: &Destination,
        request: Request<Bytes>,
    ) -> Result<EgressResponse, EgressError> {
        let outgoing = origin_form(request);
        let stream = self.connector.connect(destination).await?;
        let open = send_on(stream, outgoing)
            .await
            .map_err(|error| exchange_failure(&destination.host, &error))?;
        let (parts, body) = open.response.into_parts();
        if parts.status.is_redirection() {
            return Err(EgressError::Redirect {
                status: parts.status.as_u16(),
                location_host: location_host(&parts.headers),
            });
        }
        let limit_bytes = self.limits.max_response_body_bytes;
        let collected = Limited::new(body, limit_bytes)
            .collect()
            .await
            .map_err(|error| {
                if error.is::<http_body_util::LengthLimitError>() {
                    EgressError::ResponseTooLarge { limit_bytes }
                } else {
                    EgressError::Exchange {
                        host: destination.host.clone(),
                        reason: error.to_string(),
                    }
                }
            })?;
        Ok(EgressResponse::new(
            parts.status,
            parts.headers,
            collected.to_bytes(),
        ))
    }
}

/// Reads the destination from an absolute URL. The URL itself never appears in an error, because
/// its query may hold a key.
fn destination_of(uri: &Uri) -> Result<Destination, EgressError> {
    let (Some(scheme), Some(authority)) = (uri.scheme_str(), uri.authority()) else {
        return Err(EgressError::InvalidUrl {
            problem: "the URL is not absolute",
        });
    };
    if authority.as_str().contains('@') {
        return Err(EgressError::InvalidUrl {
            problem: "the URL holds user info",
        });
    }
    let (is_https, default_port) = match scheme {
        "https" => (true, 443),
        "http" => (false, 80),
        _ => {
            return Err(EgressError::InvalidUrl {
                problem: "the scheme is neither https nor http",
            });
        }
    };
    Ok(Destination {
        is_https,
        host: normalize_host(authority.host()),
        port: authority.port_u16().unwrap_or(default_port),
    })
}

/// Rewrites a request for a direct HTTP/1.1 connection: origin-form target and a `Host` header
/// from the URL, replacing any `Host` the caller set.
fn origin_form(request: Request<Bytes>) -> Request<Full<Bytes>> {
    let (mut parts, body) = request.into_parts();
    let host_value = parts
        .uri
        .authority()
        .and_then(|authority| HeaderValue::from_str(authority.as_str()).ok());
    parts.uri = parts
        .uri
        .path_and_query()
        .cloned()
        .map_or_else(Uri::default, Uri::from);
    parts.version = Version::HTTP_11;
    parts.headers.remove(header::HOST);
    parts
        .headers
        .extend(host_value.map(|host_value| (header::HOST, host_value)));
    Request::from_parts(parts, Full::new(body))
}

/// Returns the host named by a `Location` header, if it is an absolute URL.
fn location_host(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::LOCATION)
        .and_then(|value| value.to_str().ok())
        .and_then(|text| text.parse::<Uri>().ok())
        .and_then(|uri| uri.host().map(normalize_host))
}

fn exchange_failure(host: &str, error: &hyper::Error) -> EgressError {
    EgressError::Exchange {
        host: host.to_owned(),
        reason: error.to_string(),
    }
}

#[cfg(test)]
mod tests;
