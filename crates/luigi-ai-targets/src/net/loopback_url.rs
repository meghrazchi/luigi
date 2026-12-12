//! A URL that can only point at `127.0.0.1` (ADR-0003, ADR-0019).

use std::{
    fmt,
    net::{IpAddr, Ipv4Addr, SocketAddr},
};

/// The only host a loopback URL may name.
const LOOPBACK_HOST: &str = "127.0.0.1";

/// Errors raised when building a [`LoopbackUrl`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LoopbackUrlError {
    /// The URL does not use the `http://` scheme.
    #[error("loopback URLs must start with `http://`")]
    NotHttp,
    /// The host is not `127.0.0.1`.
    #[error("host `{host}` is not 127.0.0.1")]
    NotLoopback {
        /// The rejected host.
        host: String,
    },
    /// The port is missing, zero or not a number.
    #[error("loopback URLs need a non-zero numeric port")]
    InvalidPort,
    /// The path contains whitespace or control characters.
    #[error("the URL path contains whitespace or control characters")]
    InvalidPath,
}

/// An `http://127.0.0.1:<port><path>` URL.
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::net::loopback_url::LoopbackUrl;
///
/// let url = LoopbackUrl::parse("http://127.0.0.1:8080/v1").unwrap();
/// assert_eq!(url.join("/health").to_string(), "http://127.0.0.1:8080/health");
/// assert!(LoopbackUrl::parse("http://example.com/").is_err());
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct LoopbackUrl {
    port: u16,
    path: String,
}

impl LoopbackUrl {
    /// Parses a loopback URL. An empty path becomes `/`.
    ///
    /// # Errors
    ///
    /// Returns a [`LoopbackUrlError`] for non-http schemes, other hosts, bad
    /// ports and bad paths.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::net::loopback_url::LoopbackUrl;
    ///
    /// let url = LoopbackUrl::parse("http://127.0.0.1:9").unwrap();
    /// assert_eq!(url.path(), "/");
    /// ```
    pub fn parse(value: &str) -> Result<Self, LoopbackUrlError> {
        let rest = value
            .strip_prefix("http://")
            .ok_or(LoopbackUrlError::NotHttp)?;
        let (authority, path) = rest
            .find('/')
            .map_or((rest, "/"), |index| rest.split_at(index));
        let (host, port_text) = authority
            .split_once(':')
            .ok_or(LoopbackUrlError::InvalidPort)?;
        if host != LOOPBACK_HOST {
            return Err(LoopbackUrlError::NotLoopback {
                host: host.to_owned(),
            });
        }
        let port = port_text
            .parse::<u16>()
            .map_err(|_| LoopbackUrlError::InvalidPort)?;
        Self::new(port, path)
    }

    /// Builds a URL with path `/` from a socket address.
    ///
    /// # Errors
    ///
    /// Returns [`LoopbackUrlError::NotLoopback`] unless the address is
    /// `127.0.0.1`, and [`LoopbackUrlError::InvalidPort`] for port zero.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::net::loopback_url::LoopbackUrl;
    ///
    /// let url = LoopbackUrl::from_socket_address("127.0.0.1:4000".parse().unwrap()).unwrap();
    /// assert_eq!(url.port(), 4000);
    /// ```
    pub fn from_socket_address(address: SocketAddr) -> Result<Self, LoopbackUrlError> {
        if address.ip() != IpAddr::V4(Ipv4Addr::LOCALHOST) {
            return Err(LoopbackUrlError::NotLoopback {
                host: address.ip().to_string(),
            });
        }
        Self::new(address.port(), "/")
    }

    /// Returns a copy with the path replaced. A missing leading `/` is added.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::net::loopback_url::LoopbackUrl;
    ///
    /// let url = LoopbackUrl::parse("http://127.0.0.1:80/a").unwrap();
    /// assert_eq!(url.join("b").path(), "/b");
    /// ```
    #[must_use]
    pub fn join(&self, path: &str) -> Self {
        let normalized = if path.starts_with('/') {
            path.to_owned()
        } else {
            format!("/{path}")
        };
        Self {
            port: self.port,
            path: normalized,
        }
    }

    /// Returns the port.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::net::loopback_url::LoopbackUrl;
    ///
    /// assert_eq!(LoopbackUrl::parse("http://127.0.0.1:81/").unwrap().port(), 81);
    /// ```
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Returns the path, always starting with `/`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::net::loopback_url::LoopbackUrl;
    ///
    /// assert_eq!(LoopbackUrl::parse("http://127.0.0.1:81/x").unwrap().path(), "/x");
    /// ```
    #[must_use]
    pub fn path(&self) -> &str {
        &self.path
    }

    /// Builds the root URL for a port the OS just assigned to a listener (never zero).
    pub(crate) fn for_bound_port(port: u16) -> Self {
        Self {
            port,
            path: "/".to_owned(),
        }
    }

    fn new(port: u16, path: &str) -> Result<Self, LoopbackUrlError> {
        if port == 0 {
            return Err(LoopbackUrlError::InvalidPort);
        }
        if path
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
        {
            return Err(LoopbackUrlError::InvalidPath);
        }
        Ok(Self {
            port,
            path: path.to_owned(),
        })
    }
}

impl fmt::Display for LoopbackUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "http://{LOOPBACK_HOST}:{}{}",
            self.port, self.path
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_when_valid_returns_url() {
        let url = LoopbackUrl::parse("http://127.0.0.1:8080/v1/x?a=b").unwrap();
        assert_eq!(url.port(), 8080);
        assert_eq!(url.path(), "/v1/x?a=b");
        assert_eq!(url.to_string(), "http://127.0.0.1:8080/v1/x?a=b");
    }

    fn unreachable_url() -> LoopbackUrl {
        LoopbackUrl::for_bound_port(1)
    }

    #[test]
    fn parse_when_path_empty_uses_slash() {
        assert_eq!(
            LoopbackUrl::parse("http://127.0.0.1:9").map(|url| url.path().to_owned()),
            Ok("/".to_owned())
        );
    }

    #[test]
    fn parse_when_not_http_returns_not_http() {
        assert_eq!(
            LoopbackUrl::parse("https://127.0.0.1:1/"),
            Err(LoopbackUrlError::NotHttp)
        );
    }

    #[test]
    fn parse_when_host_is_not_loopback_returns_not_loopback() {
        assert_eq!(
            LoopbackUrl::parse("http://10.0.0.1:80/"),
            Err(LoopbackUrlError::NotLoopback {
                host: "10.0.0.1".to_owned()
            })
        );
        assert_eq!(
            LoopbackUrl::parse("http://localhost:80/"),
            Err(LoopbackUrlError::NotLoopback {
                host: "localhost".to_owned()
            })
        );
    }

    #[test]
    fn parse_when_port_invalid_returns_invalid_port() {
        for input in [
            "http://127.0.0.1/",
            "http://127.0.0.1:0/",
            "http://127.0.0.1:abc/",
            "http://127.0.0.1:99999/",
        ] {
            assert_eq!(
                LoopbackUrl::parse(input),
                Err(LoopbackUrlError::InvalidPort)
            );
        }
    }

    #[test]
    fn parse_when_path_has_whitespace_returns_invalid_path() {
        assert_eq!(
            LoopbackUrl::parse("http://127.0.0.1:80/a b"),
            Err(LoopbackUrlError::InvalidPath)
        );
        assert_eq!(
            LoopbackUrl::parse("http://127.0.0.1:80/a\u{7}"),
            Err(LoopbackUrlError::InvalidPath)
        );
    }

    #[test]
    fn from_socket_address_when_loopback_returns_url() {
        let address: SocketAddr = "127.0.0.1:4000".parse().unwrap();
        assert_eq!(
            LoopbackUrl::from_socket_address(address).map(|url| url.to_string()),
            Ok("http://127.0.0.1:4000/".to_owned())
        );
    }

    #[test]
    fn from_socket_address_when_other_host_returns_not_loopback() {
        let address = SocketAddr::from(([192, 168, 1, 1], 80));
        assert_eq!(
            LoopbackUrl::from_socket_address(address),
            Err(LoopbackUrlError::NotLoopback {
                host: "192.168.1.1".to_owned()
            })
        );
    }

    #[test]
    fn from_socket_address_when_port_zero_returns_invalid_port() {
        let address = SocketAddr::from(([127, 0, 0, 1], 0));
        assert_eq!(
            LoopbackUrl::from_socket_address(address),
            Err(LoopbackUrlError::InvalidPort)
        );
    }

    #[test]
    fn join_when_path_lacks_slash_adds_it() {
        let base = unreachable_url();
        assert_eq!(base.join("a").path(), "/a");
        assert_eq!(base.join("/b").path(), "/b");
        assert_eq!(base.join("/b").port(), 1);
    }

    #[test]
    fn error_display_when_each_variant_is_not_empty() {
        for error in [
            LoopbackUrlError::NotHttp,
            LoopbackUrlError::InvalidPort,
            LoopbackUrlError::InvalidPath,
            LoopbackUrlError::NotLoopback {
                host: "h".to_owned(),
            },
        ] {
            assert_ne!(error.to_string(), "");
        }
    }
}
