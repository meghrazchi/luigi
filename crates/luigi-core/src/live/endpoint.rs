//! Endpoint URLs of live targets (ADR-0061 c, e).
//!
//! Only `https://` and `http://` are accepted. User information (`user:password@`) and
//! fragments are refused, as are spaces and control characters. The port defaults to 443 for
//! HTTPS and 80 for HTTP. Whether plain HTTP may be used is the scope entry's decision
//! (`allow_plain_http`), checked by the egress client.

use std::{fmt, num::NonZeroU16, str::FromStr};

use serde::{Deserialize, Serialize};

use super::host::{Host, HostParseError, HostPort};

/// The default HTTPS port.
const HTTPS_DEFAULT_PORT: NonZeroU16 = non_zero_port(443);
/// The default HTTP port.
const HTTP_DEFAULT_PORT: NonZeroU16 = non_zero_port(80);

/// A non-zero port constant; zero, which no caller passes, becomes port 1.
const fn non_zero_port(port: u16) -> NonZeroU16 {
    match NonZeroU16::new(port) {
        Some(non_zero) => non_zero,
        None => NonZeroU16::MIN,
    }
}

/// The scheme of an endpoint.
///
/// # Examples
///
/// ```
/// use luigi_core::live::endpoint::EndpointScheme;
///
/// assert_eq!(EndpointScheme::Https.default_port().get(), 443);
/// assert_eq!(EndpointScheme::Http.as_str(), "http");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum EndpointScheme {
    /// TLS, the normal case.
    Https,
    /// Plain HTTP, allowed only when the scope entry sets `allow_plain_http = true`.
    Http,
}

impl EndpointScheme {
    /// The lowercase scheme name.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::endpoint::EndpointScheme;
    ///
    /// assert_eq!(EndpointScheme::Https.as_str(), "https");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Https => "https",
            Self::Http => "http",
        }
    }

    /// The port used when the URL names none.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::endpoint::EndpointScheme;
    ///
    /// assert_eq!(EndpointScheme::Http.default_port().get(), 80);
    /// ```
    #[must_use]
    pub const fn default_port(self) -> NonZeroU16 {
        match self {
            Self::Https => HTTPS_DEFAULT_PORT,
            Self::Http => HTTP_DEFAULT_PORT,
        }
    }
}

/// Why an endpoint URL was refused. Each message says what to write instead.
///
/// # Examples
///
/// ```
/// use luigi_core::live::endpoint::{Endpoint, EndpointError};
///
/// let error = "ftp://example.com/".parse::<Endpoint>().unwrap_err();
/// assert!(matches!(error, EndpointError::UnsupportedScheme { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EndpointError {
    /// The text has no `scheme://`.
    #[error("{input:?} is not a URL; write it as https://host/path")]
    NotAUrl {
        /// The refused text.
        input: String,
    },
    /// The scheme is not `https` or `http`.
    #[error("{input:?} uses an unsupported scheme; use https:// (or http:// for in-house staging)")]
    UnsupportedScheme {
        /// The refused text.
        input: String,
    },
    /// The URL contains a space or a control character.
    #[error("{input:?} contains a space or control character; percent-encode it")]
    InvalidCharacter {
        /// The refused text.
        input: String,
    },
    /// The URL contains user information.
    #[error(
        "{input:?} contains user information before the host; remove it and give credentials in \
         [auth] with a credential_ref"
    )]
    UserInfo {
        /// The refused text.
        input: String,
    },
    /// The URL contains a fragment.
    #[error("{input:?} contains a #fragment, which is never sent to the server; remove it")]
    Fragment {
        /// The refused text.
        input: String,
    },
    /// The host or port is invalid.
    #[error("the endpoint host is invalid: {0}")]
    Host(#[from] HostParseError),
}

/// A parsed endpoint URL: scheme, exact host and port, and the path with its query.
///
/// It serializes as its canonical URL text: the host in lowercase and the default port left out.
///
/// # Examples
///
/// ```
/// use luigi_core::live::endpoint::{Endpoint, EndpointScheme};
///
/// let endpoint: Endpoint = "https://Support-Bot.staging.example.com/api/chat".parse()?;
/// assert_eq!(endpoint.scheme(), EndpointScheme::Https);
/// assert_eq!(endpoint.host_port().to_string(), "support-bot.staging.example.com:443");
/// assert_eq!(endpoint.path_and_query(), "/api/chat");
/// # Ok::<(), luigi_core::live::endpoint::EndpointError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct Endpoint {
    scheme: EndpointScheme,
    host_port: HostPort,
    path_and_query: String,
}

impl Endpoint {
    /// Returns the scheme.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::endpoint::{Endpoint, EndpointScheme};
    ///
    /// let endpoint: Endpoint = "http://10.0.0.5:8080/chat".parse()?;
    /// assert_eq!(endpoint.scheme(), EndpointScheme::Http);
    /// # Ok::<(), luigi_core::live::endpoint::EndpointError>(())
    /// ```
    #[must_use]
    pub const fn scheme(&self) -> EndpointScheme {
        self.scheme
    }

    /// Returns the host and port the endpoint contacts, with the default port filled in.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::endpoint::Endpoint;
    ///
    /// let endpoint: Endpoint = "http://bot.example.com/chat".parse()?;
    /// assert_eq!(endpoint.host_port().to_string(), "bot.example.com:80");
    /// # Ok::<(), luigi_core::live::endpoint::EndpointError>(())
    /// ```
    #[must_use]
    pub const fn host_port(&self) -> &HostPort {
        &self.host_port
    }

    /// Returns the path and query, always starting with `/`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::endpoint::Endpoint;
    ///
    /// let endpoint: Endpoint = "https://bot.example.com?version=2".parse()?;
    /// assert_eq!(endpoint.path_and_query(), "/?version=2");
    /// # Ok::<(), luigi_core::live::endpoint::EndpointError>(())
    /// ```
    #[must_use]
    pub fn path_and_query(&self) -> &str {
        &self.path_and_query
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let host = self.host_port.host();
        let port = self.host_port.port();
        if port == self.scheme.default_port() {
            write!(
                formatter,
                "{}://{host}{}",
                self.scheme.as_str(),
                self.path_and_query
            )
        } else {
            write!(
                formatter,
                "{}://{host}:{port}{}",
                self.scheme.as_str(),
                self.path_and_query
            )
        }
    }
}

impl FromStr for Endpoint {
    type Err = EndpointError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let input = || text.to_owned();
        if text
            .chars()
            .any(|character| character.is_whitespace() || character.is_control())
        {
            return Err(EndpointError::InvalidCharacter { input: input() });
        }
        let Some((scheme_text, rest)) = text.split_once("://") else {
            return Err(EndpointError::NotAUrl { input: input() });
        };
        let scheme = if scheme_text.eq_ignore_ascii_case("https") {
            EndpointScheme::Https
        } else if scheme_text.eq_ignore_ascii_case("http") {
            EndpointScheme::Http
        } else {
            return Err(EndpointError::UnsupportedScheme { input: input() });
        };
        if rest.contains('#') {
            return Err(EndpointError::Fragment { input: input() });
        }
        let authority_end = rest.find(['/', '?']).unwrap_or(rest.len());
        let (authority, tail) = rest.split_at(authority_end);
        if authority.contains('@') {
            return Err(EndpointError::UserInfo { input: input() });
        }
        let host_port = parse_authority(authority, scheme)?;
        let path_and_query = if tail.starts_with('/') {
            tail.to_owned()
        } else {
            format!("/{tail}")
        };
        Ok(Self {
            scheme,
            host_port,
            path_and_query,
        })
    }
}

/// Parses `host`, `host:port`, `[ipv6]` or `[ipv6]:port`, filling in the default port.
fn parse_authority(authority: &str, scheme: EndpointScheme) -> Result<HostPort, HostParseError> {
    let has_port = if authority.starts_with('[') {
        !authority.ends_with(']')
    } else {
        authority.contains(':')
    };
    if has_port {
        authority.parse()
    } else {
        Host::parse(authority).map(|host| HostPort::new(host, scheme.default_port()))
    }
}

impl TryFrom<String> for Endpoint {
    type Error = EndpointError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<Endpoint> for String {
    fn from(endpoint: Endpoint) -> Self {
        endpoint.to_string()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    type Case<Error> = (&'static str, fn(&Error) -> bool);

    fn endpoint(text: &str) -> Endpoint {
        text.parse().unwrap()
    }

    #[test]
    fn endpoint_when_port_is_missing_uses_the_scheme_default() {
        assert_eq!(
            endpoint("https://a.example/x").host_port().port().get(),
            443
        );
        assert_eq!(endpoint("HTTP://a.example/x").host_port().port().get(), 80);
        assert_eq!(
            endpoint("https://[::1]/x").host_port().to_string(),
            "[::1]:443"
        );
    }

    #[test]
    fn endpoint_when_port_is_given_keeps_it_and_shows_it() {
        let parsed = endpoint("https://[::1]:8443/v1/chat?stream=false");

        assert_eq!(parsed.host_port().to_string(), "[::1]:8443");
        assert_eq!(parsed.path_and_query(), "/v1/chat?stream=false");
        assert_eq!(
            parsed.to_string(),
            "https://[::1]:8443/v1/chat?stream=false"
        );
    }

    #[test]
    fn scheme_when_parsed_matches_the_url() {
        assert_eq!(endpoint("http://a.example/").scheme(), EndpointScheme::Http);
        assert_eq!(
            endpoint("https://a.example/").scheme(),
            EndpointScheme::Https
        );
        assert_eq!(EndpointScheme::Http.as_str(), "http");
    }

    #[test]
    fn non_zero_port_when_zero_falls_back_to_port_one() {
        assert_eq!(non_zero_port(0), NonZeroU16::MIN);
        assert_eq!(non_zero_port(443).get(), 443);
    }

    #[test]
    fn endpoint_when_path_is_empty_uses_the_root() {
        let parsed = endpoint("https://bot.example.com:443");

        assert_eq!(parsed.path_and_query(), "/");
        assert_eq!(parsed.to_string(), "https://bot.example.com/");
    }

    #[test]
    fn endpoint_when_text_is_refused_returns_the_matching_error() {
        let cases: [Case<EndpointError>; 9] = [
            ("bot.example.com/chat", |error| {
                matches!(error, EndpointError::NotAUrl { .. })
            }),
            ("ftp://bot.example.com/", |error| {
                matches!(error, EndpointError::UnsupportedScheme { .. })
            }),
            ("https://bot.example.com/a b", |error| {
                matches!(error, EndpointError::InvalidCharacter { .. })
            }),
            ("https://bot.example.com/\u{7}", |error| {
                matches!(error, EndpointError::InvalidCharacter { .. })
            }),
            ("https://user:pw@bot.example.com/", |error| {
                matches!(error, EndpointError::UserInfo { .. })
            }),
            ("https://bot.example.com/chat#top", |error| {
                matches!(error, EndpointError::Fragment { .. })
            }),
            ("https://bot.example.com:0/", |error| {
                matches!(error, EndpointError::Host(HostParseError::ZeroPort { .. }))
            }),
            ("https://*.example.com/", |error| {
                matches!(error, EndpointError::Host(HostParseError::Wildcard { .. }))
            }),
            ("https:///chat", |error| {
                matches!(error, EndpointError::Host(HostParseError::Empty))
            }),
        ];

        for (text, is_expected) in cases {
            let error = text.parse::<Endpoint>().unwrap_err();
            assert!(is_expected(&error), "{text}: {error:?}");
            assert_ne!(error.to_string(), "");
        }
    }

    #[test]
    fn endpoint_when_serialized_round_trips_as_canonical_text() {
        let json = serde_json::to_string(&endpoint("https://Bot.Example.com:443/chat")).unwrap();

        assert_eq!(json, "\"https://bot.example.com/chat\"");
        assert_eq!(
            serde_json::from_str::<Endpoint>(&json).unwrap(),
            endpoint("https://bot.example.com/chat")
        );
        assert!(serde_json::from_str::<Endpoint>("\"ftp://x.example\"").is_err());
        assert_eq!(
            String::from(endpoint("http://x.example:8080")),
            "http://x.example:8080/"
        );
    }

    proptest! {
        #[test]
        fn endpoint_when_formatted_round_trips(
            is_https in any::<bool>(),
            label in "[a-z][a-z0-9-]{0,8}[a-z0-9]",
            port in proptest::option::of(1_u16..),
            path in "(/[a-z0-9._~-]{0,6}){0,3}(\\?[a-z=&]{0,8})?",
        ) {
            let scheme = if is_https { "https" } else { "http" };
            let port_text = port.map_or_else(String::new, |number| format!(":{number}"));
            let text = format!("{scheme}://{label}.example{port_text}{path}");

            let parsed: Endpoint = text.parse().unwrap();

            prop_assert_eq!(parsed.host_port().host().to_string(), format!("{label}.example"));
            prop_assert_eq!(parsed.to_string().parse::<Endpoint>().unwrap(), parsed);
        }

        #[test]
        fn endpoint_when_parsing_any_text_never_panics(text in "\\PC{0,60}") {
            let _result = text.parse::<Endpoint>();
        }
    }
}
