//! Exact `host:port` destinations (ADR-0061 c, e).
//!
//! In the MVP a destination is an exact `hostname:port`, `ipv4:port` or `[ipv6]:port`.
//! Wildcards, CIDR ranges and a missing or zero port are refused. Host names are stored in
//! lowercase, so matching ignores ASCII case. The last label of a host name must start with a
//! letter: numeric forms such as `2130706433` or `0x7f000001`, which some resolvers read as
//! IP addresses, are refused.

use std::{
    fmt,
    net::{Ipv4Addr, Ipv6Addr},
    num::NonZeroU16,
    str::FromStr,
};

use serde::{Deserialize, Serialize};

/// The longest host name DNS allows, in characters.
const MAX_HOSTNAME_LENGTH: usize = 253;
/// The longest DNS label, in characters.
const MAX_LABEL_LENGTH: usize = 63;

/// Why a host or `host:port` text was refused. Each message says what to write instead.
///
/// # Examples
///
/// ```
/// use luigi_core::live::host::{HostParseError, HostPort};
///
/// let error = "*.example.com:443".parse::<HostPort>().unwrap_err();
/// assert!(matches!(error, HostParseError::Wildcard { .. }));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum HostParseError {
    /// The text is empty.
    #[error("the host is empty; write an exact host name or IP address with its port")]
    Empty,
    /// The text contains a wildcard.
    #[error(
        "{input:?} contains a wildcard; list every exact host name with its port (wildcards wait \
         for Phase 8)"
    )]
    Wildcard {
        /// The refused text.
        input: String,
    },
    /// The text is a CIDR range or contains a path.
    #[error(
        "{input:?} looks like a CIDR range or a URL; list each exact address with its port, such \
         as 10.0.0.5:443 (ranges wait for Phase 8)"
    )]
    Cidr {
        /// The refused text.
        input: String,
    },
    /// The port is missing.
    #[error("{input:?} has no port; add one, such as {input}:443")]
    MissingPort {
        /// The refused text.
        input: String,
    },
    /// The port is not a number from 1 to 65535.
    #[error("{input:?} has an invalid port; use a number from 1 to 65535")]
    InvalidPort {
        /// The refused text.
        input: String,
    },
    /// The port is zero.
    #[error("{input:?} has port 0; use the port the app listens on, from 1 to 65535")]
    ZeroPort {
        /// The refused text.
        input: String,
    },
    /// An IPv6 address without brackets.
    #[error("{input:?} looks like an IPv6 address without brackets; write it as [address]:port")]
    UnbracketedIpv6 {
        /// The refused text.
        input: String,
    },
    /// The text in brackets is not an IPv6 address.
    #[error("{input:?} is not a valid IPv6 address; write it as [address]:port without a zone")]
    InvalidIpv6 {
        /// The refused text.
        input: String,
    },
    /// The text is not a valid host name.
    #[error("{input:?} is not a valid host name: {reason}")]
    InvalidHostname {
        /// The refused text.
        input: String,
        /// What is wrong with it and what to write instead.
        reason: &'static str,
    },
}

/// A host: a lowercase DNS name, an IPv4 address or an IPv6 address.
///
/// # Examples
///
/// ```
/// use luigi_core::live::host::Host;
///
/// assert_eq!(Host::parse("Bot.Example.COM")?.to_string(), "bot.example.com");
/// assert_eq!(Host::parse("[::1]")?.to_string(), "[::1]");
/// # Ok::<(), luigi_core::live::host::HostParseError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Host {
    /// A DNS name, in lowercase.
    Name(String),
    /// An IPv4 address.
    Ipv4(Ipv4Addr),
    /// An IPv6 address.
    Ipv6(Ipv6Addr),
}

impl Host {
    /// Parses a host without a port: a DNS name, an IPv4 address or a bracketed IPv6 address.
    ///
    /// # Errors
    ///
    /// Returns a [`HostParseError`] for wildcards, CIDR ranges, unbracketed IPv6 addresses and
    /// invalid names.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::host::Host;
    ///
    /// assert!(matches!(Host::parse("10.0.0.5")?, Host::Ipv4(_)));
    /// assert!(Host::parse("10.0.0.0/8").is_err());
    /// # Ok::<(), luigi_core::live::host::HostParseError>(())
    /// ```
    pub fn parse(text: &str) -> Result<Self, HostParseError> {
        if text.is_empty() {
            return Err(HostParseError::Empty);
        }
        if text.contains('*') {
            return Err(HostParseError::Wildcard {
                input: text.to_owned(),
            });
        }
        if text.contains('/') {
            return Err(HostParseError::Cidr {
                input: text.to_owned(),
            });
        }
        if let Some(inner) = text
            .strip_prefix('[')
            .and_then(|rest| rest.strip_suffix(']'))
        {
            return inner.parse::<Ipv6Addr>().map(Self::Ipv6).map_err(|_| {
                HostParseError::InvalidIpv6 {
                    input: text.to_owned(),
                }
            });
        }
        if text.contains(':') {
            return Err(HostParseError::UnbracketedIpv6 {
                input: text.to_owned(),
            });
        }
        if let Ok(address) = text.parse::<Ipv4Addr>() {
            return Ok(Self::Ipv4(address));
        }
        validate_hostname(text).map(Self::Name)
    }
}

impl fmt::Display for Host {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Name(name) => formatter.write_str(name),
            Self::Ipv4(address) => write!(formatter, "{address}"),
            Self::Ipv6(address) => write!(formatter, "[{address}]"),
        }
    }
}

/// Checks a DNS name and returns it in lowercase.
fn validate_hostname(text: &str) -> Result<String, HostParseError> {
    let invalid = |reason| HostParseError::InvalidHostname {
        input: text.to_owned(),
        reason,
    };
    let name = text.to_ascii_lowercase();
    if name.len() > MAX_HOSTNAME_LENGTH {
        return Err(invalid("it is longer than 253 characters"));
    }
    if !name.bytes().all(|byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'-' | b'.')
    }) {
        return Err(invalid(
            "use only letters, digits, hyphens and dots (write international names in their \
             xn-- form)",
        ));
    }
    for label in name.split('.') {
        if label.is_empty() || label.len() > MAX_LABEL_LENGTH {
            return Err(invalid(
                "each dot-separated part must have 1 to 63 characters, with no trailing dot",
            ));
        }
        if label.starts_with('-') || label.ends_with('-') {
            return Err(invalid("a part must not start or end with a hyphen"));
        }
    }
    let starts_with_letter = name
        .rsplit('.')
        .next()
        .and_then(|label| label.bytes().next())
        .is_some_and(|byte| byte.is_ascii_lowercase());
    if !starts_with_letter {
        return Err(invalid(
            "the last part must start with a letter; write IP addresses in dotted form, such as \
             10.0.0.5",
        ));
    }
    Ok(name)
}

/// Parses a port: digits only, from 1 to 65535.
fn parse_port(port_text: &str, input: &str) -> Result<NonZeroU16, HostParseError> {
    if port_text.is_empty() || !port_text.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(HostParseError::InvalidPort {
            input: input.to_owned(),
        });
    }
    let port = port_text
        .parse::<u16>()
        .map_err(|_| HostParseError::InvalidPort {
            input: input.to_owned(),
        })?;
    NonZeroU16::new(port).ok_or_else(|| HostParseError::ZeroPort {
        input: input.to_owned(),
    })
}

/// Splits `host:port` or `[ipv6]:port` into the host text (brackets kept) and the port text.
fn split_host_and_port(text: &str) -> Result<(String, &str), HostParseError> {
    if text.starts_with('[') {
        let Some((inside, after)) = text.split_once(']') else {
            return Err(HostParseError::InvalidIpv6 {
                input: text.to_owned(),
            });
        };
        return match after.strip_prefix(':') {
            Some(port_text) => Ok((format!("{inside}]"), port_text)),
            None if after.is_empty() => Err(HostParseError::MissingPort {
                input: text.to_owned(),
            }),
            None => Err(HostParseError::InvalidPort {
                input: text.to_owned(),
            }),
        };
    }
    match text.rsplit_once(':') {
        Some((host_text, _)) if host_text.contains(':') => Err(HostParseError::UnbracketedIpv6 {
            input: text.to_owned(),
        }),
        Some((host_text, port_text)) => Ok((host_text.to_owned(), port_text)),
        None => Err(HostParseError::MissingPort {
            input: text.to_owned(),
        }),
    }
}

/// An exact destination: a host and a port.
///
/// It is written `hostname:port`, `ipv4:port` or `[ipv6]:port`, and serializes as that text.
///
/// # Examples
///
/// ```
/// use luigi_core::live::host::HostPort;
///
/// let destination: HostPort = "Support-Bot.staging.example.com:443".parse()?;
/// assert_eq!(destination.to_string(), "support-bot.staging.example.com:443");
/// assert_eq!(destination.port().get(), 443);
/// assert!("support-bot.staging.example.com".parse::<HostPort>().is_err());
/// # Ok::<(), luigi_core::live::host::HostParseError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct HostPort {
    host: Host,
    port: NonZeroU16,
}

impl HostPort {
    /// Builds a destination from a host and a port.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::{net::Ipv4Addr, num::NonZeroU16};
    ///
    /// use luigi_core::live::host::{Host, HostPort};
    ///
    /// let port = NonZeroU16::new(8443).ok_or("zero")?;
    /// let destination = HostPort::new(Host::Ipv4(Ipv4Addr::LOCALHOST), port);
    /// assert_eq!(destination.to_string(), "127.0.0.1:8443");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub const fn new(host: Host, port: NonZeroU16) -> Self {
        Self { host, port }
    }

    /// Returns the host.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::host::{Host, HostPort};
    ///
    /// let destination: HostPort = "[::1]:443".parse()?;
    /// assert!(matches!(destination.host(), Host::Ipv6(_)));
    /// # Ok::<(), luigi_core::live::host::HostParseError>(())
    /// ```
    #[must_use]
    pub const fn host(&self) -> &Host {
        &self.host
    }

    /// Returns the port.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::host::HostPort;
    ///
    /// assert_eq!("10.0.0.5:8080".parse::<HostPort>()?.port().get(), 8080);
    /// # Ok::<(), luigi_core::live::host::HostParseError>(())
    /// ```
    #[must_use]
    pub const fn port(&self) -> NonZeroU16 {
        self.port
    }
}

impl fmt::Display for HostPort {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}:{}", self.host, self.port)
    }
}

impl FromStr for HostPort {
    type Err = HostParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        if text.is_empty() {
            return Err(HostParseError::Empty);
        }
        if text.contains('*') {
            return Err(HostParseError::Wildcard {
                input: text.to_owned(),
            });
        }
        if text.contains('/') {
            return Err(HostParseError::Cidr {
                input: text.to_owned(),
            });
        }
        let (host_text, port_text) = split_host_and_port(text)?;
        let host = Host::parse(&host_text)?;
        let port = parse_port(port_text, text)?;
        Ok(Self { host, port })
    }
}

impl TryFrom<String> for HostPort {
    type Error = HostParseError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<HostPort> for String {
    fn from(destination: HostPort) -> Self {
        destination.to_string()
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    type Case = (&'static str, fn(&HostParseError) -> bool);

    fn destination(text: &str) -> HostPort {
        text.parse().unwrap()
    }

    #[test]
    fn host_port_when_name_has_upper_case_is_stored_in_lower_case() {
        assert_eq!(
            destination("Bot.Example.COM:443").to_string(),
            "bot.example.com:443"
        );
    }

    #[test]
    fn host_port_when_ip_forms_are_valid_parses_them() {
        let ipv4 = destination("10.0.0.5:8080");
        let ipv6 = destination("[2001:db8::1]:443");

        assert_eq!(ipv4.host(), &Host::Ipv4(Ipv4Addr::new(10, 0, 0, 5)));
        assert_eq!(ipv4.port().get(), 8080);
        assert_eq!(ipv6.to_string(), "[2001:db8::1]:443");
        assert_eq!(destination("localhost:1").to_string(), "localhost:1");
    }

    #[test]
    fn host_port_when_text_is_refused_returns_the_matching_error() {
        let cases: [Case; 18] = [
            ("", |error| matches!(error, HostParseError::Empty)),
            ("*.example.com:443", |error| {
                matches!(error, HostParseError::Wildcard { .. })
            }),
            ("10.0.0.0/8", |error| {
                matches!(error, HostParseError::Cidr { .. })
            }),
            ("example.com", |error| {
                matches!(error, HostParseError::MissingPort { .. })
            }),
            ("[::1]", |error| {
                matches!(error, HostParseError::MissingPort { .. })
            }),
            ("[::1]x", |error| {
                matches!(error, HostParseError::InvalidPort { .. })
            }),
            ("[::1:443", |error| {
                matches!(error, HostParseError::InvalidIpv6 { .. })
            }),
            ("[fe80::1%eth0]:443", |error| {
                matches!(error, HostParseError::InvalidIpv6 { .. })
            }),
            ("::1:443", |error| {
                matches!(error, HostParseError::UnbracketedIpv6 { .. })
            }),
            ("example.com:0", |error| {
                matches!(error, HostParseError::ZeroPort { .. })
            }),
            ("example.com:", |error| {
                matches!(error, HostParseError::InvalidPort { .. })
            }),
            ("example.com:+80", |error| {
                matches!(error, HostParseError::InvalidPort { .. })
            }),
            ("example.com:70000", |error| {
                matches!(error, HostParseError::InvalidPort { .. })
            }),
            (":443", |error| matches!(error, HostParseError::Empty)),
            ("2130706433:443", |error| {
                matches!(error, HostParseError::InvalidHostname { .. })
            }),
            ("0x7f000001:80", |error| {
                matches!(error, HostParseError::InvalidHostname { .. })
            }),
            ("bad_name.example.com:443", |error| {
                matches!(error, HostParseError::InvalidHostname { .. })
            }),
            ("example.com.:443", |error| {
                matches!(error, HostParseError::InvalidHostname { .. })
            }),
        ];

        for (text, is_expected) in cases {
            let error = text.parse::<HostPort>().unwrap_err();
            assert!(is_expected(&error), "{text}: {error:?}");
            assert_ne!(error.to_string(), "");
        }
    }

    #[test]
    fn host_parse_when_name_breaks_a_label_rule_returns_invalid_hostname() {
        let long_label = "a".repeat(64);
        let long_name = format!("{}.com", "a.".repeat(130));
        for text in [
            "-bad.example.com",
            "bad-.example.com",
            long_label.as_str(),
            long_name.as_str(),
            "bücher.example",
        ] {
            assert!(
                matches!(
                    Host::parse(text),
                    Err(HostParseError::InvalidHostname { .. })
                ),
                "{text}"
            );
        }
    }

    #[test]
    fn host_port_parse_when_ipv6_has_no_brackets_returns_unbracketed_ipv6() {
        let error = "fd00::1:443".parse::<HostPort>().unwrap_err();

        assert_eq!(
            error,
            HostParseError::UnbracketedIpv6 {
                input: "fd00::1:443".to_owned()
            }
        );
    }

    #[test]
    fn host_parse_when_name_and_label_are_at_their_limits_accepts_them() {
        let label = "a".repeat(63);
        let name = format!("{label}.{label}.{label}.{}", "a".repeat(61));

        assert_eq!(name.len(), 253);
        assert!(Host::parse(&name).is_ok());
        assert!(Host::parse(&label).is_ok());
    }

    #[test]
    fn host_parse_when_name_is_one_over_the_limit_says_it_is_too_long() {
        let label = "a".repeat(63);
        let name = format!("{label}.{label}.{label}.{}", "a".repeat(62));

        let error = Host::parse(&name).unwrap_err();

        assert_eq!(name.len(), 254);
        assert!(
            matches!(
                &error,
                HostParseError::InvalidHostname { reason, .. }
                    if *reason == "it is longer than 253 characters"
            ),
            "{error:?}"
        );
    }

    #[test]
    fn host_parse_when_text_is_refused_returns_the_matching_error() {
        assert_eq!(Host::parse(""), Err(HostParseError::Empty));
        assert!(matches!(
            Host::parse("*.example.com"),
            Err(HostParseError::Wildcard { .. })
        ));
        assert!(matches!(
            Host::parse("10.0.0.0/8"),
            Err(HostParseError::Cidr { .. })
        ));
        assert!(matches!(
            Host::parse("::1"),
            Err(HostParseError::UnbracketedIpv6 { .. })
        ));
    }

    #[test]
    fn host_port_when_serialized_round_trips_as_text() {
        let json = serde_json::to_string(&destination("[::1]:8443")).unwrap();

        assert_eq!(json, "\"[::1]:8443\"");
        assert_eq!(
            serde_json::from_str::<HostPort>(&json).unwrap(),
            destination("[::1]:8443")
        );
        assert!(serde_json::from_str::<HostPort>("\"example.com\"").is_err());
        assert_eq!(String::from(destination("a.example:1")), "a.example:1");
    }

    #[test]
    fn host_port_new_when_built_from_parts_matches_the_parsed_form() {
        let built = HostPort::new(
            Host::Name("api.example.com".to_owned()),
            NonZeroU16::new(443).unwrap(),
        );

        assert_eq!(built, destination("api.example.com:443"));
    }

    proptest! {
        #[test]
        fn host_port_when_name_and_port_are_valid_round_trips(
            labels in proptest::collection::vec("[a-z][a-z0-9]{0,10}", 1..4),
            port in 1_u16..,
        ) {
            let text = format!("{}:{port}", labels.join("."));

            let parsed: HostPort = text.parse().unwrap();

            prop_assert_eq!(parsed.to_string(), text);
            prop_assert_eq!(parsed.port().get(), port);
        }

        #[test]
        fn host_port_when_ip_addresses_are_formatted_round_trips(
            ipv4 in any::<[u8; 4]>(),
            ipv6 in any::<[u16; 8]>(),
            port in 1_u16..,
        ) {
            let first = HostPort::new(Host::Ipv4(Ipv4Addr::from(ipv4)), NonZeroU16::new(port).unwrap());
            let second = HostPort::new(Host::Ipv6(Ipv6Addr::from(ipv6)), NonZeroU16::new(port).unwrap());

            prop_assert_eq!(first.to_string().parse::<HostPort>().unwrap(), first);
            prop_assert_eq!(second.to_string().parse::<HostPort>().unwrap(), second);
        }

        #[test]
        fn host_port_when_text_has_a_wildcard_or_slash_is_always_refused(
            prefix in "[a-z.]{0,8}",
            marker in prop_oneof![Just('*'), Just('/')],
            suffix in "[a-z0-9.:]{0,8}",
        ) {
            let text = format!("{prefix}{marker}{suffix}");

            let error = text.parse::<HostPort>().unwrap_err();

            let is_refused_as_range =
                matches!(error, HostParseError::Wildcard { .. } | HostParseError::Cidr { .. });
            prop_assert!(is_refused_as_range);
        }

        #[test]
        fn host_port_when_parsing_any_text_never_panics(text in "\\PC{0,40}") {
            let _result = text.parse::<HostPort>();
        }
    }
}
