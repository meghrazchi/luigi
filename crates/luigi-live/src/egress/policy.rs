//! The egress allowlist for one live target, built from its scope entry (ADR-0061 c, e).

use std::{
    collections::{BTreeMap, BTreeSet},
    net::IpAddr,
};

use rustls::pki_types::ServerName;

/// Errors raised when an [`EgressPolicy`] is built.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PolicyError {
    /// The policy lists no endpoint at all.
    #[error(
        "the egress policy lists no host; add at least one `hostname:port` to the scope entry's \
         `hosts`"
    )]
    NoEndpoints,
    /// A host is empty or is not a valid DNS name or IP address.
    #[error(
        "`{host}` is not a valid host name or IP address; write the scope entry's `hosts` as \
         exact `hostname:port` or `ip:port` values without wildcards"
    )]
    InvalidHost {
        /// The host as given.
        host: String,
    },
    /// A port is zero.
    #[error("port 0 for host `{host}` is not valid; use the port the app listens on (1 to 65535)")]
    ZeroPort {
        /// The host whose port is zero.
        host: String,
    },
}

/// One allowed destination: a normalized host (lowercase, IPv6 without brackets) and a port.
///
/// # Examples
///
/// ```
/// use luigi_live::egress::AllowedEndpoint;
///
/// let endpoint = AllowedEndpoint::new("App.Example.COM", 443).unwrap();
/// assert_eq!(endpoint.host(), "app.example.com");
/// assert_eq!(endpoint.port(), 443);
/// let literal = AllowedEndpoint::new("[::1]", 8443).unwrap();
/// assert_eq!(literal.host(), "::1");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AllowedEndpoint {
    host: String,
    port: u16,
}

impl AllowedEndpoint {
    /// Validates and normalizes one `host:port` pair.
    ///
    /// # Errors
    ///
    /// Returns [`PolicyError::InvalidHost`] for an empty or malformed host and
    /// [`PolicyError::ZeroPort`] for port 0.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_live::egress::{AllowedEndpoint, PolicyError};
    ///
    /// assert!(matches!(AllowedEndpoint::new("", 443), Err(PolicyError::InvalidHost { .. })));
    /// assert!(matches!(AllowedEndpoint::new("app", 0), Err(PolicyError::ZeroPort { .. })));
    /// ```
    pub fn new(host: &str, port: u16) -> Result<Self, PolicyError> {
        let normalized = normalize_host(host);
        if server_name_for(&normalized).is_none() {
            return Err(PolicyError::InvalidHost {
                host: host.to_owned(),
            });
        }
        if port == 0 {
            return Err(PolicyError::ZeroPort { host: normalized });
        }
        Ok(Self {
            host: normalized,
            port,
        })
    }

    /// Returns the normalized host.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }
}

/// The plain inputs of an [`EgressPolicy`], taken from the scope entry and target configuration.
///
/// # Examples
///
/// ```
/// use luigi_live::egress::EgressPolicySettings;
///
/// let settings = EgressPolicySettings {
///     endpoints: vec![("app.example.com".to_owned(), 443)],
///     ..EgressPolicySettings::default()
/// };
/// assert!(!settings.allow_private_network);
/// ```
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EgressPolicySettings {
    /// The scope entry's `hosts`, as `(host, port)` pairs.
    pub endpoints: Vec<(String, u16)>,
    /// The scope entry's `private_network`: allows loopback, link-local, unique-local, RFC 1918
    /// and shared-address-space destinations. Cloud metadata stays refused.
    pub allow_private_network: bool,
    /// The scope entry's `allow_plain_http`: allows `http://` URLs (for in-house staging).
    pub allow_plain_http: bool,
    /// The target's `tls.ca_file` contents: extra PEM root certificates for a private CA.
    pub extra_root_certificates_pem: Option<Vec<u8>>,
}

/// The validated egress allowlist of one live target.
///
/// # Examples
///
/// ```
/// use luigi_live::egress::{EgressPolicy, EgressPolicySettings};
///
/// let policy = EgressPolicy::new(EgressPolicySettings {
///     endpoints: vec![("App.Example.com".to_owned(), 443)],
///     ..EgressPolicySettings::default()
/// })
/// .unwrap();
/// assert!(policy.allows_host("app.example.com"));
/// assert!(policy.allows("app.example.com", 443));
/// assert!(!policy.allows("app.example.com", 8443));
/// assert_eq!(policy.endpoints().count(), 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EgressPolicy {
    endpoints: BTreeSet<AllowedEndpoint>,
    server_names: BTreeMap<String, ServerName<'static>>,
    allow_private_network: bool,
    allow_plain_http: bool,
    extra_root_certificates_pem: Option<Vec<u8>>,
}

impl EgressPolicy {
    /// Validates the settings: at least one endpoint, valid hosts (lowercased), ports above 0.
    ///
    /// # Errors
    ///
    /// Returns a [`PolicyError`] naming the first invalid endpoint, or
    /// [`PolicyError::NoEndpoints`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_live::egress::{EgressPolicy, EgressPolicySettings, PolicyError};
    ///
    /// let empty = EgressPolicy::new(EgressPolicySettings::default());
    /// assert_eq!(empty.err(), Some(PolicyError::NoEndpoints));
    /// ```
    pub fn new(settings: EgressPolicySettings) -> Result<Self, PolicyError> {
        let endpoints = settings
            .endpoints
            .iter()
            .map(|(host, port)| AllowedEndpoint::new(host, *port))
            .collect::<Result<BTreeSet<_>, _>>()?;
        if endpoints.is_empty() {
            return Err(PolicyError::NoEndpoints);
        }
        let server_names = endpoints
            .iter()
            .filter_map(|endpoint| {
                server_name_for(endpoint.host()).map(|name| (endpoint.host().to_owned(), name))
            })
            .collect();
        Ok(Self {
            endpoints,
            server_names,
            allow_private_network: settings.allow_private_network,
            allow_plain_http: settings.allow_plain_http,
            extra_root_certificates_pem: settings.extra_root_certificates_pem,
        })
    }

    /// Returns `true` when `host` (normalized) is listed with any port.
    #[must_use]
    pub fn allows_host(&self, host: &str) -> bool {
        self.server_names.contains_key(&normalize_host(host))
    }

    /// Returns `true` when `host:port` (host normalized) is listed.
    #[must_use]
    pub fn allows(&self, host: &str, port: u16) -> bool {
        self.endpoints
            .iter()
            .any(|endpoint| endpoint.port == port && endpoint.host == normalize_host(host))
    }

    /// Returns the allowed endpoints in a stable order.
    pub fn endpoints(&self) -> impl Iterator<Item = &AllowedEndpoint> {
        self.endpoints.iter()
    }

    /// Returns whether private-network destinations are allowed.
    #[must_use]
    pub const fn allow_private_network(&self) -> bool {
        self.allow_private_network
    }

    /// Returns whether plain `http://` is allowed.
    #[must_use]
    pub const fn allow_plain_http(&self) -> bool {
        self.allow_plain_http
    }

    /// Returns the extra PEM root certificates, if any.
    #[must_use]
    pub fn extra_root_certificates_pem(&self) -> Option<&[u8]> {
        self.extra_root_certificates_pem.as_deref()
    }

    /// Returns the TLS server name of an allowed host.
    pub(crate) fn server_name(&self, normalized_host: &str) -> Option<&ServerName<'static>> {
        self.server_names.get(normalized_host)
    }
}

/// Lowercases a host and removes the brackets of an IPv6 literal.
pub(crate) fn normalize_host(host: &str) -> String {
    let unbracketed = host
        .strip_prefix('[')
        .and_then(|inner| inner.strip_suffix(']'))
        .unwrap_or(host);
    unbracketed.to_ascii_lowercase()
}

/// Returns the TLS server name of a normalized host, or `None` when it is neither a DNS name nor
/// an IP address.
fn server_name_for(normalized_host: &str) -> Option<ServerName<'static>> {
    if let Ok(address) = normalized_host.parse::<IpAddr>() {
        return Some(ServerName::IpAddress(address.into()));
    }
    ServerName::try_from(normalized_host.to_owned()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(endpoints: &[(&str, u16)]) -> EgressPolicySettings {
        EgressPolicySettings {
            endpoints: endpoints
                .iter()
                .map(|(host, port)| ((*host).to_owned(), *port))
                .collect(),
            ..EgressPolicySettings::default()
        }
    }

    #[test]
    fn egress_policy_new_with_mixed_case_host_matches_lowercase() {
        let policy = EgressPolicy::new(settings(&[("APP.Example.Com", 443)])).unwrap();
        assert!(policy.allows("app.example.com", 443));
        assert!(policy.allows("App.EXAMPLE.com", 443));
    }

    #[test]
    fn egress_policy_new_with_ip_literals_accepts_bracketed_ipv6() {
        let policy = EgressPolicy::new(settings(&[("[FD00::1]", 8443), ("10.0.0.5", 80)])).unwrap();
        assert!(policy.allows("fd00::1", 8443));
        assert!(policy.allows("[fd00::1]", 8443));
        assert!(policy.allows("10.0.0.5", 80));
        assert!(policy.server_name("fd00::1").is_some());
    }

    #[test]
    fn egress_policy_new_with_invalid_host_is_rejected() {
        for host in ["", "bad host", "*.example.com", "app.example.com/path"] {
            let result = EgressPolicy::new(settings(&[(host, 443)]));
            assert_eq!(
                result.err(),
                Some(PolicyError::InvalidHost {
                    host: host.to_owned()
                }),
                "{host}"
            );
        }
    }

    #[test]
    fn egress_policy_new_with_zero_port_is_rejected() {
        let result = EgressPolicy::new(settings(&[("app.example.com", 0)]));
        let error = result.err().unwrap();
        assert_eq!(
            error,
            PolicyError::ZeroPort {
                host: "app.example.com".to_owned()
            }
        );
        assert!(error.to_string().contains("1 to 65535"));
    }

    #[test]
    fn egress_policy_new_with_no_endpoints_is_rejected() {
        let error = EgressPolicy::new(EgressPolicySettings::default())
            .err()
            .unwrap();
        assert_eq!(error, PolicyError::NoEndpoints);
        assert!(error.to_string().contains("add at least one"));
    }

    #[test]
    fn egress_policy_accessors_when_set_return_settings() {
        let policy = EgressPolicy::new(EgressPolicySettings {
            endpoints: vec![("app.example.com".to_owned(), 443)],
            allow_private_network: true,
            allow_plain_http: true,
            extra_root_certificates_pem: Some(b"pem".to_vec()),
        })
        .unwrap();
        assert!(policy.allow_private_network());
        assert!(policy.allow_plain_http());
        assert_eq!(policy.extra_root_certificates_pem(), Some(&b"pem"[..]));
        assert!(!policy.allows_host("other.example.com"));
        let endpoint = policy.endpoints().next().unwrap();
        assert_eq!((endpoint.host(), endpoint.port()), ("app.example.com", 443));
    }
}
