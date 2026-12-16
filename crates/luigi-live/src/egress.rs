//! The egress client: the only way live traffic leaves Luigi (ADR-0061 e).
//!
//! Build an [`EgressPolicy`] from the scope entry, pick a [`resolver`], and send requests with
//! [`EgressClient::send`]. The order of checks for each request is:
//!
//! 1. the URL is absolute, has no user info, and its scheme is `https` (or `http` when the policy
//!    allows plain HTTP);
//! 2. the `host:port` is in the policy, else [`EgressError::HostNotInScope`] or
//!    [`EgressError::PortNotInScope`];
//! 3. the name is resolved once, and **every** address is classified with
//!    [`address::classify_address`]; one refused address refuses the request;
//! 4. the connector connects to a checked address, with a connect timeout, then runs TLS with SNI
//!    and certificate verification for the host name;
//! 5. the response is read up to the body limit; a 3xx status is [`EgressError::Redirect`].
//!
//! Proxy settings (`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`) are never read: nothing in this crate
//! looks at the environment for networking, and the request is always sent in origin form
//! straight to the checked address.

pub mod address;
pub mod client;
mod connector;
pub mod error;
pub mod policy;
pub mod resolver;
mod tls;

#[cfg(test)]
pub(crate) use self::tls::ring_provider;
pub use self::{
    client::{EgressClient, EgressLimits, EgressResponse},
    error::{EgressError, EgressSetupError},
    policy::{AllowedEndpoint, EgressPolicy, EgressPolicySettings, PolicyError},
    resolver::{EgressResolver, ResolveError, StaticResolver, SystemResolver},
};
