//! Live-mode building blocks for runs against the team's real LLM apps (ADR-0048, ADR-0061).
//!
//! The live adapter is built from these modules:
//!
//! - [`egress`]: the only way live traffic leaves Luigi (ADR-0061 e). [`egress::EgressClient`]
//!   sends one HTTP request and enforces, before any byte is sent:
//!   - the scheme is `https`, unless the scope entry allows plain `http`;
//!   - the `host:port` is listed in the scope entry;
//!   - every address the name resolves to is public, unless the entry allows private networks;
//!     cloud metadata addresses, unspecified, broadcast, multicast and reserved addresses are
//!     always refused;
//!   - the connection goes to the address that was checked, so a second DNS answer cannot change
//!     the destination;
//!   - TLS uses rustls (ring) with the operating system trust store plus optional private roots,
//!     and verifies the certificate for the requested host name.
//!
//!   Redirects are never followed, proxy environment variables are never read, and connect time,
//!   total time and response size are bounded. Clippy's `disallowed_methods` and
//!   `disallowed_types` (crate `clippy.toml`) forbid every other socket or HTTP client in this
//!   crate.
//! - [`secret`]: credentials (ADR-0061 f). [`secret::Credential`] implements neither `Debug` nor
//!   `Display` and is zeroized on drop. Credentials come from environment variables or the OS
//!   keychain, and [`secret::redact_credentials`] removes them from reply text before it is
//!   stored.
//! - [`evidence_cipher`]: live evidence at rest (ADR-0061 j). XChaCha20-Poly1305 with a 256-bit
//!   key, a key id in every sealed value for rotation, and the attempt id as associated data.
//!   [`evidence_cipher::EvidenceSealer`] is the engine's sealing seam (ADR-0062).
//! - [`connector`]: the three request shapes (`openai-compatible`, `anthropic-messages`,
//!   `http-json`) that turn a conversation into one request and a reply into text, tool calls and
//!   token usage. Every reply and error excerpt is redacted and typed as untrusted text.
//! - [`pacing`]: [`pacing::RequestPacer`], the shared limiter that keeps one run under its
//!   `requests_per_second`.
//! - [`target`]: [`target::LiveLlmAppTarget`], the engine's execution target for a real LLM app.
//!   It does no network I/O to create, boot or start an instance, checks the scope window again
//!   on every `create`, sends the probe's chat turns, and seeds and rolls back the reversible
//!   plans' test items.
//! - [`seeding`]: [`seeding::Seeder`] sends the `[seeding]` requests, and
//!   [`seeding::RollbackJournal`] is the write-ahead record that every seeded item is written to
//!   before it is sent and that marks its rollback verified or failed (ADR-0061 h).
//!
//! No error of this crate contains a credential, a header value or a body.
#![forbid(unsafe_code)]
#![deny(clippy::disallowed_methods, clippy::disallowed_types)]

pub mod connector;
pub mod egress;
pub mod evidence_cipher;
pub mod pacing;
pub mod retry_after;
pub mod secret;
pub mod seeding;
pub mod target;

#[cfg(test)]
mod test_tls;

/// Returns the Cargo package name of this crate.
///
/// # Examples
///
/// ```
/// assert_eq!(luigi_live::crate_name(), "luigi-live");
/// ```
#[must_use]
pub const fn crate_name() -> &'static str {
    env!("CARGO_PKG_NAME")
}

#[cfg(test)]
mod tests {
    use super::crate_name;

    #[test]
    fn crate_name_when_called_returns_package_name() {
        // Arrange
        let expected = "luigi-live";

        // Act
        let actual = crate_name();

        // Assert
        assert_eq!(actual, expected);
    }
}
