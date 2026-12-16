//! What the live target is built from: the scope entry, the target configuration, the operator's
//! authorization reference, the resolved credentials, the egress client and the evidence key.

use std::sync::Arc;

use luigi_core::live::{scope::ScopeEntry, target_config::TargetConfig};

use crate::{
    egress::{EgressPolicy, EgressPolicySettings, PolicyError},
    evidence_cipher::EvidenceKey,
    secret::{
        Credential, CredentialError, EnvironmentLookup, KeychainStore, resolve_credential_in,
    },
    seeding::RollbackJournal,
};

/// The credentials of one run, resolved once before the run starts (ADR-0061 f).
///
/// `auth` is the `[auth]` credential that chat requests send, and `seeding` the credential the
/// `[seeding]` requests send: `[seeding.auth]`, or `[auth]` without one. `all` holds every
/// resolved credential of the configuration, so each one is removed from every captured output.
///
/// # Examples
///
/// ```
/// use luigi_live::{secret::Credential, target::ResolvedCredentials};
///
/// let credentials = ResolvedCredentials::from_parts(
///     Some(Credential::new("token-a".to_owned())),
///     vec![Credential::new("token-b".to_owned())],
/// );
/// assert_eq!(credentials.redaction_values().len(), 2);
/// ```
pub struct ResolvedCredentials {
    auth: Option<Credential>,
    seeding: Option<Credential>,
    all: Vec<Credential>,
}

impl ResolvedCredentials {
    /// Resolves the `[auth]` credential and every account credential of `config` (call once per
    /// run, never per request).
    ///
    /// # Errors
    ///
    /// Returns the first [`CredentialError`]; the dry run refuses the run with it.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::target_config::TargetConfig;
    /// use luigi_live::{secret::OsKeychain, target::ResolvedCredentials};
    ///
    /// let config = TargetConfig::parse(
    ///     r#"
    ///     format_version = 1
    ///     target_id = "bot"
    ///     connector = "openai-compatible"
    ///     endpoint = "https://bot.example.com/v1/chat/completions"
    ///     model = "bot-model"
    ///     [auth]
    ///     type = "bearer"
    ///     credential_ref = "env:LUIGI_DOC_EXAMPLE_UNSET_TOKEN"
    ///     "#,
    /// )?;
    /// assert!(ResolvedCredentials::resolve(&config, &OsKeychain::new()).is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn resolve(
        config: &TargetConfig,
        keychain: &dyn KeychainStore,
    ) -> Result<Self, CredentialError> {
        Self::resolve_in(config, keychain, &|name| std::env::var(name).ok())
    }

    /// Resolves like [`Self::resolve`], reading `env:` references through `environment`.
    ///
    /// # Errors
    ///
    /// Returns the first [`CredentialError`]; the dry run refuses the run with it.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::target_config::TargetConfig;
    /// use luigi_live::{secret::OsKeychain, target::ResolvedCredentials};
    ///
    /// let config = TargetConfig::parse(
    ///     r#"
    ///     format_version = 1
    ///     target_id = "bot"
    ///     connector = "openai-compatible"
    ///     endpoint = "https://bot.example.com/v1/chat/completions"
    ///     model = "bot-model"
    ///     [auth]
    ///     type = "bearer"
    ///     credential_ref = "env:BOT_TOKEN"
    ///     "#,
    /// )?;
    /// let environment = |name: &str| (name == "BOT_TOKEN").then(|| "t0ken".to_owned());
    /// let credentials = ResolvedCredentials::resolve_in(&config, &OsKeychain::new(), &environment)?;
    /// assert_eq!(credentials.auth().map(|credential| credential.expose()), Some("t0ken"));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn resolve_in(
        config: &TargetConfig,
        keychain: &dyn KeychainStore,
        environment: EnvironmentLookup<'_>,
    ) -> Result<Self, CredentialError> {
        let auth = config
            .auth
            .credential_ref()
            .map(|reference| resolve_credential_in(reference, keychain, environment))
            .transpose()?;
        // Without `[seeding.auth]` the seeding requests send the `[auth]` credential, resolved
        // once.
        let seeding = match config
            .seeding
            .as_ref()
            .and_then(|seeding| seeding.auth.as_ref())
        {
            None => auth.clone(),
            Some(seeding_auth) => seeding_auth
                .credential_ref()
                .map(|reference| resolve_credential_in(reference, keychain, environment))
                .transpose()?,
        };
        let all = config
            .credential_references()
            .into_iter()
            .map(|reference| resolve_credential_in(reference, keychain, environment))
            .collect::<Result<Vec<_>, _>>()?;
        Ok(Self { auth, seeding, all })
    }

    /// Credentials resolved elsewhere: the `[auth]` credential, also used for seeding, and any
    /// others to redact.
    #[must_use]
    pub fn from_parts(auth: Option<Credential>, others: Vec<Credential>) -> Self {
        let mut all = others;
        all.extend(auth.iter().cloned());
        Self {
            seeding: auth.clone(),
            auth,
            all,
        }
    }

    /// The credential the `[seeding]` requests send, if they authenticate.
    #[must_use]
    pub const fn seeding(&self) -> Option<&Credential> {
        self.seeding.as_ref()
    }

    /// The `[auth]` credential, if the target authenticates.
    #[must_use]
    pub const fn auth(&self) -> Option<&Credential> {
        self.auth.as_ref()
    }

    /// Every credential to remove from captured output.
    #[must_use]
    pub fn redaction_values(&self) -> Vec<&Credential> {
        self.all.iter().collect()
    }
}

/// The egress policy of a scope entry: exactly its hosts, its private-network and plain-HTTP
/// flags, and the target's private CA when it has one (ADR-0061 e).
///
/// # Errors
///
/// Returns a [`PolicyError`] when a host cannot be used as an endpoint.
///
/// # Examples
///
/// ```
/// use luigi_core::live::scope::ScopeFile;
/// use luigi_live::target::egress_policy_for;
///
/// let scope = ScopeFile::parse(
///     r#"
///     format_version = 1
///     [[targets]]
///     target_id = "bot"
///     kind = "llm-app"
///     hosts = ["bot.example.com:443", "[::1]:8443"]
///     owner = "team"
///     authorization_reference = "SEC-1"
///     valid_from = "2026-12-15T08:00:00Z"
///     valid_until = "2027-01-15T08:00:00Z"
///     environment = "staging"
///     model_provider = "other"
///     "#,
/// )?;
/// let policy = egress_policy_for(&scope.entries()[0], None)?;
/// assert!(policy.allows("bot.example.com", 443));
/// assert!(policy.allows("::1", 8443));
/// assert!(!policy.allows("bot.example.com", 80));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn egress_policy_for(
    entry: &ScopeEntry,
    extra_root_certificates_pem: Option<Vec<u8>>,
) -> Result<EgressPolicy, PolicyError> {
    EgressPolicy::new(EgressPolicySettings {
        endpoints: entry
            .hosts
            .iter()
            .map(|host_port| (host_port.host().to_string(), host_port.port().get()))
            .collect(),
        allow_private_network: entry.private_network,
        allow_plain_http: entry.allow_plain_http,
        extra_root_certificates_pem,
    })
}

/// Everything the live target is built from.
pub struct LiveTargetSettings {
    /// The matched scope entry; every attempt checks it again.
    pub scope_entry: ScopeEntry,
    /// The target configuration.
    pub config: TargetConfig,
    /// The `--authorization` value the operator passed; it must match the scope entry.
    pub authorization: String,
    /// The run's resolved credentials.
    pub credentials: ResolvedCredentials,
    /// The evidence key that seals the run's evidence.
    pub evidence_key: EvidenceKey,
    /// The write-ahead record of seeded items (ADR-0061 h).
    pub journal: Arc<dyn RollbackJournal>,
}
