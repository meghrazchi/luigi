//! Why a live action was refused or failed. Every message says what to fix, and none contains a
//! credential, an evidence key or the scope entry's expected authorization reference.

use luigi_core::{
    execution::mode::ExecutionModeError,
    live::{scope::ScopeFileError, target_config::TargetConfigError},
    primitives::ids::TargetId,
    scenarios::safety::SafetyViolation,
};
use luigi_live::{
    egress::{EgressSetupError, PolicyError},
    secret::CredentialError,
    target::LiveTargetError,
};

use super::{
    config_file::ConfigFileError,
    evidence_keys::{EVIDENCE_KEY_REF_VARIABLE, EvidenceKeyRefError},
};
use crate::{planning::live::describe_violations, running::RunError};

/// The guide every live refusal points to.
pub const LIVE_GUIDE: &str = "docs/guides/testing-real-llm-apps.md";

/// Why a live action was refused or failed.
#[derive(Debug, thiserror::Error)]
pub enum LiveError {
    /// A setting asks for live mode, or names an invalid mode.
    #[error("{0}")]
    Mode(#[source] ExecutionModeError),
    /// The config file could not be used.
    #[error(transparent)]
    ConfigFile(ConfigFileError),
    /// A live run needs `--target`.
    #[error(
        "a live run needs --target <TARGET-ID>: the app's entry in the scope file and its \
         configuration in the targets folder; see {LIVE_GUIDE}"
    )]
    MissingTarget,
    /// The scope file could not be read.
    #[error(
        "cannot read the scope file {path}: {source}; pass --scope <FILE> or set \
         LUIGI_SCOPE_FILE, and ask an admin for the file (see {LIVE_GUIDE}); nothing ran"
    )]
    ScopeFileUnreadable {
        /// The file.
        path: String,
        /// The I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The scope file can be changed by someone else.
    #[error("the scope file {path} is refused: {problem}; nothing ran")]
    ScopeFileAccess {
        /// The file.
        path: String,
        /// What is wrong and how to fix it.
        problem: String,
    },
    /// The scope file is invalid.
    #[error("the scope file {path} is invalid: {source}")]
    ScopeFile {
        /// The file.
        path: String,
        /// What is wrong.
        #[source]
        source: ScopeFileError,
    },
    /// The scope refuses the target, its endpoint, the authorization or the time.
    #[error(
        "BlockedBySafetyPolicy: the scope refuses this live action: {}; fix the target \
         configuration or --authorization, or ask an admin to update the scope file; nothing \
         was sent",
        describe_violations(violations)
    )]
    Scope {
        /// What the scope check found.
        violations: Vec<SafetyViolation>,
    },
    /// The target configuration could not be read.
    #[error(
        "cannot read the target configuration {path}: {source}; write it with `luigi target \
         add`, or pass --targets-dir <DIR> or set LUIGI_TARGETS_DIR"
    )]
    TargetConfigUnreadable {
        /// The file.
        path: String,
        /// The I/O error.
        #[source]
        source: std::io::Error,
    },
    /// The target configuration is invalid.
    #[error("the target configuration {path} is invalid: {source}")]
    TargetConfig {
        /// The file.
        path: String,
        /// What is wrong.
        #[source]
        source: TargetConfigError,
    },
    /// The configuration names another target than its file.
    #[error(
        "the target configuration {path} has target_id {found}, but the file is for {expected}; \
         rename the file or fix target_id"
    )]
    TargetIdMismatch {
        /// The file.
        path: String,
        /// The target the file name asks for.
        expected: TargetId,
        /// The target inside the file.
        found: TargetId,
    },
    /// The private CA file could not be read.
    #[error(
        "cannot read the target's tls.ca_file {path}: {source}; fix the path (relative paths \
         start at the targets folder)"
    )]
    CaFileUnreadable {
        /// The file.
        path: String,
        /// The I/O error.
        #[source]
        source: std::io::Error,
    },
    /// No evidence key is configured.
    #[error(
        "a live run needs an evidence key to encrypt its evidence (ADR-0061 j), and \
         {EVIDENCE_KEY_REF_VARIABLE} is not set; create one with `luigi init --evidence-key` \
         and set {EVIDENCE_KEY_REF_VARIABLE} to the reference it prints; nothing ran"
    )]
    EvidenceKeyMissing,
    /// The evidence key could not be loaded.
    #[error("{0}; nothing ran")]
    EvidenceKey(#[source] EvidenceKeyRefError),
    /// A credential of the target configuration could not be resolved.
    #[error("a credential of the target configuration cannot be resolved: {0}; nothing ran")]
    Credentials(#[source] CredentialError),
    /// The scenarios, the catalog or the plan failed.
    #[error(transparent)]
    Run(RunError),
    /// The egress client could not be built.
    #[error("the egress allowlist cannot be built: {0}; fix the scope entry's hosts")]
    Policy(#[source] PolicyError),
    /// The egress client could not be built.
    #[error("the egress client cannot be built: {0}; fix the target's tls.ca_file")]
    Egress(#[source] EgressSetupError),
    /// The live target could not be built.
    #[error("the live target cannot be built: {0}")]
    Target(#[source] LiveTargetError),
    /// `luigi target add` would replace a configuration.
    #[error("the target configuration {path} exists; pass --force to replace it, or edit it")]
    TargetExists {
        /// The file.
        path: String,
    },
    /// A target configuration could not be written.
    #[error("cannot write {path}: {source}; check the targets folder and its permissions")]
    TargetWrite {
        /// The file.
        path: String,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// `luigi target canary --write` found a `[canaries]` table.
    #[error(
        "the target configuration {path} already has a [canaries] table; run `luigi target \
         canary` without --write and add the printed lines to that table by hand"
    )]
    CanariesTableExists {
        /// The file.
        path: String,
    },
    /// The operator must confirm, and could not.
    #[error(
        "a live run must be confirmed: run it in a terminal and type the first 12 characters of \
         the plan hash, or pass --confirm-live <PLAN-HASH> with --authorization <REF>; nothing \
         ran"
    )]
    ConfirmationMissing,
    /// Confirming needs `--authorization`.
    #[error(
        "confirming a live run needs --authorization <REF>, the written authorization of the \
         scope entry (ADR-0061 i); nothing ran"
    )]
    AuthorizationMissing,
    /// The confirmation does not match the plan.
    #[error(
        "the confirmation does not match this plan: the scope file, the target configuration, \
         the scenarios or the options changed since the dry run, or the hash was mistyped; \
         review the dry run again and confirm the hash it shows; nothing ran"
    )]
    StaleConfirmation,
    /// The scope file names no such target.
    #[error(
        "the scope file {scope_file} names no target {target_id}; ask an admin to add its entry \
         (with the written authorization), then write its configuration with `luigi target add`"
    )]
    NotInScope {
        /// The target.
        target_id: TargetId,
        /// The scope file.
        scope_file: String,
    },
    /// A live run cannot be confirmed or started where no second person can approve it: the
    /// local HTTP API has one user, and four-eyes approval needs two (ADR-0027, ADR-0065).
    #[error(
        "the local HTTP API cannot confirm or start a live run: a live run needs four-eyes \
         approval (ADR-0027), and the local single-user server has no second person to approve \
         it; confirm the plan in the CLI with `luigi run --mode live --confirm-live <PLAN-HASH>`; \
         nothing ran"
    )]
    FourEyesUnavailable,
    /// The live action could not be written to the audit log, so it was not done.
    #[error(
        "the live action could not be written to the audit log ({reason}), so it was not \
         done; every live action needs the database: check LUIGI_DATABASE_URL and run `luigi \
         doctor`"
    )]
    AuditUnavailable {
        /// Why.
        reason: String,
    },
}

impl LiveError {
    /// Whether this is a refusal of the request itself (exit code 2 in the CLI), rather than a
    /// failure of the environment or the database (exit code 1).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_app::live::error::LiveError;
    ///
    /// assert!(LiveError::MissingTarget.is_usage_refusal());
    /// assert!(!LiveError::AuditUnavailable { reason: "down".to_owned() }.is_usage_refusal());
    /// ```
    #[must_use]
    pub const fn is_usage_refusal(&self) -> bool {
        matches!(
            self,
            Self::Mode(_)
                | Self::ConfigFile(_)
                | Self::MissingTarget
                | Self::ScopeFileUnreadable { .. }
                | Self::ScopeFileAccess { .. }
                | Self::ScopeFile { .. }
                | Self::Scope { .. }
                | Self::TargetConfigUnreadable { .. }
                | Self::TargetConfig { .. }
                | Self::TargetIdMismatch { .. }
                | Self::CaFileUnreadable { .. }
                | Self::EvidenceKeyMissing
                | Self::EvidenceKey(_)
                | Self::Credentials(_)
                | Self::TargetExists { .. }
                | Self::CanariesTableExists { .. }
                | Self::ConfirmationMissing
                | Self::AuthorizationMissing
                | Self::StaleConfirmation
                | Self::NotInScope { .. }
                | Self::FourEyesUnavailable
        )
    }

    /// The safety violations of a scope refusal, for the audit record.
    #[must_use]
    pub fn violations(&self) -> Vec<String> {
        match self {
            Self::Scope { violations } => violations.iter().map(ToString::to_string).collect(),
            _ => Vec::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn is_usage_refusal_when_the_database_or_the_engine_fails_is_false() {
        // Arrange
        let failures = [
            LiveError::AuditUnavailable {
                reason: "down".to_owned(),
            },
            LiveError::Run(RunError::NotReady {
                fixes: "migrate".to_owned(),
            }),
        ];

        // Act / Assert
        for failure in failures {
            assert!(!failure.is_usage_refusal(), "{failure}");
            assert_eq!(failure.violations().len(), 0);
        }
    }

    #[test]
    fn violations_when_the_scope_refuses_lists_each_message() {
        let error = LiveError::Scope {
            violations: vec![SafetyViolation::MissingScope],
        };
        assert_eq!(
            error.violations(),
            ["live mode requires a scope authorization"]
        );
        assert!(error.to_string().starts_with("BlockedBySafetyPolicy:"));
    }
}
