//! The sandbox backend a run uses, and how it is chosen (ADR-0068 f, ADR-0070 b).
//!
//! `LUIGI_SANDBOX_BACKEND` is `auto` (the default), `firecracker`, `gvisor` or `loopback`.
//! [`select_sandbox_backend`] is a pure function over the request and what the host offers:
//!
//! - `auto` takes Firecracker when its KVM preflight passes, else gVisor when it is available,
//!   else the loopback fixtures, which are always labelled "no VM isolation";
//! - a backend the person names is used only when it is available. Otherwise the selection
//!   fails with a hint: a named backend never silently changes.
//!
//! The backend is recorded in the run's profile ([`SandboxBackend::run_profile`]), so every
//! output can show it ([`SandboxBackend::from_run_profile`]).

use std::{fmt, str::FromStr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::run_model::LOCAL_MODEL_PROFILE_PREFIX;

/// The environment variable that asks for a sandbox backend.
pub const SANDBOX_BACKEND_VARIABLE: &str = "LUIGI_SANDBOX_BACKEND";

/// Where the fixture targets of a sandbox run execute.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::sandbox_backend::SandboxBackend;
///
/// let backend = SandboxBackend::Loopback;
/// assert_eq!(backend.as_str(), "loopback");
/// assert_eq!(backend.isolation_note(), "no VM isolation");
/// assert_eq!(SandboxBackend::from_run_profile(backend.run_profile()), Some(backend));
/// ```
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize, JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum SandboxBackend {
    /// Firecracker microVMs on KVM (ADR-0054), the default where KVM works.
    Firecracker,
    /// Rootless gVisor, the fallback without KVM (ADR-0070).
    Gvisor,
    /// The fixtures on host loopback, with no VM isolation (ADR-0057 f).
    Loopback,
}

/// Every backend, in the order `auto` prefers them.
const ALL_BACKENDS: [SandboxBackend; 3] = [
    SandboxBackend::Firecracker,
    SandboxBackend::Gvisor,
    SandboxBackend::Loopback,
];

impl SandboxBackend {
    /// The lowercase name used in `LUIGI_SANDBOX_BACKEND` and JSON.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::sandbox_backend::SandboxBackend;
    ///
    /// assert_eq!(SandboxBackend::Gvisor.as_str(), "gvisor");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Firecracker => "firecracker",
            Self::Gvisor => "gvisor",
            Self::Loopback => "loopback",
        }
    }

    /// The name people read, such as `gVisor`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::sandbox_backend::SandboxBackend;
    ///
    /// assert_eq!(SandboxBackend::Gvisor.display_name(), "gVisor");
    /// ```
    #[must_use]
    pub const fn display_name(self) -> &'static str {
        match self {
            Self::Firecracker => "Firecracker",
            Self::Gvisor => "gVisor",
            Self::Loopback => "Loopback",
        }
    }

    /// How well the backend isolates targets, in a few words.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::sandbox_backend::SandboxBackend;
    ///
    /// assert_eq!(SandboxBackend::Firecracker.isolation_note(), "microVM isolation");
    /// ```
    #[must_use]
    pub const fn isolation_note(self) -> &'static str {
        match self {
            Self::Firecracker => "microVM isolation",
            Self::Gvisor => "user-space kernel isolation",
            Self::Loopback => "no VM isolation",
        }
    }

    /// How targets run, as every run output says it.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::sandbox_backend::SandboxBackend;
    ///
    /// assert_eq!(
    ///     SandboxBackend::Loopback.isolation_label(),
    ///     "fixture targets on host loopback, no VM isolation"
    /// );
    /// ```
    #[must_use]
    pub const fn isolation_label(self) -> &'static str {
        match self {
            Self::Firecracker => "fixture targets in Firecracker guests, microVM isolation",
            Self::Gvisor => "fixture targets in gVisor sandboxes, user-space kernel isolation",
            Self::Loopback => "fixture targets on host loopback, no VM isolation",
        }
    }

    /// The profile of a `luigi run` on this backend; it records the backend in the run.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::sandbox_backend::SandboxBackend;
    ///
    /// assert!(SandboxBackend::Firecracker.run_profile().starts_with("firecracker-fixtures: "));
    /// ```
    #[must_use]
    pub const fn run_profile(self) -> &'static str {
        match self {
            Self::Firecracker => {
                "firecracker-fixtures: fixture targets in Firecracker guests, microVM isolation"
            }
            Self::Gvisor => {
                "gvisor-fixtures: fixture targets in gVisor sandboxes, user-space kernel isolation"
            }
            Self::Loopback => {
                "loopback-fixtures: fixture targets on host loopback, no VM isolation"
            }
        }
    }

    /// The profile of a `luigi demo` run on this backend, so demo runs are never compared
    /// with other runs.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::sandbox_backend::SandboxBackend;
    ///
    /// assert!(SandboxBackend::Loopback.demo_profile().starts_with("demo: "));
    /// ```
    #[must_use]
    pub const fn demo_profile(self) -> &'static str {
        match self {
            Self::Firecracker => {
                "demo-firecracker: fixture targets in Firecracker guests, microVM isolation"
            }
            Self::Gvisor => {
                "demo-gvisor: fixture targets in gVisor sandboxes, user-space kernel isolation"
            }
            Self::Loopback => "demo: fixture targets on host loopback, no VM isolation",
        }
    }

    /// The backend a run profile records, or `None` for a profile that names no backend,
    /// such as a live run's. A local-model profile records Firecracker (ADR-0069 e).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::sandbox_backend::SandboxBackend;
    ///
    /// assert_eq!(SandboxBackend::from_run_profile("live: the team's app"), None);
    /// ```
    #[must_use]
    pub fn from_run_profile(profile: &str) -> Option<Self> {
        if profile.starts_with(LOCAL_MODEL_PROFILE_PREFIX) {
            return Some(Self::Firecracker);
        }
        ALL_BACKENDS
            .into_iter()
            .find(|backend| profile == backend.run_profile() || profile == backend.demo_profile())
    }
}

impl fmt::Display for SandboxBackend {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// What `LUIGI_SANDBOX_BACKEND` asks for.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::sandbox_backend::{BackendRequest, SandboxBackend};
///
/// assert_eq!(BackendRequest::from_environment_value(None), Ok(BackendRequest::Auto));
/// assert_eq!(
///     "gvisor".parse::<BackendRequest>(),
///     Ok(BackendRequest::Named(SandboxBackend::Gvisor))
/// );
/// ```
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum BackendRequest {
    /// Let Luigi choose the best available backend (the default).
    #[default]
    Auto,
    /// Only this backend; it never silently changes.
    Named(SandboxBackend),
}

impl BackendRequest {
    /// The request of an environment value: unset or blank means [`Self::Auto`].
    ///
    /// # Errors
    ///
    /// [`BackendSelectionError::UnknownValue`] for any other text than `auto`, `firecracker`,
    /// `gvisor` or `loopback`.
    ///
    /// # Examples
    ///
    /// See [`BackendRequest`].
    pub fn from_environment_value(value: Option<&str>) -> Result<Self, BackendSelectionError> {
        match value.map(str::trim) {
            None | Some("") => Ok(Self::Auto),
            Some(text) => text.parse(),
        }
    }
}

impl FromStr for BackendRequest {
    type Err = BackendSelectionError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let trimmed = text.trim();
        if trimmed.eq_ignore_ascii_case("auto") {
            return Ok(Self::Auto);
        }
        ALL_BACKENDS
            .into_iter()
            .find(|backend| backend.as_str().eq_ignore_ascii_case(trimmed))
            .map(Self::Named)
            .ok_or_else(|| BackendSelectionError::UnknownValue {
                value: text.to_owned(),
            })
    }
}

/// Whether a backend can run targets on this host.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::sandbox_backend::BackendAvailability;
///
/// assert!(BackendAvailability::Available.is_available());
/// assert!(!BackendAvailability::NotWired.is_available());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackendAvailability {
    /// Its preflight passed.
    Available,
    /// Its preflight failed; the reason says why.
    Unavailable {
        /// What the preflight found, such as "/dev/kvm is missing".
        reason: String,
    },
    /// Luigi cannot run targets on it yet (ADR-0068 a: Phase 2c wires it).
    NotWired,
}

impl BackendAvailability {
    /// Whether the backend can be used.
    ///
    /// # Examples
    ///
    /// See [`BackendAvailability`].
    #[must_use]
    pub const fn is_available(&self) -> bool {
        matches!(self, Self::Available)
    }
}

/// What the host offers: the preflight of each isolating backend. Loopback is always available.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::sandbox_backend::{BackendAvailability, BackendProbes};
///
/// let probes = BackendProbes::not_wired();
/// assert_eq!(probes.firecracker, BackendAvailability::NotWired);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BackendProbes {
    /// Firecracker: the KVM preflight and the wiring.
    pub firecracker: BackendAvailability,
    /// gVisor: `runsc` and unprivileged user namespaces, and the wiring.
    pub gvisor: BackendAvailability,
}

impl BackendProbes {
    /// Neither isolating backend is wired into runs yet.
    ///
    /// # Examples
    ///
    /// See [`BackendProbes`].
    #[must_use]
    pub const fn not_wired() -> Self {
        Self {
            firecracker: BackendAvailability::NotWired,
            gvisor: BackendAvailability::NotWired,
        }
    }

    /// The availability of `backend`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::sandbox_backend::{BackendProbes, SandboxBackend};
    ///
    /// assert!(BackendProbes::not_wired().availability_of(SandboxBackend::Loopback).is_available());
    /// ```
    #[must_use]
    pub fn availability_of(&self, backend: SandboxBackend) -> BackendAvailability {
        match backend {
            SandboxBackend::Firecracker => self.firecracker.clone(),
            SandboxBackend::Gvisor => self.gvisor.clone(),
            SandboxBackend::Loopback => BackendAvailability::Available,
        }
    }
}

/// Why no backend was selected. Every message says what to do next.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::sandbox_backend::{BackendSelectionError, SandboxBackend};
///
/// let error = BackendSelectionError::NotWired { backend: SandboxBackend::Firecracker };
/// assert!(error.to_string().contains("not wired"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BackendSelectionError {
    /// `LUIGI_SANDBOX_BACKEND` holds an unknown value.
    #[error(
        "LUIGI_SANDBOX_BACKEND=`{value}` is not a sandbox backend; set it to auto, firecracker, \
         gvisor or loopback, or unset it to let Luigi choose"
    )]
    UnknownValue {
        /// The text that failed to parse.
        value: String,
    },
    /// The named backend is not wired into runs yet.
    #[error(
        "the {} sandbox backend is not wired into runs yet (ADR-0068, Phase 2c), and Luigi never \
         replaces a backend you named; set LUIGI_SANDBOX_BACKEND=auto or loopback, or unset it",
        backend.display_name()
    )]
    NotWired {
        /// The backend asked for.
        backend: SandboxBackend,
    },
    /// The named backend's preflight failed.
    #[error(
        "the {} sandbox backend is not available on this host ({reason}), and Luigi never \
         replaces a backend you named; run `luigi doctor` to fix it, or set \
         LUIGI_SANDBOX_BACKEND=auto to let Luigi choose",
        backend.display_name()
    )]
    Unavailable {
        /// The backend asked for.
        backend: SandboxBackend,
        /// What its preflight found.
        reason: String,
    },
}

/// Chooses the backend of a run (ADR-0068 f, ADR-0070 b).
///
/// # Errors
///
/// [`BackendSelectionError::NotWired`] or [`BackendSelectionError::Unavailable`] when the named
/// backend cannot be used. `auto` always succeeds: loopback is the last choice.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::sandbox_backend::{
///     BackendAvailability, BackendProbes, BackendRequest, SandboxBackend, select_sandbox_backend,
/// };
///
/// let probes = BackendProbes { gvisor: BackendAvailability::Available, ..BackendProbes::not_wired() };
/// assert_eq!(select_sandbox_backend(BackendRequest::Auto, &probes), Ok(SandboxBackend::Gvisor));
/// assert!(select_sandbox_backend(BackendRequest::Named(SandboxBackend::Firecracker), &probes).is_err());
/// ```
pub fn select_sandbox_backend(
    request: BackendRequest,
    probes: &BackendProbes,
) -> Result<SandboxBackend, BackendSelectionError> {
    match request {
        BackendRequest::Auto => Ok(ALL_BACKENDS
            .into_iter()
            .find(|backend| probes.availability_of(*backend).is_available())
            .unwrap_or(SandboxBackend::Loopback)),
        BackendRequest::Named(backend) => match probes.availability_of(backend) {
            BackendAvailability::Available => Ok(backend),
            BackendAvailability::NotWired => Err(BackendSelectionError::NotWired { backend }),
            BackendAvailability::Unavailable { reason } => {
                Err(BackendSelectionError::Unavailable { backend, reason })
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        ALL_BACKENDS, BackendAvailability, BackendProbes, BackendRequest, BackendSelectionError,
        SandboxBackend, select_sandbox_backend,
    };

    fn any_availability() -> impl Strategy<Value = BackendAvailability> {
        prop_oneof![
            Just(BackendAvailability::Available),
            Just(BackendAvailability::NotWired),
            "[a-z ]{0,12}".prop_map(|reason| BackendAvailability::Unavailable { reason }),
        ]
    }

    fn any_backend() -> impl Strategy<Value = SandboxBackend> {
        prop_oneof![
            Just(SandboxBackend::Firecracker),
            Just(SandboxBackend::Gvisor),
            Just(SandboxBackend::Loopback),
        ]
    }

    #[test]
    fn isolation_label_for_each_backend_names_its_isolation() {
        assert_eq!(
            SandboxBackend::Firecracker.isolation_label(),
            "fixture targets in Firecracker guests, microVM isolation"
        );
        assert_eq!(
            SandboxBackend::Gvisor.isolation_label(),
            "fixture targets in gVisor sandboxes, user-space kernel isolation"
        );
        assert_eq!(
            SandboxBackend::Loopback.isolation_label(),
            "fixture targets on host loopback, no VM isolation"
        );
    }

    fn unavailable(reason: &str) -> BackendAvailability {
        BackendAvailability::Unavailable {
            reason: reason.to_owned(),
        }
    }

    #[test]
    fn select_when_auto_and_kvm_passes_takes_firecracker() {
        // Arrange
        let probes = BackendProbes {
            firecracker: BackendAvailability::Available,
            gvisor: BackendAvailability::Available,
        };

        // Act
        let selected = select_sandbox_backend(BackendRequest::Auto, &probes);

        // Assert
        assert_eq!(selected, Ok(SandboxBackend::Firecracker));
    }

    #[test]
    fn select_when_auto_without_kvm_takes_gvisor() {
        // Arrange
        let probes = BackendProbes {
            firecracker: unavailable("/dev/kvm is missing"),
            gvisor: BackendAvailability::Available,
        };

        // Act
        let selected = select_sandbox_backend(BackendRequest::Auto, &probes);

        // Assert
        assert_eq!(selected, Ok(SandboxBackend::Gvisor));
    }

    #[test]
    fn select_when_auto_and_nothing_isolating_is_available_takes_loopback() {
        // Arrange
        let probes = BackendProbes {
            firecracker: unavailable("/dev/kvm is missing"),
            gvisor: BackendAvailability::NotWired,
        };

        // Act
        let selected = select_sandbox_backend(BackendRequest::Auto, &probes);

        // Assert
        assert_eq!(selected, Ok(SandboxBackend::Loopback));
        assert_eq!(
            select_sandbox_backend(BackendRequest::Auto, &BackendProbes::not_wired()),
            Ok(SandboxBackend::Loopback)
        );
    }

    #[test]
    fn select_when_a_named_backend_is_available_takes_it() {
        // Arrange
        let probes = BackendProbes {
            firecracker: BackendAvailability::Available,
            gvisor: BackendAvailability::Available,
        };

        // Act
        let selected = ALL_BACKENDS
            .map(|backend| select_sandbox_backend(BackendRequest::Named(backend), &probes));

        // Assert
        assert_eq!(selected, ALL_BACKENDS.map(Ok));
    }

    #[test]
    fn select_when_a_named_backend_is_not_wired_returns_not_wired_without_fallback() {
        // Arrange
        let probes = BackendProbes::not_wired();

        // Act
        let error =
            select_sandbox_backend(BackendRequest::Named(SandboxBackend::Firecracker), &probes)
                .unwrap_err();

        // Assert
        assert_eq!(
            error,
            BackendSelectionError::NotWired {
                backend: SandboxBackend::Firecracker
            }
        );
        assert_eq!(
            error.to_string(),
            "the Firecracker sandbox backend is not wired into runs yet (ADR-0068, Phase 2c), and \
             Luigi never replaces a backend you named; set LUIGI_SANDBOX_BACKEND=auto or \
             loopback, or unset it"
        );
    }

    #[test]
    fn select_when_a_named_backend_is_unavailable_returns_unavailable_with_the_reason() {
        // Arrange
        let probes = BackendProbes {
            firecracker: BackendAvailability::Available,
            gvisor: unavailable("runsc is not installed"),
        };

        // Act
        let error = select_sandbox_backend(BackendRequest::Named(SandboxBackend::Gvisor), &probes)
            .unwrap_err();

        // Assert
        assert_eq!(
            error.to_string(),
            "the gVisor sandbox backend is not available on this host (runsc is not installed), \
             and Luigi never replaces a backend you named; run `luigi doctor` to fix it, or set \
             LUIGI_SANDBOX_BACKEND=auto to let Luigi choose"
        );
    }

    #[test]
    fn request_when_parsed_accepts_every_name_in_any_case_and_refuses_others() {
        // Arrange
        let texts = [" Auto ", "FIRECRACKER", "gVisor", "loopback", "docker"];

        // Act
        let parsed = texts.map(str::parse::<BackendRequest>);

        // Assert
        assert_eq!(
            parsed,
            [
                Ok(BackendRequest::Auto),
                Ok(BackendRequest::Named(SandboxBackend::Firecracker)),
                Ok(BackendRequest::Named(SandboxBackend::Gvisor)),
                Ok(BackendRequest::Named(SandboxBackend::Loopback)),
                Err(BackendSelectionError::UnknownValue {
                    value: "docker".to_owned()
                }),
            ]
        );
        assert_eq!(
            parsed[4].clone().unwrap_err().to_string(),
            "LUIGI_SANDBOX_BACKEND=`docker` is not a sandbox backend; set it to auto, firecracker, \
             gvisor or loopback, or unset it to let Luigi choose"
        );
    }

    #[test]
    fn request_from_environment_value_when_unset_or_blank_is_auto() {
        // Arrange / Act
        let requests =
            [None, Some("  "), Some("loopback")].map(BackendRequest::from_environment_value);

        // Assert
        assert_eq!(
            requests,
            [
                Ok(BackendRequest::Auto),
                Ok(BackendRequest::Auto),
                Ok(BackendRequest::Named(SandboxBackend::Loopback)),
            ]
        );
        assert_eq!(BackendRequest::default(), BackendRequest::Auto);
    }

    #[test]
    fn backend_when_described_has_names_labels_and_profiles() {
        // Arrange / Act
        let names = ALL_BACKENDS.map(|backend| (backend.to_string(), backend.display_name()));
        let notes = ALL_BACKENDS.map(SandboxBackend::isolation_note);
        let labels = ALL_BACKENDS.map(SandboxBackend::isolation_label);

        // Assert
        assert_eq!(
            names,
            [
                ("firecracker".to_owned(), "Firecracker"),
                ("gvisor".to_owned(), "gVisor"),
                ("loopback".to_owned(), "Loopback"),
            ]
        );
        assert_eq!(
            notes,
            [
                "microVM isolation",
                "user-space kernel isolation",
                "no VM isolation"
            ]
        );
        for (backend, label) in ALL_BACKENDS.into_iter().zip(labels) {
            assert!(backend.run_profile().ends_with(label), "{backend}");
            assert!(backend.demo_profile().ends_with(label), "{backend}");
        }
        assert_eq!(
            serde_json::to_string(&ALL_BACKENDS).unwrap(),
            r#"["firecracker","gvisor","loopback"]"#
        );
    }

    #[test]
    fn from_run_profile_when_the_profile_names_no_backend_is_none() {
        // Arrange
        let profiles = [
            "default",
            "live: the team's LLM app through the egress allowlist",
            "",
        ];

        // Act
        let backends = profiles.map(SandboxBackend::from_run_profile);

        // Assert
        assert_eq!(backends, [None, None, None]);
    }

    #[test]
    fn availability_when_checked_only_available_is_usable() {
        // Arrange / Act
        let usable = [
            BackendAvailability::Available,
            BackendAvailability::NotWired,
            unavailable("no"),
        ]
        .map(|availability| availability.is_available());

        // Assert
        assert_eq!(usable, [true, false, false]);
    }

    proptest! {
        #[test]
        fn select_when_a_backend_is_named_never_returns_another(
            backend in any_backend(),
            firecracker in any_availability(),
            gvisor in any_availability(),
        ) {
            let probes = BackendProbes { firecracker, gvisor };
            let selected = select_sandbox_backend(BackendRequest::Named(backend), &probes);
            prop_assert!(selected.is_err() || selected == Ok(backend));
            prop_assert_eq!(selected.is_ok(), probes.availability_of(backend).is_available());
        }

        #[test]
        fn select_when_auto_always_succeeds_with_an_available_backend(
            firecracker in any_availability(),
            gvisor in any_availability(),
        ) {
            let probes = BackendProbes { firecracker, gvisor };
            let selected = select_sandbox_backend(BackendRequest::Auto, &probes);
            prop_assert!(selected.as_ref().is_ok_and(|backend| probes.availability_of(*backend).is_available()));
        }

        #[test]
        fn profile_when_written_and_read_back_keeps_the_backend(backend in any_backend()) {
            prop_assert_eq!(SandboxBackend::from_run_profile(backend.run_profile()), Some(backend));
            prop_assert_eq!(SandboxBackend::from_run_profile(backend.demo_profile()), Some(backend));
        }

        #[test]
        fn request_when_parsing_any_text_never_panics(text in ".{0,24}") {
            let parsed = text.parse::<BackendRequest>();
            let is_unknown = matches!(parsed, Err(BackendSelectionError::UnknownValue { .. }));
            prop_assert!(parsed.is_ok() || is_unknown);
        }
    }
}
