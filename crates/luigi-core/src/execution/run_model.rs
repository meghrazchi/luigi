//! The model that answers the fixtures of a sandbox run (ADR-0069 e).
//!
//! `luigi run --model mock|local` defaults to `mock`: each fixture asks the mock LLM inside its
//! own guest. With `local`, each fixture guest's model calls are brokered to the one model guest
//! of the run, which serves the pinned local model ([`LOCAL_MODEL_ID`]) with `llama-server`.
//!
//! A local-model run uses its own target IDs (the fixture ID with the `.local` suffix) and its
//! own profile ([`LOCAL_MODEL_RUN_PROFILE`]), which records the model ID and the SHA-256 of its
//! weights, so its results never mix with mock runs. Only Firecracker runs the local model.

use std::{fmt, num::NonZeroU32, str::FromStr};

use schemars::JsonSchema;
use serde::{Deserialize, Serialize};

use super::{guest_routing::LOCAL_MODEL_TARGET_SUFFIX, sandbox_backend::SandboxBackend};
use crate::primitives::ids::{IdParseError, TargetId};

/// The model ID the mock LLM reports, recorded as the model of a mock run's attempts (ADR-0075 a).
pub const MOCK_MODEL_ID: &str = "luigi-mock-1";

/// The ID of the pinned local model, as `sandbox-images/model-pins.toml` records it.
pub const LOCAL_MODEL_ID: &str = "qwen2.5-0.5b-instruct-q4_k_m";

/// The SHA-256 of the pinned local model's weights, as `sandbox-images/model-pins.toml` records
/// it. `luigi-sandbox` tests that both match the bundled pins.
pub const LOCAL_MODEL_SHA256: &str =
    "74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db";

/// How every local-model run profile starts; [`RunModel::from_run_profile`] reads it.
pub const LOCAL_MODEL_PROFILE_PREFIX: &str = "firecracker-local-model: ";

/// The profile of a `luigi run --model local`: the backend, the model ID and the weights' hash.
pub const LOCAL_MODEL_RUN_PROFILE: &str = "firecracker-local-model: fixture targets in \
     Firecracker guests, microVM isolation, model qwen2.5-0.5b-instruct-q4_k_m sha256:\
     74a4da8c9fdbcd15bd1f6d01d621410d31c6fc00986f5eb687824e7b93d7a9db";

/// How many attempts of a local-model run run at once.
///
/// One per `llama-server` slot of the model image (`parallel` in
/// `sandbox-images/model-rootfs.toml`, ADR-0069 consequences). Two, so each completion gets
/// enough of the model guest's four CPU threads (ADR-0073).
pub const LOCAL_MODEL_PARALLEL_ATTEMPTS: NonZeroU32 = NonZeroU32::MIN.saturating_add(1);

/// The model behind the fixtures of a sandbox run.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::run_model::RunModel;
///
/// assert_eq!(RunModel::default(), RunModel::Mock);
/// assert_eq!("local".parse::<RunModel>(), Ok(RunModel::Local));
/// assert_eq!(RunModel::Local.to_string(), "local");
/// ```
#[derive(
    Debug,
    Clone,
    Copy,
    Default,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Serialize,
    Deserialize,
    JsonSchema,
)]
#[serde(rename_all = "lowercase")]
pub enum RunModel {
    /// The mock LLM inside each fixture guest (the default).
    #[default]
    Mock,
    /// The pinned local model in the run's model guest; needs Firecracker.
    Local,
}

/// A model name that is neither `mock` nor `local`.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::run_model::RunModel;
///
/// let error = "gpt".parse::<RunModel>().unwrap_err();
/// assert_eq!(error.to_string(), "unknown model `gpt`: use mock or local");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown model `{value}`: use mock or local")]
pub struct UnknownRunModel {
    /// The text that was given.
    pub value: String,
}

impl RunModel {
    /// Every model, in the order help texts list them.
    pub const ALL: [Self; 2] = [Self::Mock, Self::Local];

    /// The lowercase name used on the CLI, in MCP and API parameters and in JSON.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::run_model::RunModel;
    ///
    /// assert_eq!(RunModel::Mock.as_str(), "mock");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Mock => "mock",
            Self::Local => "local",
        }
    }

    /// The profile of a standard run with this model on `backend`, or `None` when the backend
    /// cannot run this model: the local model needs Firecracker.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::{
    ///     run_model::{LOCAL_MODEL_RUN_PROFILE, RunModel},
    ///     sandbox_backend::SandboxBackend,
    /// };
    ///
    /// let loopback = SandboxBackend::Loopback;
    /// assert_eq!(RunModel::Mock.run_profile(loopback), Some(loopback.run_profile()));
    /// assert_eq!(RunModel::Local.run_profile(loopback), None);
    /// assert_eq!(
    ///     RunModel::Local.run_profile(SandboxBackend::Firecracker),
    ///     Some(LOCAL_MODEL_RUN_PROFILE)
    /// );
    /// ```
    #[must_use]
    pub const fn run_profile(self, backend: SandboxBackend) -> Option<&'static str> {
        match (self, backend) {
            (Self::Mock, _) => Some(backend.run_profile()),
            (Self::Local, SandboxBackend::Firecracker) => Some(LOCAL_MODEL_RUN_PROFILE),
            (Self::Local, SandboxBackend::Gvisor | SandboxBackend::Loopback) => None,
        }
    }

    /// The ID of the model that answers the fixtures: [`MOCK_MODEL_ID`] or [`LOCAL_MODEL_ID`].
    /// Attempts record it as their sampling parameters' model (ADR-0075 a).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::run_model::{LOCAL_MODEL_ID, MOCK_MODEL_ID, RunModel};
    ///
    /// assert_eq!(RunModel::Mock.model_id(), MOCK_MODEL_ID);
    /// assert_eq!(RunModel::Local.model_id(), LOCAL_MODEL_ID);
    /// ```
    #[must_use]
    pub const fn model_id(self) -> &'static str {
        match self {
            Self::Mock => MOCK_MODEL_ID,
            Self::Local => LOCAL_MODEL_ID,
        }
    }

    /// The model a run profile records: [`Self::Local`] for a local-model profile, else
    /// [`Self::Mock`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::{
    ///     run_model::{LOCAL_MODEL_RUN_PROFILE, RunModel},
    ///     sandbox_backend::SandboxBackend,
    /// };
    ///
    /// assert_eq!(RunModel::from_run_profile(LOCAL_MODEL_RUN_PROFILE), RunModel::Local);
    /// let mock = SandboxBackend::Firecracker.run_profile();
    /// assert_eq!(RunModel::from_run_profile(mock), RunModel::Mock);
    /// ```
    #[must_use]
    pub fn from_run_profile(profile: &str) -> Self {
        if profile.starts_with(LOCAL_MODEL_PROFILE_PREFIX) {
            Self::Local
        } else {
            Self::Mock
        }
    }

    /// The target ID of fixture target `fixture` with this model: the local model adds the
    /// `.local` suffix, so its results never mix with mock runs.
    ///
    /// # Errors
    ///
    /// The [`IdParseError`] of a suffixed ID that is too long.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{execution::run_model::RunModel, primitives::ids::TargetId};
    ///
    /// let fixture = TargetId::new("fixture-rag")?;
    /// assert_eq!(RunModel::Mock.fixture_target(&fixture)?, fixture);
    /// assert_eq!(RunModel::Local.fixture_target(&fixture)?.as_str(), "fixture-rag.local");
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    pub fn fixture_target(self, fixture: &TargetId) -> Result<TargetId, IdParseError> {
        match self {
            Self::Mock => Ok(fixture.clone()),
            Self::Local => {
                TargetId::new(format!("{}{LOCAL_MODEL_TARGET_SUFFIX}", fixture.as_str()))
            }
        }
    }
}

impl FromStr for RunModel {
    type Err = UnknownRunModel;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let trimmed = text.trim();
        Self::ALL
            .into_iter()
            .find(|model| model.as_str().eq_ignore_ascii_case(trimmed))
            .ok_or_else(|| UnknownRunModel {
                value: text.to_owned(),
            })
    }
}

impl fmt::Display for RunModel {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn run_model_names_parse_back_case_insensitively_and_serialize_lowercase() {
        for model in RunModel::ALL {
            assert_eq!(model.as_str().parse::<RunModel>(), Ok(model));
            assert_eq!(
                format!(" {} ", model.as_str().to_uppercase()).parse::<RunModel>(),
                Ok(model)
            );
            assert_eq!(
                serde_json::to_string(&model).unwrap(),
                format!("\"{model}\"")
            );
        }
    }

    #[test]
    fn run_model_parse_of_an_unknown_name_keeps_the_text_and_lists_the_choices() {
        let error = "Remote".parse::<RunModel>().unwrap_err();

        assert_eq!(error.value, "Remote");
        assert!(error.to_string().ends_with("use mock or local"));
    }

    #[test]
    fn run_model_model_id_names_the_mock_and_the_pinned_local_model() {
        // Arrange
        let models = RunModel::ALL;

        // Act
        let model_ids = models.map(RunModel::model_id);

        // Assert
        assert_eq!(model_ids, ["luigi-mock-1", "qwen2.5-0.5b-instruct-q4_k_m"]);
    }

    #[test]
    fn run_model_from_run_profile_with_local_model_profile_is_local() {
        assert_eq!(
            RunModel::from_run_profile(LOCAL_MODEL_RUN_PROFILE),
            RunModel::Local
        );
    }

    #[test]
    fn run_model_from_run_profile_without_local_prefix_is_mock() {
        assert_eq!(
            RunModel::from_run_profile("firecracker: fixture targets in Firecracker guests"),
            RunModel::Mock
        );
    }

    #[test]
    fn local_model_profile_records_the_backend_the_model_and_its_hash() {
        assert!(LOCAL_MODEL_RUN_PROFILE.starts_with(LOCAL_MODEL_PROFILE_PREFIX));
        assert!(LOCAL_MODEL_RUN_PROFILE.contains("microVM isolation"));
        assert!(LOCAL_MODEL_RUN_PROFILE.contains(&format!("model {LOCAL_MODEL_ID} ")));
        assert!(LOCAL_MODEL_RUN_PROFILE.ends_with(&format!("sha256:{LOCAL_MODEL_SHA256}")));
        assert_eq!(
            SandboxBackend::from_run_profile(LOCAL_MODEL_RUN_PROFILE),
            Some(SandboxBackend::Firecracker)
        );
    }

    #[test]
    fn run_profile_of_the_local_model_exists_only_on_firecracker() {
        let profiles: Vec<_> = [
            SandboxBackend::Firecracker,
            SandboxBackend::Gvisor,
            SandboxBackend::Loopback,
        ]
        .map(|backend| RunModel::Local.run_profile(backend))
        .into();

        assert_eq!(profiles, [Some(LOCAL_MODEL_RUN_PROFILE), None, None]);
        assert_eq!(
            RunModel::Mock.run_profile(SandboxBackend::Gvisor),
            Some(SandboxBackend::Gvisor.run_profile())
        );
    }

    #[test]
    fn from_run_profile_of_live_and_demo_profiles_is_mock() {
        for profile in [
            "live: the team's app",
            SandboxBackend::Loopback.demo_profile(),
            "",
        ] {
            assert_eq!(RunModel::from_run_profile(profile), RunModel::Mock);
        }
    }

    #[test]
    fn fixture_target_of_an_id_at_the_length_limit_fails_for_the_local_model() {
        let longest = TargetId::new("f".repeat(96)).unwrap();

        assert!(RunModel::Local.fixture_target(&longest).is_err());
        assert_eq!(RunModel::Mock.fixture_target(&longest), Ok(longest));
    }
}
