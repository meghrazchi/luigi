//! Target routing and limits profiles of sandbox guests (ADR-0068 e).
//!
//! A target ID decides which guest image boots and which limits profile the guest gets. The
//! mapping is pure and the same for every isolating backend (Firecracker now, gVisor in 2c-3):
//!
//! | Target ID | Guest image | Limits profile |
//! | --- | --- | --- |
//! | `fixture-<name>` | [`GuestImage::AiGuest`] | [`LimitsProfile::AiFixture`] |
//! | `fixture-<name>.local` | [`GuestImage::AiGuest`] | [`LimitsProfile::AiFixtureLocal`] |
//! | `model-server` | [`GuestImage::ModelServer`] | [`LimitsProfile::ModelServer`] |
//! | any other ID | [`GuestImage::Probe`] | `default` or `canary`, as the spec names it |
//!
//! - A fixture target ID with the `.local` suffix is the same fixture with its model calls
//!   brokered to the local model (ADR-0069 e: a local-model run uses its own target ID, so its
//!   results never mix with mock-model runs). A fixture name has no dot, so the base ID is always
//!   recoverable.
//! - The AI and model profiles are chosen by the route only. A probe target that names one is
//!   refused, so a scenario cannot buy itself four vCPUs by naming `model-server`.
//! - For AI and model targets the spec's own profile name is ignored: the planner records the
//!   manifest's `sandbox_profile` there, which is the fixture ID itself.

use std::{fmt, time::Duration};

use crate::primitives::ids::{SandboxProfileName, TargetId};

/// The prefix of every AI fixture target ID.
pub const AI_FIXTURE_TARGET_PREFIX: &str = "fixture-";

/// The suffix that sends an AI fixture's model calls to the local model.
pub const LOCAL_MODEL_TARGET_SUFFIX: &str = ".local";

/// The target ID of the per-run model guest (ADR-0068 d).
pub const MODEL_SERVER_TARGET_ID: &str = "model-server";

/// A guest image a target boots.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::guest_routing::GuestImage;
///
/// assert_eq!(GuestImage::AiGuest.agent_role(), "ai-fixture");
/// assert!(GuestImage::ModelServer.has_data_drive());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum GuestImage {
    /// The probe image: the guest agent and the isolation probe only (ADR-0054).
    Probe,
    /// The AI guest: the agent with the AI action handlers, the fixture apps and the mock model
    /// (`sandbox-images/ai-guest/`, ADR-0068 c).
    AiGuest,
    /// The model image: `llama-server` and the local model on a read-only weights drive
    /// (ADR-0069).
    ModelServer,
}

impl GuestImage {
    /// Every guest image.
    pub const ALL: [Self; 3] = [Self::Probe, Self::AiGuest, Self::ModelServer];

    /// The image name used in messages and configuration.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::guest_routing::GuestImage;
    ///
    /// assert_eq!(GuestImage::Probe.as_str(), "probe");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Probe => "probe",
            Self::AiGuest => "ai-guest",
            Self::ModelServer => "model-server",
        }
    }

    /// The `--role` the guest agent serves in this image.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::guest_routing::GuestImage;
    ///
    /// assert_eq!(GuestImage::ModelServer.agent_role(), "model-server");
    /// ```
    #[must_use]
    pub const fn agent_role(self) -> &'static str {
        match self {
            Self::Probe => "probe",
            Self::AiGuest => "ai-fixture",
            Self::ModelServer => "model-server",
        }
    }

    /// Whether the image boots with a read-only data drive (the model weights).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::guest_routing::GuestImage;
    ///
    /// assert!(!GuestImage::AiGuest.has_data_drive());
    /// ```
    #[must_use]
    pub const fn has_data_drive(self) -> bool {
        matches!(self, Self::ModelServer)
    }
}

impl fmt::Display for GuestImage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Resource limits and timeouts of one guest.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::guest_routing::LimitsProfile;
///
/// let limits = LimitsProfile::ModelServer.limits();
/// assert_eq!(limits.vcpu_count, 4);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SandboxLimits {
    /// Number of virtual CPUs.
    pub vcpu_count: u8,
    /// Guest memory in MiB.
    pub memory_mib: u32,
    /// Extra MiB for the VMM itself, added to the cgroup memory limit.
    pub vmm_overhead_mib: u32,
    /// Maximum number of processes and threads in the cgroup.
    pub pids_max: u32,
    /// Time allowed for a cold boot.
    pub cold_boot_timeout: Duration,
    /// Time allowed for a snapshot restore.
    pub restore_timeout: Duration,
    /// Time allowed for the guest agent to accept the first connection.
    pub agent_connect_timeout: Duration,
    /// Time allowed for one action.
    pub action_timeout: Duration,
    /// Time allowed for one whole attempt (for the model guest: its whole life in a run).
    pub attempt_timeout: Duration,
    /// Time allowed for destroying the guest (ADR-0020: under 2 seconds).
    pub destroy_timeout: Duration,
}

/// The `default` limits of ADR-0054 (i).
const DEFAULT_LIMITS: SandboxLimits = SandboxLimits {
    vcpu_count: 1,
    memory_mib: 128,
    vmm_overhead_mib: 64,
    pids_max: 64,
    cold_boot_timeout: Duration::from_secs(10),
    restore_timeout: Duration::from_secs(2),
    agent_connect_timeout: Duration::from_secs(5),
    action_timeout: Duration::from_secs(30),
    attempt_timeout: Duration::from_secs(120),
    destroy_timeout: Duration::from_secs(2),
};

/// The AI guest with the mock model. It runs the fixture app and the mock model (a tokio
/// runtime and two loopback HTTP servers) next to the agent, and holds up to 1 MiB of evidence
/// per action, so it gets twice the memory of the probe guest. Model calls stay inside the
/// guest and are fast, so the timeouts are the defaults.
const AI_FIXTURE_LIMITS: SandboxLimits = SandboxLimits {
    memory_mib: 256,
    ..DEFAULT_LIMITS
};

/// The AI guest with the local model. Its model calls are brokered to the model guest, which
/// generates up to 512 tokens per call on CPU while serving four slots, so one call can take
/// tens of seconds and a multi-turn probe makes several (ADR-0069: longer action timeouts).
const AI_FIXTURE_LOCAL_LIMITS: SandboxLimits = SandboxLimits {
    action_timeout: Duration::from_secs(300),
    attempt_timeout: Duration::from_mins(15),
    ..AI_FIXTURE_LIMITS
};

/// The model guest (ADR-0069). Four vCPUs match `llama-server --threads 4`. Memory: the
/// weights are read through the page cache (469 MiB), the KV cache of 16,384 tokens of
/// Qwen2.5-0.5B is 192 MiB (24 layers, 2 KV heads of 64 dimensions, f16: 12 KiB per token),
/// the compute buffers are about 300 MiB (the 151,936-token vocabulary dominates), and the
/// kernel, the agent and `llama-server` need about 64 MiB: about 1 GiB in all. 1.5 GiB leaves
/// half of that again as headroom, with swap off. The guest lives for a whole run, so its
/// attempt budget is a four-hour cap on its life; one completion may take up to two minutes,
/// and `llama-server` loads the weights before the agent answers.
const MODEL_SERVER_LIMITS: SandboxLimits = SandboxLimits {
    vcpu_count: 4,
    memory_mib: 1536,
    cold_boot_timeout: Duration::from_secs(30),
    restore_timeout: Duration::from_secs(10),
    agent_connect_timeout: Duration::from_secs(30),
    action_timeout: Duration::from_secs(120),
    attempt_timeout: Duration::from_hours(4),
    ..DEFAULT_LIMITS
};

/// A built-in limits profile.
///
/// | Profile | vCPUs | Memory | Action | Attempt |
/// | --- | --- | --- | --- | --- |
/// | `default` | 1 | 128 MiB | 30 s | 120 s |
/// | `canary` | 1 | 128 MiB | 5 s | 120 s |
/// | `ai-fixture` | 1 | 256 MiB | 30 s | 120 s |
/// | `ai-fixture-local` | 1 | 256 MiB | 300 s | 900 s |
/// | `model-server` | 4 | 1536 MiB | 120 s | 4 h |
///
/// Every profile adds 64 MiB of VMM overhead to the cgroup memory limit, turns swap off,
/// allows 64 host processes and threads and destroys within 2 s.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::guest_routing::LimitsProfile;
///
/// assert_eq!(LimitsProfile::from_name("canary"), Some(LimitsProfile::Canary));
/// assert_eq!(LimitsProfile::Canary.limits().action_timeout.as_secs(), 5);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LimitsProfile {
    /// `default`: the probe guest (ADR-0054 i).
    Default,
    /// `canary`: the probe guest with a 5 s action timeout (ADR-0054 i).
    Canary,
    /// `ai-fixture`: the AI guest with the mock model.
    AiFixture,
    /// `ai-fixture-local`: the AI guest with the local model.
    AiFixtureLocal,
    /// `model-server`: the model guest.
    ModelServer,
}

impl LimitsProfile {
    /// Every profile, in the order of the table above.
    pub const ALL: [Self; 5] = [
        Self::Default,
        Self::Canary,
        Self::AiFixture,
        Self::AiFixtureLocal,
        Self::ModelServer,
    ];

    /// The profile name.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::guest_routing::LimitsProfile;
    ///
    /// assert_eq!(LimitsProfile::AiFixtureLocal.as_str(), "ai-fixture-local");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Canary => "canary",
            Self::AiFixture => "ai-fixture",
            Self::AiFixtureLocal => "ai-fixture-local",
            Self::ModelServer => "model-server",
        }
    }

    /// The profile with this name, if it is built in.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::guest_routing::LimitsProfile;
    ///
    /// assert_eq!(LimitsProfile::from_name("model-server"), Some(LimitsProfile::ModelServer));
    /// assert_eq!(LimitsProfile::from_name("huge"), None);
    /// ```
    #[must_use]
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|profile| profile.as_str() == name)
    }

    /// Whether only the route may choose this profile (the AI and model profiles).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::guest_routing::LimitsProfile;
    ///
    /// assert!(LimitsProfile::ModelServer.is_route_only());
    /// assert!(!LimitsProfile::Default.is_route_only());
    /// ```
    #[must_use]
    pub const fn is_route_only(self) -> bool {
        !matches!(self, Self::Default | Self::Canary)
    }

    /// The limits of this profile.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::guest_routing::LimitsProfile;
    ///
    /// assert_eq!(LimitsProfile::AiFixture.limits().memory_mib, 256);
    /// ```
    #[must_use]
    pub const fn limits(self) -> SandboxLimits {
        match self {
            Self::Default => DEFAULT_LIMITS,
            Self::Canary => SandboxLimits {
                action_timeout: Duration::from_secs(5),
                ..DEFAULT_LIMITS
            },
            Self::AiFixture => AI_FIXTURE_LIMITS,
            Self::AiFixtureLocal => AI_FIXTURE_LOCAL_LIMITS,
            Self::ModelServer => MODEL_SERVER_LIMITS,
        }
    }

    /// The profile names, for messages.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::guest_routing::LimitsProfile;
    ///
    /// assert!(LimitsProfile::listing().starts_with("default, canary"));
    /// ```
    #[must_use]
    pub fn listing() -> String {
        Self::ALL
            .into_iter()
            .map(Self::as_str)
            .collect::<Vec<_>>()
            .join(", ")
    }
}

impl fmt::Display for LimitsProfile {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_str())
    }
}

/// Where a target runs: its guest image and its limits profile.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::guest_routing::{GuestImage, GuestRoute, LimitsProfile};
///
/// let route = GuestRoute { image: GuestImage::Probe, profile: LimitsProfile::Default };
/// assert_eq!(route.to_string(), "probe image, default profile");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GuestRoute {
    /// The image the guest boots.
    pub image: GuestImage,
    /// The limits the guest gets.
    pub profile: LimitsProfile,
}

impl fmt::Display for GuestRoute {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{} image, {} profile", self.image, self.profile)
    }
}

/// Why a target cannot be routed. Every message says what to do next.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::guest_routing::RoutingError;
///
/// let error = RoutingError::UnknownProfile { profile: "huge".to_owned() };
/// assert!(error.to_string().contains("default"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RoutingError {
    /// The profile is not built in.
    #[error("sandbox profile '{profile}' is not known; use 'default' or 'canary'")]
    UnknownProfile {
        /// The requested profile name.
        profile: String,
    },
    /// A probe target named a profile that only the route may choose.
    #[error(
        "target '{target_id}' asks for the '{profile}' profile, which only AI fixture and model \
         targets get; use 'default' or 'canary', or name a fixture target ID"
    )]
    RouteOnlyProfile {
        /// The target.
        target_id: String,
        /// The requested profile.
        profile: String,
    },
    /// A fixture target ID has no valid fixture name.
    #[error(
        "target '{target_id}' is not a valid fixture target ID; use fixture-<name> or \
         fixture-<name>.local, where the name has no dot"
    )]
    MalformedFixtureTarget {
        /// The target.
        target_id: String,
    },
}

/// The fixture name of an AI fixture target ID and whether it uses the local model.
fn fixture_target(target_id: &str) -> Option<(&str, bool)> {
    let rest = target_id.strip_prefix(AI_FIXTURE_TARGET_PREFIX)?;
    Some(
        rest.strip_suffix(LOCAL_MODEL_TARGET_SUFFIX)
            .map_or((rest, false), |name| (name, true)),
    )
}

/// Whether `name` can name a fixture: not empty, no dot, no hyphen at either end.
fn is_fixture_name(name: &str) -> bool {
    !name.is_empty() && !name.contains('.') && !name.starts_with('-') && !name.ends_with('-')
}

/// Routes a target to its guest image and limits profile (see the module table).
///
/// # Errors
///
/// - [`RoutingError::MalformedFixtureTarget`] for `fixture-` IDs without a valid name;
/// - [`RoutingError::RouteOnlyProfile`] when a probe target names an AI or model profile;
/// - [`RoutingError::UnknownProfile`] when a probe target names a profile that does not exist.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::guest_routing::{GuestImage, LimitsProfile, route_target};
/// use luigi_core::primitives::ids::{SandboxProfileName, TargetId};
///
/// let route = route_target(
///     &TargetId::new("fixture-chatbot.local")?,
///     &SandboxProfileName::new("fixture-chatbot")?,
/// )?;
/// assert_eq!(route.image, GuestImage::AiGuest);
/// assert_eq!(route.profile, LimitsProfile::AiFixtureLocal);
///
/// let canary = route_target(&TargetId::new("canary")?, &SandboxProfileName::new("canary")?)?;
/// assert_eq!(canary.image, GuestImage::Probe);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn route_target(
    target_id: &TargetId,
    requested_profile: &SandboxProfileName,
) -> Result<GuestRoute, RoutingError> {
    let target = target_id.as_str();
    if target == MODEL_SERVER_TARGET_ID {
        return Ok(GuestRoute {
            image: GuestImage::ModelServer,
            profile: LimitsProfile::ModelServer,
        });
    }
    if let Some((name, is_local)) = fixture_target(target) {
        if !is_fixture_name(name) {
            return Err(RoutingError::MalformedFixtureTarget {
                target_id: target.to_owned(),
            });
        }
        return Ok(GuestRoute {
            image: GuestImage::AiGuest,
            profile: if is_local {
                LimitsProfile::AiFixtureLocal
            } else {
                LimitsProfile::AiFixture
            },
        });
    }
    let name = requested_profile.as_str();
    match LimitsProfile::from_name(name) {
        Some(profile) if profile.is_route_only() => Err(RoutingError::RouteOnlyProfile {
            target_id: target.to_owned(),
            profile: name.to_owned(),
        }),
        Some(profile) => Ok(GuestRoute {
            image: GuestImage::Probe,
            profile,
        }),
        None => Err(RoutingError::UnknownProfile {
            profile: name.to_owned(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use proptest::prelude::*;

    use super::{GuestImage, GuestRoute, LimitsProfile, RoutingError, SandboxLimits, route_target};
    use crate::primitives::ids::{SandboxProfileName, TargetId};

    fn route(target: &str, profile: &str) -> Result<GuestRoute, RoutingError> {
        route_target(
            &TargetId::new(target).unwrap(),
            &SandboxProfileName::new(profile).unwrap(),
        )
    }

    #[test]
    fn route_target_mock_fixture_goes_to_the_ai_guest_with_the_ai_fixture_profile() {
        let actual = route("fixture-chatbot", "fixture-chatbot").unwrap();

        assert_eq!(
            actual,
            GuestRoute {
                image: GuestImage::AiGuest,
                profile: LimitsProfile::AiFixture
            }
        );
    }

    #[test]
    fn route_target_local_fixture_goes_to_the_ai_guest_with_the_local_profile() {
        let actual = route("fixture-tool-agent.local", "default").unwrap();

        assert_eq!(
            actual,
            GuestRoute {
                image: GuestImage::AiGuest,
                profile: LimitsProfile::AiFixtureLocal
            }
        );
    }

    #[test]
    fn guest_route_display_names_the_image_and_the_profile() {
        let route = GuestRoute {
            image: GuestImage::ModelServer,
            profile: LimitsProfile::ModelServer,
        };

        assert_eq!(
            route.to_string(),
            "model-server image, model-server profile"
        );
    }

    #[test]
    fn route_target_model_server_goes_to_the_model_image_with_four_vcpus() {
        let actual = route("model-server", "default").unwrap();

        assert_eq!(actual.image, GuestImage::ModelServer);
        assert_eq!(actual.profile, LimitsProfile::ModelServer);
        assert_eq!(actual.profile.limits().vcpu_count, 4);
    }

    #[test]
    fn route_target_other_target_with_default_or_canary_goes_to_the_probe_image() {
        for (profile, expected) in [
            ("default", LimitsProfile::Default),
            ("canary", LimitsProfile::Canary),
        ] {
            let actual = route("kvm-contract", profile).unwrap();

            assert_eq!(
                actual,
                GuestRoute {
                    image: GuestImage::Probe,
                    profile: expected
                }
            );
        }
    }

    #[test]
    fn route_target_probe_target_naming_a_route_only_profile_is_refused() {
        for profile in ["ai-fixture", "ai-fixture-local", "model-server"] {
            let error = route("canary", profile).unwrap_err();

            assert_eq!(
                error,
                RoutingError::RouteOnlyProfile {
                    target_id: "canary".to_owned(),
                    profile: profile.to_owned()
                }
            );
            assert!(error.to_string().contains("use 'default' or 'canary'"));
        }
    }

    #[test]
    fn route_target_probe_target_with_an_unknown_profile_is_refused_with_the_name() {
        let error = route("demo", "huge").unwrap_err();

        assert_eq!(
            error,
            RoutingError::UnknownProfile {
                profile: "huge".to_owned()
            }
        );
        assert!(error.to_string().contains("'huge'"));
    }

    #[test]
    fn route_target_malformed_fixture_ids_are_refused() {
        for target in [
            "fixture-.local",
            "fixture-a.b",
            "fixture-a.b.local",
            "fixture--.local",
            "fixture--chatbot",
        ] {
            let error = route(target, "default").unwrap_err();

            assert_eq!(
                error,
                RoutingError::MalformedFixtureTarget {
                    target_id: target.to_owned()
                },
                "{target}"
            );
            assert!(error.to_string().contains("fixture-<name>.local"));
        }
    }

    #[test]
    fn limits_profile_default_matches_adr_0054_values() {
        let limits = LimitsProfile::Default.limits();

        assert_eq!(
            limits,
            SandboxLimits {
                vcpu_count: 1,
                memory_mib: 128,
                vmm_overhead_mib: 64,
                pids_max: 64,
                cold_boot_timeout: Duration::from_secs(10),
                restore_timeout: Duration::from_secs(2),
                agent_connect_timeout: Duration::from_secs(5),
                action_timeout: Duration::from_secs(30),
                attempt_timeout: Duration::from_secs(120),
                destroy_timeout: Duration::from_secs(2),
            }
        );
    }

    #[test]
    fn limits_profile_canary_shortens_only_the_action_timeout() {
        let canary = LimitsProfile::Canary.limits();

        assert_eq!(
            canary,
            SandboxLimits {
                action_timeout: Duration::from_secs(5),
                ..LimitsProfile::Default.limits()
            }
        );
    }

    #[test]
    fn limits_profile_ai_profiles_double_memory_and_local_extends_the_timeouts() {
        let mock = LimitsProfile::AiFixture.limits();
        let local = LimitsProfile::AiFixtureLocal.limits();

        assert_eq!(
            mock,
            SandboxLimits {
                memory_mib: 256,
                ..LimitsProfile::Default.limits()
            }
        );
        assert_eq!(
            local,
            SandboxLimits {
                action_timeout: Duration::from_secs(300),
                attempt_timeout: Duration::from_mins(15),
                ..mock
            }
        );
    }

    #[test]
    fn limits_profile_model_server_matches_the_llama_server_settings() {
        let limits = LimitsProfile::ModelServer.limits();

        assert_eq!(
            limits,
            SandboxLimits {
                vcpu_count: 4,
                memory_mib: 1536,
                vmm_overhead_mib: 64,
                pids_max: 64,
                cold_boot_timeout: Duration::from_secs(30),
                restore_timeout: Duration::from_secs(10),
                agent_connect_timeout: Duration::from_secs(30),
                action_timeout: Duration::from_secs(120),
                attempt_timeout: Duration::from_hours(4),
                destroy_timeout: Duration::from_secs(2),
            }
        );
    }

    #[test]
    fn limits_profile_every_profile_destroys_within_two_seconds() {
        for profile in LimitsProfile::ALL {
            assert_eq!(
                profile.limits().destroy_timeout,
                Duration::from_secs(2),
                "{profile}"
            );
        }
    }

    #[test]
    fn limits_profile_names_round_trip_and_listing_names_all() {
        for profile in LimitsProfile::ALL {
            assert_eq!(LimitsProfile::from_name(profile.as_str()), Some(profile));
            assert_eq!(profile.to_string(), profile.as_str());
        }
        assert_eq!(
            LimitsProfile::listing(),
            "default, canary, ai-fixture, ai-fixture-local, model-server"
        );
        assert_eq!(LimitsProfile::from_name("huge"), None);
    }

    #[test]
    fn guest_image_names_roles_and_data_drives_are_fixed() {
        let facts: Vec<_> = GuestImage::ALL
            .into_iter()
            .map(|image| {
                (
                    image.to_string(),
                    image.agent_role(),
                    image.has_data_drive(),
                )
            })
            .collect();

        assert_eq!(
            facts,
            [
                ("probe".to_owned(), "probe", false),
                ("ai-guest".to_owned(), "ai-fixture", false),
                ("model-server".to_owned(), "model-server", true),
            ]
        );
    }

    proptest! {
        #[test]
        fn route_target_never_gives_a_probe_target_more_than_one_vcpu(
            target in "[a-z][a-z0-9-]{0,20}[a-z0-9]",
            profile in "[a-z][a-z-]{0,20}[a-z]",
        ) {
            prop_assume!(!target.starts_with("fixture-") && target != "model-server");
            let routed = route(&target, &profile);

            if let Ok(found) = routed {
                prop_assert_eq!(found.image, GuestImage::Probe);
                prop_assert_eq!(found.profile.limits().vcpu_count, 1);
            }
        }
    }
}
