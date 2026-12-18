//! cgroup limits and sandbox profiles applied to a VM (ADR-0054 (i)).

/// The limits of one VM. They live in `luigi-core` with the profiles, so every backend shares
/// them (ADR-0068 e).
pub use luigi_core::execution::guest_routing::SandboxLimits;
use luigi_core::{
    execution::guest_routing::{LimitsProfile, RoutingError},
    primitives::ids::SandboxProfileName,
};

const BYTES_PER_MIB: u64 = 1024 * 1024;
const CPU_PERIOD_MICROS: u32 = 100_000;

/// Errors from resolving limits.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LimitsError {
    /// The profile is not built in.
    #[error(
        "sandbox profile '{profile}' is not known; use one of: {}",
        LimitsProfile::listing()
    )]
    UnknownProfile {
        /// The requested profile name.
        profile: String,
    },
    /// The target cannot be routed to a guest image and a profile.
    #[error(transparent)]
    Routing(#[from] RoutingError),
    /// Guest memory plus overhead does not fit in 32 bits.
    #[error("memory {memory_mib} MiB plus overhead {overhead_mib} MiB is too large")]
    MemoryTooLarge {
        /// Guest memory in MiB.
        memory_mib: u32,
        /// Overhead in MiB.
        overhead_mib: u32,
    },
}

/// Returns the limits of a built-in profile ([`LimitsProfile`]).
///
/// # Errors
///
/// Returns [`LimitsError::UnknownProfile`] for any other name.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::SandboxProfileName;
/// use luigi_sandbox::firecracker::limits::limits_for_profile;
///
/// let canary = limits_for_profile(&SandboxProfileName::new("canary")?)?;
/// assert_eq!(canary.action_timeout.as_secs(), 5);
/// assert!(limits_for_profile(&SandboxProfileName::new("huge")?).is_err());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn limits_for_profile(profile: &SandboxProfileName) -> Result<SandboxLimits, LimitsError> {
    LimitsProfile::from_name(profile.as_str())
        .map(LimitsProfile::limits)
        .ok_or_else(|| LimitsError::UnknownProfile {
            profile: profile.as_str().to_owned(),
        })
}

/// Returns the jailer `--cgroup` values (`file=value`) that enforce the limits.
///
/// # Errors
///
/// Returns [`LimitsError::MemoryTooLarge`] when memory plus overhead overflows.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::SandboxProfileName;
/// use luigi_sandbox::firecracker::limits::{cgroup_settings, limits_for_profile};
///
/// let limits = limits_for_profile(&SandboxProfileName::new("default")?)?;
/// let settings = cgroup_settings(&limits)?;
/// assert_eq!(settings[0], "memory.max=201326592");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn cgroup_settings(limits: &SandboxLimits) -> Result<Vec<String>, LimitsError> {
    let total_mib = limits
        .memory_mib
        .checked_add(limits.vmm_overhead_mib)
        .ok_or(LimitsError::MemoryTooLarge {
            memory_mib: limits.memory_mib,
            overhead_mib: limits.vmm_overhead_mib,
        })?;
    // A u32 of MiB times 2^20 always fits in a u64, so saturating never triggers.
    let memory_bytes = u64::from(total_mib).saturating_mul(BYTES_PER_MIB);
    let cpu_quota = u32::from(limits.vcpu_count).saturating_mul(CPU_PERIOD_MICROS);
    Ok(vec![
        format!("memory.max={memory_bytes}"),
        "memory.swap.max=0".to_owned(),
        format!("cpu.max={cpu_quota} {CPU_PERIOD_MICROS}"),
        format!("pids.max={}", limits.pids_max),
    ])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(name: &str) -> SandboxProfileName {
        SandboxProfileName::new(name).expect("valid profile name")
    }

    fn default_limits() -> SandboxLimits {
        LimitsProfile::Default.limits()
    }

    #[test]
    fn limits_for_profile_every_built_in_profile_resolves_to_its_core_limits() {
        for built_in in LimitsProfile::ALL {
            let limits = limits_for_profile(&profile(built_in.as_str())).expect("built in");

            assert_eq!(limits, built_in.limits());
        }
    }

    #[test]
    fn limits_for_profile_unknown_name_is_rejected_with_the_name_and_the_choices() {
        let error = limits_for_profile(&profile("huge")).expect_err("unknown");
        assert_eq!(
            error,
            LimitsError::UnknownProfile {
                profile: "huge".to_owned()
            }
        );
        assert!(error.to_string().contains("'huge'"));
        assert!(error.to_string().contains("model-server"));
    }

    #[test]
    fn limits_error_from_a_routing_error_keeps_its_message() {
        let routing = RoutingError::UnknownProfile {
            profile: "huge".to_owned(),
        };

        let error = LimitsError::from(routing.clone());

        assert_eq!(error.to_string(), routing.to_string());
    }

    #[test]
    fn cgroup_settings_default_profile_lists_the_four_limits() {
        let limits = limits_for_profile(&profile("default")).expect("default");
        assert_eq!(
            cgroup_settings(&limits).expect("settings"),
            vec![
                "memory.max=201326592".to_owned(),
                "memory.swap.max=0".to_owned(),
                "cpu.max=100000 100000".to_owned(),
                "pids.max=64".to_owned(),
            ]
        );
    }

    #[test]
    fn cgroup_settings_model_server_profile_allows_four_cpus_and_1600_mib() {
        let limits = LimitsProfile::ModelServer.limits();

        let settings = cgroup_settings(&limits).expect("settings");

        assert_eq!(
            settings,
            vec![
                "memory.max=1677721600".to_owned(),
                "memory.swap.max=0".to_owned(),
                "cpu.max=400000 100000".to_owned(),
                "pids.max=64".to_owned(),
            ]
        );
    }

    #[test]
    fn cgroup_settings_two_vcpus_double_the_cpu_quota() {
        let limits = SandboxLimits {
            vcpu_count: 2,
            ..default_limits()
        };
        assert!(
            cgroup_settings(&limits)
                .expect("settings")
                .contains(&"cpu.max=200000 100000".to_owned())
        );
    }

    #[test]
    fn cgroup_settings_memory_overflow_is_rejected() {
        let limits = SandboxLimits {
            memory_mib: u32::MAX,
            ..default_limits()
        };
        let error = cgroup_settings(&limits).expect_err("overflow");
        assert!(matches!(error, LimitsError::MemoryTooLarge { .. }));
        assert!(error.to_string().contains("too large"));
    }
}
