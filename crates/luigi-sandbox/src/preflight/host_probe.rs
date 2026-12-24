//! Host facts needed by preflight checks, behind a seam for tests.

use std::path::{Path, PathBuf};

use luigi_guest_agent::protocol::messages::PROTOCOL_VERSION;

#[cfg(target_os = "linux")]
use super::vm_egress::VmEgressProbe;
use super::{
    capabilities::derive_capabilities,
    egress::{EgressProbe, SkippedEgressProbe, check_egress_denied},
    firecracker_tools::{ToolVersion, evaluate_tool, probe_tool_version},
    guest_image::evaluate_guest_image,
    gvisor_checks::{
        RunscFacts, RunscVersion, UserNamespaceFacts, evaluate_gvisor_limits, evaluate_runsc,
        evaluate_user_namespaces, probe_runsc, read_user_namespace_facts,
    },
    kvm::{KVM_DEVICE_PATH, KvmContext, KvmStatus, evaluate_kvm, probe_kvm_device},
    optional_images::{evaluate_ai_guest_image, evaluate_model_image},
    platform::{classify_platform, evaluate_platform},
    privileges::{current_effective_uid, evaluate_privileges},
    report::{CheckId, CheckStatus, HostSummary, PreflightCheck, PreflightReport},
    resources::{available_cores, evaluate_cpu_cores, evaluate_disk_space, free_disk_bytes},
    sudo_support::{SudoVersion, evaluate_sudo, probe_sudo_version},
};
use crate::{
    host::sandbox_config::{
        FIRECRACKER_BIN_ENV, JAILER_BIN_ENV, SUDO_BIN_ENV, SandboxConfig, SandboxConfigError,
    },
    images::{
        catalog::{CatalogExpectations, ImageDirs, OptionalImages},
        gvisor_pins::{GvisorPins, GvisorPinsError},
        manifest::{ImageError, VerifiedImage, verify_guest_image},
        pins::{ArtifactPins, PinsError, bundled_pins_sha256},
    },
};

/// Files that container runtimes create inside a container.
pub const CONTAINER_MARKER_PATHS: [&str; 2] = ["/.dockerenv", "/run/.containerenv"];

/// Source of host facts for preflight checks.
pub trait HostProbe {
    /// Operating system name, as in `std::env::consts::OS`.
    fn host_os(&self) -> &str;
    /// CPU architecture, as in `std::env::consts::ARCH`.
    fn host_arch(&self) -> &str;
    /// True when this process runs inside a container.
    fn in_container(&self) -> bool;
    /// KVM device status.
    fn kvm_status(&self) -> KvmStatus;
    /// Effective user id of this process.
    fn effective_uid(&self) -> u32;
    /// The directory whose free space matters (where Luigi writes its data).
    fn data_directory(&self) -> &Path;
    /// Bytes free in [`HostProbe::data_directory`], if readable.
    fn free_disk_bytes(&self) -> Option<u64>;
    /// CPU cores this process may use, if known.
    fn available_cores(&self) -> Option<usize>;
    /// The egress probe to use.
    fn egress_probe(&self) -> &dyn EgressProbe;
    /// The sandbox settings from the environment.
    ///
    /// # Errors
    ///
    /// Returns [`SandboxConfigError`] when a setting is not acceptable.
    fn sandbox_config(&self) -> Result<SandboxConfig, SandboxConfigError>;
    /// What `<binary> --version` reports. Only called on Linux hosts.
    fn tool_version(&self, binary: &Path) -> ToolVersion;
    /// What `<sudo> --version` reports. Only called on Linux hosts.
    fn sudo_version(&self, binary: &Path) -> SudoVersion;
    /// Verifies the guest image named by `config` against `pins`. Only called on Linux hosts.
    ///
    /// # Errors
    ///
    /// Returns [`ImageError`] when the image is missing or does not match.
    fn guest_image(
        &self,
        config: &SandboxConfig,
        pins: &ArtifactPins,
    ) -> Result<VerifiedImage, ImageError>;
    /// Verifies the AI guest and model images named by `config`, as the image catalog does.
    /// Only called on Linux hosts.
    fn optional_images(&self, config: &SandboxConfig, pins: &ArtifactPins) -> OptionalImages;
    /// What the `runsc` named by `config` reports and whether it matches `pins`. Only called on
    /// Linux hosts.
    fn runsc_facts(&self, config: &SandboxConfig, pins: &GvisorPins) -> RunscFacts;
    /// The host's user-namespace settings. Only called on Linux hosts.
    fn user_namespace_facts(&self) -> UserNamespaceFacts;
}

/// The egress probe of the real host.
#[derive(Debug, Clone)]
enum SystemEgress {
    /// The check does not run; it says why.
    Skipped(SkippedEgressProbe),
    /// The opt-in canary sandbox.
    #[cfg(target_os = "linux")]
    Canary(VmEgressProbe),
}

impl SystemEgress {
    #[cfg(target_os = "linux")]
    fn select(boot_canary: bool) -> Self {
        if boot_canary {
            Self::Canary(VmEgressProbe::production())
        } else {
            Self::Skipped(SkippedEgressProbe::needs_boot_canary())
        }
    }

    #[cfg(not(target_os = "linux"))]
    fn select(_boot_canary: bool) -> Self {
        Self::Skipped(SkippedEgressProbe::needs_linux())
    }

    fn probe(&self) -> &dyn EgressProbe {
        match self {
            Self::Skipped(probe) => probe,
            #[cfg(target_os = "linux")]
            Self::Canary(probe) => probe,
        }
    }
}

/// Probes the real host. Never sends network packets and never writes files, unless the
/// opt-in canary sandbox is enabled with [`SystemHostProbe::with_boot_canary`].
#[derive(Debug, Clone)]
pub struct SystemHostProbe {
    egress: SystemEgress,
    data_directory: PathBuf,
}

impl SystemHostProbe {
    /// Probes the real host, measuring free space in `data_directory`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::preflight::host_probe::{HostProbe, SystemHostProbe};
    /// let probe = SystemHostProbe::new(".".into());
    /// assert_eq!(probe.data_directory(), std::path::Path::new("."));
    /// ```
    #[must_use]
    pub fn new(data_directory: PathBuf) -> Self {
        Self {
            egress: SystemEgress::select(false),
            data_directory,
        }
    }

    /// Turns the opt-in canary sandbox on or off. It is off by default. On hosts other than
    /// Linux the setting has no effect, because sandboxes cannot run there.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::preflight::host_probe::SystemHostProbe;
    /// let _probe = SystemHostProbe::new(".".into()).with_boot_canary(false);
    /// ```
    #[must_use]
    pub fn with_boot_canary(mut self, enabled: bool) -> Self {
        self.egress = SystemEgress::select(enabled);
        self
    }
}

impl HostProbe for SystemHostProbe {
    fn host_os(&self) -> &str {
        std::env::consts::OS
    }

    fn host_arch(&self) -> &str {
        std::env::consts::ARCH
    }

    fn in_container(&self) -> bool {
        CONTAINER_MARKER_PATHS
            .iter()
            .any(|marker| Path::new(marker).exists())
    }

    fn kvm_status(&self) -> KvmStatus {
        probe_kvm_device(Path::new(KVM_DEVICE_PATH))
    }

    fn effective_uid(&self) -> u32 {
        current_effective_uid()
    }

    fn data_directory(&self) -> &Path {
        &self.data_directory
    }

    fn free_disk_bytes(&self) -> Option<u64> {
        free_disk_bytes(&self.data_directory)
    }

    fn available_cores(&self) -> Option<usize> {
        available_cores()
    }

    fn egress_probe(&self) -> &dyn EgressProbe {
        self.egress.probe()
    }

    fn sandbox_config(&self) -> Result<SandboxConfig, SandboxConfigError> {
        SandboxConfig::from_environment()
    }

    fn tool_version(&self, binary: &Path) -> ToolVersion {
        probe_tool_version(binary)
    }

    fn sudo_version(&self, binary: &Path) -> SudoVersion {
        probe_sudo_version(binary)
    }

    fn guest_image(
        &self,
        config: &SandboxConfig,
        pins: &ArtifactPins,
    ) -> Result<VerifiedImage, ImageError> {
        verify_guest_image(
            &config.guest_image_dir,
            pins,
            &bundled_pins_sha256(),
            PROTOCOL_VERSION,
        )
    }

    fn optional_images(&self, config: &SandboxConfig, pins: &ArtifactPins) -> OptionalImages {
        OptionalImages::verify(
            &ImageDirs::from_config(config),
            &CatalogExpectations::bundled(pins, PROTOCOL_VERSION),
        )
    }

    fn runsc_facts(&self, config: &SandboxConfig, pins: &GvisorPins) -> RunscFacts {
        probe_runsc(&config.runsc_binary, pins, std::env::consts::ARCH)
    }

    fn user_namespace_facts(&self) -> UserNamespaceFacts {
        read_user_namespace_facts(
            Path::new("/proc"),
            Path::new("/sys/kernel/security"),
            Path::new("/etc/apparmor.d"),
        )
    }
}

/// Runs all checks in order and derives what the host can run.
///
/// The order is platform, kvm, non-root, disk-space, cpu-cores, firecracker, jailer,
/// guest-image, ai-guest-image, model-image, sudo, runsc, user-namespaces, gvisor-limits and
/// egress-deny.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::preflight::host_probe::{run_preflight, SystemHostProbe};
/// let report = run_preflight(&SystemHostProbe::new(".".into()));
/// assert_eq!(report.checks().len(), 15);
/// assert_eq!(report.capabilities().len(), 3);
/// ```
#[must_use]
pub fn run_preflight(probe: &dyn HostProbe) -> PreflightReport {
    let (os, arch) = (probe.host_os(), probe.host_arch());
    let kvm_context = KvmContext {
        host_os: os,
        in_container: probe.in_container(),
    };
    let mut checks = vec![
        evaluate_platform(os, arch),
        evaluate_kvm(&probe.kvm_status(), kvm_context),
        evaluate_privileges(probe.effective_uid()),
        evaluate_disk_space(probe.free_disk_bytes(), probe.data_directory()),
        evaluate_cpu_cores(probe.available_cores()),
    ];
    checks.extend(sandbox_checks(probe, os, ArtifactPins::bundled()));
    let is_kvm_usable = checks
        .iter()
        .any(|check| check.id == CheckId::Kvm && check.status == CheckStatus::Pass);
    checks.extend(gvisor_checks(
        probe,
        os,
        is_kvm_usable,
        GvisorPins::bundled(),
    ));
    checks.push(check_egress_denied(probe.egress_probe()));
    let capabilities = derive_capabilities(classify_platform(os, arch), &checks);
    let host = HostSummary {
        os: os.to_owned(),
        arch: arch.to_owned(),
    };
    PreflightReport::new(host, checks, capabilities)
}

/// The firecracker, jailer, guest-image, ai-guest-image, model-image and sudo checks.
///
/// Other hosts than Linux never run a binary or read an image. A bad setting or an unreadable
/// version list fails the first check and leaves the other five unchecked.
fn sandbox_checks(
    probe: &dyn HostProbe,
    os: &str,
    pins: Result<ArtifactPins, PinsError>,
) -> [PreflightCheck; 6] {
    if os != "linux" {
        return not_linux_checks(os);
    }
    let config = match probe.sandbox_config() {
        Ok(config) => config,
        Err(error) => {
            return setup_problem(
                error.to_string(),
                "Valid sandbox settings.",
                "Correct the setting it names.",
            );
        }
    };
    let pins = match pins {
        Ok(pins) => pins,
        Err(error) => {
            return setup_problem(
                format!("the built-in version list cannot be read: {error}"),
                "A working Luigi build.",
                "This is a bug in this build of Luigi. Please report it.",
            );
        }
    };
    let version = &pins.firecracker.version;
    let firecracker = evaluate_tool(
        CheckId::Firecracker,
        "Firecracker",
        FIRECRACKER_BIN_ENV,
        &config.firecracker_binary,
        &probe.tool_version(&config.firecracker_binary),
        version,
        os,
    );
    let jailer = evaluate_tool(
        CheckId::Jailer,
        "jailer",
        JAILER_BIN_ENV,
        &config.jailer_binary,
        &probe.tool_version(&config.jailer_binary),
        version,
        os,
    );
    let guest_image = evaluate_guest_image(
        &probe.guest_image(&config, &pins),
        &config.guest_image_dir,
        os,
    );
    let optional = probe.optional_images(&config, &pins);
    let ai_guest_image =
        evaluate_ai_guest_image(&optional.ai_guest, &config.ai_guest_image_dir, os);
    let model_image = evaluate_model_image(&optional.model, &config.model_image_dir, os);
    let sudo = evaluate_sudo(
        &probe.sudo_version(&config.sudo_binary),
        &config.sudo_binary,
        SUDO_BIN_ENV,
        os,
    );
    [
        firecracker,
        jailer,
        guest_image,
        ai_guest_image,
        model_image,
        sudo,
    ]
}

/// The runsc, user-namespaces and gvisor-limits checks (ADR-0070, ADR-0079). Other hosts than
/// Linux never run `runsc` or read a setting.
fn gvisor_checks(
    probe: &dyn HostProbe,
    os: &str,
    is_kvm_usable: bool,
    pins: Result<GvisorPins, GvisorPinsError>,
) -> [PreflightCheck; 3] {
    let limits = evaluate_gvisor_limits(is_kvm_usable, os);
    if os != "linux" {
        let missing = RunscFacts {
            version: RunscVersion::Missing,
            install: Ok(()),
        };
        return [
            evaluate_runsc(&missing, Path::new(""), "", os),
            evaluate_user_namespaces(&UserNamespaceFacts::default(), os),
            limits,
        ];
    }
    let runsc = match (probe.sandbox_config(), pins) {
        (Ok(config), Ok(pins)) => evaluate_runsc(
            &probe.runsc_facts(&config, &pins),
            &config.runsc_binary,
            &pins.version_line,
            os,
        ),
        (Err(error), _) => PreflightCheck::problem(
            CheckId::Runsc,
            CheckStatus::Fail,
            error.to_string(),
            "Valid sandbox settings.",
            "Correct the setting it names.",
        ),
        (Ok(_), Err(error)) => PreflightCheck::problem(
            CheckId::Runsc,
            CheckStatus::Fail,
            format!("the built-in gVisor pins cannot be read: {error}"),
            "A working Luigi build.",
            "This is a bug in this build of Luigi. Please report it.",
        ),
    };
    [
        runsc,
        evaluate_user_namespaces(&probe.user_namespace_facts(), os),
        limits,
    ]
}

/// The six sandbox checks on a host that cannot run sandboxes. Nothing is read or run.
fn not_linux_checks(os: &str) -> [PreflightCheck; 6] {
    let nowhere = Path::new("");
    let tool = |id, name, setting| {
        evaluate_tool(id, name, setting, nowhere, &ToolVersion::Missing, "", os)
    };
    let missing_image = Err(ImageError::Missing {
        path: PathBuf::new(),
    });
    let not_in_catalog = Err(ImageError::NotInCatalog { image: "none" });
    [
        tool(CheckId::Firecracker, "Firecracker", FIRECRACKER_BIN_ENV),
        tool(CheckId::Jailer, "jailer", JAILER_BIN_ENV),
        evaluate_guest_image(&missing_image, nowhere, os),
        evaluate_ai_guest_image(&not_in_catalog, nowhere, os),
        evaluate_model_image(&not_in_catalog, nowhere, os),
        evaluate_sudo(&SudoVersion::Missing, nowhere, SUDO_BIN_ENV, os),
    ]
}

/// The first check fails with `summary`; the other five wait for it.
fn setup_problem(summary: String, requirement: &str, fix: &str) -> [PreflightCheck; 6] {
    let waiting = |id| {
        PreflightCheck::problem(
            id,
            CheckStatus::Warn,
            "not checked: the firecracker check failed first",
            requirement,
            "Fix the firecracker check first, then run again.",
        )
    };
    [
        PreflightCheck::problem(
            CheckId::Firecracker,
            CheckStatus::Fail,
            summary,
            requirement,
            fix,
        ),
        waiting(CheckId::Jailer),
        waiting(CheckId::GuestImage),
        waiting(CheckId::AiGuestImage),
        waiting(CheckId::ModelImage),
        waiting(CheckId::Sudo),
    ]
}

#[cfg(test)]
mod tests {
    use std::{
        net::SocketAddrV4,
        sync::atomic::{AtomicUsize, Ordering},
    };

    use super::*;
    use crate::{
        images::{
            catalog::BootImage,
            manifest::{GuestImageManifest, ManifestAgent, ManifestFile},
            sha256::sha256_bytes,
        },
        preflight::{
            egress::EgressProbeResult,
            report::{CapabilityState, CheckStatus},
            resources::RECOMMENDED_FREE_BYTES,
        },
    };

    struct BlockedProbe;

    impl EgressProbe for BlockedProbe {
        fn probe(&self, _destination: SocketAddrV4) -> EgressProbeResult {
            EgressProbeResult::Blocked
        }
    }

    fn pinned_version() -> String {
        ArtifactPins::bundled().unwrap().firecracker.version
    }

    fn found_pinned() -> ToolVersion {
        ToolVersion::Found {
            version: pinned_version(),
        }
    }

    fn verified_image() -> VerifiedImage {
        let file = |name: &str| ManifestFile {
            file: name.to_owned(),
            sha256: sha256_bytes(name.as_bytes()),
        };
        VerifiedImage {
            image_dir: PathBuf::from("/img"),
            kernel_path: PathBuf::from("/img/vmlinux"),
            rootfs_path: PathBuf::from("/img/rootfs.ext4"),
            manifest: GuestImageManifest {
                format_version: 1,
                image_name: "luigi-guest-agent".to_owned(),
                arch: "x86_64".to_owned(),
                firecracker_version: pinned_version(),
                pins_sha256: bundled_pins_sha256(),
                kernel: file("vmlinux"),
                rootfs: file("rootfs.ext4"),
                agent: ManifestAgent {
                    sha256: sha256_bytes(b"agent"),
                    protocol_version: PROTOCOL_VERSION,
                },
            },
        }
    }

    fn verified_optional_images() -> OptionalImages {
        let boot = |image| Ok(BootImage::new(image, "/k".into(), "/r".into()));
        OptionalImages {
            ai_guest: boot(luigi_core::execution::guest_routing::GuestImage::AiGuest),
            model: boot(luigi_core::execution::guest_routing::GuestImage::ModelServer),
        }
    }

    struct FakeHost {
        os: &'static str,
        config: Result<SandboxConfig, SandboxConfigError>,
        firecracker: ToolVersion,
        jailer: ToolVersion,
        image: Result<VerifiedImage, ImageError>,
        optional: OptionalImages,
        sudo: SudoVersion,
        runsc: RunscFacts,
        namespaces: UserNamespaceFacts,
        kvm: KvmStatus,
        sandbox_reads: AtomicUsize,
    }

    impl FakeHost {
        fn ready() -> Self {
            Self {
                os: "linux",
                config: SandboxConfig::from_lookup(&|_| None, 1000, 1000),
                firecracker: found_pinned(),
                jailer: found_pinned(),
                image: Ok(verified_image()),
                optional: verified_optional_images(),
                sudo: SudoVersion::Classic {
                    version: "1.9.15p5".to_owned(),
                },
                runsc: RunscFacts {
                    version: RunscVersion::Printed(GvisorPins::bundled().unwrap().version_line),
                    install: Ok(()),
                },
                namespaces: UserNamespaceFacts::default(),
                kvm: KvmStatus::Available,
                sandbox_reads: AtomicUsize::new(0),
            }
        }

        fn on_os(os: &'static str) -> Self {
            Self {
                os,
                ..Self::ready()
            }
        }
    }

    #[allow(
        clippy::unnecessary_literal_bound,
        reason = "the trait signature returns borrowed text; the fake returns literals"
    )]
    impl HostProbe for FakeHost {
        fn host_os(&self) -> &str {
            self.os
        }
        fn host_arch(&self) -> &str {
            "x86_64"
        }
        fn in_container(&self) -> bool {
            false
        }
        fn kvm_status(&self) -> KvmStatus {
            self.kvm.clone()
        }
        fn effective_uid(&self) -> u32 {
            1000
        }
        fn data_directory(&self) -> &Path {
            Path::new("/data")
        }
        fn free_disk_bytes(&self) -> Option<u64> {
            Some(RECOMMENDED_FREE_BYTES)
        }
        fn available_cores(&self) -> Option<usize> {
            Some(8)
        }
        fn egress_probe(&self) -> &dyn EgressProbe {
            &BlockedProbe
        }
        fn sandbox_config(&self) -> Result<SandboxConfig, SandboxConfigError> {
            self.sandbox_reads.fetch_add(1, Ordering::SeqCst);
            self.config.clone()
        }
        fn tool_version(&self, binary: &Path) -> ToolVersion {
            self.sandbox_reads.fetch_add(1, Ordering::SeqCst);
            if binary.ends_with("jailer") {
                self.jailer.clone()
            } else {
                self.firecracker.clone()
            }
        }
        fn sudo_version(&self, _binary: &Path) -> SudoVersion {
            self.sandbox_reads.fetch_add(1, Ordering::SeqCst);
            self.sudo.clone()
        }
        fn guest_image(
            &self,
            _config: &SandboxConfig,
            _pins: &ArtifactPins,
        ) -> Result<VerifiedImage, ImageError> {
            self.sandbox_reads.fetch_add(1, Ordering::SeqCst);
            self.image.clone()
        }
        fn optional_images(&self, _config: &SandboxConfig, _pins: &ArtifactPins) -> OptionalImages {
            self.sandbox_reads.fetch_add(1, Ordering::SeqCst);
            self.optional.clone()
        }
        fn runsc_facts(&self, _config: &SandboxConfig, _pins: &GvisorPins) -> RunscFacts {
            self.sandbox_reads.fetch_add(1, Ordering::SeqCst);
            self.runsc.clone()
        }
        fn user_namespace_facts(&self) -> UserNamespaceFacts {
            self.sandbox_reads.fetch_add(1, Ordering::SeqCst);
            self.namespaces
        }
    }

    fn statuses(report: &PreflightReport) -> Vec<(CheckId, CheckStatus)> {
        report
            .checks()
            .iter()
            .map(|check| (check.id, check.status))
            .collect()
    }

    #[test]
    fn run_preflight_when_host_is_ready_returns_fifteen_ordered_passes() {
        let report = run_preflight(&FakeHost::ready());
        let ids: Vec<CheckId> = report.checks().iter().map(|check| check.id).collect();
        assert_eq!(
            ids,
            [
                CheckId::Platform,
                CheckId::Kvm,
                CheckId::NonRoot,
                CheckId::DiskSpace,
                CheckId::CpuCores,
                CheckId::Firecracker,
                CheckId::Jailer,
                CheckId::GuestImage,
                CheckId::AiGuestImage,
                CheckId::ModelImage,
                CheckId::Sudo,
                CheckId::Runsc,
                CheckId::UserNamespaces,
                CheckId::GvisorLimits,
                CheckId::EgressDeny
            ]
        );
        assert!(
            report
                .checks()
                .iter()
                .all(|check| check.status == CheckStatus::Pass)
        );
        assert_eq!(report.host().arch, "x86_64");
        assert_eq!(report.capabilities()[1].state, CapabilityState::Ready);
        assert_eq!(report.capabilities()[2].state, CapabilityState::Ready);
    }

    #[test]
    fn run_preflight_without_kvm_warns_about_gvisor_limits_and_offers_gvisor_runs() {
        let host = FakeHost {
            kvm: KvmStatus::Missing,
            ..FakeHost::ready()
        };

        let report = run_preflight(&host);

        assert_eq!(
            statuses(&report)[13],
            (CheckId::GvisorLimits, CheckStatus::Warn)
        );
        assert_eq!(report.capabilities()[1].state, CapabilityState::NeedsFix);
        assert_eq!(report.capabilities()[2].state, CapabilityState::Ready);
    }

    #[test]
    fn gvisor_checks_report_bad_settings_bad_pins_and_a_mismatching_runsc() {
        let bad_settings = FakeHost {
            config: Err(SandboxConfigError::RootIdentity),
            ..FakeHost::ready()
        };
        let mismatching = FakeHost {
            runsc: RunscFacts {
                version: RunscVersion::Printed("runsc version release-1".to_owned()),
                install: Ok(()),
            },
            ..FakeHost::ready()
        };
        let pins_error = Err(GvisorPinsError::Malformed {
            message: "broken".to_owned(),
        });

        let settings = gvisor_checks(&bad_settings, "linux", true, GvisorPins::bundled());
        let pins = gvisor_checks(&FakeHost::ready(), "linux", true, pins_error);
        let version = gvisor_checks(&mismatching, "linux", true, GvisorPins::bundled());

        assert_eq!(
            settings[0].summary,
            SandboxConfigError::RootIdentity.to_string()
        );
        assert!(pins[0].fix.as_deref().unwrap().contains("report"));
        assert_eq!(version[0].status, CheckStatus::Fail);
        assert_eq!(version[1].status, CheckStatus::Pass);
    }

    #[test]
    fn run_preflight_when_host_is_not_linux_reads_nothing_and_warns_on_sandbox_checks() {
        let host = FakeHost::on_os("macos");
        let report = run_preflight(&host);
        assert_eq!(host.sandbox_reads.load(Ordering::SeqCst), 0);
        let sandbox: Vec<CheckStatus> = report.checks()[5..14]
            .iter()
            .map(|check| check.status)
            .collect();
        assert_eq!(sandbox, [CheckStatus::Warn; 9]);
        assert_eq!(
            report.checks()[5].summary,
            "not checked: sandbox runs need Linux"
        );
    }

    #[test]
    fn run_preflight_when_a_tool_is_missing_or_the_image_is_missing_warns_with_paths() {
        let host = FakeHost {
            firecracker: ToolVersion::Missing,
            image: Err(ImageError::Missing {
                path: PathBuf::from("/x"),
            }),
            ..FakeHost::ready()
        };
        let report = run_preflight(&host);
        assert_eq!(
            report.checks()[5].summary,
            "Firecracker not found at /usr/local/bin/firecracker"
        );
        assert_eq!(report.checks()[6].status, CheckStatus::Pass);
        assert_eq!(
            report.checks()[7].summary,
            "guest image not found in /srv/luigi/images/luigi-guest-agent"
        );
        assert!(!report.has_failures());
    }

    #[test]
    fn run_preflight_when_the_ai_guest_image_is_missing_warns_and_sandbox_runs_need_it() {
        let host = FakeHost {
            optional: OptionalImages {
                ai_guest: Err(ImageError::NotInCatalog { image: "ai-guest" }),
                model: Err(ImageError::NotInCatalog {
                    image: "model-server",
                }),
            },
            ..FakeHost::ready()
        };
        let report = run_preflight(&host);
        assert_eq!(
            statuses(&report)[8..10],
            [
                (CheckId::AiGuestImage, CheckStatus::Warn),
                (CheckId::ModelImage, CheckStatus::Warn)
            ]
        );
        assert!(!report.has_failures());
        let sandbox_runs = &report.capabilities()[1];
        assert_eq!(sandbox_runs.state, CapabilityState::NeedsFix);
        assert!(
            sandbox_runs
                .reason
                .as_deref()
                .unwrap()
                .starts_with("ai-guest-image: AI guest image not found")
        );
    }

    #[test]
    fn run_preflight_when_jailer_has_another_version_fails_and_sandbox_runs_need_a_fix() {
        let host = FakeHost {
            jailer: ToolVersion::Found {
                version: "0.0.1".to_owned(),
            },
            ..FakeHost::ready()
        };
        let report = run_preflight(&host);
        assert_eq!(report.checks()[6].status, CheckStatus::Fail);
        assert_eq!(report.capabilities()[1].state, CapabilityState::NeedsFix);
    }

    #[test]
    fn run_preflight_when_sudo_is_sudo_rs_fails_the_sudo_check_and_sandbox_runs_need_a_fix() {
        let host = FakeHost {
            sudo: SudoVersion::SudoRs {
                version: "0.2.8".to_owned(),
            },
            ..FakeHost::ready()
        };
        let report = run_preflight(&host);
        assert_eq!(statuses(&report)[10], (CheckId::Sudo, CheckStatus::Fail));
        assert_eq!(report.capabilities()[1].state, CapabilityState::NeedsFix);
        assert!(
            report.capabilities()[1]
                .reason
                .as_deref()
                .unwrap()
                .starts_with("sudo: sudo-rs 0.2.8")
        );
    }

    #[test]
    fn run_preflight_when_settings_are_invalid_fails_the_first_sandbox_check_only() {
        let host = FakeHost {
            config: Err(SandboxConfigError::RootIdentity),
            ..FakeHost::ready()
        };
        let report = run_preflight(&host);
        let checks = &report.checks()[5..11];
        assert_eq!(checks[0].status, CheckStatus::Fail);
        assert_eq!(
            checks[0].summary,
            SandboxConfigError::RootIdentity.to_string()
        );
        assert_eq!(
            checks[0].fix.as_deref(),
            Some("Correct the setting it names.")
        );
        assert!(
            checks[1..]
                .iter()
                .all(|check| check.status == CheckStatus::Warn)
        );
        assert_eq!(
            statuses(&report)[14],
            (CheckId::EgressDeny, CheckStatus::Pass)
        );
    }

    #[test]
    fn sandbox_checks_when_the_version_list_cannot_be_read_fails_with_a_bug_report_hint() {
        let host = FakeHost::ready();
        let pins = Err(PinsError::UnsupportedSchema { found: 9 });
        let checks = sandbox_checks(&host, "linux", pins);
        assert_eq!(checks[0].status, CheckStatus::Fail);
        assert!(checks[0].summary.contains("version list"));
        assert!(checks[0].fix.as_deref().unwrap().contains("report"));
        assert!(
            checks[1..]
                .iter()
                .all(|check| check.status == CheckStatus::Warn)
        );
    }

    #[test]
    fn run_preflight_when_real_host_has_fifteen_checks_and_non_root_passes() {
        let probe = SystemHostProbe::new(PathBuf::from("."));
        let report = run_preflight(&probe);
        assert_eq!(report.checks().len(), 15);
        assert_eq!(report.host().os, std::env::consts::OS);
        let non_root = report
            .checks()
            .iter()
            .find(|check| check.id == CheckId::NonRoot);
        assert_eq!(non_root.map(|check| check.status), Some(CheckStatus::Pass));
        let first_reading = probe.free_disk_bytes();
        let second_reading = free_disk_bytes(Path::new("."));
        assert_eq!(first_reading.is_some(), second_reading.is_some());
        let tolerance_bytes: u64 = 1024 * 1024 * 1024;
        let difference = first_reading
            .unwrap_or(0)
            .abs_diff(second_reading.unwrap_or(0));
        assert!(difference < tolerance_bytes);
        assert_eq!(probe.available_cores(), available_cores());
        let expected_container = CONTAINER_MARKER_PATHS
            .iter()
            .any(|marker| Path::new(marker).exists());
        assert_eq!(probe.in_container(), expected_container);
    }

    #[test]
    fn egress_probe_when_boot_canary_is_off_skips_without_a_sandbox() {
        let probe = SystemHostProbe::new(PathBuf::from(".")).with_boot_canary(false);
        let result = probe
            .egress_probe()
            .probe(crate::preflight::egress::EGRESS_CANARY_DESTINATION);
        assert!(matches!(result, EgressProbeResult::NotChecked { .. }));
    }

    #[test]
    fn with_boot_canary_when_enabled_still_builds_a_probe_without_starting_anything() {
        let probe = SystemHostProbe::new(PathBuf::from(".")).with_boot_canary(true);
        let _egress = probe.egress_probe();
        let again = probe.with_boot_canary(false);
        let result = again
            .egress_probe()
            .probe(crate::preflight::egress::EGRESS_CANARY_DESTINATION);
        assert!(matches!(result, EgressProbeResult::NotChecked { .. }));
    }

    #[test]
    fn system_probe_when_asked_for_sandbox_facts_reads_the_real_host_deterministically() {
        let probe = SystemHostProbe::new(PathBuf::from("."));
        let config = SandboxConfig::from_lookup(
            &|name| (name == "LUIGI_SANDBOX_ROOT").then(|| "/definitely/not/here".to_owned()),
            1000,
            1000,
        )
        .unwrap();
        let pins = ArtifactPins::bundled().unwrap();
        assert!(matches!(
            probe.guest_image(&config, &pins),
            Err(ImageError::Missing { .. })
        ));
        assert_eq!(
            probe.optional_images(&config, &pins).ai_guest,
            Err(ImageError::NotInCatalog { image: "ai-guest" })
        );
        assert_eq!(
            probe.tool_version(Path::new("/definitely/not/here")),
            ToolVersion::Missing
        );
        assert_eq!(
            probe.sudo_version(Path::new("/definitely/not/here")),
            SudoVersion::Missing
        );
        let _config = probe.sandbox_config();
        let missing_runsc = SandboxConfig::from_lookup(
            &|name| (name == "LUIGI_RUNSC_BIN").then(|| "/definitely/not/runsc".to_owned()),
            1000,
            1000,
        )
        .unwrap();
        let runsc = probe.runsc_facts(&missing_runsc, &GvisorPins::bundled().unwrap());
        assert_eq!(runsc.version, RunscVersion::Missing);
        let _namespaces = probe.user_namespace_facts();
    }
}
