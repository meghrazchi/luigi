//! The OCI bundle Luigi writes for one gVisor sandbox (ADR-0070 a, ADR-0079 b, c).
//!
//! The root file system is built once per guest image from the image's own agent binary
//! (`luigi-guest-agent` next to `guest-image.json`, checked against the manifest's agent hash),
//! with the same layout as the Firecracker image: empty mount points, two account files and the
//! agent at `/sbin/luigi-guest-agent`. It is shared read-only by every sandbox of a target. The
//! per-sandbox `config.json` runs the agent's `serve --stdio` as `nobody` with no capabilities,
//! `noNewPrivileges`, an empty environment, a read-only root, size-capped tmpfs scratch, no host
//! mounts and the limits of the routed profile that gVisor can enforce without cgroups.

use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use luigi_core::{
    execution::guest_routing::{GuestImage, LOCAL_MODEL_TARGET_SUFFIX, SandboxLimits},
    primitives::ids::TargetId,
};
use serde_json::{Value, json};

use crate::{
    firecracker::instance::io_at,
    guest_session::step_error::StepError,
    images::sha256::{Sha256Digest, sha256_file},
};

/// The agent binary inside a probe or AI guest image folder, next to `guest-image.json`.
pub const AGENT_FILE_IN_IMAGE: &str = "luigi-guest-agent";

/// Where the agent lives in the sandbox's root file system (as in the Firecracker image).
pub const AGENT_PATH_IN_ROOTFS: &str = "/sbin/luigi-guest-agent";

/// The user and group the agent runs as (`nobody`).
pub const AGENT_UID: u32 = 65_534;

/// The open files one sandbox may hold.
pub const MAX_OPEN_FILES: u64 = 1024;

/// The size of the `/tmp` scratch file system.
pub const TMP_SIZE_MIB: u32 = 16;

/// The folders of the root file system and their modes (as in `ai-guest-rootfs.toml`).
const DIRECTORIES: [(&str, u32); 7] = [
    ("sbin", 0o755),
    ("proc", 0o755),
    ("sys", 0o755),
    ("dev", 0o755),
    ("tmp", 0o1777),
    ("run", 0o755),
    ("etc", 0o755),
];

/// `/etc/passwd`; the login shell names a path that does not exist on purpose.
const PASSWD: &str =
    "root:x:0:0:root:/:/sbin/nologin\nnobody:x:65534:65534:nobody:/:/sbin/nologin\n";

/// `/etc/group`.
const GROUP: &str = "root:x:0:\nnogroup:x:65534:\n";

const BYTES_PER_MIB: u64 = 1024 * 1024;

/// Builds the shared read-only root file system of one image in `rootfs`.
///
/// The agent is copied first and its copy is hashed, so the file the sandboxes run is the one
/// that matched `expected` (no gap between check and use).
///
/// # Errors
///
/// Returns a [`StepError`] when a file cannot be written, or when the copied agent does not match
/// the manifest's agent hash (the image must be rebuilt). A failed build removes `rootfs`.
///
/// # Examples
///
/// ```no_run
/// use std::path::Path;
/// use luigi_sandbox::{gvisor::bundle::build_rootfs, images::sha256::sha256_bytes};
///
/// let built = build_rootfs(Path::new("/img/luigi-guest-agent"), &sha256_bytes(b"agent"), Path::new("/w/rootfs"));
/// assert!(built.is_err());
/// ```
pub fn build_rootfs(agent: &Path, expected: &Sha256Digest, rootfs: &Path) -> Result<(), StepError> {
    let built = write_rootfs(agent, expected, rootfs);
    if built.is_err() {
        let _removed = fs::remove_dir_all(rootfs);
    }
    built
}

fn write_rootfs(agent: &Path, expected: &Sha256Digest, rootfs: &Path) -> Result<(), StepError> {
    let installed = rootfs.join(AGENT_PATH_IN_ROOTFS.trim_start_matches('/'));
    write_tree(agent, rootfs, &installed).map_err(io_at(
        "build the gVisor root file system from the image's agent in",
        rootfs,
    ))?;
    // An unreadable copy counts as a mismatch: either way the sandboxes must not run it.
    if sha256_file(&installed).is_ok_and(|actual| actual == *expected) {
        Ok(())
    } else {
        Err(StepError::Failed(format!(
            "{} does not match the agent hash in guest-image.json; rebuild the image with \
             build-guest-image.py",
            agent.display()
        )))
    }
}

/// Sets the permission bits of `path`.
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

/// Creates the folders and files of the root file system with their modes, then copies the
/// agent to `installed`.
fn write_tree(agent: &Path, rootfs: &Path, installed: &Path) -> std::io::Result<()> {
    DIRECTORIES
        .iter()
        .try_for_each(|(folder, mode)| {
            let path = rootfs.join(folder);
            fs::create_dir_all(&path).and_then(|()| set_mode(&path, *mode))
        })
        .and_then(|()| {
            [("etc/passwd", PASSWD), ("etc/group", GROUP)]
                .iter()
                .try_for_each(|(file, content)| {
                    let path = rootfs.join(file);
                    fs::write(&path, content).and_then(|()| set_mode(&path, 0o444))
                })
        })
        .and_then(|()| fs::copy(agent, installed))
        .and_then(|_copied| set_mode(installed, 0o555))
}

/// The agent command line of a sandbox of `image` routed for `target_id`: `serve --stdio`
/// with the role and fixture the Firecracker guest gets on its kernel command line.
///
/// # Errors
///
/// Returns a [`StepError`] for the model image: the model guest runs on Firecracker only,
/// because its weights drive would need a host mount (ADR-0079 e).
///
/// # Examples
///
/// ```
/// use luigi_core::{execution::guest_routing::GuestImage, primitives::ids::TargetId};
/// use luigi_sandbox::gvisor::bundle::agent_arguments;
///
/// let arguments = agent_arguments(GuestImage::AiGuest, &TargetId::new("fixture-rag.local")?)?;
/// assert_eq!(arguments[1..], ["serve", "--stdio", "--role", "ai-fixture", "--fixture", "fixture-rag", "--model", "brokered"]);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn agent_arguments(image: GuestImage, target_id: &TargetId) -> Result<Vec<String>, StepError> {
    let mut arguments: Vec<String> = [AGENT_PATH_IN_ROOTFS, "serve", "--stdio"]
        .map(str::to_owned)
        .to_vec();
    match image {
        GuestImage::Probe => {}
        GuestImage::AiGuest => {
            let target = target_id.as_str();
            let (fixture, is_local) = target
                .strip_suffix(LOCAL_MODEL_TARGET_SUFFIX)
                .map_or((target, false), |fixture| (fixture, true));
            arguments
                .extend(["--role", image.agent_role(), "--fixture", fixture].map(str::to_owned));
            if is_local {
                arguments.extend(["--model", "brokered"].map(str::to_owned));
            }
        }
        GuestImage::ModelServer => {
            return Err(StepError::Failed(
                "the model guest runs on the Firecracker backend only (ADR-0079); use \
                 LUIGI_SANDBOX_BACKEND=firecracker for --model local"
                    .to_owned(),
            ));
        }
    }
    Ok(arguments)
}

/// One `rlimit` entry with the same soft and hard value.
fn rlimit(kind: &str, value: u64) -> Value {
    json!({ "type": kind, "hard": value, "soft": value })
}

/// A size-capped tmpfs mount.
fn tmpfs(destination: &str, options: &[&str]) -> Value {
    json!({ "destination": destination, "type": "tmpfs", "source": "tmpfs", "options": options })
}

/// The `config.json` of one sandbox (OCI runtime spec 1.0).
///
/// Limits (ADR-0079 c): `RLIMIT_AS` is the profile's memory plus its overhead, `RLIMIT_NPROC` its
/// process count and `RLIMIT_CPU` its attempt time; the Sentry enforces these. The cgroup values
/// in `linux.resources` are written too, but `runsc --ignore-cgroups` does not apply them.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use luigi_core::execution::guest_routing::LimitsProfile;
/// use luigi_sandbox::gvisor::bundle::oci_config;
///
/// let config = oci_config(&["/sbin/luigi-guest-agent".to_owned()], Path::new("/w/rootfs"), &LimitsProfile::Default.limits());
/// assert_eq!(config["root"]["readonly"], true);
/// assert_eq!(config["process"]["noNewPrivileges"], true);
/// ```
#[must_use]
pub fn oci_config(arguments: &[String], rootfs: &Path, limits: &SandboxLimits) -> Value {
    let memory_bytes = u64::from(limits.memory_mib).saturating_mul(BYTES_PER_MIB);
    let address_space_bytes = u64::from(limits.memory_mib)
        .saturating_add(u64::from(limits.vmm_overhead_mib))
        .saturating_mul(BYTES_PER_MIB);
    let tmp_size = format!("size={TMP_SIZE_MIB}m");
    let no_capabilities: [&str; 0] = [];
    json!({
        "ociVersion": "1.0.2",
        "process": {
            "terminal": false,
            "user": { "uid": AGENT_UID, "gid": AGENT_UID },
            "args": arguments,
            "env": [],
            "cwd": "/",
            "capabilities": {
                "bounding": no_capabilities,
                "effective": no_capabilities,
                "inheritable": no_capabilities,
                "permitted": no_capabilities,
                "ambient": no_capabilities,
            },
            "rlimits": [
                rlimit("RLIMIT_AS", address_space_bytes),
                rlimit("RLIMIT_NPROC", u64::from(limits.pids_max)),
                rlimit("RLIMIT_NOFILE", MAX_OPEN_FILES),
                rlimit("RLIMIT_CPU", limits.attempt_timeout.as_secs()),
                rlimit("RLIMIT_CORE", 0),
            ],
            "noNewPrivileges": true,
        },
        "root": { "path": rootfs, "readonly": true },
        "hostname": "luigi-guest",
        "mounts": [
            { "destination": "/proc", "type": "proc", "source": "proc", "options": ["nosuid", "noexec", "nodev"] },
            tmpfs("/dev", &["nosuid", "noexec", "mode=755", "size=64k"]),
            { "destination": "/sys", "type": "sysfs", "source": "sysfs", "options": ["nosuid", "noexec", "nodev", "ro"] },
            tmpfs("/tmp", &["nosuid", "nodev", "noexec", tmp_size.as_str()]),
            tmpfs("/run", &["nosuid", "nodev", "noexec", "size=1m"]),
        ],
        "linux": {
            "namespaces": [
                { "type": "pid" }, { "type": "network" }, { "type": "ipc" },
                { "type": "uts" }, { "type": "mount" },
            ],
            "resources": {
                "memory": { "limit": memory_bytes, "swap": memory_bytes },
                "pids": { "limit": limits.pids_max },
                "cpu": { "quota": u64::from(limits.vcpu_count).saturating_mul(100_000), "period": 100_000 },
            },
        },
    })
}

#[cfg(test)]
mod tests {
    use luigi_core::execution::guest_routing::LimitsProfile;

    use super::*;
    use crate::images::sha256::sha256_bytes;

    fn target(text: &str) -> TargetId {
        TargetId::new(text).unwrap()
    }

    #[test]
    fn agent_arguments_follow_the_route_of_the_target() {
        let probe = agent_arguments(GuestImage::Probe, &target("canary")).unwrap();
        let fixture = agent_arguments(GuestImage::AiGuest, &target("fixture-rag")).unwrap();
        let local = agent_arguments(GuestImage::AiGuest, &target("fixture-rag.local")).unwrap();

        assert_eq!(probe, ["/sbin/luigi-guest-agent", "serve", "--stdio"]);
        assert_eq!(
            fixture.get(3..),
            Some(
                ["--role", "ai-fixture", "--fixture", "fixture-rag"]
                    .map(str::to_owned)
                    .as_slice()
            )
        );
        assert!(local.ends_with(&["--model", "brokered"].map(str::to_owned)));
    }

    #[test]
    fn agent_arguments_for_the_model_image_are_refused() {
        let error = agent_arguments(GuestImage::ModelServer, &target("model-server")).unwrap_err();

        assert!(error.to_string().contains("Firecracker"));
    }

    #[test]
    fn oci_config_has_no_privilege_no_host_mount_and_a_read_only_root() {
        let config = oci_config(
            &["/sbin/luigi-guest-agent".to_owned()],
            Path::new("/w/rootfs"),
            &LimitsProfile::AiFixture.limits(),
        );

        assert_eq!(config["process"]["user"]["uid"], 65_534);
        assert_eq!(config["process"]["env"], json!([]));
        assert_eq!(config["process"]["noNewPrivileges"], true);
        for set in [
            "bounding",
            "effective",
            "inheritable",
            "permitted",
            "ambient",
        ] {
            assert_eq!(config["process"]["capabilities"][set], json!([]), "{set}");
        }
        assert_eq!(
            config["root"],
            json!({ "path": "/w/rootfs", "readonly": true })
        );
        let mounts = config["mounts"].as_array().unwrap();
        assert_eq!(mounts.len(), 5);
        assert!(mounts.iter().all(|mount| {
            mount["type"] != "bind"
                && !mount["options"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|option| option == "bind" || option == "rbind")
        }));
        let namespaces: Vec<&str> = config["linux"]["namespaces"]
            .as_array()
            .unwrap()
            .iter()
            .map(|namespace| namespace["type"].as_str().unwrap())
            .collect();
        assert!(namespaces.contains(&"network"));
        assert!(namespaces.iter().all(|kind| *kind != "user"));
    }

    #[test]
    fn oci_config_maps_the_profile_limits_to_rlimits_and_resources() {
        let limits = LimitsProfile::AiFixture.limits();

        let config = oci_config(&[], Path::new("/r"), &limits);

        let rlimits = config["process"]["rlimits"].as_array().unwrap();
        let value_of = |kind: &str| {
            rlimits
                .iter()
                .find(|entry| entry["type"] == kind)
                .map(|entry| {
                    (
                        entry["soft"].as_u64().unwrap(),
                        entry["hard"].as_u64().unwrap(),
                    )
                })
                .unwrap()
        };
        let address_space = u64::from(limits.memory_mib)
            .saturating_add(u64::from(limits.vmm_overhead_mib))
            .saturating_mul(BYTES_PER_MIB);
        assert_eq!(value_of("RLIMIT_AS"), (address_space, address_space));
        assert_eq!(value_of("RLIMIT_NPROC").0, u64::from(limits.pids_max));
        assert_eq!(value_of("RLIMIT_CPU").0, limits.attempt_timeout.as_secs());
        assert_eq!(value_of("RLIMIT_NOFILE").0, MAX_OPEN_FILES);
        assert_eq!(value_of("RLIMIT_CORE").0, 0);
        assert_eq!(
            config["linux"]["resources"]["memory"]["limit"],
            u64::from(limits.memory_mib).saturating_mul(BYTES_PER_MIB)
        );
        assert_eq!(
            config["linux"]["resources"]["pids"]["limit"],
            limits.pids_max
        );
        assert_eq!(config["linux"]["resources"]["cpu"]["quota"], 100_000);
    }

    #[test]
    fn build_rootfs_lays_out_the_image_and_checks_the_copied_agent() {
        let folder = tempfile::tempdir().unwrap();
        let agent = folder.path().join("agent");
        fs::write(&agent, b"agent").unwrap();
        let rootfs = folder.path().join("rootfs");

        build_rootfs(&agent, &sha256_bytes(b"agent"), &rootfs).unwrap();

        let mode = |relative: &str| {
            fs::metadata(rootfs.join(relative))
                .unwrap()
                .permissions()
                .mode()
                & 0o7777
        };
        assert_eq!(mode("sbin/luigi-guest-agent"), 0o555);
        assert_eq!(mode("etc/passwd"), 0o444);
        assert_eq!(mode("tmp"), 0o1777);
        assert_eq!(mode("proc"), 0o755);
        assert_eq!(fs::read_to_string(rootfs.join("etc/group")).unwrap(), GROUP);
        assert!(
            fs::read_to_string(rootfs.join("etc/passwd"))
                .unwrap()
                .contains("nobody")
        );
    }

    #[test]
    fn build_rootfs_with_another_agent_or_a_missing_one_fails_and_removes_the_folder() {
        let folder = tempfile::tempdir().unwrap();
        let agent = folder.path().join("agent");
        fs::write(&agent, b"tampered").unwrap();
        let rootfs = folder.path().join("rootfs");

        let mismatch = build_rootfs(&agent, &sha256_bytes(b"agent"), &rootfs).unwrap_err();
        let missing = build_rootfs(
            &folder.path().join("absent"),
            &sha256_bytes(b"agent"),
            &rootfs,
        )
        .unwrap_err();

        assert!(
            mismatch.to_string().contains("rebuild the image"),
            "{mismatch}"
        );
        assert!(
            missing.to_string().contains("root file system"),
            "{missing}"
        );
        assert!(!rootfs.exists());
    }

    #[test]
    fn build_rootfs_when_the_folder_cannot_be_created_fails() {
        let folder = tempfile::tempdir().unwrap();
        let blocker = folder.path().join("file");
        fs::write(&blocker, b"x").unwrap();

        let error =
            build_rootfs(&blocker, &sha256_bytes(b"x"), &blocker.join("rootfs")).unwrap_err();

        assert!(error.to_string().contains("could not build"), "{error}");
    }
}
