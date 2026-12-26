//! Opt-in end-to-end test of the Lima path on a real Mac (ADR-0080).
//!
//! It runs only when `LUIGI_LIMA_INTEGRATION=1` is set, `limactl` 2.3.0 or later is installed
//! and at least 20 GB is free: it downloads the pinned Ubuntu image (about 0.9 GB). Its Lima home
//! is a new folder `lt-<pid>` under `LUIGI_LIMA_TEST_PARENT`, else under `/tmp` (short,
//! because Lima's socket paths are limited in length). The test refuses to run when that folder
//! already exists, and at the end deletes the VM and only that folder, also when an assertion
//! fails.

use std::{
    path::{Path, PathBuf},
    time::Duration,
};

use luigi_core::{
    execution::sandbox_backend::SandboxBackend,
    ports::host_command::{HostCommandError, HostCommandOutput, HostCommandPort},
};
use luigi_sandbox::{
    lima::{
        host_facts::{LimactlState, MacFacts},
        instance::{LifecycleAction, LifecycleOutcome, LimaInstance, perform},
        settings::LimaSettings,
        status::LimaStatus,
        system_command::SystemHostCommand,
    },
    preflight::resources::free_disk_bytes,
};

/// The variable that turns the test on.
const OPT_IN_VARIABLE: &str = "LUIGI_LIMA_INTEGRATION";
/// The free space the test needs.
const REQUIRED_FREE_BYTES: u64 = 20_000_000_000;

/// Deletes the VM and its Lima home when dropped.
struct Cleanup {
    settings: LimaSettings,
    lima_home: PathBuf,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        let _deleted = perform(
            LifecycleAction::Delete,
            &SystemHostCommand,
            &self.settings,
            "macos",
        );
        let _removed = std::fs::remove_dir_all(&self.lima_home);
    }
}

/// Why the test does not run here, or `None` when it does.
fn skip_reason(settings: &LimaSettings) -> Option<String> {
    if std::env::var(OPT_IN_VARIABLE).ok().as_deref() != Some("1") {
        return Some(format!("{OPT_IN_VARIABLE}=1 is not set"));
    }
    if std::env::consts::OS != "macos" {
        return Some("not macOS".to_owned());
    }
    if !LimactlState::read(&SystemHostCommand, settings).is_ready() {
        return Some("limactl 2.3.0 or later is not installed".to_owned());
    }
    let free = settings
        .lima_home
        .as_deref()
        .and_then(|home| home.ancestors().find_map(free_disk_bytes))
        .unwrap_or_default();
    (free < REQUIRED_FREE_BYTES).then(|| format!("only {free} bytes free for the Lima home"))
}

/// Runs `script` with `bash -c` inside the VM.
fn in_vm(
    settings: &LimaSettings,
    lima_home: &Path,
    script: &str,
) -> Result<HostCommandOutput, HostCommandError> {
    let command =
        settings.shell_command(lima_home, "bash", &["-c", script], Duration::from_secs(60));
    SystemHostCommand.run(&command)
}

#[test]
fn lima_vm_lifecycle_on_a_real_mac_is_idempotent_isolated_and_picks_the_backend() {
    let parent = std::env::var("LUIGI_LIMA_TEST_PARENT").unwrap_or_else(|_| "/tmp".to_owned());
    let lima_home = Path::new(&parent).join(format!("lt-{}", std::process::id()));
    let settings = LimaSettings {
        lima_home: Some(lima_home.clone()),
        ..LimaSettings::from_environment(&|name| std::env::var(name).ok())
    };
    if let Some(reason) = skip_reason(&settings) {
        eprintln!("skipped: {reason}");
        return;
    }
    assert!(
        !lima_home.exists(),
        "{} exists already; the test only uses a folder it creates",
        lima_home.display()
    );
    std::fs::create_dir_all(&lima_home).expect("create the test's Lima home");
    let _cleanup = Cleanup {
        settings: settings.clone(),
        lima_home: lima_home.clone(),
    };
    let runner = SystemHostCommand;
    let nested = MacFacts::read(&runner).nested_virtualization();

    // Start, twice.
    let first = perform(LifecycleAction::Start, &runner, &settings, "macos").expect("start");
    let second = perform(LifecycleAction::Start, &runner, &settings, "macos").expect("start again");
    assert_eq!(first, LifecycleOutcome::CreatedAndStarted);
    assert_eq!(second, LifecycleOutcome::AlreadyRunning);

    // The backend inside follows the Mac.
    let instance = LimaInstance::new(&runner, &settings, &lima_home);
    let has_kvm = instance.has_kvm().expect("kvm check");
    let status = LimaStatus::gather(&runner, &settings, None);
    eprintln!("{status:#?}");
    assert_eq!(status.instance.state, "running");
    assert_eq!(has_kvm, nested.is_available());
    if nested.is_available() {
        assert_eq!(status.backend.backend, Some(SandboxBackend::Firecracker));
    }

    // Isolation: no host mounts, the egress policy is loaded, and new connections out fail.
    let mounts = in_vm(
        &settings,
        &lima_home,
        "grep -cE ' (virtiofs|9p|fuse.sshfs) ' /proc/mounts || true",
    )
    .expect("limactl shell runs");
    let policy = in_vm(
        &settings,
        &lima_home,
        "sudo nft list table inet luigi_egress || sudo iptables -S OUTPUT",
    )
    .expect("limactl shell runs");
    let egress = in_vm(
        &settings,
        &lima_home,
        "timeout 5 bash -c 'exec 3<>/dev/tcp/1.1.1.1/443'",
    )
    .expect("limactl shell runs");
    assert_eq!(mounts.stdout_line(), "0");
    assert!(policy.is_success(), "{policy:?}");
    assert!(
        !egress.is_success(),
        "an outbound connection succeeded: {egress:?}"
    );

    // Stop and delete, twice each.
    assert_eq!(
        perform(LifecycleAction::Stop, &runner, &settings, "macos"),
        Ok(LifecycleOutcome::Stopped)
    );
    assert_eq!(
        perform(LifecycleAction::Stop, &runner, &settings, "macos"),
        Ok(LifecycleOutcome::AlreadyStopped)
    );
    assert_eq!(
        perform(LifecycleAction::Delete, &runner, &settings, "macos"),
        Ok(LifecycleOutcome::Deleted)
    );
    assert_eq!(
        perform(LifecycleAction::Delete, &runner, &settings, "macos"),
        Ok(LifecycleOutcome::AlreadyDeleted)
    );
}
