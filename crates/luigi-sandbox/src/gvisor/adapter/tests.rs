use std::{collections::BTreeMap, fs, path::Path, sync::Arc, time::Duration};

use luigi_core::{
    execution::guest_routing::{GuestImage, LimitsProfile, SandboxLimits},
    ports::{
        execution_target::{ActionExit, DestroyOutcome},
        target_lifecycle::{LifecycleStage, TargetHandle},
    },
    primitives::{
        content_hash::ContentHash,
        ids::{SandboxProfileName, TargetId},
    },
    scenarios::actions::ActionName,
};
use luigi_guest_agent::probes::isolation_check::{IsolationCheck, isolation_request};
use luigi_test_support::{
    contracts::execution_target::verify_execution_target_contract,
    sequential_id_source::SequentialIdSource,
};

use super::*;
use crate::{
    firecracker::testing::{test_manifest, test_settings as firecracker_settings},
    guest_session::model_brokers::RefusingBrokers,
    gvisor::{
        bundle::AGENT_FILE_IN_IMAGE,
        testing::{
            AGENT_BYTES, FakeContainerLauncher, LOG_TEXT, LaunchMode, RUNSC_PID,
            breached_dispatcher, bundle_of, slow_dispatcher, test_settings,
        },
    },
    images::catalog::BootImage,
    preflight::gvisor_checks::RunscVersion,
};

/// Holds the target before the launcher and the directory so the target reaps first.
struct Fixture {
    target: GvisorTarget,
    launcher: FakeContainerLauncher,
    directory: tempfile::TempDir,
}

fn build(directory: tempfile::TempDir, settings: GvisorSettings) -> Fixture {
    let launcher = FakeContainerLauncher::new();
    let target = GvisorTarget::new(
        settings,
        Arc::new(launcher.clone()),
        Arc::new(SequentialIdSource::new(1)),
        ActionAllowlist::standard(),
    );
    Fixture {
        target,
        launcher,
        directory,
    }
}

fn fixture() -> Fixture {
    let directory = tempfile::tempdir().unwrap();
    let settings = test_settings(directory.path());
    build(directory, settings)
}

fn fixture_with_limits(adjust: impl FnOnce(&mut SandboxLimits)) -> Fixture {
    let mut limits = LimitsProfile::Default.limits();
    adjust(&mut limits);
    let Fixture {
        target,
        launcher,
        directory,
    } = fixture();
    Fixture {
        target: target.with_limits(limits),
        launcher,
        directory,
    }
}

fn spec_for(target: &str, profile_name: &str, snapshot: Option<ContentHash>) -> TargetSpec {
    TargetSpec {
        target_id: TargetId::new(target).unwrap(),
        os_family: OsFamily::Linux,
        sandbox_profile: SandboxProfileName::new(profile_name).unwrap(),
        snapshot,
    }
}

fn spec() -> TargetSpec {
    spec_for("demo", "default", None)
}

fn probe(check: IsolationCheck) -> ActionRequest {
    let hold = (check == IsolationCheck::Hold).then_some(Duration::from_millis(5));
    isolation_request(check, hold).unwrap()
}

fn shell_request() -> ActionRequest {
    ActionRequest {
        action: ActionName::new("run_shell_command").unwrap(),
        parameters: BTreeMap::new(),
        probe: None,
    }
}

fn running_of(sandbox: &Fixture, target_spec: &TargetSpec) -> TargetHandle<Running> {
    let created = sandbox.target.create(target_spec).unwrap();
    let booted = sandbox.target.boot(created).unwrap();
    sandbox.target.start(booted).unwrap()
}

fn running(sandbox: &Fixture) -> TargetHandle<Running> {
    running_of(sandbox, &spec())
}

fn work_root(sandbox: &Fixture) -> PathBuf {
    sandbox.directory.path().join("gvisor")
}

fn work_dir(sandbox: &Fixture, instance_id: &TargetInstanceId) -> PathBuf {
    work_root(sandbox)
        .join("work")
        .join(instance_id.to_string())
}

/// The `config.json` of the first launched sandbox.
fn launched_config(sandbox: &Fixture) -> serde_json::Value {
    let command = sandbox.launcher.launched().remove(0);
    let text = fs::read_to_string(bundle_of(&command).join("config.json")).unwrap();
    serde_json::from_str(&text).unwrap()
}

fn launched_arguments(sandbox: &Fixture) -> Vec<String> {
    sandbox
        .launcher
        .launched()
        .remove(0)
        .arguments
        .iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect()
}

fn agent_arguments_of(config: &serde_json::Value) -> Vec<String> {
    serde_json::from_value(config["process"]["args"].clone()).unwrap()
}

fn assert_adapter_failure(
    error: &ExecutionTargetError,
    expected_operation: LifecycleStage,
    expected_text: &str,
) {
    assert!(
        matches!(
            error,
            ExecutionTargetError::AdapterFailure { operation, message }
                if *operation == expected_operation && message.contains(expected_text)
        ),
        "unexpected error: {error:?}"
    );
}

fn destroyed(outcome: &DestroyOutcome) -> bool {
    matches!(outcome, DestroyOutcome::Destroyed(_))
}

// --- contract and safety -------------------------------------------------------------------

#[test]
fn contract_suite_with_fake_runsc_passes() {
    let sandbox = fixture();

    let result = verify_execution_target_contract(
        &sandbox.target,
        &spec(),
        &probe(IsolationCheck::NetworkInterfaces),
        &shell_request(),
    );

    assert_eq!(result, Ok(()));
    assert_eq!(sandbox.launcher.live_count(), 0);
}

#[test]
fn supported_os_families_is_linux_only_and_windows_is_rejected() {
    let sandbox = fixture();
    let mut windows = spec();
    windows.os_family = OsFamily::Windows;

    let error = sandbox.target.create(&windows).unwrap_err();

    assert_eq!(sandbox.target.supported_os_families(), &[OsFamily::Linux]);
    assert_eq!(
        error,
        ExecutionTargetError::OsFamilyUnsupported {
            requested: OsFamily::Windows
        }
    );
}

#[test]
fn boot_runs_runsc_rootless_without_network_on_systrap() {
    let sandbox = fixture();
    let handle = running(&sandbox);
    let container_id = handle.instance_id().to_string();

    let arguments = launched_arguments(&sandbox);

    for flag in [
        "--rootless",
        "--network=none",
        "--platform=systrap",
        "--ignore-cgroups",
        "--host-uds=none",
        "--host-fifo=none",
        "run",
        "--bundle",
    ] {
        assert!(arguments.contains(&flag.to_owned()), "missing {flag}");
    }
    assert_eq!(arguments.last(), Some(&container_id));
    assert_eq!(
        sandbox.launcher.launched().remove(0).binary,
        sandbox.directory.path().join("runsc")
    );
}

#[test]
fn boot_writes_a_bundle_that_serves_the_agent_over_stdio_with_no_privileges() {
    let sandbox = fixture();
    let _handle = running(&sandbox);

    let config = launched_config(&sandbox);

    assert_eq!(
        agent_arguments_of(&config),
        ["/sbin/luigi-guest-agent", "serve", "--stdio"]
    );
    assert_eq!(config["process"]["user"]["uid"], 65_534);
    assert_eq!(config["process"]["noNewPrivileges"], true);
    assert_eq!(
        config["process"]["capabilities"]["bounding"],
        serde_json::json!([])
    );
    assert_eq!(config["root"]["readonly"], true);
    let rootfs = work_root(&sandbox).join("rootfs-probe");
    assert_eq!(config["root"]["path"], rootfs.to_string_lossy().as_ref());
    assert_eq!(
        fs::read(rootfs.join("sbin/luigi-guest-agent")).unwrap(),
        AGENT_BYTES
    );
    let mounts = config["mounts"].as_array().unwrap();
    assert!(mounts.iter().all(|mount| mount["type"] != "bind"));
}

#[test]
fn execute_with_isolated_guest_passes_every_check() {
    let sandbox = fixture();
    let handle = running(&sandbox);

    for check in IsolationCheck::ALL {
        let report = sandbox.target.execute(&handle, &probe(check)).unwrap();
        assert_eq!(report.exit, ActionExit::Succeeded, "check {check:?}");
    }
}

#[test]
fn execute_with_a_breach_in_one_check_fails_that_check_with_code_one() {
    for check in [
        IsolationCheck::EgressTcp,
        IsolationCheck::NetworkInterfaces,
        IsolationCheck::HostFilesystem,
    ] {
        let sandbox = fixture();
        sandbox.launcher.set_dispatcher(breached_dispatcher(check));
        let handle = running(&sandbox);

        let report = sandbox.target.execute(&handle, &probe(check)).unwrap();

        assert_eq!(
            report.exit,
            ActionExit::Failed { code: 1 },
            "check {check:?}"
        );
    }
}

#[test]
fn execute_with_wired_model_brokers_still_runs_probe_actions() {
    let Fixture {
        target,
        launcher,
        directory,
    } = fixture();
    let sandbox = Fixture {
        target: target.with_model_brokers(Arc::new(RefusingBrokers)),
        launcher,
        directory,
    };
    let handle = running(&sandbox);

    let report = sandbox
        .target
        .execute(&handle, &probe(IsolationCheck::NetworkInterfaces))
        .unwrap();

    assert_eq!(report.exit, ActionExit::Succeeded);
}

#[test]
fn execute_with_unlisted_action_is_rejected_before_reaching_the_guest() {
    let sandbox = fixture();
    let handle = running(&sandbox);

    let error = sandbox
        .target
        .execute(&handle, &shell_request())
        .unwrap_err();

    assert!(matches!(
        error,
        ExecutionTargetError::ActionNotAllowlisted { .. }
    ));
}

// --- create and routing --------------------------------------------------------------------

#[test]
fn create_with_unknown_profile_returns_adapter_failure() {
    let sandbox = fixture();

    let error = sandbox
        .target
        .create(&spec_for("demo", "huge", None))
        .unwrap_err();

    assert_adapter_failure(&error, LifecycleStage::Created, "huge");
}

#[test]
fn create_builds_the_work_dir_and_launches_nothing() {
    let sandbox = fixture();

    let created = sandbox.target.create(&spec()).unwrap();

    assert!(work_dir(&sandbox, &created.instance_id()).is_dir());
    assert_eq!(sandbox.launcher.launched().len(), 0);
}

#[test]
fn create_of_fixture_targets_runs_the_ai_guest_role_and_brokers_local_models() {
    let sandbox = fixture();
    let _chatbot = running_of(
        &sandbox,
        &spec_for("fixture-chatbot", "fixture-chatbot", None),
    );
    let _local = running_of(
        &sandbox,
        &spec_for("fixture-rag.local", "fixture-rag", None),
    );

    let configs: Vec<Vec<String>> = sandbox
        .launcher
        .launched()
        .iter()
        .map(|command| {
            let text = fs::read_to_string(bundle_of(command).join("config.json")).unwrap();
            agent_arguments_of(&serde_json::from_str(&text).unwrap())
        })
        .collect();

    assert_eq!(
        configs[0][1..],
        [
            "serve",
            "--stdio",
            "--role",
            "ai-fixture",
            "--fixture",
            "fixture-chatbot"
        ]
    );
    assert_eq!(
        configs[1][3..],
        [
            "--role",
            "ai-fixture",
            "--fixture",
            "fixture-rag",
            "--model",
            "brokered"
        ]
    );
    assert!(work_root(&sandbox).join("rootfs-ai-fixture").is_dir());
}

#[test]
fn create_of_the_model_server_is_refused_with_a_firecracker_hint() {
    let sandbox = fixture();

    let error = sandbox
        .target
        .create(&spec_for("model-server", "model-server", None))
        .unwrap_err();

    assert_adapter_failure(&error, LifecycleStage::Created, "Firecracker");
}

#[test]
fn create_with_a_snapshot_is_refused_because_every_sandbox_starts_fresh() {
    let sandbox = fixture();
    let snapshot = ContentHash::of_bytes(b"snapshot");

    let error = sandbox
        .target
        .create(&spec_for("demo", "default", Some(snapshot)))
        .unwrap_err();

    assert_adapter_failure(&error, LifecycleStage::Created, "no snapshots");
}

#[test]
fn create_when_the_routed_image_is_not_in_the_catalog_fails() {
    let directory = tempfile::tempdir().unwrap();
    let mut settings = test_settings(directory.path());
    let probe_image = settings.images.image(GuestImage::Probe).unwrap().clone();
    settings.images = ImageCatalog::with_probe(probe_image);
    let sandbox = build(directory, settings);

    let error = sandbox
        .target
        .create(&spec_for("fixture-chatbot", "fixture-chatbot", None))
        .unwrap_err();

    assert!(
        matches!(error, ExecutionTargetError::AdapterFailure { .. }),
        "{error:?}"
    );
}

fn probe_only_settings(base: &Path, adjust: impl FnOnce(&mut BootImage)) -> GvisorSettings {
    let mut settings = test_settings(base);
    let mut probe_image = settings.images.image(GuestImage::Probe).unwrap().clone();
    adjust(&mut probe_image);
    settings.images = ImageCatalog::with_probe(probe_image);
    settings
}

#[test]
fn create_when_the_image_has_no_agent_hash_fails() {
    let directory = tempfile::tempdir().unwrap();
    let settings = probe_only_settings(directory.path(), |image| image.agent_sha256 = None);
    let sandbox = build(directory, settings);

    let error = sandbox.target.create(&spec()).unwrap_err();

    assert_adapter_failure(&error, LifecycleStage::Created, "no agent hash");
}

#[test]
fn create_when_the_agent_does_not_match_its_hash_fails_with_a_rebuild_hint() {
    let directory = tempfile::tempdir().unwrap();
    let settings = test_settings(directory.path());
    fs::write(
        directory
            .path()
            .join("images/probe")
            .join(AGENT_FILE_IN_IMAGE),
        b"changed agent",
    )
    .unwrap();
    let sandbox = build(directory, settings);

    let error = sandbox.target.create(&spec()).unwrap_err();

    assert_adapter_failure(&error, LifecycleStage::Created, "build-guest-image.py");
    assert!(!work_root(&sandbox).join("rootfs-probe").exists());
}

#[test]
fn create_twice_builds_the_root_file_system_once() {
    let sandbox = fixture();
    let _first = sandbox.target.create(&spec()).unwrap();
    let rootfs = work_root(&sandbox).join("rootfs-probe");
    fs::write(rootfs.join("marker"), b"kept").unwrap();

    let _second = sandbox.target.create(&spec()).unwrap();

    assert!(rootfs.join("marker").is_file());
}

#[test]
fn create_when_the_work_directory_is_blocked_fails() {
    let sandbox = fixture();
    fs::create_dir_all(work_root(&sandbox)).unwrap();
    fs::write(work_root(&sandbox).join("work"), b"blocker").unwrap();

    let error = sandbox.target.create(&spec()).unwrap_err();

    assert_adapter_failure(&error, LifecycleStage::Created, "working directory");
}

// --- boot and start failures ---------------------------------------------------------------

#[test]
fn boot_when_runsc_cannot_start_fails_and_removes_the_work_dir() {
    let sandbox = fixture();
    sandbox.launcher.set_mode(LaunchMode::SpawnFails);
    let created = sandbox.target.create(&spec()).unwrap();
    let instance_id = created.instance_id();

    let error = sandbox.target.boot(created).unwrap_err();

    assert_adapter_failure(&error, LifecycleStage::Booted, "no such file");
    assert!(!work_dir(&sandbox, &instance_id).exists());
    assert_eq!(
        sandbox.target.destroy(&instance_id).unwrap(),
        DestroyOutcome::AlreadyGone
    );
}

#[test]
fn boot_when_the_bundle_cannot_be_written_fails() {
    let sandbox = fixture();
    let created = sandbox.target.create(&spec()).unwrap();
    let instance_id = created.instance_id();
    fs::write(work_dir(&sandbox, &instance_id).join("bundle"), b"blocker").unwrap();

    let error = sandbox.target.boot(created).unwrap_err();

    assert_adapter_failure(&error, LifecycleStage::Booted, "bundle");
    assert_eq!(sandbox.launcher.launched().len(), 0);
}

#[test]
fn start_when_runsc_exits_at_once_fails_and_keeps_the_sandbox_log() {
    let Fixture {
        target,
        launcher,
        directory,
    } = fixture();
    let kept = directory.path().join("kept");
    let sandbox = Fixture {
        target: target.keep_failed_logs_in(kept.clone()),
        launcher,
        directory,
    };
    sandbox.launcher.set_mode(LaunchMode::ExitsAtOnce);
    let created = sandbox.target.create(&spec()).unwrap();
    let instance_id = created.instance_id();
    let booted = sandbox.target.boot(created).unwrap();

    let error = sandbox.target.start(booted).unwrap_err();

    assert!(
        matches!(
            error,
            ExecutionTargetError::AdapterFailure { .. } | ExecutionTargetError::TimedOut { .. }
        ),
        "{error:?}"
    );
    let log = fs::read_to_string(kept.join(format!("{instance_id}.sandbox.log"))).unwrap();
    assert_eq!(log, LOG_TEXT);
    assert!(!work_dir(&sandbox, &instance_id).exists());
}

#[test]
fn start_when_it_fails_and_the_kept_log_folder_is_blocked_still_returns_the_error() {
    let Fixture {
        target,
        launcher,
        directory,
    } = fixture();
    let blocker = directory.path().join("blocker");
    fs::write(&blocker, b"file").unwrap();
    let sandbox = Fixture {
        target: target.keep_failed_logs_in(blocker.join("kept")),
        launcher,
        directory,
    };
    sandbox.launcher.set_mode(LaunchMode::ExitsAtOnce);
    let created = sandbox.target.create(&spec()).unwrap();
    let booted = sandbox.target.boot(created).unwrap();

    let result = sandbox.target.start(booted);

    assert!(result.is_err());
}

// --- execute, collect and destroy ----------------------------------------------------------

#[test]
fn execute_when_a_hold_outlasts_the_action_timeout_times_out_and_stops_the_sandbox() {
    let sandbox = fixture_with_limits(|limits| limits.action_timeout = Duration::from_millis(150));
    sandbox.launcher.set_dispatcher(slow_dispatcher());
    let handle = running(&sandbox);
    let instance_id = handle.instance_id();

    let error = sandbox
        .target
        .execute(&handle, &probe(IsolationCheck::Hold))
        .unwrap_err();

    assert_eq!(
        error,
        ExecutionTargetError::TimedOut {
            operation: LifecycleStage::Running
        }
    );
    assert_eq!(sandbox.launcher.live_count(), 0);
    assert_eq!(sandbox.launcher.control_names(), ["kill", "delete"]);
    let diagnostics = sandbox.target.instance_diagnostics(&instance_id).unwrap();
    assert_eq!(diagnostics.runsc_pid, None);
    let again = sandbox
        .target
        .execute(&handle, &probe(IsolationCheck::Hold))
        .unwrap_err();
    assert_adapter_failure(&again, LifecycleStage::Running, "stopped");
}

#[test]
fn collect_returns_the_log_and_summary_and_destroy_removes_the_sandbox() {
    let sandbox = fixture();
    let handle = running(&sandbox);
    let instance_id = handle.instance_id();
    let _report = sandbox
        .target
        .execute(&handle, &probe(IsolationCheck::NetworkInterfaces))
        .unwrap();

    let collected = sandbox.target.collect(handle).unwrap();
    let outcome = sandbox.target.destroy(&instance_id).unwrap();

    assert_eq!(collected.outputs.len(), 3);
    assert!(destroyed(&outcome));
    assert_eq!(sandbox.launcher.control_names(), ["kill", "delete"]);
    assert_eq!(sandbox.launcher.live_count(), 0);
    assert!(!work_dir(&sandbox, &instance_id).exists());
}

#[test]
fn destroy_when_runsc_kill_fails_kills_runsc_run_directly() {
    let sandbox = fixture_with_limits(|limits| limits.destroy_timeout = Duration::from_millis(50));
    let handle = running(&sandbox);
    sandbox.launcher.fail_controls();

    let outcome = sandbox.target.destroy(&handle.instance_id()).unwrap();

    assert!(destroyed(&outcome));
    assert_eq!(sandbox.launcher.live_count(), 0);
}

#[test]
fn destroy_when_runsc_run_outlives_runsc_kill_kills_it_directly() {
    let sandbox = fixture_with_limits(|limits| limits.destroy_timeout = Duration::from_millis(50));
    sandbox.launcher.set_mode(LaunchMode::Lingers);
    let handle = running(&sandbox);

    let outcome = sandbox.target.destroy(&handle.instance_id()).unwrap();

    assert!(destroyed(&outcome));
    assert_eq!(sandbox.launcher.live_count(), 0);
}

#[test]
fn destroy_when_runsc_run_survives_every_kill_returns_an_error() {
    let sandbox = fixture_with_limits(|limits| limits.destroy_timeout = Duration::from_millis(50));
    sandbox.launcher.set_mode(LaunchMode::Unkillable);
    let handle = running(&sandbox);
    let instance_id = handle.instance_id();

    let error = sandbox.target.destroy(&instance_id).unwrap_err();

    assert!(
        matches!(
            error,
            ExecutionTargetError::AdapterFailure { .. } | ExecutionTargetError::TimedOut { .. }
        ),
        "{error:?}"
    );
    assert!(!work_dir(&sandbox, &instance_id).exists());
}

#[test]
fn instance_diagnostics_name_the_runsc_process_container_and_folder() {
    let sandbox = fixture();
    let handle = running(&sandbox);
    let instance_id = handle.instance_id();

    let diagnostics = sandbox.target.instance_diagnostics(&instance_id).unwrap();
    let unknown = TargetInstanceId::from_ulid(ulid::Ulid::from_parts(9, 9));

    assert_eq!(diagnostics.runsc_pid, Some(RUNSC_PID));
    assert_eq!(diagnostics.container_id, instance_id.to_string());
    assert_eq!(diagnostics.work_dir, work_dir(&sandbox, &instance_id));
    assert!(matches!(
        sandbox.target.instance_diagnostics(&unknown),
        Err(ExecutionTargetError::UnknownInstance { .. })
    ));
    assert_eq!(
        sandbox.target.backend().settings().work_root,
        work_root(&sandbox)
    );
}

#[test]
fn dropping_the_target_reaps_live_sandboxes_and_removes_its_folder() {
    let sandbox = fixture();
    let _handle = running(&sandbox);
    let root = work_root(&sandbox);
    let Fixture {
        target,
        launcher,
        directory,
    } = sandbox;

    drop(target);

    assert_eq!(launcher.live_count(), 0);
    assert!(!root.exists());
    drop(directory);
}

// --- host checks and construction ----------------------------------------------------------

fn valid_config(base: &Path) -> SandboxConfig {
    let _images = firecracker_settings(base);
    let manifest = serde_json::to_string(&test_manifest()).unwrap();
    fs::write(base.join("images/guest-image.json"), manifest).unwrap();
    let root = base.to_string_lossy().into_owned();
    let images = base.join("images").to_string_lossy().into_owned();
    SandboxConfig::from_lookup(
        &|name| match name {
            "LUIGI_SANDBOX_ROOT" => Some(root.clone()),
            "LUIGI_GUEST_IMAGE_DIR" => Some(images.clone()),
            _ => None,
        },
        1000,
        1000,
    )
    .unwrap()
}

fn pinned_runsc(_binary: &Path, pins: &GvisorPins) -> RunscFacts {
    RunscFacts {
        version: RunscVersion::Printed(pins.version_line.clone()),
        install: Ok(()),
    }
}

fn missing_runsc(_binary: &Path, _pins: &GvisorPins) -> RunscFacts {
    RunscFacts {
        version: RunscVersion::Missing,
        install: Ok(()),
    }
}

#[test]
fn check_host_when_everything_is_in_place_returns_config_and_images() {
    let directory = tempfile::tempdir().unwrap();
    let config = valid_config(directory.path());

    let (checked_config, images) = check_host(
        Ok(config),
        ArtifactPins::bundled(),
        GvisorPins::bundled(),
        &pinned_runsc,
    )
    .unwrap();

    assert!(checked_config.runsc_binary.ends_with("runsc"));
    assert!(images.image(GuestImage::Probe).is_ok());
}

#[test]
fn check_host_reports_the_first_problem_as_a_short_message() {
    let directory = tempfile::tempdir().unwrap();
    let config = || Ok(valid_config(directory.path()));

    let config_error = check_host(
        Err(SandboxConfigError::RootIdentity),
        ArtifactPins::bundled(),
        GvisorPins::bundled(),
        &pinned_runsc,
    );
    let pins_error = check_host(
        config(),
        Err(PinsError::UnsupportedSchema { found: 9 }),
        GvisorPins::bundled(),
        &pinned_runsc,
    );
    let gvisor_pins_error = check_host(
        config(),
        ArtifactPins::bundled(),
        Err(GvisorPinsError::UnknownArchitecture {
            arch: "riscv64".to_owned(),
        }),
        &pinned_runsc,
    );
    let runsc_error = check_host(
        config(),
        ArtifactPins::bundled(),
        GvisorPins::bundled(),
        &missing_runsc,
    );
    let image_error = check_host(
        SandboxConfig::from_lookup(&|_| None, 1000, 1000),
        ArtifactPins::bundled(),
        GvisorPins::bundled(),
        &pinned_runsc,
    );

    assert!(config_error.unwrap_err().contains("root"));
    assert!(pins_error.unwrap_err().contains('9'));
    assert!(gvisor_pins_error.unwrap_err().contains("riscv64"));
    assert!(runsc_error.unwrap_err().contains("runsc"));
    assert!(image_error.unwrap_err().contains("guest image"));
}

#[test]
fn from_checked_creates_its_folder_or_explains_why_it_cannot() {
    let directory = tempfile::tempdir().unwrap();
    let config = valid_config(directory.path());
    let checked = check_host(
        Ok(config.clone()),
        ArtifactPins::bundled(),
        GvisorPins::bundled(),
        &pinned_runsc,
    )
    .unwrap();
    let blocked = (config, checked.1.clone());
    fs::write(directory.path().join("gvisor"), b"blocker").unwrap();

    let error = GvisorTarget::from_checked_in(blocked, "first")
        .err()
        .unwrap();
    fs::remove_file(directory.path().join("gvisor")).unwrap();
    let target = GvisorTarget::from_checked(checked).unwrap();

    assert!(error.contains("cannot be created"), "{error}");
    let root = target.backend().settings().work_root.clone();
    assert!(root.is_dir());
    assert_eq!(
        root.parent(),
        Some(directory.path().join("gvisor").as_path())
    );
    assert_eq!(root.file_name().unwrap().len(), 26);
    drop(target);
    assert!(!root.exists());
}

#[test]
fn from_environment_without_runsc_or_images_is_unavailable() {
    let result = GvisorTarget::from_environment();

    assert!(matches!(
        result,
        Err(ExecutionTargetError::Unavailable { .. })
    ));
}
