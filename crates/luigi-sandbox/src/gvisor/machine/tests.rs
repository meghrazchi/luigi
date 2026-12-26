use std::{os::unix::fs::PermissionsExt, time::Duration};

use luigi_core::primitives::ids::TargetId;

use super::*;
use crate::gvisor::testing::{FakeContainerLauncher, LaunchMode, bundle_of, test_settings};

fn backend_in(base: &Path, launcher: &FakeContainerLauncher) -> GvisorBackend {
    GvisorBackend::new(test_settings(base), Arc::new(launcher.clone()))
}

fn spec() -> TargetSpec {
    TargetSpec {
        target_id: TargetId::new("demo").unwrap(),
        os_family: OsFamily::Linux,
        sandbox_profile: SandboxProfileName::new("default").unwrap(),
        snapshot: None,
    }
}

fn instance_id(counter: u128) -> TargetInstanceId {
    TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, counter))
}

fn later(milliseconds: u64) -> Instant {
    Instant::now()
        .checked_add(Duration::from_millis(milliseconds))
        .unwrap()
}

#[test]
fn open_transport_twice_refuses_the_second_connection() {
    let directory = tempfile::tempdir().unwrap();
    let launcher = FakeContainerLauncher::new();
    let backend = backend_in(directory.path(), &launcher);
    let mut machine = backend.prepare(instance_id(1), &spec()).unwrap();
    machine.boot().unwrap();

    let first = machine.open_transport(later(1000));
    let second = machine.open_transport(later(1000));

    assert!(first.is_ok());
    assert!(
        matches!(&second, Err(StepError::Failed(message)) if message.contains("already in use")),
        "{:?}",
        second.err()
    );
    drop(first);
    machine.teardown().unwrap();
    assert_eq!(launcher.live_count(), 0);
}

#[test]
fn halt_before_boot_does_nothing_and_teardown_still_removes_the_folder() {
    let directory = tempfile::tempdir().unwrap();
    let launcher = FakeContainerLauncher::new();
    let backend = backend_in(directory.path(), &launcher);
    let mut machine = backend.prepare(instance_id(2), &spec()).unwrap();
    let work_dir = machine.work_dir().to_path_buf();

    machine.halt();
    let removed = machine.teardown();
    let again = machine.teardown();

    assert_eq!(machine.runsc_pid(), None);
    assert!(removed.is_ok());
    assert!(again.is_ok());
    assert!(!work_dir.exists());
    assert_eq!(launcher.control_names().len(), 0);
    assert_eq!(
        machine.connect_timeout(),
        LimitsProfile::Default.limits().agent_connect_timeout
    );
}

#[test]
fn teardown_when_the_folder_cannot_be_removed_returns_an_error() {
    let directory = tempfile::tempdir().unwrap();
    let launcher = FakeContainerLauncher::new();
    let backend = backend_in(directory.path(), &launcher);
    let mut machine = backend.prepare(instance_id(3), &spec()).unwrap();
    fs::write(machine.work_dir().join("inside"), b"file").unwrap();
    let parent = directory.path().join("gvisor/work");
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o555)).unwrap();
    fs::set_permissions(machine.work_dir(), fs::Permissions::from_mode(0o555)).unwrap();

    let result = machine.teardown();

    fs::set_permissions(machine.work_dir(), fs::Permissions::from_mode(0o755)).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
    assert!(
        matches!(&result, Err(StepError::Failed(message)) if message.contains("remove")),
        "{result:?}"
    );
}

#[test]
fn keep_failure_evidence_without_a_folder_keeps_nothing() {
    let directory = tempfile::tempdir().unwrap();
    let launcher = FakeContainerLauncher::new();
    let backend = backend_in(directory.path(), &launcher);
    let machine = backend.prepare(instance_id(4), &spec()).unwrap();

    machine.keep_failure_evidence();

    let entries: Vec<_> = fs::read_dir(directory.path()).unwrap().collect();
    assert_eq!(entries.len(), 2);
}

#[test]
fn fake_runsc_that_exits_at_once_reports_that_it_has_exited() {
    let directory = tempfile::tempdir().unwrap();
    let launcher = FakeContainerLauncher::new();
    launcher.set_mode(LaunchMode::ExitsAtOnce);
    let backend = backend_in(directory.path(), &launcher);
    let mut machine = backend.prepare(instance_id(5), &spec()).unwrap();
    machine.boot().unwrap();
    let command = launcher.launched().remove(0);
    let (_host, guest) = UnixStream::pair().unwrap();

    let mut process = launcher
        .launch(&command, guest, &machine.log_path())
        .unwrap();

    assert!(process.has_exited().unwrap());
    assert!(bundle_of(&command).ends_with("bundle"));
    machine.teardown().unwrap();
}
