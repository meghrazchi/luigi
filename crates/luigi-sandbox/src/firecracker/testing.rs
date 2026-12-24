//! Test-only fakes for the Firecracker adapter unit tests (ADR-0054).
//!
//! [`FakeVmmLauncher`] stands in for the jailer: `launch` starts a fake Firecracker API on the
//! jail's API socket, and the first `InstanceStart` or `snapshot/load` request starts a fake
//! hybrid-vsock guest agent on the jail's vsock socket. The fakes that implement traits of this
//! crate must live here: a dev-dependency cycle through `luigi-test-support` would duplicate the
//! trait types.
#![allow(clippy::redundant_pub_crate)] // the gVisor tests share these helpers on purpose

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU32, Ordering},
    },
    time::Duration,
};

use luigi_core::{
    execution::guest_routing::GuestImage,
    primitives::ids::SandboxProfileName,
    scenarios::actions::{ActionAllowlist, ActionName},
};
use luigi_guest_agent::{
    dispatch::{
        dispatcher::ActionDispatcher,
        handler::{ActionHandler, DispatchError, EvidenceSink},
    },
    probes::isolation_check::IsolationCheck,
    protocol::messages::PROTOCOL_VERSION,
    transport::AGENT_VSOCK_PORT,
};
use luigi_test_support::fakes::{
    fake_guest_facts::FakeGuestFacts,
    firecracker_api::{FakeFirecrackerApi, RecordedRequest},
    hybrid_vsock_agent::{FakeAgentBehaviour, FakeHybridVsockAgent},
};

use super::{
    adapter::FirecrackerSettings,
    jailer::{JailPaths, JailerSettings, LaunchCommand, jailer_command},
    launcher::{LaunchError, VmmLauncher, VmmProcess},
    limits::limits_for_profile,
};
use crate::images::{
    catalog::{BootImage, ImageCatalog},
    manifest::{GuestImageManifest, ManifestAgent, ManifestFile},
    pins::{ArtifactPins, bundled_pins_sha256},
    sha256::sha256_bytes,
};

/// What the fake console log contains.
pub(super) const CONSOLE_TEXT: &str = "fake-console: guest booted\n";

/// The launcher pid every fake process reports.
const LAUNCHER_PID: u32 = 4241;

/// The VMM pid every fake process reports.
pub(super) const VMM_PID: u32 = 4242;

/// Builds the dispatcher of each served session.
pub(crate) type DispatcherFactory = Arc<dyn Fn() -> ActionDispatcher + Send + Sync>;

/// How the fake jailer behaves when it is launched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LaunchMode {
    /// A fake API and a fake agent come up.
    Normal,
    /// The program cannot be started.
    SpawnFails,
    /// The process runs but never opens its API socket.
    NoApi,
    /// The process exits at once, before its API socket opens.
    ExitsEarly,
    /// The launcher is done at once but the VMM keeps running; its API socket opens 50 ms later
    /// (the jailer with `--new-pid-ns`).
    ApiOpensLate,
}

/// A fake VMM: its API and its agent. Dropping it stops both.
struct LiveVm {
    _api: Option<FakeFirecrackerApi>,
    _agent: Arc<Mutex<Option<FakeHybridVsockAgent>>>,
}

/// State shared by the launcher, its processes and the API hooks.
struct Shared {
    mode: Mutex<LaunchMode>,
    agent_behaviour: Mutex<FakeAgentBehaviour>,
    dispatcher: Mutex<DispatcherFactory>,
    api_failures: Mutex<Vec<(String, u16)>>,
    api_delays: Mutex<Vec<(String, Duration)>>,
    launched: Mutex<Vec<LaunchCommand>>,
    cleanups: Mutex<Vec<LaunchCommand>>,
    requests: Arc<Mutex<Vec<(String, RecordedRequest)>>>,
    live: Mutex<BTreeMap<String, LiveVm>>,
    write_snapshot_files: Arc<AtomicBool>,
    cleanup_fails: AtomicBool,
    kill_fails: AtomicBool,
    kills: AtomicU32,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A dispatcher over an isolated fake guest: every isolation check passes.
pub(super) fn isolated_dispatcher() -> DispatcherFactory {
    Arc::new(|| FakeHybridVsockAgent::standard_probe_dispatcher(FakeGuestFacts::isolated()))
}

/// A dispatcher over a fake guest where exactly `check` observes a breach.
pub(crate) fn breached_dispatcher(check: IsolationCheck) -> DispatcherFactory {
    Arc::new(move || {
        FakeHybridVsockAgent::standard_probe_dispatcher(FakeGuestFacts::with_breach(check))
    })
}

/// An isolation probe that sleeps for 400 ms, longer than the short timeouts of the tests.
struct SlowProbe;

impl ActionHandler for SlowProbe {
    fn run(
        &self,
        _request: &luigi_core::ports::execution_target::ActionRequest,
        _sink: &mut dyn EvidenceSink,
    ) -> Result<luigi_core::ports::execution_target::ActionExit, DispatchError> {
        std::thread::sleep(Duration::from_millis(400));
        Ok(luigi_core::ports::execution_target::ActionExit::Succeeded)
    }
}

/// A dispatcher whose isolation probe takes 400 ms.
pub(crate) fn slow_dispatcher() -> DispatcherFactory {
    Arc::new(|| {
        let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
        let action = ActionName::new("probe_sandbox_isolation").unwrap();
        dispatcher.register(action, Box::new(SlowProbe)).unwrap();
        dispatcher
    })
}

/// Jailer settings for a test sandbox rooted at `base` (a non-root identity).
pub(super) fn test_jailer_settings(base: &Path) -> JailerSettings {
    JailerSettings {
        jailer_binary: PathBuf::from("/usr/local/bin/jailer"),
        firecracker_binary: PathBuf::from("/usr/local/bin/firecracker"),
        sudo_binary: PathBuf::from("/usr/bin/sudo"),
        jail_base: base.join("jail"),
        uid: 1000,
        gid: 1000,
        parent_cgroup: "luigi".to_owned(),
    }
}

/// The probe image manifest of a test sandbox: a dummy kernel and root file system.
pub(crate) fn test_manifest() -> GuestImageManifest {
    let pins = ArtifactPins::bundled().unwrap();
    GuestImageManifest {
        format_version: 1,
        image_name: "luigi-guest-agent".to_owned(),
        arch: "x86_64".to_owned(),
        firecracker_version: pins.firecracker.version,
        pins_sha256: bundled_pins_sha256(),
        kernel: ManifestFile {
            file: "vmlinux".to_owned(),
            sha256: sha256_bytes(b"kernel"),
        },
        rootfs: ManifestFile {
            file: "rootfs.ext4".to_owned(),
            sha256: sha256_bytes(b"rootfs"),
        },
        agent: ManifestAgent {
            sha256: sha256_bytes(b"agent"),
            protocol_version: PROTOCOL_VERSION,
        },
    }
}

/// Settings for a test sandbox rooted at `base`, with dummy images: the probe image in
/// `images/`, the AI guest in `ai-images/` and the model image (with its weights drive) in
/// `model-images/`.
pub(crate) fn test_settings(base: &Path) -> FirecrackerSettings {
    let boot_image = |image: GuestImage, folder: &str| {
        let image_dir = base.join(folder);
        fs::create_dir_all(&image_dir).unwrap();
        fs::write(image_dir.join("vmlinux"), b"kernel").unwrap();
        fs::write(image_dir.join("rootfs.ext4"), b"rootfs").unwrap();
        BootImage::new(
            image,
            image_dir.join("vmlinux"),
            image_dir.join("rootfs.ext4"),
        )
    };
    let mut model = boot_image(GuestImage::ModelServer, "model-images");
    let weights = base.join("model-images").join("weights.ext4");
    fs::write(&weights, b"weights").unwrap();
    model.read_only_data_drive = Some(weights);
    model.agent_sessions = 4;
    FirecrackerSettings {
        jailer: test_jailer_settings(base),
        sandbox_root: base.to_path_buf(),
        images: ImageCatalog::with_probe(boot_image(GuestImage::Probe, "images"))
            .with_entry(
                GuestImage::AiGuest,
                Ok(boot_image(GuestImage::AiGuest, "ai-images")),
            )
            .with_entry(GuestImage::ModelServer, Ok(model)),
    }
}

/// A launcher that fakes the jailer, Firecracker and the guest agent.
///
/// It records every launched and cleanup command and every API request.
pub(super) struct FakeVmmLauncher {
    shared: Arc<Shared>,
}

impl FakeVmmLauncher {
    /// A launcher in [`LaunchMode::Normal`] with an isolated guest.
    pub(super) fn new() -> Self {
        Self {
            shared: Arc::new(Shared {
                mode: Mutex::new(LaunchMode::Normal),
                agent_behaviour: Mutex::new(FakeAgentBehaviour::Serve),
                dispatcher: Mutex::new(isolated_dispatcher()),
                api_failures: Mutex::new(Vec::new()),
                api_delays: Mutex::new(Vec::new()),
                launched: Mutex::new(Vec::new()),
                cleanups: Mutex::new(Vec::new()),
                requests: Arc::new(Mutex::new(Vec::new())),
                live: Mutex::new(BTreeMap::new()),
                write_snapshot_files: Arc::new(AtomicBool::new(true)),
                cleanup_fails: AtomicBool::new(false),
                kill_fails: AtomicBool::new(false),
                kills: AtomicU32::new(0),
            }),
        }
    }

    /// Chooses how later launches behave.
    pub(super) fn set_mode(&self, mode: LaunchMode) {
        *locked(&self.shared.mode) = mode;
    }

    /// Chooses how the fake agent of later launches answers connections.
    pub(super) fn set_agent_behaviour(&self, behaviour: FakeAgentBehaviour) {
        *locked(&self.shared.agent_behaviour) = behaviour;
    }

    /// Chooses the dispatcher of the fake agent of later launches.
    pub(super) fn set_dispatcher(&self, factory: DispatcherFactory) {
        *locked(&self.shared.dispatcher) = factory;
    }

    /// Makes API requests of later launches whose path starts with `prefix` fail with `status`.
    pub(super) fn fail_api_path(&self, prefix: &str, status: u16) {
        locked(&self.shared.api_failures).push((prefix.to_owned(), status));
    }

    /// Delays the API replies of later launches for paths that start with `prefix`.
    pub(super) fn delay_api_path(&self, prefix: &str, delay: Duration) {
        locked(&self.shared.api_delays).push((prefix.to_owned(), delay));
    }

    /// Makes cleanup commands fail.
    pub(super) fn set_cleanup_fails(&self, fails: bool) {
        self.shared.cleanup_fails.store(fails, Ordering::SeqCst);
    }

    /// Makes `kill` fail.
    pub(super) fn set_kill_fails(&self, fails: bool) {
        self.shared.kill_fails.store(fails, Ordering::SeqCst);
    }

    /// Chooses whether `snapshot/create` writes the two snapshot files.
    pub(super) fn set_write_snapshot_files(&self, write: bool) {
        self.shared
            .write_snapshot_files
            .store(write, Ordering::SeqCst);
    }

    /// How many processes were killed successfully.
    pub(super) fn kill_count(&self) -> u32 {
        self.shared.kills.load(Ordering::SeqCst)
    }

    /// How many fake VMs are alive.
    pub(super) fn live_count(&self) -> usize {
        locked(&self.shared.live).len()
    }

    /// Every command passed to `launch`, in order.
    pub(super) fn launched_commands(&self) -> Vec<LaunchCommand> {
        locked(&self.shared.launched).clone()
    }

    /// Every command passed to `run_to_completion`, in order.
    pub(super) fn cleanup_commands(&self) -> Vec<LaunchCommand> {
        locked(&self.shared.cleanups).clone()
    }

    /// Every API request as `(jail id, request)`, in arrival order.
    pub(super) fn requests(&self) -> Vec<(String, RecordedRequest)> {
        locked(&self.shared.requests).clone()
    }

    /// Launches a fake VM for `jail_id` under `base` through the trait, as the adapter would.
    pub(super) fn start_process(&self, base: &Path, jail_id: &str) -> Box<dyn VmmProcess> {
        let settings = test_jailer_settings(base);
        let profile = SandboxProfileName::new("default").unwrap();
        let limits = limits_for_profile(&profile).unwrap();
        let command = jailer_command(&settings, jail_id, &limits).unwrap();
        let paths = JailPaths::new(&settings.jail_base, jail_id).unwrap();
        self.launch(&command, &base.join("console.log"), paths.pid_file())
            .unwrap()
    }

    fn start_vm(&self, jail_id: &str, paths: &JailPaths) {
        // The real jailer builds the chroot tree and hands it to the Luigi user.
        let _tree = fs::create_dir_all(paths.root().join("run"));
        let slot = Arc::new(Mutex::new(None));
        let api = FakeFirecrackerApi::start(paths.api_socket())
            .ok()
            .map(|api| self.configure_api(api, jail_id, paths, &slot));
        locked(&self.shared.live).insert(
            jail_id.to_owned(),
            LiveVm {
                _api: api,
                _agent: slot,
            },
        );
    }

    fn configure_api(
        &self,
        api: FakeFirecrackerApi,
        jail_id: &str,
        paths: &JailPaths,
        slot: &Arc<Mutex<Option<FakeHybridVsockAgent>>>,
    ) -> FakeFirecrackerApi {
        for (prefix, status) in locked(&self.shared.api_failures).iter() {
            api.fail_path(prefix, *status, "scripted failure");
        }
        for (prefix, delay) in locked(&self.shared.api_delays).iter() {
            api.delay_path(prefix, *delay);
        }
        let hook = HookState {
            log: Arc::clone(&self.shared.requests),
            jail_id: jail_id.to_owned(),
            root: paths.root().to_path_buf(),
            vsock: paths.vsock_socket().to_path_buf(),
            behaviour: *locked(&self.shared.agent_behaviour),
            dispatcher: Arc::clone(&locked(&self.shared.dispatcher)),
            slot: Arc::clone(slot),
            write_snapshot_files: Arc::clone(&self.shared.write_snapshot_files),
        };
        api.on_request(Box::new(move |request| hook.handle(request)));
        api
    }
}

/// What the API hook needs to react to requests.
struct HookState {
    log: Arc<Mutex<Vec<(String, RecordedRequest)>>>,
    jail_id: String,
    root: PathBuf,
    vsock: PathBuf,
    behaviour: FakeAgentBehaviour,
    dispatcher: DispatcherFactory,
    slot: Arc<Mutex<Option<FakeHybridVsockAgent>>>,
    write_snapshot_files: Arc<AtomicBool>,
}

impl HookState {
    fn handle(&self, request: &RecordedRequest) {
        locked(&self.log).push((self.jail_id.clone(), request.clone()));
        match (request.method.as_str(), request.path.as_str()) {
            ("PUT", "/actions" | "/snapshot/load") => self.start_agent(),
            ("PUT", "/snapshot/create") if self.write_snapshot_files.load(Ordering::SeqCst) => {
                self.write_snapshot();
            }
            _ => {}
        }
    }

    fn start_agent(&self) {
        let factory = Arc::clone(&self.dispatcher);
        let agent = FakeHybridVsockAgent::start(
            &self.vsock,
            AGENT_VSOCK_PORT,
            self.behaviour,
            Box::new(move || factory()),
        )
        .ok();
        *locked(&self.slot) = agent;
    }

    fn write_snapshot(&self) {
        let directory = self.root.join("snapshot");
        let _state = fs::write(
            directory.join("vmstate"),
            format!("vmstate-{}", self.jail_id),
        );
        let _memory = fs::write(directory.join("memory"), b"memory-bytes");
    }
}

/// Reads the value after `flag` in the argument vector.
fn argument_after(command: &LaunchCommand, flag: &str) -> Option<String> {
    command
        .arguments
        .windows(2)
        .find(|pair| pair.first().is_some_and(|first| first == flag))
        .and_then(|pair| pair.get(1))
        .map(|value| value.to_string_lossy().into_owned())
}

/// Parses `--id` and `--chroot-base-dir` into the jail id and its paths.
fn jail_paths_of(command: &LaunchCommand) -> Option<(String, JailPaths)> {
    let jail_id = argument_after(command, "--id")?;
    let base = argument_after(command, "--chroot-base-dir")?;
    JailPaths::new(Path::new(&base), &jail_id)
        .ok()
        .map(|paths| (jail_id, paths))
}

fn spawn_error(command: &LaunchCommand) -> LaunchError {
    LaunchError::Spawn {
        program: command.program.clone(),
        message: "scripted failure".to_owned(),
    }
}

impl VmmLauncher for FakeVmmLauncher {
    fn launch(
        &self,
        command: &LaunchCommand,
        console_log: &Path,
        _pid_file: &Path,
    ) -> Result<Box<dyn VmmProcess>, LaunchError> {
        locked(&self.shared.launched).push(command.clone());
        let mode = *locked(&self.shared.mode);
        let Some((jail_id, paths)) =
            jail_paths_of(command).filter(|_| mode != LaunchMode::SpawnFails)
        else {
            return Err(spawn_error(command));
        };
        let _log = fs::write(console_log, CONSOLE_TEXT);
        if mode == LaunchMode::Normal {
            self.start_vm(&jail_id, &paths);
        }
        if mode == LaunchMode::ApiOpensLate {
            let late = Self {
                shared: Arc::clone(&self.shared),
            };
            let late_id = jail_id.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(50));
                late.start_vm(&late_id, &paths);
            });
        }
        Ok(Box::new(FakeVmmProcess {
            shared: Arc::clone(&self.shared),
            jail_id,
            exited: mode == LaunchMode::ExitsEarly,
        }))
    }

    fn run_to_completion(
        &self,
        command: &LaunchCommand,
        _timeout: Duration,
    ) -> Result<(), LaunchError> {
        locked(&self.shared.cleanups).push(command.clone());
        if self.shared.cleanup_fails.load(Ordering::SeqCst) {
            Err(LaunchError::Failed {
                program: command.program.clone(),
                status: "exit status: 1".to_owned(),
            })
        } else {
            Ok(())
        }
    }
}

/// The fake process of one launch.
struct FakeVmmProcess {
    shared: Arc<Shared>,
    jail_id: String,
    exited: bool,
}

impl VmmProcess for FakeVmmProcess {
    fn launcher_pid(&self) -> u32 {
        LAUNCHER_PID
    }

    fn vmm_pid(&self) -> Option<u32> {
        Some(VMM_PID)
    }

    fn kill(&mut self, _timeout: Duration) -> Result<(), LaunchError> {
        if self.shared.kill_fails.load(Ordering::SeqCst) {
            return Err(LaunchError::KillTimedOut { pid: LAUNCHER_PID });
        }
        let removed = locked(&self.shared.live).remove(&self.jail_id);
        drop(removed);
        self.shared.kills.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    fn has_exited(&mut self) -> Result<bool, LaunchError> {
        Ok(self.exited)
    }
}

#[cfg(test)]
mod tests {
    use std::ffi::OsString;

    use super::*;

    fn command(arguments: &[&str]) -> LaunchCommand {
        LaunchCommand {
            program: PathBuf::from("/usr/bin/sudo"),
            arguments: arguments.iter().map(OsString::from).collect(),
        }
    }

    #[test]
    fn jail_paths_of_without_id_or_base_or_with_bad_id_returns_none() {
        assert!(jail_paths_of(&command(&[])).is_none());
        assert!(jail_paths_of(&command(&["--id", "01ARZ3NDEKTSV4RRFFQ69G5FAV"])).is_none());
        assert!(jail_paths_of(&command(&["--id", "bad", "--chroot-base-dir", "/tmp"])).is_none());
    }

    #[test]
    fn launch_with_unparsable_command_fails_to_spawn() {
        let launcher = FakeVmmLauncher::new();
        let directory = tempfile::tempdir().unwrap();

        let result = launcher.launch(
            &command(&[]),
            &directory.path().join("c.log"),
            directory.path(),
        );

        assert!(matches!(result, Err(LaunchError::Spawn { .. })));
        assert_eq!(launcher.launched_commands().len(), 1);
    }

    #[test]
    fn process_reports_pids_and_exit_state() {
        let launcher = FakeVmmLauncher::new();
        let directory = tempfile::tempdir().unwrap();
        let mut process = launcher.start_process(directory.path(), "01ARZ3NDEKTSV4RRFFQ69G5FAV");

        assert_eq!(process.launcher_pid(), LAUNCHER_PID);
        assert_eq!(process.vmm_pid(), Some(VMM_PID));
        assert!(!process.has_exited().unwrap());
        assert_eq!(launcher.live_count(), 1);
        process.kill(Duration::from_secs(1)).unwrap();
        assert_eq!(launcher.live_count(), 0);
    }

    #[test]
    fn slow_probe_sleeps_then_succeeds_and_dispatchers_register_the_probe() {
        let factory = slow_dispatcher();
        assert_eq!(factory().handler_count(), 1);
        assert_eq!(isolated_dispatcher()().handler_count(), 1);
        assert_eq!(
            breached_dispatcher(IsolationCheck::EgressTcp)().handler_count(),
            1
        );
    }
}
