//! Test-only fakes for the gVisor backend unit tests.
//!
//! [`FakeContainerLauncher`] stands in for `runsc`: `launch` serves a real guest agent session
//! (`serve_agent` with a probe dispatcher) in a thread on the guest end of the socket pair, as
//! `serve --stdio` would; `runsc kill` cuts that session off, so `runsc run` "exits".

use std::{
    collections::BTreeMap,
    ffi::OsString,
    fs,
    net::Shutdown,
    os::unix::net::UnixStream,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use luigi_core::{execution::guest_routing::GuestImage, ports::os_family::OsFamily};
use luigi_guest_agent::{
    protocol::messages::{GuestMessage, HostMessage},
    session::agent_session::serve_agent,
    transport::stream_transport::StreamTransport,
};
use luigi_test_support::fakes::{
    fake_guest_facts::FakeGuestFacts, hybrid_vsock_agent::FakeHybridVsockAgent,
};

use super::{
    bundle::AGENT_FILE_IN_IMAGE,
    launcher::{ContainerLauncher, ContainerProcess},
    machine::GvisorSettings,
    runsc_command::RunscCommand,
};
use crate::{
    firecracker::launcher::LaunchError,
    images::{
        catalog::{BootImage, ImageCatalog},
        sha256::sha256_bytes,
    },
};

/// What the fake `runsc` writes to the sandbox log.
pub(super) const LOG_TEXT: &str = "fake-runsc: sandbox started\n";

/// The pid every fake `runsc run` reports.
pub(super) const RUNSC_PID: u32 = 5151;

/// The agent binary content of the fake images.
pub(super) const AGENT_BYTES: &[u8] = b"fake agent binary";

pub(super) use crate::firecracker::testing::{
    DispatcherFactory, breached_dispatcher, slow_dispatcher,
};

/// How the fake `runsc` behaves when it is launched.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum LaunchMode {
    /// The agent serves a session.
    Normal,
    /// `runsc` cannot be started.
    SpawnFails,
    /// `runsc run` exits at once (the container could not be created).
    ExitsAtOnce,
    /// The agent serves, but `runsc run` survives every kill.
    Unkillable,
}

/// One fake container: its guest socket (to cut it off) and whether `runsc run` ended.
struct LiveContainer {
    guest: Option<UnixStream>,
    ended: Arc<AtomicBool>,
}

struct Shared {
    mode: Mutex<LaunchMode>,
    dispatcher: Mutex<DispatcherFactory>,
    launched: Mutex<Vec<RunscCommand>>,
    controls: Mutex<Vec<RunscCommand>>,
    containers: Mutex<BTreeMap<String, LiveContainer>>,
    control_fails: AtomicBool,
}

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// A dispatcher over an isolated fake guest: every isolation check passes.
pub(super) fn isolated_dispatcher() -> DispatcherFactory {
    Arc::new(|| FakeHybridVsockAgent::standard_probe_dispatcher(FakeGuestFacts::isolated()))
}

/// The container ID: the last argument of `run` and `delete`, the one before `KILL` for `kill`.
fn container_of(command: &RunscCommand) -> String {
    let mut texts: Vec<String> = command
        .arguments
        .iter()
        .map(|argument| argument.to_string_lossy().into_owned())
        .collect();
    if texts.last().is_some_and(|last| last == "KILL") {
        texts.pop();
    }
    texts.pop().unwrap()
}

/// The fake `runsc`.
#[derive(Clone)]
pub(super) struct FakeContainerLauncher {
    shared: Arc<Shared>,
}

impl FakeContainerLauncher {
    pub(super) fn new() -> Self {
        Self {
            shared: Arc::new(Shared {
                mode: Mutex::new(LaunchMode::Normal),
                dispatcher: Mutex::new(isolated_dispatcher()),
                launched: Mutex::new(Vec::new()),
                controls: Mutex::new(Vec::new()),
                containers: Mutex::new(BTreeMap::new()),
                control_fails: AtomicBool::new(false),
            }),
        }
    }

    pub(super) fn set_mode(&self, mode: LaunchMode) {
        *locked(&self.shared.mode) = mode;
    }

    pub(super) fn set_dispatcher(&self, dispatcher: DispatcherFactory) {
        *locked(&self.shared.dispatcher) = dispatcher;
    }

    pub(super) fn fail_controls(&self) {
        self.shared.control_fails.store(true, Ordering::SeqCst);
    }

    pub(super) fn launched(&self) -> Vec<RunscCommand> {
        locked(&self.shared.launched).clone()
    }

    /// The subcommands of the control commands, in order (`kill`, `delete`).
    pub(super) fn control_names(&self) -> Vec<String> {
        locked(&self.shared.controls)
            .iter()
            .filter_map(|command| {
                command
                    .arguments
                    .iter()
                    .map(|argument| argument.to_string_lossy().into_owned())
                    .find(|text| text == "kill" || text == "delete")
            })
            .collect()
    }

    /// How many containers still serve a session.
    pub(super) fn live_count(&self) -> usize {
        locked(&self.shared.containers)
            .values()
            .filter(|container| !container.ended.load(Ordering::SeqCst))
            .count()
    }
}

/// The bundle folder named by a `run` command.
pub(super) fn bundle_of(command: &RunscCommand) -> PathBuf {
    let mut arguments = command.arguments.iter();
    arguments
        .by_ref()
        .find(|argument| *argument == &OsString::from("--bundle"))
        .unwrap();
    PathBuf::from(arguments.next().unwrap())
}

struct FakeProcess {
    ended: Arc<AtomicBool>,
    guest: Option<UnixStream>,
    is_unkillable: bool,
}

impl ContainerProcess for FakeProcess {
    fn pid(&self) -> u32 {
        RUNSC_PID
    }

    fn has_exited(&mut self) -> Result<bool, LaunchError> {
        Ok(self.ended.load(Ordering::SeqCst))
    }

    fn wait_for_exit(&mut self, timeout: Duration) -> Result<bool, LaunchError> {
        let deadline = Instant::now().checked_add(timeout).unwrap();
        while !self.ended.load(Ordering::SeqCst) {
            if Instant::now() >= deadline {
                return Ok(false);
            }
            thread::sleep(Duration::from_millis(2));
        }
        Ok(true)
    }

    fn kill(&mut self, timeout: Duration) -> Result<(), LaunchError> {
        if self.is_unkillable {
            return Err(LaunchError::KillTimedOut { pid: RUNSC_PID });
        }
        if let Some(guest) = &self.guest {
            let _closed = guest.shutdown(Shutdown::Both);
        }
        if self.wait_for_exit(timeout)? {
            Ok(())
        } else {
            Err(LaunchError::KillTimedOut { pid: RUNSC_PID })
        }
    }
}

impl ContainerLauncher for FakeContainerLauncher {
    fn launch(
        &self,
        command: &RunscCommand,
        agent_end: UnixStream,
        log: &Path,
    ) -> Result<Box<dyn ContainerProcess>, LaunchError> {
        locked(&self.shared.launched).push(command.clone());
        let mode = *locked(&self.shared.mode);
        if mode == LaunchMode::SpawnFails {
            return Err(LaunchError::Spawn {
                program: command.binary.clone(),
                message: "no such file".to_owned(),
            });
        }
        assert!(bundle_of(command).join("config.json").is_file());
        fs::write(log, LOG_TEXT).unwrap();
        let ended = Arc::new(AtomicBool::new(false));
        if mode == LaunchMode::ExitsAtOnce {
            drop(agent_end);
            ended.store(true, Ordering::SeqCst);
            return Ok(Box::new(FakeProcess {
                ended,
                guest: None,
                is_unkillable: false,
            }));
        }
        let guest = agent_end.try_clone().unwrap();
        let dispatcher = (locked(&self.shared.dispatcher))();
        let thread_ended = Arc::clone(&ended);
        let is_unkillable = mode == LaunchMode::Unkillable;
        thread::spawn(move || {
            let mut transport =
                StreamTransport::<UnixStream, GuestMessage, HostMessage>::new(agent_end);
            let _served = serve_agent(&mut transport, &dispatcher, OsFamily::Linux);
            if !is_unkillable {
                thread_ended.store(true, Ordering::SeqCst);
            }
        });
        locked(&self.shared.containers).insert(
            container_of(command),
            LiveContainer {
                guest: guest.try_clone().ok(),
                ended: Arc::clone(&ended),
            },
        );
        Ok(Box::new(FakeProcess {
            ended,
            guest: Some(guest),
            is_unkillable,
        }))
    }

    fn run_to_completion(
        &self,
        command: &RunscCommand,
        _timeout: Duration,
    ) -> Result<(), LaunchError> {
        locked(&self.shared.controls).push(command.clone());
        if self.shared.control_fails.load(Ordering::SeqCst) {
            return Err(LaunchError::Failed {
                program: command.binary.clone(),
                status: "exit status: 1".to_owned(),
            });
        }
        if command.arguments.iter().any(|argument| argument == "kill")
            && let Some(container) = locked(&self.shared.containers).get(&container_of(command))
            && let Some(guest) = &container.guest
        {
            let _closed = guest.shutdown(Shutdown::Both);
        }
        Ok(())
    }
}

/// Settings over fake probe and AI guest images in `base`, whose agents are [`AGENT_BYTES`].
pub(super) fn test_settings(base: &Path) -> GvisorSettings {
    let mut boot_images = Vec::new();
    for (image, folder) in [(GuestImage::Probe, "probe"), (GuestImage::AiGuest, "ai")] {
        let image_dir = base.join("images").join(folder);
        fs::create_dir_all(&image_dir).unwrap();
        fs::write(image_dir.join(AGENT_FILE_IN_IMAGE), AGENT_BYTES).unwrap();
        let mut boot = BootImage::new(
            image,
            image_dir.join("vmlinux"),
            image_dir.join("rootfs.ext4"),
        );
        boot.agent_sha256 = Some(sha256_bytes(AGENT_BYTES));
        boot_images.push(boot);
    }
    let mut boots = boot_images.into_iter();
    let probe = boots.next().unwrap();
    let ai_guest = boots.next().unwrap();
    GvisorSettings {
        runsc_binary: base.join("runsc"),
        work_root: base.join("gvisor"),
        images: ImageCatalog::with_probe(probe).with_entry(GuestImage::AiGuest, Ok(ai_guest)),
    }
}
