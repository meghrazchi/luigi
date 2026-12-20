//! PID 1 logic: mount the pseudo filesystems, start `serve` as an unprivileged user and power
//! off when it ends (ADR-0054).
//!
//! The model guest's init also mounts the read-only weights drive and starts `llama-server`
//! from the image's launch file before `serve` (ADR-0069 c, [`super::model_launch`]), then
//! starts its memory line on the console (ADR-0074, [`super::memory_report`]).
//!
//! The real mount, spawn and reboot calls live in the out-of-workspace guest binary behind
//! [`InitOps`]; this module only decides the order and the failure handling.

use std::{io, time::Duration};

use super::{
    command_line::{AgentRole, ServeSettings},
    memory_report::MEMORY_REPORT_INTERVAL,
    model_launch::{
        MAX_MODEL_LAUNCH_BYTES, MODEL_DATA_MOUNT, MODEL_LAUNCH_FILE, ModelLaunchError,
        parse_model_launch,
    },
};

/// A mount option that tightens a filesystem.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::guest_init::MountOption;
///
/// assert_ne!(MountOption::NoSuid, MountOption::NoExec);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MountOption {
    /// Ignore set-user-id bits.
    NoSuid,
    /// Ignore device nodes.
    NoDev,
    /// Refuse to execute files.
    NoExec,
    /// Mount read-only.
    ReadOnly,
}

/// One filesystem to mount at boot.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::guest_init::GUEST_MOUNTS;
///
/// assert_eq!(GUEST_MOUNTS[0].target, "/proc");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MountSpec {
    /// The mount source (a pseudo device name).
    pub source: &'static str,
    /// The mount point.
    pub target: &'static str,
    /// The filesystem type.
    pub fstype: &'static str,
    /// The tightening options.
    pub options: &'static [MountOption],
    /// Filesystem specific data, empty for none.
    pub data: &'static str,
    /// The kernel may have mounted this filesystem already (devtmpfs with
    /// `CONFIG_DEVTMPFS_MOUNT`). When the mount reports busy, the existing mount is remounted with
    /// the same options instead, so it still gets them.
    pub remount_when_busy: bool,
}

/// The filesystems mounted at boot, in order.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::guest_init::GUEST_MOUNTS;
///
/// assert_eq!(GUEST_MOUNTS.len(), 5);
/// ```
pub const GUEST_MOUNTS: [MountSpec; 5] = [
    MountSpec {
        source: "proc",
        target: "/proc",
        fstype: "proc",
        options: &[MountOption::NoSuid, MountOption::NoDev, MountOption::NoExec],
        data: "",
        remount_when_busy: false,
    },
    MountSpec {
        source: "sysfs",
        target: "/sys",
        fstype: "sysfs",
        options: &[MountOption::NoSuid, MountOption::NoDev, MountOption::NoExec],
        data: "",
        remount_when_busy: false,
    },
    MountSpec {
        source: "devtmpfs",
        target: "/dev",
        fstype: "devtmpfs",
        options: &[MountOption::NoSuid, MountOption::NoExec],
        data: "",
        remount_when_busy: true,
    },
    MountSpec {
        source: "tmpfs",
        target: "/tmp",
        fstype: "tmpfs",
        options: &[MountOption::NoSuid, MountOption::NoDev, MountOption::NoExec],
        data: "size=16m,mode=1777",
        remount_when_busy: false,
    },
    MountSpec {
        source: "tmpfs",
        target: "/run",
        fstype: "tmpfs",
        options: &[MountOption::NoSuid, MountOption::NoDev, MountOption::NoExec],
        data: "size=4m,mode=755",
        remount_when_busy: false,
    },
];

/// The user and group id of `nobody`, which the agent serves as.
///
/// # Examples
///
/// ```
/// assert_eq!(luigi_guest_agent::runtime::guest_init::NOBODY_ID, 65_534);
/// ```
pub const NOBODY_ID: u32 = 65_534;

/// Where the image installs the agent binary.
///
/// # Examples
///
/// ```
/// assert!(luigi_guest_agent::runtime::guest_init::AGENT_BINARY_PATH.starts_with('/'));
/// ```
pub const AGENT_BINARY_PATH: &str = "/sbin/luigi-guest-agent";

/// The agent process started by init.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::guest_init::AgentChild;
///
/// struct Done;
/// impl AgentChild for Done {
///     fn wait(&mut self) -> std::io::Result<Option<i32>> {
///         Ok(Some(0))
///     }
/// }
/// assert_eq!(Done.wait()?, Some(0));
/// # Ok::<(), std::io::Error>(())
/// ```
pub trait AgentChild {
    /// Waits for the process to end and returns its exit code (`None` when it was signalled).
    ///
    /// # Errors
    ///
    /// Returns the I/O error when waiting fails.
    fn wait(&mut self) -> io::Result<Option<i32>>;
}

/// The root-only operations init needs; the guest binary implements them.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::guest_init::{AgentChild, InitOps, MountSpec};
///
/// struct Nothing;
/// impl InitOps for Nothing {
///     fn mount(&self, _spec: &MountSpec) -> std::io::Result<()> {
///         Ok(())
///     }
///     fn spawn_agent(
///         &self,
///         _program: &str,
///         _arguments: &[String],
///         _uid: u32,
///         _gid: u32,
///     ) -> std::io::Result<Box<dyn AgentChild>> {
///         Err(std::io::Error::from(std::io::ErrorKind::Unsupported))
///     }
///     fn power_off(&self) -> std::io::Result<()> {
///         Ok(())
///     }
/// }
/// assert!(Nothing.power_off().is_ok());
/// ```
pub trait InitOps {
    /// Mounts one filesystem, creating the target directory when it is missing.
    ///
    /// # Errors
    ///
    /// Returns the I/O error when the mount fails.
    fn mount(&self, spec: &MountSpec) -> io::Result<()>;

    /// Starts the program as the given user and group, with an empty environment and no stdin.
    ///
    /// # Errors
    ///
    /// Returns the I/O error when the process cannot be started.
    fn spawn_agent(
        &self,
        program: &str,
        arguments: &[String],
        uid: u32,
        gid: u32,
    ) -> io::Result<Box<dyn AgentChild>>;

    /// Applies the options of `spec` to the filesystem already mounted at its target.
    ///
    /// The default refuses; platforms that can remount override it.
    ///
    /// # Errors
    ///
    /// Returns the I/O error when the remount fails.
    fn remount(&self, _spec: &MountSpec) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// Brings up the loopback interface `lo`, so the guest's own `127.0.0.1` works. Init calls
    /// it only for a role that listens there ([`AgentRole::needs_loopback`]); it adds no
    /// network device and no route off the guest.
    ///
    /// The default refuses; a build that serves such a role overrides it.
    ///
    /// # Errors
    ///
    /// Returns the I/O error when the interface cannot be brought up.
    ///
    /// [`AgentRole::needs_loopback`]: super::command_line::AgentRole::needs_loopback
    fn bring_up_loopback(&self) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// Starts writing the guest's memory line to the console every `interval`, in the
    /// background, until the guest powers off ([`super::memory_report`]). Init calls it only
    /// for the model guest, after `llama-server` started.
    ///
    /// The default refuses; the model guest build overrides it.
    ///
    /// # Errors
    ///
    /// Returns the I/O error when the reports cannot be started.
    fn start_memory_reports(&self, _interval: Duration) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// Reads a file of the image, at most `max_bytes` of it; a longer file is an error. Init
    /// calls it only for the model guest's launch file.
    ///
    /// The default refuses; the model guest build overrides it.
    ///
    /// # Errors
    ///
    /// Returns the I/O error when the file cannot be read or is longer than `max_bytes`.
    fn read_image_file(&self, _path: &str, _max_bytes: usize) -> io::Result<Vec<u8>> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }

    /// Powers the guest off (the VMM exits).
    ///
    /// # Errors
    ///
    /// Returns the I/O error when the request is refused.
    fn power_off(&self) -> io::Result<()>;
}

/// How init ended, before it powered off.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::guest_init::InitOutcome;
///
/// let exited = InitOutcome::AgentExited { code: Some(0) };
/// assert_eq!(exited.to_string(), "luigi init: the agent exited with code 0");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum InitOutcome {
    /// The agent ran and exited.
    AgentExited {
        /// Its exit code, `None` when it was signalled or waiting failed.
        code: Option<i32>,
    },
    /// A filesystem could not be mounted, so the agent was not started.
    MountFailed {
        /// The mount point that failed.
        target: &'static str,
        /// Why it failed.
        cause: InitErrorCause,
    },
    /// The loopback interface could not be brought up for a role that needs it, so the agent
    /// was not started.
    LoopbackFailed {
        /// Why it failed.
        cause: InitErrorCause,
    },
    /// The agent could not be started.
    SpawnFailed {
        /// Why it failed.
        cause: InitErrorCause,
    },
    /// The model guest's launch file could not be read, so nothing was started.
    ModelLaunchUnreadable {
        /// Why it failed.
        cause: InitErrorCause,
    },
    /// The model guest's launch file was refused, so nothing was started.
    ModelLaunchRefused {
        /// Why it was refused.
        error: ModelLaunchError,
    },
    /// `llama-server` could not be started, so the agent was not started.
    ModelServerFailed {
        /// Why it failed.
        cause: InitErrorCause,
    },
}

/// Why an init step failed: the error kind and the OS error number. Both are fixed values from
/// the kernel, never guest data, so they may be printed.
///
/// # Examples
///
/// ```
/// use std::io;
/// use luigi_guest_agent::runtime::guest_init::InitErrorCause;
///
/// let cause = InitErrorCause::from(&io::Error::from_raw_os_error(13));
/// assert_eq!(cause.os_code, Some(13));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct InitErrorCause {
    /// The error kind.
    pub kind: io::ErrorKind,
    /// The OS error number, when the error came from the OS.
    pub os_code: Option<i32>,
}

impl From<&io::Error> for InitErrorCause {
    fn from(error: &io::Error) -> Self {
        Self {
            kind: error.kind(),
            os_code: error.raw_os_error(),
        }
    }
}

impl std::fmt::Display for InitErrorCause {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.os_code {
            Some(code) => write!(formatter, "{} (os error {code})", self.kind),
            None => write!(formatter, "{}", self.kind),
        }
    }
}

impl std::fmt::Display for InitOutcome {
    /// One fixed line for the console, printed before init powers off.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::AgentExited { code: Some(code) } => {
                write!(formatter, "luigi init: the agent exited with code {code}")
            }
            Self::AgentExited { code: None } => {
                write!(
                    formatter,
                    "luigi init: the agent ended without an exit code"
                )
            }
            Self::MountFailed { target, cause } => {
                write!(formatter, "luigi init: mounting {target} failed: {cause}")
            }
            Self::LoopbackFailed { cause } => {
                write!(
                    formatter,
                    "luigi init: bringing up the loopback interface failed: {cause}"
                )
            }
            Self::SpawnFailed { cause } => {
                write!(formatter, "luigi init: starting the agent failed: {cause}")
            }
            Self::ModelLaunchUnreadable { cause } => {
                write!(
                    formatter,
                    "luigi init: reading the llama-server launch file failed: {cause}"
                )
            }
            Self::ModelLaunchRefused { error } => write!(formatter, "luigi init: {error}"),
            Self::ModelServerFailed { cause } => {
                write!(
                    formatter,
                    "luigi init: starting llama-server failed: {cause}"
                )
            }
        }
    }
}

/// Runs init: mount everything, serve as `nobody`, wait, write one line saying how it ended to
/// `output` (the console), then power off.
///
/// Power off is requested on every path. Its error, and an error writing the line, are ignored
/// because as PID 1 there is nothing else to do.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::guest_init::{AgentChild, InitOps, InitOutcome, MountSpec, run_init};
///
/// struct Exits;
/// impl AgentChild for Exits {
///     fn wait(&mut self) -> std::io::Result<Option<i32>> {
///         Ok(Some(1))
///     }
/// }
/// struct Ops;
/// impl InitOps for Ops {
///     fn mount(&self, _spec: &MountSpec) -> std::io::Result<()> {
///         Ok(())
///     }
///     fn spawn_agent(&self, _: &str, _: &[String], _: u32, _: u32) -> std::io::Result<Box<dyn AgentChild>> {
///         Ok(Box::new(Exits))
///     }
///     fn power_off(&self) -> std::io::Result<()> {
///         Ok(())
///     }
/// }
/// let mut console = Vec::new();
/// assert_eq!(
///     run_init(&Ops, 10_052, &mut console),
///     InitOutcome::AgentExited { code: Some(1) }
/// );
/// assert_eq!(console, b"luigi init: the agent exited with code 1\n");
/// ```
#[must_use]
pub fn run_init(ops: &dyn InitOps, port: u32, output: &mut dyn io::Write) -> InitOutcome {
    run_init_with(ops, port, &ServeSettings::default(), output)
}

/// Runs init like [`run_init`] and starts `serve` with the settings it was given.
///
/// `serve` gets the role, session limit, fixture and fixture model of `settings`. For a role
/// that listens on the guest's `127.0.0.1`, init brings up the loopback interface after the
/// mounts and before `serve` starts. For the model server, init then mounts the weights drive
/// read-only at `/models` and starts `llama-server` as `nobody` from the checked launch file,
/// before `serve`; it is not waited for, and ends when the guest powers off.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::ids::TargetId;
/// use luigi_guest_agent::runtime::command_line::{AgentRole, ServeSettings, SessionLimit};
/// use luigi_guest_agent::runtime::guest_init::{AgentChild, InitOps, InitOutcome, MountSpec, run_init_with};
///
/// struct Exits;
/// impl AgentChild for Exits {
///     fn wait(&mut self) -> std::io::Result<Option<i32>> {
///         Ok(Some(0))
///     }
/// }
/// struct Ops;
/// impl InitOps for Ops {
///     fn mount(&self, _spec: &MountSpec) -> std::io::Result<()> {
///         Ok(())
///     }
///     fn spawn_agent(&self, _: &str, arguments: &[String], _: u32, _: u32) -> std::io::Result<Box<dyn AgentChild>> {
///         assert_eq!(
///             arguments,
///             ["serve", "--port", "10052", "--role", "ai-fixture", "--fixture", "fixture-rag"]
///         );
///         Ok(Box::new(Exits))
///     }
///     fn bring_up_loopback(&self) -> std::io::Result<()> {
///         Ok(())
///     }
///     fn power_off(&self) -> std::io::Result<()> {
///         Ok(())
///     }
/// }
/// let settings = ServeSettings {
///     role: AgentRole::AiFixture,
///     sessions: SessionLimit::ONE,
///     fixture: Some(TargetId::new("fixture-rag")?),
///     ..ServeSettings::default()
/// };
/// let outcome = run_init_with(&Ops, 10_052, &settings, &mut Vec::new());
/// assert_eq!(outcome, InitOutcome::AgentExited { code: Some(0) });
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
#[must_use]
pub fn run_init_with(
    ops: &dyn InitOps,
    port: u32,
    settings: &ServeSettings,
    output: &mut dyn io::Write,
) -> InitOutcome {
    let outcome = start_and_wait(ops, port, settings);
    // Power off does not return, so the line is written first. A failed write changes nothing.
    let _written = writeln!(output, "{outcome}").and_then(|()| output.flush());
    // Nothing else can be done as PID 1 when the power off request fails.
    let _ignored = ops.power_off();
    outcome
}

fn start_and_wait(ops: &dyn InitOps, port: u32, settings: &ServeSettings) -> InitOutcome {
    for spec in &GUEST_MOUNTS {
        let mounted = ops.mount(spec).or_else(|error| {
            if spec.remount_when_busy && error.kind() == io::ErrorKind::ResourceBusy {
                ops.remount(spec)
            } else {
                Err(error)
            }
        });
        if let Err(error) = mounted {
            return InitOutcome::MountFailed {
                target: spec.target,
                cause: InitErrorCause::from(&error),
            };
        }
    }
    if settings.role.needs_loopback()
        && let Err(error) = ops.bring_up_loopback()
    {
        return InitOutcome::LoopbackFailed {
            cause: InitErrorCause::from(&error),
        };
    }
    // The model server keeps running next to the agent until the guest powers off.
    let _model_server = if settings.role == AgentRole::ModelServer {
        match start_model_server(ops, settings) {
            Ok(child) => {
                // The memory line is a diagnostic: when it cannot start, the model still serves.
                let _reports = ops.start_memory_reports(MEMORY_REPORT_INTERVAL);
                Some(child)
            }
            Err(outcome) => return outcome,
        }
    } else {
        None
    };
    let mut arguments = vec!["serve".to_owned(), "--port".to_owned(), port.to_string()];
    arguments.extend(settings.to_arguments());
    match ops.spawn_agent(AGENT_BINARY_PATH, &arguments, NOBODY_ID, NOBODY_ID) {
        Ok(mut child) => InitOutcome::AgentExited {
            code: child.wait().ok().flatten(),
        },
        Err(error) => InitOutcome::SpawnFailed {
            cause: InitErrorCause::from(&error),
        },
    }
}

/// Mounts the weights drive, checks the launch file and starts `llama-server` from it.
fn start_model_server(
    ops: &dyn InitOps,
    settings: &ServeSettings,
) -> Result<Box<dyn AgentChild>, InitOutcome> {
    ops.mount(&MODEL_DATA_MOUNT)
        .map_err(|error| InitOutcome::MountFailed {
            target: MODEL_DATA_MOUNT.target,
            cause: InitErrorCause::from(&error),
        })?;
    let file = ops
        .read_image_file(MODEL_LAUNCH_FILE, MAX_MODEL_LAUNCH_BYTES)
        .map_err(|error| InitOutcome::ModelLaunchUnreadable {
            cause: InitErrorCause::from(&error),
        })?;
    let launch = parse_model_launch(&file, settings.sessions)
        .map_err(|error| InitOutcome::ModelLaunchRefused { error })?;
    ops.spawn_agent(&launch.program, &launch.arguments, launch.uid, launch.gid)
        .map_err(|error| InitOutcome::ModelServerFailed {
            cause: InitErrorCause::from(&error),
        })
}

#[cfg(test)]
mod tests {
    use std::{cell::RefCell, rc::Rc};

    use super::*;

    type Log = Rc<RefCell<Vec<String>>>;

    struct FakeChild {
        result: Option<io::Result<Option<i32>>>,
    }

    impl AgentChild for FakeChild {
        fn wait(&mut self) -> io::Result<Option<i32>> {
            self.result.take().unwrap_or(Ok(None))
        }
    }

    struct FakeOps {
        log: Log,
        fail_mount_at: Option<&'static str>,
        busy_mount_at: Option<&'static str>,
        remount_fails: bool,
        spawn_fails_for: Option<&'static str>,
        loopback_error: Option<i32>,
        wait_result: fn() -> io::Result<Option<i32>>,
        power_off_fails: bool,
        launch_file: Option<Vec<u8>>,
        memory_reports_fail: bool,
    }

    /// Breaks one step of the fake init.
    type BreakStep = fn(&mut FakeOps);

    impl FakeOps {
        fn new(log: &Log) -> Self {
            Self {
                log: Rc::clone(log),
                fail_mount_at: None,
                busy_mount_at: None,
                remount_fails: false,
                spawn_fails_for: None,
                loopback_error: None,
                wait_result: || Ok(Some(0)),
                power_off_fails: false,
                launch_file: Some(LAUNCH_FILE.to_vec()),
                memory_reports_fail: false,
            }
        }
    }

    impl InitOps for FakeOps {
        fn mount(&self, spec: &MountSpec) -> io::Result<()> {
            self.log.borrow_mut().push(format!("mount {}", spec.target));
            if self.fail_mount_at == Some(spec.target) {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            if self.busy_mount_at == Some(spec.target) {
                return Err(io::Error::from(io::ErrorKind::ResourceBusy));
            }
            Ok(())
        }

        fn remount(&self, spec: &MountSpec) -> io::Result<()> {
            self.log
                .borrow_mut()
                .push(format!("remount {}", spec.target));
            if self.remount_fails {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            Ok(())
        }

        fn spawn_agent(
            &self,
            program: &str,
            arguments: &[String],
            uid: u32,
            gid: u32,
        ) -> io::Result<Box<dyn AgentChild>> {
            self.log.borrow_mut().push(format!(
                "spawn {program} {} as {uid}:{gid}",
                arguments.join(" ")
            ));
            if self.spawn_fails_for == Some(program) {
                return Err(io::Error::from(io::ErrorKind::NotFound));
            }
            Ok(Box::new(FakeChild {
                result: Some((self.wait_result)()),
            }))
        }

        fn read_image_file(&self, path: &str, max_bytes: usize) -> io::Result<Vec<u8>> {
            self.log
                .borrow_mut()
                .push(format!("read {path} up to {max_bytes}"));
            self.launch_file
                .clone()
                .ok_or_else(|| io::Error::from(io::ErrorKind::NotFound))
        }

        fn start_memory_reports(&self, interval: Duration) -> io::Result<()> {
            self.log
                .borrow_mut()
                .push(format!("memory reports every {} s", interval.as_secs()));
            if self.memory_reports_fail {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            Ok(())
        }

        fn bring_up_loopback(&self) -> io::Result<()> {
            self.log.borrow_mut().push("loopback up".to_owned());
            self.loopback_error
                .map_or(Ok(()), |errno| Err(io::Error::from_raw_os_error(errno)))
        }

        fn power_off(&self) -> io::Result<()> {
            self.log.borrow_mut().push("power_off".to_owned());
            if self.power_off_fails {
                return Err(io::Error::from(io::ErrorKind::PermissionDenied));
            }
            Ok(())
        }
    }

    fn new_log() -> Log {
        Rc::new(RefCell::new(Vec::new()))
    }

    /// A launch file in the shape the image build writes, for two slots.
    const LAUNCH_FILE: &[u8] = br#"{"argv": ["/usr/bin/llama-server", "--host", "127.0.0.1",
        "--port", "8080", "--parallel", "2", "--load-mode", "none", "--cache-ram", "0",
        "--no-webui", "--no-cache-prompt", "--no-slots", "--offline"],
        "uid": 65534, "gid": 65534, "environment": {}, "parallel": 2}"#;

    fn model_settings() -> ServeSettings {
        ServeSettings {
            role: AgentRole::ModelServer,
            sessions: super::super::command_line::SessionLimit::new(2).unwrap(),
            ..ServeSettings::default()
        }
    }

    #[test]
    fn run_init_for_the_model_server_mounts_the_weights_and_starts_llama_server_first() {
        let log = new_log();

        let outcome = run_init_with(
            &FakeOps::new(&log),
            10_052,
            &model_settings(),
            &mut Vec::new(),
        );

        assert_eq!(outcome, InitOutcome::AgentExited { code: Some(0) });
        assert_eq!(
            log.borrow()[5..],
            [
                "loopback up",
                "mount /models",
                "read /etc/luigi/llama-server.json up to 16384",
                "spawn /usr/bin/llama-server --host 127.0.0.1 --port 8080 --parallel 2 \
                 --load-mode none --cache-ram 0 --no-webui --no-cache-prompt --no-slots \
                 --offline as 65534:65534",
                "memory reports every 60 s",
                "spawn /sbin/luigi-guest-agent serve --port 10052 --role model-server --sessions \
                 2 as 65534:65534",
                "power_off",
            ]
        );
    }

    #[test]
    fn run_init_for_the_model_server_when_memory_reports_cannot_start_still_serves() {
        let log = new_log();
        let mut ops = FakeOps::new(&log);
        ops.memory_reports_fail = true;

        let outcome = run_init_with(&ops, 10_052, &model_settings(), &mut Vec::new());

        assert_eq!(outcome, InitOutcome::AgentExited { code: Some(0) });
        assert!(
            log.borrow()
                .iter()
                .any(|line| line.contains("luigi-guest-agent serve"))
        );
    }

    #[test]
    fn run_init_for_the_probe_starts_no_memory_reports() {
        let log = new_log();

        let _outcome = run_init_with(
            &FakeOps::new(&log),
            10_052,
            &ServeSettings::default(),
            &mut Vec::new(),
        );

        assert!(
            !log.borrow()
                .iter()
                .any(|line| line.starts_with("memory reports"))
        );
    }

    #[test]
    fn init_ops_start_memory_reports_refuses_by_default() {
        struct Minimal;
        impl InitOps for Minimal {
            fn mount(&self, _spec: &MountSpec) -> io::Result<()> {
                Ok(())
            }
            fn spawn_agent(
                &self,
                _program: &str,
                _arguments: &[String],
                _uid: u32,
                _gid: u32,
            ) -> io::Result<Box<dyn AgentChild>> {
                Ok(Box::new(FakeChild { result: None }))
            }
            fn power_off(&self) -> io::Result<()> {
                Ok(())
            }
        }

        let refused = Minimal.start_memory_reports(Duration::from_secs(1));

        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::Unsupported);
        assert!(Minimal.mount(&GUEST_MOUNTS[0]).is_ok());
        assert!(Minimal.power_off().is_ok());
        assert!(Minimal.spawn_agent("x", &[], 0, 0).is_ok());
    }

    #[test]
    fn run_init_for_the_model_server_when_a_step_fails_starts_nothing_and_powers_off() {
        let cases: [(BreakStep, &str); 4] = [
            (
                |ops| ops.fail_mount_at = Some("/models"),
                "luigi init: mounting /models failed: permission denied",
            ),
            (
                |ops| ops.launch_file = None,
                "luigi init: reading the llama-server launch file failed: entity not found",
            ),
            (
                |ops| ops.launch_file = Some(b"{}".to_vec()),
                "luigi init: the llama-server launch file is malformed; rebuild the model image",
            ),
            (
                |ops| ops.spawn_fails_for = Some("/usr/bin/llama-server"),
                "luigi init: starting llama-server failed: entity not found",
            ),
        ];
        for (break_step, expected) in cases {
            let log = new_log();
            let mut ops = FakeOps::new(&log);
            break_step(&mut ops);
            let mut console = Vec::new();

            let _outcome = run_init_with(&ops, 10_052, &model_settings(), &mut console);

            assert_eq!(String::from_utf8(console).unwrap(), format!("{expected}\n"));
            let log = log.borrow();
            assert!(
                !log.iter()
                    .any(|line| line.contains("luigi-guest-agent serve"))
            );
            assert_eq!(log.last().map(String::as_str), Some("power_off"));
        }
    }

    #[test]
    fn model_data_mount_is_read_only_and_never_executable() {
        for option in [
            MountOption::ReadOnly,
            MountOption::NoSuid,
            MountOption::NoDev,
            MountOption::NoExec,
        ] {
            assert!(MODEL_DATA_MOUNT.options.contains(&option));
        }
        assert!(!GUEST_MOUNTS.iter().any(|spec| spec.target == "/models"));
    }

    #[test]
    fn run_init_when_everything_works_mounts_spawns_and_powers_off_in_order() {
        let log = new_log();
        let outcome = run_init(&FakeOps::new(&log), 10_052, &mut Vec::new());

        assert_eq!(outcome, InitOutcome::AgentExited { code: Some(0) });
        assert_eq!(
            *log.borrow(),
            vec![
                "mount /proc",
                "mount /sys",
                "mount /dev",
                "mount /tmp",
                "mount /run",
                "spawn /sbin/luigi-guest-agent serve --port 10052 as 65534:65534",
                "power_off",
            ]
        );
    }

    #[test]
    fn run_init_when_a_mount_fails_skips_the_agent_and_still_powers_off() {
        let log = new_log();
        let mut ops = FakeOps::new(&log);
        ops.fail_mount_at = Some("/dev");

        let mut console = Vec::new();
        let outcome = run_init(&ops, 10_052, &mut console);

        assert_eq!(
            outcome,
            InitOutcome::MountFailed {
                target: "/dev",
                cause: InitErrorCause {
                    kind: io::ErrorKind::PermissionDenied,
                    os_code: None
                }
            }
        );
        assert_eq!(
            String::from_utf8(console).unwrap(),
            "luigi init: mounting /dev failed: permission denied\n"
        );
        assert_eq!(log.borrow().last().map(String::as_str), Some("power_off"));
        assert!(!log.borrow().iter().any(|line| line.starts_with("spawn")));
    }

    #[test]
    fn run_init_when_the_kernel_already_mounted_dev_remounts_it_and_serves() {
        let log = new_log();
        let mut ops = FakeOps::new(&log);
        ops.busy_mount_at = Some("/dev");

        let outcome = run_init(&ops, 10_052, &mut Vec::new());

        assert_eq!(outcome, InitOutcome::AgentExited { code: Some(0) });
        let lines = log.borrow();
        let mount_dev = lines.iter().position(|line| line == "mount /dev").unwrap();
        assert_eq!(lines[mount_dev + 1], "remount /dev");
        assert!(lines.iter().any(|line| line.starts_with("spawn")));
    }

    #[test]
    fn run_init_when_the_remount_of_a_busy_dev_fails_reports_the_remount_error() {
        let log = new_log();
        let mut ops = FakeOps::new(&log);
        ops.busy_mount_at = Some("/dev");
        ops.remount_fails = true;

        let outcome = run_init(&ops, 10_052, &mut Vec::new());

        assert_eq!(
            outcome,
            InitOutcome::MountFailed {
                target: "/dev",
                cause: InitErrorCause {
                    kind: io::ErrorKind::PermissionDenied,
                    os_code: None
                }
            }
        );
    }

    #[test]
    fn run_init_when_a_mount_without_remount_is_busy_fails_without_remounting() {
        let log = new_log();
        let mut ops = FakeOps::new(&log);
        ops.busy_mount_at = Some("/proc");

        let outcome = run_init(&ops, 10_052, &mut Vec::new());

        assert!(matches!(
            outcome,
            InitOutcome::MountFailed {
                target: "/proc",
                ..
            }
        ));
        assert!(!log.borrow().iter().any(|line| line.starts_with("remount")));
    }

    #[test]
    fn remount_by_default_is_unsupported() {
        struct Plain;
        impl InitOps for Plain {
            fn mount(&self, _spec: &MountSpec) -> io::Result<()> {
                Ok(())
            }
            fn spawn_agent(
                &self,
                _program: &str,
                _arguments: &[String],
                _uid: u32,
                _gid: u32,
            ) -> io::Result<Box<dyn AgentChild>> {
                Err(io::Error::from(io::ErrorKind::Unsupported))
            }
            fn power_off(&self) -> io::Result<()> {
                Ok(())
            }
        }
        let plain = Plain;
        let error = plain.remount(&GUEST_MOUNTS[2]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        let error = plain.bring_up_loopback().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        let error = plain.read_image_file("/etc/passwd", 1).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Unsupported);
        assert!(plain.mount(&GUEST_MOUNTS[0]).is_ok());
        assert!(plain.spawn_agent("", &[], 0, 0).is_err());
        assert!(plain.power_off().is_ok());
    }

    #[test]
    fn guest_mounts_only_dev_may_be_remounted_when_busy() {
        let remountable: Vec<&str> = GUEST_MOUNTS
            .iter()
            .filter(|spec| spec.remount_when_busy)
            .map(|spec| spec.target)
            .collect();
        assert_eq!(remountable, ["/dev"]);
    }

    fn fixture_settings() -> ServeSettings {
        ServeSettings {
            role: super::super::command_line::AgentRole::AiFixture,
            sessions: super::super::command_line::SessionLimit::ONE,
            fixture: Some(luigi_core::primitives::ids::TargetId::new("fixture-chatbot").unwrap()),
            ..ServeSettings::default()
        }
    }

    #[test]
    fn run_init_with_a_loopback_role_brings_up_lo_before_serving() {
        let log = new_log();

        let outcome = run_init_with(
            &FakeOps::new(&log),
            10_052,
            &fixture_settings(),
            &mut Vec::new(),
        );

        assert_eq!(outcome, InitOutcome::AgentExited { code: Some(0) });
        let log = log.borrow();
        assert_eq!(
            log[5..],
            [
                "loopback up",
                "spawn /sbin/luigi-guest-agent serve --port 10052 --role ai-fixture --fixture \
                 fixture-chatbot as 65534:65534",
                "power_off",
            ]
        );
    }

    #[test]
    fn run_init_when_the_loopback_fails_skips_the_agent_and_still_powers_off() {
        let log = new_log();
        let mut ops = FakeOps::new(&log);
        ops.loopback_error = Some(1);

        let mut console = Vec::new();
        let outcome = run_init_with(&ops, 10_052, &fixture_settings(), &mut console);

        assert!(matches!(outcome, InitOutcome::LoopbackFailed { .. }));
        assert_eq!(
            String::from_utf8(console).unwrap(),
            "luigi init: bringing up the loopback interface failed: permission denied (os \
             error 1)\n"
        );
        let log = log.borrow();
        assert!(!log.iter().any(|line| line.starts_with("spawn")));
        assert_eq!(log.last().map(String::as_str), Some("power_off"));
    }

    #[test]
    fn run_init_for_the_probe_role_keeps_the_loopback_down() {
        let log = new_log();

        let _outcome = run_init(&FakeOps::new(&log), 10_052, &mut Vec::new());

        assert!(!log.borrow().iter().any(|line| line == "loopback up"));
    }

    #[test]
    fn run_init_when_spawn_fails_powers_off() {
        let log = new_log();
        let mut ops = FakeOps::new(&log);
        ops.spawn_fails_for = Some(AGENT_BINARY_PATH);

        let mut console = Vec::new();
        assert!(matches!(
            run_init(&ops, 10_052, &mut console),
            InitOutcome::SpawnFailed { .. }
        ));
        assert_eq!(
            String::from_utf8(console).unwrap(),
            "luigi init: starting the agent failed: entity not found\n"
        );
        assert_eq!(log.borrow().last().map(String::as_str), Some("power_off"));
    }

    #[test]
    fn run_init_when_wait_fails_reports_no_exit_code() {
        let log = new_log();
        let mut ops = FakeOps::new(&log);
        ops.wait_result = || Err(io::Error::from(io::ErrorKind::Interrupted));

        assert_eq!(
            run_init(&ops, 10_052, &mut Vec::new()),
            InitOutcome::AgentExited { code: None }
        );
    }

    #[test]
    fn run_init_when_agent_is_signalled_reports_no_exit_code() {
        let log = new_log();
        let mut ops = FakeOps::new(&log);
        ops.wait_result = || Ok(None);

        assert_eq!(
            run_init(&ops, 10_052, &mut Vec::new()),
            InitOutcome::AgentExited { code: None }
        );
    }

    #[test]
    fn run_init_when_power_off_fails_still_returns_the_outcome() {
        let log = new_log();
        let mut ops = FakeOps::new(&log);
        ops.power_off_fails = true;

        assert_eq!(
            run_init(&ops, 10_052, &mut Vec::new()),
            InitOutcome::AgentExited { code: Some(0) }
        );
    }

    #[test]
    fn init_outcome_display_for_each_outcome_is_one_fixed_line() {
        let cause = InitErrorCause::from(&io::Error::from_raw_os_error(13));
        for (outcome, expected) in [
            (
                InitOutcome::AgentExited { code: Some(3) },
                "luigi init: the agent exited with code 3",
            ),
            (
                InitOutcome::AgentExited { code: None },
                "luigi init: the agent ended without an exit code",
            ),
            (
                InitOutcome::SpawnFailed { cause },
                "luigi init: starting the agent failed: permission denied (os error 13)",
            ),
            (
                InitOutcome::LoopbackFailed { cause },
                "luigi init: bringing up the loopback interface failed: permission denied (os \
                 error 13)",
            ),
        ] {
            assert_eq!(outcome.to_string(), expected);
        }
    }

    struct BrokenConsole;

    impl io::Write for BrokenConsole {
        fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::from(io::ErrorKind::BrokenPipe))
        }
    }

    #[test]
    fn run_init_when_the_console_cannot_be_written_still_powers_off() {
        let log = new_log();
        let mut broken = BrokenConsole;
        assert_eq!(
            run_init(&FakeOps::new(&log), 10_052, &mut broken),
            InitOutcome::AgentExited { code: Some(0) }
        );
        assert_eq!(log.borrow().last().map(String::as_str), Some("power_off"));
        assert!(io::Write::flush(&mut broken).is_err());
    }

    #[test]
    fn fake_child_when_waited_twice_returns_none_the_second_time() {
        let mut child = FakeChild {
            result: Some(Ok(Some(3))),
        };

        assert_eq!(child.wait().ok(), Some(Some(3)));
        assert_eq!(child.wait().ok(), Some(None));
    }

    #[test]
    fn guest_mounts_always_ignore_set_user_id_bits_and_never_allow_device_nodes_outside_dev() {
        for spec in &GUEST_MOUNTS {
            assert!(
                spec.options.contains(&MountOption::NoSuid),
                "{}",
                spec.target
            );
            assert_eq!(
                spec.options.contains(&MountOption::NoDev),
                spec.target != "/dev",
                "{}",
                spec.target
            );
        }
    }
}
