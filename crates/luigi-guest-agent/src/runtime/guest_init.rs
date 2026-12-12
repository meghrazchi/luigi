//! PID 1 logic: mount the pseudo filesystems, start `serve` as an unprivileged user and power
//! off when it ends (ADR-0054).
//!
//! The real mount, spawn and reboot calls live in the out-of-workspace guest binary behind
//! [`InitOps`]; this module only decides the order and the failure handling.

use std::io;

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
    },
    MountSpec {
        source: "sysfs",
        target: "/sys",
        fstype: "sysfs",
        options: &[MountOption::NoSuid, MountOption::NoDev, MountOption::NoExec],
        data: "",
    },
    MountSpec {
        source: "devtmpfs",
        target: "/dev",
        fstype: "devtmpfs",
        options: &[MountOption::NoSuid, MountOption::NoExec],
        data: "",
    },
    MountSpec {
        source: "tmpfs",
        target: "/tmp",
        fstype: "tmpfs",
        options: &[MountOption::NoSuid, MountOption::NoDev, MountOption::NoExec],
        data: "size=16m,mode=1777",
    },
    MountSpec {
        source: "tmpfs",
        target: "/run",
        fstype: "tmpfs",
        options: &[MountOption::NoSuid, MountOption::NoDev, MountOption::NoExec],
        data: "size=4m,mode=755",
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
    /// The agent could not be started.
    SpawnFailed {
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
            Self::SpawnFailed { cause } => {
                write!(formatter, "luigi init: starting the agent failed: {cause}")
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
    let outcome = start_and_wait(ops, port);
    // Power off does not return, so the line is written first. A failed write changes nothing.
    let _written = writeln!(output, "{outcome}").and_then(|()| output.flush());
    // Nothing else can be done as PID 1 when the power off request fails.
    let _ignored = ops.power_off();
    outcome
}

fn start_and_wait(ops: &dyn InitOps, port: u32) -> InitOutcome {
    for spec in &GUEST_MOUNTS {
        if let Err(error) = ops.mount(spec) {
            return InitOutcome::MountFailed {
                target: spec.target,
                cause: InitErrorCause::from(&error),
            };
        }
    }
    let arguments = vec!["serve".to_owned(), "--port".to_owned(), port.to_string()];
    match ops.spawn_agent(AGENT_BINARY_PATH, &arguments, NOBODY_ID, NOBODY_ID) {
        Ok(mut child) => InitOutcome::AgentExited {
            code: child.wait().ok().flatten(),
        },
        Err(error) => InitOutcome::SpawnFailed {
            cause: InitErrorCause::from(&error),
        },
    }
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
        spawn_fails: bool,
        wait_result: fn() -> io::Result<Option<i32>>,
        power_off_fails: bool,
    }

    impl FakeOps {
        fn new(log: &Log) -> Self {
            Self {
                log: Rc::clone(log),
                fail_mount_at: None,
                spawn_fails: false,
                wait_result: || Ok(Some(0)),
                power_off_fails: false,
            }
        }
    }

    impl InitOps for FakeOps {
        fn mount(&self, spec: &MountSpec) -> io::Result<()> {
            self.log.borrow_mut().push(format!("mount {}", spec.target));
            if self.fail_mount_at == Some(spec.target) {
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
            if self.spawn_fails {
                return Err(io::Error::from(io::ErrorKind::NotFound));
            }
            Ok(Box::new(FakeChild {
                result: Some((self.wait_result)()),
            }))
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
    fn run_init_when_spawn_fails_powers_off() {
        let log = new_log();
        let mut ops = FakeOps::new(&log);
        ops.spawn_fails = true;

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
