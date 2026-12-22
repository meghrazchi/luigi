//! The thread-scoped seccomp filter of the guest-I/O threads, Linux only (ADR-0068 h, ADR-0076).
//!
//! The filter is an allowlist: a guest-I/O thread may read and write the connection it was
//! given, close it, allocate memory, wait on channels and locks, read clocks, get random hash
//! keys and exit. Every other system call fails with `EPERM`, so the thread cannot open files,
//! start processes or threads, make or connect sockets, send signals, change privileges or
//! load a new filter. `mmap` and `mprotect` are allowed only without `PROT_EXEC`, so the thread
//! cannot make memory executable either.
//!
//! The filter is installed with `seccompiler::apply_filter`, which sets `no_new_privs` and the
//! filter on the calling thread only (no `TSYNC`): the rest of the process, and the jailer that
//! the supervisor starts through sudo, are not affected. A filter cannot be removed, and the
//! thread ends when its step ends.

use std::{any::Any, collections::BTreeMap, fs::File, io};

use seccompiler::{
    BpfProgram, SeccompAction, SeccompCmpArgLen, SeccompCmpOp, SeccompCondition, SeccompFilter,
    SeccompRule, TargetArch,
};

use crate::guest_session::step_error::StepError;

/// The system calls a guest-I/O thread may make with any arguments, by name and number.
///
/// - Frames on the agent connection, a Unix socket now and pipes for gVisor in 2c-3: `read`,
///   `readv`, `recvfrom`, `recvmsg`, `write`, `writev`, `sendto` and `sendmsg`. Writes also
///   carry a panic message to standard error.
/// - `close`, for a connection whose hello failed.
/// - The allocator: `brk`, `munmap`, `mremap` and `madvise` (and [`NO_EXEC_SYSCALLS`]).
/// - Channels, locks and clocks: `futex`, `sched_yield`, `clock_gettime`, `nanosleep` and
///   `clock_nanosleep`.
/// - `getrandom`, for the random keys of hash maps.
/// - The end of the thread: `rt_sigprocmask`, `sigaltstack`, `rt_sigreturn`,
///   `restart_syscall`, `exit`, and `exit_group` so that an abort still ends the process.
pub const ALLOWED_SYSCALLS: [(&str, i64); 25] = [
    ("read", libc::SYS_read),
    ("readv", libc::SYS_readv),
    ("recvfrom", libc::SYS_recvfrom),
    ("recvmsg", libc::SYS_recvmsg),
    ("write", libc::SYS_write),
    ("writev", libc::SYS_writev),
    ("sendto", libc::SYS_sendto),
    ("sendmsg", libc::SYS_sendmsg),
    ("close", libc::SYS_close),
    ("brk", libc::SYS_brk),
    ("munmap", libc::SYS_munmap),
    ("mremap", libc::SYS_mremap),
    ("madvise", libc::SYS_madvise),
    ("futex", libc::SYS_futex),
    ("sched_yield", libc::SYS_sched_yield),
    ("clock_gettime", libc::SYS_clock_gettime),
    ("nanosleep", libc::SYS_nanosleep),
    ("clock_nanosleep", libc::SYS_clock_nanosleep),
    ("getrandom", libc::SYS_getrandom),
    ("rt_sigprocmask", libc::SYS_rt_sigprocmask),
    ("sigaltstack", libc::SYS_sigaltstack),
    ("rt_sigreturn", libc::SYS_rt_sigreturn),
    ("restart_syscall", libc::SYS_restart_syscall),
    ("exit", libc::SYS_exit),
    ("exit_group", libc::SYS_exit_group),
];

/// The system calls a guest-I/O thread may make only when the protection (third argument) has
/// no `PROT_EXEC` bit: the allocator maps and protects memory, but never executable memory.
pub const NO_EXEC_SYSCALLS: [(&str, i64); 2] =
    [("mmap", libc::SYS_mmap), ("mprotect", libc::SYS_mprotect)];

/// Why a guest-I/O thread could not be confined.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::guest_session::guest_io_thread::seccomp_filter::ConfinementError;
///
/// let error = ConfinementError { reason: "seccomp is off".to_owned() };
/// assert!(error.to_string().contains("CONFIG_SECCOMP_FILTER"));
/// ```
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
#[error(
    "the guest I/O thread could not be confined with seccomp ({reason}); Luigi needs a Linux kernel \
     with seccomp filters (CONFIG_SECCOMP_FILTER) on x86_64 or aarch64, and a container or service \
     policy that allows the seccomp and prctl system calls"
)]
pub struct ConfinementError {
    /// What failed, from `seccompiler` or the self-check.
    pub reason: String,
}

impl From<seccompiler::Error> for ConfinementError {
    fn from(error: seccompiler::Error) -> Self {
        Self {
            reason: error.to_string(),
        }
    }
}

impl From<seccompiler::BackendError> for ConfinementError {
    fn from(error: seccompiler::BackendError) -> Self {
        Self::from(seccompiler::Error::from(error))
    }
}

impl From<ConfinementError> for StepError {
    fn from(error: ConfinementError) -> Self {
        Self::Failed(error.to_string())
    }
}

/// Builds the guest-I/O filter for the architecture named `arch` (`x86_64` or `aarch64`).
///
/// # Errors
///
/// Returns [`ConfinementError`] for an architecture `seccompiler` does not support.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::guest_session::guest_io_thread::seccomp_filter::guest_io_filter;
///
/// assert!(!guest_io_filter("x86_64")?.is_empty());
/// assert!(guest_io_filter("sparc64").is_err());
/// # Ok::<(), luigi_sandbox::guest_session::guest_io_thread::seccomp_filter::ConfinementError>(())
/// ```
pub fn guest_io_filter(arch: &str) -> Result<BpfProgram, ConfinementError> {
    let target = TargetArch::try_from(arch)?;
    SeccompCondition::new(
        2,
        SeccompCmpArgLen::Dword,
        SeccompCmpOp::MaskedEq(u64::from(libc::PROT_EXEC.unsigned_abs())),
        0,
    )
    .and_then(|no_exec_bit| SeccompRule::new(vec![no_exec_bit]))
    .and_then(|no_exec| {
        SeccompFilter::new(
            guest_io_rules(&no_exec),
            SeccompAction::Errno(libc::EPERM.unsigned_abs()),
            SeccompAction::Allow,
            target,
        )
    })
    .and_then(BpfProgram::try_from)
    .map_err(ConfinementError::from)
}

/// The rules of the filter: every [`ALLOWED_SYSCALLS`] entry without conditions, and every
/// [`NO_EXEC_SYSCALLS`] entry with the `no_exec` rule.
fn guest_io_rules(no_exec: &SeccompRule) -> BTreeMap<i64, Vec<SeccompRule>> {
    let unconditional = ALLOWED_SYSCALLS
        .iter()
        .map(|(_name, number)| (*number, Vec::new()));
    let conditional = NO_EXEC_SYSCALLS
        .iter()
        .map(|(_name, number)| (*number, vec![no_exec.clone()]));
    unconditional.chain(conditional).collect()
}

/// Installs the guest-I/O filter on the calling thread. It cannot be removed.
///
/// # Errors
///
/// Returns [`ConfinementError`] when the filter cannot be built or the kernel refuses it.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::guest_session::guest_io_thread::seccomp_filter::confine_current_thread;
///
/// let opened = std::thread::spawn(|| {
///     confine_current_thread().map(|()| std::fs::File::open("/proc/self/status").is_ok())
/// });
/// assert_eq!(opened.join().expect("thread")?, false);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn confine_current_thread() -> Result<(), ConfinementError> {
    guest_io_filter(std::env::consts::ARCH)
        .and_then(|program| seccompiler::apply_filter(&program).map_err(ConfinementError::from))
}

/// Proves that the filter works on this host.
///
/// A fresh thread confines itself and then tries to open `/proc/self/status`, which must fail
/// with a permission error.
///
/// # Errors
///
/// Returns [`ConfinementError`] when the filter cannot be installed or does not refuse the
/// open.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::guest_session::guest_io_thread::seccomp_filter::verify_confinement;
///
/// verify_confinement()?;
/// # Ok::<(), luigi_sandbox::guest_session::guest_io_thread::seccomp_filter::ConfinementError>(())
/// ```
pub fn verify_confinement() -> Result<(), ConfinementError> {
    std::thread::scope(|scope| {
        scope
            .spawn(|| {
                confine_current_thread().and_then(|()| judge_probe(File::open("/proc/self/status")))
            })
            .join()
            .map_err(probe_thread_stopped)
            .flatten()
    })
}

/// The error for a self-check thread that stopped without returning.
fn probe_thread_stopped(_payload: Box<dyn Any + Send>) -> ConfinementError {
    probe_failed("the probe thread stopped unexpectedly")
}

/// Judges the probe open of [`verify_confinement`]: only a permission error passes.
fn judge_probe(opened: io::Result<File>) -> Result<(), ConfinementError> {
    match opened {
        Err(error) if error.kind() == io::ErrorKind::PermissionDenied => Ok(()),
        Err(error) => Err(probe_failed(&format!(
            "the probe open failed with another error: {error}"
        ))),
        Ok(_file) => Err(probe_failed(
            "a confined thread could still open a file; the filter is not in force",
        )),
    }
}

fn probe_failed(reason: &str) -> ConfinementError {
    ConfinementError {
        reason: reason.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::{net::TcpStream, os::unix::net::UnixStream, process::Command, thread};

    use super::*;

    /// Runs `probe` on a fresh confined thread and returns its result.
    fn confined<R: Send>(probe: impl FnOnce() -> R + Send) -> R {
        thread::scope(|scope| {
            scope
                .spawn(|| {
                    confine_current_thread().unwrap();
                    probe()
                })
                .join()
                .unwrap()
        })
    }

    fn denied<T>(result: io::Result<T>) -> bool {
        result.err().map(|error| error.kind()) == Some(io::ErrorKind::PermissionDenied)
    }

    #[test]
    fn guest_io_filter_for_both_supported_architectures_builds() {
        assert!(guest_io_filter("x86_64").unwrap().len() > ALLOWED_SYSCALLS.len());
        assert!(guest_io_filter("aarch64").unwrap().len() > ALLOWED_SYSCALLS.len());
    }

    #[test]
    fn guest_io_filter_for_an_unknown_architecture_fails_with_a_hint() {
        let error = guest_io_filter("sparc64").unwrap_err();

        assert!(error.reason.contains("sparc64"));
        assert!(error.to_string().contains("CONFIG_SECCOMP_FILTER"));
        assert!(
            StepError::from(error.clone())
                .to_string()
                .contains(&error.reason)
        );
    }

    #[test]
    fn allowlist_names_are_unique_and_never_name_a_dangerous_call() {
        let names: Vec<&str> = ALLOWED_SYSCALLS
            .iter()
            .chain(NO_EXEC_SYSCALLS.iter())
            .map(|(name, _number)| *name)
            .collect();
        let mut unique = names.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(unique.len(), names.len());
        for forbidden in [
            "open",
            "openat",
            "execve",
            "execveat",
            "clone",
            "clone3",
            "fork",
            "vfork",
            "socket",
            "connect",
            "bind",
            "accept",
            "accept4",
            "kill",
            "tgkill",
            "tkill",
            "ptrace",
            "prctl",
            "seccomp",
            "setuid",
            "setgid",
            "ioctl",
            "mount",
            "unshare",
            "setns",
            "bpf",
            "process_vm_writev",
            "rt_sigaction",
        ] {
            assert!(
                !names.contains(&forbidden),
                "{forbidden} must not be allowed"
            );
        }
    }

    #[test]
    fn confined_thread_cannot_open_files_start_processes_or_make_sockets() {
        let (opened, spawned, tcp, unix, thread_started) = confined(|| {
            (
                denied(File::open("/proc/self/status")),
                Command::new("/bin/true").spawn().is_err(),
                denied(TcpStream::connect("127.0.0.1:9")),
                denied(UnixStream::pair()),
                thread::Builder::new().spawn(|| ()).is_err(),
            )
        });

        assert!(opened, "open must be refused");
        assert!(spawned, "process start must be refused");
        assert!(tcp, "TCP sockets must be refused");
        assert!(unix, "Unix sockets must be refused");
        assert!(thread_started, "thread start must be refused");
    }

    #[test]
    fn confined_thread_still_moves_frames_allocates_and_uses_channels() {
        use std::io::{Read, Write};

        let (mut host, mut guest) = UnixStream::pair().unwrap();
        let (sender, receiver) = std::sync::mpsc::channel::<Vec<u8>>();
        let echoed = thread::scope(|scope| {
            let peer = scope.spawn(move || {
                let mut buffer = [0_u8; 5];
                guest.read_exact(&mut buffer).unwrap();
                guest.write_all(&buffer).unwrap();
            });
            let echoed = confined(move || {
                host.write_all(b"frame").unwrap();
                let mut reply = vec![0_u8; 5];
                host.read_exact(&mut reply).unwrap();
                let big = vec![7_u8; 8 * 1024 * 1024];
                sender.send(big).unwrap();
                let mut keys = std::collections::HashMap::new();
                keys.insert("frame", reply.clone());
                drop(host);
                keys.remove("frame").unwrap()
            });
            peer.join().unwrap();
            echoed
        });

        assert_eq!(echoed, b"frame");
        assert_eq!(receiver.recv().unwrap().len(), 8 * 1024 * 1024);
    }

    #[test]
    fn verify_confinement_on_this_host_passes() {
        verify_confinement().unwrap();
    }

    #[test]
    fn judge_probe_passes_only_a_permission_error() {
        assert!(judge_probe(Err(io::Error::from(io::ErrorKind::PermissionDenied))).is_ok());
        let other = judge_probe(Err(io::Error::from(io::ErrorKind::NotFound))).unwrap_err();
        assert!(other.reason.contains("another error"));
        let file = File::open("/proc/self/status").unwrap();
        let open = judge_probe(Ok(file)).unwrap_err();
        assert!(open.reason.contains("not in force"));
    }

    #[test]
    fn confinement_errors_from_seccompiler_and_a_stopped_probe_keep_the_reason() {
        let refused = ConfinementError::from(seccompiler::Error::EmptyFilter);
        assert_ne!(refused.reason, "");
        let stopped = probe_thread_stopped(Box::new("payload"));
        assert!(stopped.reason.contains("stopped unexpectedly"));
    }
}
