//! PID 1 OS glue: mount, spawn as an unprivileged user, bring up `lo` and power off through
//! rustix.
//!
//! The AI guest (`sandbox-images/ai-guest/`) and model guest (`sandbox-images/model-guest/`)
//! binaries compile this same file, so every image shares one copy of the PID 1 glue.

use std::{
    ffi::CString,
    fs,
    io::{self, Read as _},
    os::unix::process::CommandExt as _,
    process::{Child, Command, Stdio},
    thread,
    time::Duration,
};

use luigi_guest_agent::runtime::{
    guest_init::{AgentChild, InitOps, MountOption, MountSpec},
    loopback_link::{LinkAckError, check_link_ack, link_up_request},
    memory_report::{MEMINFO_PATH, report_memory},
};
use rustix::{
    mount::{MountFlags, mount, mount_remount},
    net::{AddressFamily, RecvFlags, SendFlags, SocketFlags, SocketType, recv, send, socket_with},
    system::{RebootCommand, reboot},
};

/// The sequence number of the one link-up request.
const LINK_UP_SEQUENCE: u32 = 1;
/// Room for the kernel's acknowledgement (header, error code and the echoed request header).
const LINK_ACK_BUFFER: usize = 256;

/// The real init operations. Only PID 1 as root can use them.
pub(crate) struct LinuxInitOps;

fn flags_for(options: &[MountOption]) -> MountFlags {
    options.iter().fold(MountFlags::empty(), |flags, option| {
        flags
            | match option {
                MountOption::NoSuid => MountFlags::NOSUID,
                MountOption::NoDev => MountFlags::NODEV,
                MountOption::NoExec => MountFlags::NOEXEC,
                MountOption::ReadOnly => MountFlags::RDONLY,
            }
    })
}

impl InitOps for LinuxInitOps {
    fn mount(&self, spec: &MountSpec) -> io::Result<()> {
        // A missing mount point is created. Under a read-only root this fails, which is an error:
        // the image must ship the directories.
        match fs::create_dir(spec.target) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let mount_data = if spec.data.is_empty() {
            None
        } else {
            Some(
                CString::new(spec.data)
                    .map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?,
            )
        };
        mount(
            spec.source,
            spec.target,
            spec.fstype,
            flags_for(spec.options),
            mount_data.as_deref(),
        )
        .map_err(io::Error::from)
    }

    fn remount(&self, spec: &MountSpec) -> io::Result<()> {
        // The kernel mounted devtmpfs on /dev before init ran; apply the same tightening options.
        mount_remount(spec.target, flags_for(spec.options), "").map_err(io::Error::from)
    }

    fn spawn_agent(
        &self,
        program: &str,
        arguments: &[String],
        uid: u32,
        gid: u32,
    ) -> io::Result<Box<dyn AgentChild>> {
        // No shell: the program is an absolute path and the arguments are passed as they are.
        // std clears the supplementary groups when it changes the user.
        let child = Command::new(program)
            .args(arguments)
            .env_clear()
            .stdin(Stdio::null())
            .uid(uid)
            .gid(gid)
            .spawn()?;
        Ok(Box::new(SpawnedAgent(child)))
    }

    fn bring_up_loopback(&self) -> io::Result<()> {
        // One route netlink request to the kernel (port 0): set IFF_UP on lo and wait for the
        // acknowledgement. The socket is closed before init starts the agent.
        let socket = socket_with(
            AddressFamily::NETLINK,
            SocketType::RAW,
            SocketFlags::CLOEXEC,
            None,
        )?;
        let request = link_up_request(LINK_UP_SEQUENCE);
        send(&socket, &request, SendFlags::empty())?;
        let mut answer = [0_u8; LINK_ACK_BUFFER];
        let received = recv(&socket, answer.as_mut_slice(), RecvFlags::empty())?.0;
        let answer = answer.get(..received).unwrap_or_default();
        check_link_ack(answer, LINK_UP_SEQUENCE).map_err(|error| match error {
            LinkAckError::Refused { errno } => io::Error::from_raw_os_error(errno),
            LinkAckError::Malformed => io::Error::new(io::ErrorKind::InvalidData, error),
        })
    }

    fn read_image_file(&self, path: &str, max_bytes: usize) -> io::Result<Vec<u8>> {
        // Read one byte more than allowed, so an oversized file is refused, never cut short.
        let limit = u64::try_from(max_bytes)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        let mut bytes = Vec::new();
        fs::File::open(path)?.take(limit).read_to_end(&mut bytes)?;
        if bytes.len() > max_bytes {
            return Err(io::Error::from(io::ErrorKind::FileTooLarge));
        }
        Ok(bytes)
    }

    fn start_memory_reports(&self, interval: Duration) -> io::Result<()> {
        // stderr, not stdout: `run_entry` holds the stdout lock until the agent exits. Both are
        // the console for PID 1. The thread ends when the guest powers off.
        thread::Builder::new()
            .name("memory-report".to_owned())
            .spawn(move || {
                loop {
                    // A console that refuses a line changes nothing; the next one is tried.
                    let _written = report_memory(
                        &mut || fs::read_to_string(MEMINFO_PATH),
                        &mut io::stderr().lock(),
                    );
                    thread::sleep(interval);
                }
            })
            .map(drop)
    }

    fn power_off(&self) -> io::Result<()> {
        // With `reboot=k` on the kernel command line, Firecracker exits on a restart.
        reboot(RebootCommand::Restart).map_err(io::Error::from)
    }
}

struct SpawnedAgent(Child);

impl AgentChild for SpawnedAgent {
    fn wait(&mut self) -> io::Result<Option<i32>> {
        self.0.wait().map(|status| status.code())
    }
}
