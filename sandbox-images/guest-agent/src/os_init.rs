//! PID 1 OS glue: mount, spawn as an unprivileged user and power off through rustix.

use std::{
    ffi::CString,
    fs, io,
    os::unix::process::CommandExt as _,
    process::{Child, Command, Stdio},
};

use luigi_guest_agent::runtime::guest_init::{AgentChild, InitOps, MountOption, MountSpec};
use rustix::{
    mount::{MountFlags, mount, mount_remount},
    system::{RebootCommand, reboot},
};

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
