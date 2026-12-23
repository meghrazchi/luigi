//! Jailer command line and the narrow sudo launcher arguments (ADR-0054 (b)).
//!
//! Everything here is pure: it builds argument vectors and paths and never starts a process. The
//! vectors must match the rules in `sandbox-images/host/luigi-jailer.sudoers.template`.

use std::{
    ffi::{OsStr, OsString},
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
};

use super::limits::{LimitsError, SandboxLimits, cgroup_settings};

/// Length of a jail id (a ULID).
const JAIL_ID_LENGTH: usize = 26;
/// Longest Unix socket path the kernel accepts, without the terminating NUL.
const MAX_SOCKET_PATH_BYTES: usize = 107;
/// The API socket path as the jailed Firecracker sees it.
const API_SOCKET_IN_JAIL: &str = "/run/firecracker.socket";
/// Directory the jailer creates under the chroot base (the Firecracker binary's file name).
const EXEC_DIR_NAME: &str = "firecracker";
/// Root of the cgroup v2 hierarchy.
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
/// The only program the cleanup rules may run to delete a jail.
const RM_BINARY: &str = "/usr/bin/rm";
/// The only program the cleanup rules may run to remove a cgroup.
const RMDIR_BINARY: &str = "/usr/bin/rmdir";

/// Errors from building jailer commands and jail paths.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum JailerError {
    /// The jail id is not 26 characters of `[0-9A-Z]`.
    #[error("jail id '{id}' is not valid; it must be 26 characters from 0-9 and A-Z")]
    InvalidJailId {
        /// The rejected id.
        id: String,
    },
    /// A socket path in the jail is longer than a Unix socket path can be.
    #[error("socket path {path} is {length} bytes; the limit is {max}; use a shorter sandbox root")]
    SocketPathTooLong {
        /// The offending path.
        path: PathBuf,
        /// Its length in bytes.
        length: usize,
        /// The limit in bytes.
        max: usize,
    },
    /// The configured uid or gid is 0.
    #[error("the sandbox uid and gid must not be 0 (root); run Luigi as a normal user")]
    RootIdentity,
    /// The parent cgroup name has characters outside `[a-z0-9_-]` or a bad length.
    #[error("parent cgroup '{value}' is not valid; use 1 to 32 characters from a-z, 0-9, _ and -")]
    InvalidParentCgroup {
        /// The rejected value.
        value: String,
    },
    /// The limits could not be turned into cgroup settings.
    #[error("sandbox limits are invalid: {0}")]
    Limits(#[from] LimitsError),
}

/// Host settings for starting the jailer.
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use luigi_sandbox::firecracker::jailer::JailerSettings;
///
/// let settings = JailerSettings {
///     jailer_binary: PathBuf::from("/usr/local/bin/jailer"),
///     firecracker_binary: PathBuf::from("/usr/local/bin/firecracker"),
///     sudo_binary: PathBuf::from("/usr/bin/sudo"),
///     jail_base: PathBuf::from("/srv/luigi/jail"),
///     uid: 1000,
///     gid: 1000,
///     parent_cgroup: "luigi".to_owned(),
/// };
/// assert_eq!(settings.uid, 1000);
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JailerSettings {
    /// Path of the jailer binary.
    pub jailer_binary: PathBuf,
    /// Path of the Firecracker binary the jailer executes.
    pub firecracker_binary: PathBuf,
    /// Path of the sudo binary.
    pub sudo_binary: PathBuf,
    /// The jailer chroot base directory (`<sandbox root>/jail`).
    pub jail_base: PathBuf,
    /// User id Firecracker runs as (the Luigi user, never 0).
    pub uid: u32,
    /// Group id Firecracker runs as (never 0).
    pub gid: u32,
    /// Name of the parent cgroup under `/sys/fs/cgroup`.
    pub parent_cgroup: String,
}

/// A program and its arguments, ready for `std::process::Command` (never a shell string).
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::jailer::LaunchCommand;
///
/// let command = LaunchCommand { program: "/bin/true".into(), arguments: vec![] };
/// assert!(command.arguments.is_empty());
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchCommand {
    /// The program to start.
    pub program: PathBuf,
    /// Its arguments, one per element.
    pub arguments: Vec<OsString>,
}

/// Checks that a jail id is 26 characters of `[0-9A-Z]` (the ULID alphabet).
///
/// # Errors
///
/// Returns [`JailerError::InvalidJailId`] otherwise.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::jailer::validate_jail_id;
///
/// assert!(validate_jail_id("01ARZ3NDEKTSV4RRFFQ69G5FAV").is_ok());
/// assert!(validate_jail_id("../etc").is_err());
/// ```
pub fn validate_jail_id(id: &str) -> Result<(), JailerError> {
    let valid = id.len() == JAIL_ID_LENGTH
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || byte.is_ascii_uppercase());
    if valid {
        Ok(())
    } else {
        Err(JailerError::InvalidJailId { id: id.to_owned() })
    }
}

fn validate_parent_cgroup(value: &str) -> Result<(), JailerError> {
    let valid = (1..=32).contains(&value.len())
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_' || byte == b'-'
        });
    if valid {
        Ok(())
    } else {
        Err(JailerError::InvalidParentCgroup {
            value: value.to_owned(),
        })
    }
}

/// Host paths of one jail, following the jailer layout
/// `<chroot base>/<exec file name>/<id>/root` (Firecracker `docs/jailer.md`).
///
/// The jailer writes its pid file as `<root>/<exec file name>.pid` and the API socket is created
/// by Firecracker at the `--api-sock` path inside the chroot. The vsock socket is the
/// `uds_path` (`v.sock`) of the vsock device, relative to the chroot root.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use luigi_sandbox::firecracker::jailer::JailPaths;
///
/// let paths = JailPaths::new(Path::new("/srv/luigi/jail"), "01ARZ3NDEKTSV4RRFFQ69G5FAV")?;
/// assert!(paths.api_socket().ends_with("root/run/firecracker.socket"));
/// # Ok::<(), luigi_sandbox::firecracker::jailer::JailerError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JailPaths {
    instance_dir: PathBuf,
    root: PathBuf,
    api_socket: PathBuf,
    vsock_socket: PathBuf,
    pid_file: PathBuf,
}

impl JailPaths {
    /// Builds the paths of the jail `jail_id` under `jail_base`.
    ///
    /// # Errors
    ///
    /// Returns [`JailerError::InvalidJailId`] for a bad id and
    /// [`JailerError::SocketPathTooLong`] when a socket path exceeds 107 bytes.
    pub fn new(jail_base: &Path, jail_id: &str) -> Result<Self, JailerError> {
        validate_jail_id(jail_id)?;
        let instance_dir = jail_base.join(EXEC_DIR_NAME).join(jail_id);
        let root = instance_dir.join("root");
        let api_socket = root.join("run").join("firecracker.socket");
        let vsock_socket = root.join("v.sock");
        let pid_file = root.join("firecracker.pid");
        for socket in [&api_socket, &vsock_socket] {
            let length = socket.as_os_str().as_bytes().len();
            if length > MAX_SOCKET_PATH_BYTES {
                return Err(JailerError::SocketPathTooLong {
                    path: socket.clone(),
                    length,
                    max: MAX_SOCKET_PATH_BYTES,
                });
            }
        }
        Ok(Self {
            instance_dir,
            root,
            api_socket,
            vsock_socket,
            pid_file,
        })
    }

    /// The jail directory `<base>/firecracker/<id>`.
    #[must_use]
    pub fn instance_dir(&self) -> &Path {
        &self.instance_dir
    }

    /// The chroot root `<instance dir>/root`.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The Firecracker API socket on the host.
    #[must_use]
    pub fn api_socket(&self) -> &Path {
        &self.api_socket
    }

    /// The hybrid vsock Unix socket on the host.
    #[must_use]
    pub fn vsock_socket(&self) -> &Path {
        &self.vsock_socket
    }

    /// The pid file the jailer writes with the Firecracker pid.
    #[must_use]
    pub fn pid_file(&self) -> &Path {
        &self.pid_file
    }
}

fn sudo_command(settings: &JailerSettings, program: &OsStr) -> LaunchCommand {
    LaunchCommand {
        program: settings.sudo_binary.clone(),
        arguments: vec!["-n".into(), "--".into(), program.to_owned()],
    }
}

/// Builds `sudo -n -- jailer ...` for one VM (ADR-0054 (b)).
///
/// The argument vector is pinned by the sudoers template, so any change here must be mirrored
/// there.
///
/// # Errors
///
/// Returns [`JailerError::InvalidJailId`], [`JailerError::RootIdentity`],
/// [`JailerError::InvalidParentCgroup`] or [`JailerError::Limits`].
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use luigi_core::primitives::ids::SandboxProfileName;
/// use luigi_sandbox::firecracker::{jailer::{jailer_command, JailerSettings}, limits::limits_for_profile};
///
/// let settings = JailerSettings {
///     jailer_binary: PathBuf::from("/usr/local/bin/jailer"),
///     firecracker_binary: PathBuf::from("/usr/local/bin/firecracker"),
///     sudo_binary: PathBuf::from("/usr/bin/sudo"),
///     jail_base: PathBuf::from("/srv/luigi/jail"),
///     uid: 1000,
///     gid: 1000,
///     parent_cgroup: "luigi".to_owned(),
/// };
/// let limits = limits_for_profile(&SandboxProfileName::new("default")?)?;
/// let command = jailer_command(&settings, "01ARZ3NDEKTSV4RRFFQ69G5FAV", &limits)?;
/// assert_eq!(command.program, PathBuf::from("/usr/bin/sudo"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn jailer_command(
    settings: &JailerSettings,
    jail_id: &str,
    limits: &SandboxLimits,
) -> Result<LaunchCommand, JailerError> {
    validate_jail_id(jail_id)?;
    if settings.uid == 0 || settings.gid == 0 {
        return Err(JailerError::RootIdentity);
    }
    validate_parent_cgroup(&settings.parent_cgroup)?;
    let cgroups = cgroup_settings(limits)?;
    let mut command = sudo_command(settings, settings.jailer_binary.as_os_str());
    let arguments = &mut command.arguments;
    arguments.extend([
        OsString::from("--id"),
        OsString::from(jail_id),
        OsString::from("--exec-file"),
        settings.firecracker_binary.clone().into_os_string(),
        OsString::from("--uid"),
        OsString::from(settings.uid.to_string()),
        OsString::from("--gid"),
        OsString::from(settings.gid.to_string()),
        OsString::from("--chroot-base-dir"),
        settings.jail_base.clone().into_os_string(),
        OsString::from("--cgroup-version"),
        OsString::from("2"),
        OsString::from("--parent-cgroup"),
        OsString::from(&settings.parent_cgroup),
    ]);
    for value in cgroups {
        arguments.push(OsString::from("--cgroup"));
        arguments.push(OsString::from(value));
    }
    arguments.extend([
        OsString::from("--new-pid-ns"),
        OsString::from("--"),
        OsString::from("--api-sock"),
        OsString::from(API_SOCKET_IN_JAIL),
    ]);
    Ok(command)
}

/// Builds the two privileged cleanup commands: delete the jail directory, then remove the
/// jail's cgroup directory.
///
/// # Errors
///
/// Returns [`JailerError::InvalidJailId`], [`JailerError::InvalidParentCgroup`] or
/// [`JailerError::SocketPathTooLong`].
///
/// # Examples
///
/// ```
/// use std::path::PathBuf;
/// use luigi_sandbox::firecracker::jailer::{cleanup_commands, JailerSettings};
///
/// let settings = JailerSettings {
///     jailer_binary: PathBuf::from("/usr/local/bin/jailer"),
///     firecracker_binary: PathBuf::from("/usr/local/bin/firecracker"),
///     sudo_binary: PathBuf::from("/usr/bin/sudo"),
///     jail_base: PathBuf::from("/srv/luigi/jail"),
///     uid: 1000,
///     gid: 1000,
///     parent_cgroup: "luigi".to_owned(),
/// };
/// let [remove_jail, remove_cgroup] = cleanup_commands(&settings, "01ARZ3NDEKTSV4RRFFQ69G5FAV")?;
/// assert_eq!(remove_jail.arguments[2], "/usr/bin/rm");
/// assert_eq!(remove_cgroup.arguments[2], "/usr/bin/rmdir");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn cleanup_commands(
    settings: &JailerSettings,
    jail_id: &str,
) -> Result<[LaunchCommand; 2], JailerError> {
    validate_parent_cgroup(&settings.parent_cgroup)?;
    let paths = JailPaths::new(&settings.jail_base, jail_id)?;
    let mut remove_jail = sudo_command(settings, OsStr::new(RM_BINARY));
    remove_jail.arguments.extend([
        OsString::from("-rf"),
        OsString::from("--"),
        paths.instance_dir().as_os_str().to_owned(),
    ]);
    let mut remove_cgroup = sudo_command(settings, OsStr::new(RMDIR_BINARY));
    remove_cgroup.arguments.push(OsString::from(format!(
        "{CGROUP_ROOT}/{}/{jail_id}",
        settings.parent_cgroup
    )));
    Ok([remove_jail, remove_cgroup])
}

#[cfg(test)]
mod tests {
    use luigi_core::primitives::ids::SandboxProfileName;

    use super::*;
    use crate::firecracker::limits::limits_for_profile;

    const JAIL_ID: &str = "01ARZ3NDEKTSV4RRFFQ69G5FAV";
    const SUDOERS_TEMPLATE: &str =
        include_str!("../../../../sandbox-images/host/luigi-jailer.sudoers.template");

    fn settings() -> JailerSettings {
        JailerSettings {
            jailer_binary: PathBuf::from("/usr/local/bin/jailer"),
            firecracker_binary: PathBuf::from("/usr/local/bin/firecracker"),
            sudo_binary: PathBuf::from("/usr/bin/sudo"),
            jail_base: PathBuf::from("/srv/luigi/jail"),
            uid: 1000,
            gid: 1001,
            parent_cgroup: "luigi".to_owned(),
        }
    }

    fn default_limits() -> SandboxLimits {
        limits_for_profile(&SandboxProfileName::new("default").expect("name")).expect("limits")
    }

    fn strings(command: &LaunchCommand) -> Vec<String> {
        command
            .arguments
            .iter()
            .map(|argument| argument.to_string_lossy().into_owned())
            .collect()
    }

    #[test]
    fn validate_jail_id_accepts_a_ulid() {
        assert!(validate_jail_id(JAIL_ID).is_ok());
    }

    #[test]
    fn validate_jail_id_rejects_bad_ids() {
        for bad in [
            "",
            "01ARZ3NDEKTSV4RRFFQ69G5FA",
            "01ARZ3NDEKTSV4RRFFQ69G5FAVV",
            "01arz3ndektsv4rrffq69g5fav",
            "../../../../etc/passwd/xxxx",
            "01ARZ3NDEKTSV4RRFFQ69G5FA-",
        ] {
            let error = validate_jail_id(bad).expect_err(bad);
            assert_eq!(error, JailerError::InvalidJailId { id: bad.to_owned() });
            assert!(error.to_string().contains("26 characters"));
        }
    }

    #[test]
    fn jail_paths_new_builds_the_jailer_layout() {
        let paths = JailPaths::new(Path::new("/srv/luigi/jail"), JAIL_ID).expect("paths");
        let instance = format!("/srv/luigi/jail/firecracker/{JAIL_ID}");
        assert_eq!(paths.instance_dir(), Path::new(&instance));
        assert_eq!(paths.root(), Path::new(&format!("{instance}/root")));
        assert_eq!(
            paths.api_socket(),
            Path::new(&format!("{instance}/root/run/firecracker.socket"))
        );
        assert_eq!(
            paths.vsock_socket(),
            Path::new(&format!("{instance}/root/v.sock"))
        );
        assert_eq!(
            paths.pid_file(),
            Path::new(&format!("{instance}/root/firecracker.pid"))
        );
    }

    #[test]
    fn jail_paths_new_bad_id_is_rejected() {
        let error = JailPaths::new(Path::new("/srv"), "nope").expect_err("bad id");
        assert!(matches!(error, JailerError::InvalidJailId { .. }));
    }

    #[test]
    fn jail_paths_new_long_base_is_rejected_with_length() {
        let base = PathBuf::from(format!("/{}", "a".repeat(80)));
        let error = JailPaths::new(&base, JAIL_ID).expect_err("too long");
        assert!(matches!(
            error,
            JailerError::SocketPathTooLong { length, max: 107, .. } if length > 107
        ));
        assert!(
            JailPaths::new(&base, JAIL_ID)
                .expect_err("too long")
                .to_string()
                .contains("shorter sandbox root")
        );
    }

    #[test]
    fn jailer_command_full_argument_vector_matches_golden() {
        let command = jailer_command(&settings(), JAIL_ID, &default_limits()).expect("command");
        assert_eq!(command.program, PathBuf::from("/usr/bin/sudo"));
        let expected = [
            "-n",
            "--",
            "/usr/local/bin/jailer",
            "--id",
            JAIL_ID,
            "--exec-file",
            "/usr/local/bin/firecracker",
            "--uid",
            "1000",
            "--gid",
            "1001",
            "--chroot-base-dir",
            "/srv/luigi/jail",
            "--cgroup-version",
            "2",
            "--parent-cgroup",
            "luigi",
            "--cgroup",
            "memory.max=201326592",
            "--cgroup",
            "memory.swap.max=0",
            "--cgroup",
            "cpu.max=100000 100000",
            "--cgroup",
            "pids.max=64",
            "--new-pid-ns",
            "--",
            "--api-sock",
            "/run/firecracker.socket",
        ];
        assert_eq!(strings(&command), expected);
    }

    #[test]
    fn jailer_command_root_uid_or_gid_is_refused() {
        for (uid, gid) in [(0, 1000), (1000, 0)] {
            let mut root = settings();
            root.uid = uid;
            root.gid = gid;
            let error = jailer_command(&root, JAIL_ID, &default_limits()).expect_err("root");
            assert_eq!(error, JailerError::RootIdentity);
            assert!(error.to_string().contains("must not be 0"));
        }
    }

    #[test]
    fn jailer_command_bad_parent_cgroup_is_refused() {
        for bad in ["", "Luigi", "a/b", "../x", &"a".repeat(33), "sp ace"] {
            let mut bad_settings = settings();
            bad_settings.parent_cgroup = bad.to_owned();
            let error = jailer_command(&bad_settings, JAIL_ID, &default_limits()).expect_err(bad);
            assert_eq!(
                error,
                JailerError::InvalidParentCgroup {
                    value: bad.to_owned()
                }
            );
            assert!(error.to_string().contains("a-z"));
        }
        let mut edge = settings();
        edge.parent_cgroup = "a_b-9".to_owned();
        assert!(jailer_command(&edge, JAIL_ID, &default_limits()).is_ok());
    }

    #[test]
    fn jailer_command_bad_id_is_refused() {
        let error = jailer_command(&settings(), "x", &default_limits()).expect_err("id");
        assert!(matches!(error, JailerError::InvalidJailId { .. }));
    }

    #[test]
    fn jailer_command_bad_limits_are_reported() {
        let limits = SandboxLimits {
            memory_mib: u32::MAX,
            ..default_limits()
        };
        let error = jailer_command(&settings(), JAIL_ID, &limits).expect_err("limits");
        assert!(matches!(error, JailerError::Limits(_)));
        assert!(error.to_string().contains("limits are invalid"));
    }

    #[test]
    fn cleanup_commands_build_the_two_pinned_commands() {
        let [remove_jail, remove_cgroup] = cleanup_commands(&settings(), JAIL_ID).expect("cleanup");
        assert_eq!(remove_jail.program, PathBuf::from("/usr/bin/sudo"));
        assert_eq!(
            strings(&remove_jail),
            [
                "-n".to_owned(),
                "--".to_owned(),
                "/usr/bin/rm".to_owned(),
                "-rf".to_owned(),
                "--".to_owned(),
                format!("/srv/luigi/jail/firecracker/{JAIL_ID}"),
            ]
        );
        assert_eq!(
            strings(&remove_cgroup),
            [
                "-n".to_owned(),
                "--".to_owned(),
                "/usr/bin/rmdir".to_owned(),
                format!("/sys/fs/cgroup/luigi/{JAIL_ID}"),
            ]
        );
    }

    #[test]
    fn cleanup_commands_bad_inputs_are_refused() {
        assert!(matches!(
            cleanup_commands(&settings(), "bad"),
            Err(JailerError::InvalidJailId { .. })
        ));
        let mut bad = settings();
        bad.parent_cgroup = "../..".to_owned();
        assert!(matches!(
            cleanup_commands(&bad, JAIL_ID),
            Err(JailerError::InvalidParentCgroup { .. })
        ));
    }

    #[test]
    fn sudoers_template_jailer_rule_contains_every_fixed_flag() {
        let command = jailer_command(&settings(), JAIL_ID, &default_limits()).expect("command");
        let rule = SUDOERS_TEMPLATE
            .lines()
            .find(|line| line.contains("@JAILER_BIN@") && line.contains("--id"))
            .expect("jailer rule line");
        let flags: Vec<String> = strings(&command)
            .into_iter()
            .filter(|argument| argument.starts_with("--") && argument.len() > 2)
            .collect();
        assert!(flags.len() >= 8);
        for flag in flags {
            assert!(rule.contains(&flag), "rule is missing {flag}");
        }
        assert!(rule.contains("/run/firecracker[.]socket"));
        assert!(rule.contains("[0-9A-Z]{26}"));
    }

    #[test]
    fn jailer_command_and_sudoers_rule_never_turn_firecracker_seccomp_off() {
        // Firecracker's own seccomp filters stay on (ADR-0076); the KVM suite's
        // `firecracker-seccomp-on` canary checks the running VMM.
        let command = jailer_command(&settings(), JAIL_ID, &default_limits()).expect("command");
        for flag in ["--no-seccomp", "--seccomp-filter", "--seccomp-level"] {
            assert!(
                !strings(&command)
                    .iter()
                    .any(|argument| argument.contains(flag))
            );
            assert!(!SUDOERS_TEMPLATE.contains(flag), "template allows {flag}");
        }
    }

    #[test]
    fn sudoers_template_has_cleanup_rules_and_placeholders() {
        for needle in [
            "@LUIGI_USER@",
            "@UID@",
            "@GID@",
            "@SANDBOX_ROOT@",
            "@JAILER_BIN@",
            "@FIRECRACKER_BIN@",
            "@PARENT_CGROUP@",
            "/usr/bin/rm ^-rf -- @SANDBOX_ROOT@/jail/firecracker/[0-9A-Z]{26}$",
            "/usr/bin/rmdir ^/sys/fs/cgroup/@PARENT_CGROUP@/[0-9A-Z]{26}$",
        ] {
            assert!(
                SUDOERS_TEMPLATE.contains(needle),
                "template is missing {needle}"
            );
        }
    }
}
