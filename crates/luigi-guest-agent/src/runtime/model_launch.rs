//! How PID 1 of the model guest starts `llama-server` (ADR-0069 c, ADR-0068 d).
//!
//! The image holds the launch file `/etc/luigi/llama-server.json`, written by the image build
//! from the `[llama_server]` table of `sandbox-images/model-rootfs.toml` and recorded in
//! `model-image.json`, which the host verifies before it boots the image. Init reads nothing
//! from the host to decide how the server starts. It still checks the file before it runs it:
//!
//! - the program is the image's `llama-server`, run as uid and gid 65534 with an empty
//!   environment (`llama-server` reads `LLAMA_ARG_*` variables);
//! - the server listens on the guest's `127.0.0.1` only, has no web UI, no prompt cache, no
//!   slot endpoint and never fetches anything;
//! - its slot count is the agent's session count N.
//!
//! The weights drive is mounted read-only at `/models` first ([`MODEL_DATA_MOUNT`]).

use std::collections::BTreeMap;

use serde::Deserialize;

use super::{
    command_line::SessionLimit,
    guest_init::{MountOption, MountSpec, NOBODY_ID},
};

/// Where the image keeps the launch file.
pub const MODEL_LAUNCH_FILE: &str = "/etc/luigi/llama-server.json";

/// The largest launch file init reads.
pub const MAX_MODEL_LAUNCH_BYTES: usize = 16 * 1024;

/// The port `llama-server` listens on, on the guest's `127.0.0.1` only. The
/// `serve_model_completion` handler sends its requests there.
pub const LLAMA_SERVER_PORT: u16 = 8080;

/// The only program the launch file may name.
pub const LLAMA_SERVER_PATH: &str = "/usr/bin/llama-server";

/// The read-only weights drive: the second drive (`/dev/vdb`), an ext4 holding only
/// `model.gguf`, mounted at `/models` with nothing executable, no devices and no set-user-id.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::{guest_init::MountOption, model_launch::MODEL_DATA_MOUNT};
///
/// assert_eq!(MODEL_DATA_MOUNT.target, "/models");
/// assert!(MODEL_DATA_MOUNT.options.contains(&MountOption::ReadOnly));
/// ```
pub const MODEL_DATA_MOUNT: MountSpec = MountSpec {
    source: "/dev/vdb",
    target: "/models",
    fstype: "ext4",
    options: &[
        MountOption::ReadOnly,
        MountOption::NoSuid,
        MountOption::NoDev,
        MountOption::NoExec,
    ],
    data: "",
    remount_when_busy: false,
};

/// Flags the launch file must contain: no web UI, no prompt cache, no slot endpoint, no
/// network fetches.
const REQUIRED_FLAGS: [&str; 4] = ["--no-webui", "--no-cache-prompt", "--no-slots", "--offline"];

/// Flags the launch file must set exactly once, to exactly this value, never in the `=` form:
/// the weights read into memory instead of mapped, so the kernel cannot evict them (ADR-0074),
/// and no prompt cache in RAM, which otherwise grows up to 8 GiB (ADR-0069).
const VALUE_FLAGS: [(&str, &str); 2] = [("--load-mode", "none"), ("--cache-ram", "0")];

/// Flags the launch file must not contain: short forms of [`VALUE_FLAGS`], and flags that would
/// save slots to disk, expose metrics or load more models or adapters.
const REFUSED_FLAGS: [&str; 8] = [
    "-lm",
    "-cram",
    "--slot-save-path",
    "--metrics",
    "--props",
    "--lora",
    "--mmproj",
    "--rpc",
];

/// The checked command that starts `llama-server`.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::{command_line::SessionLimit, model_launch::parse_model_launch};
///
/// let file = br#"{"argv": ["/usr/bin/llama-server", "--host", "127.0.0.1", "--port", "8080",
///   "--parallel", "4", "--load-mode", "none", "--cache-ram", "0",
///   "--no-webui", "--no-cache-prompt", "--no-slots", "--offline"],
///   "uid": 65534, "gid": 65534, "environment": {}, "parallel": 4}"#;
/// let launch = parse_model_launch(file, SessionLimit::new(4).expect("in range"))?;
/// assert_eq!(launch.program, "/usr/bin/llama-server");
/// assert_eq!(launch.arguments[0], "--host");
/// # Ok::<(), luigi_guest_agent::runtime::model_launch::ModelLaunchError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ModelLaunch {
    /// The program, always [`LLAMA_SERVER_PATH`].
    pub program: String,
    /// The arguments after the program.
    pub arguments: Vec<String>,
    /// The user it runs as, always `nobody`.
    pub uid: u32,
    /// The group it runs as, always `nogroup`.
    pub gid: u32,
}

/// Why the launch file was refused. The messages are fixed text and never echo the file.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::runtime::model_launch::ModelLaunchError;
///
/// assert!(ModelLaunchError::Malformed.to_string().contains("rebuild the model image"));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ModelLaunchError {
    /// The file is too large or not the expected JSON document.
    #[error("the llama-server launch file is malformed; rebuild the model image")]
    Malformed,
    /// The file names another program, user, group or a non-empty environment.
    #[error(
        "the llama-server launch file names another program, user or environment; rebuild the \
         model image"
    )]
    WrongProcess,
    /// The arguments do not keep the server on `127.0.0.1` with its safe flags.
    #[error(
        "the llama-server arguments are not the fixed loopback-only set; rebuild the model image \
         from model-rootfs.toml"
    )]
    UnsafeArguments,
    /// The slot count is not the agent's session count.
    #[error(
        "the llama-server slot count differs from the agent's --sessions; boot the model guest \
         with the N of its model-image.json"
    )]
    SessionMismatch,
}

/// The launch file as the image build writes it.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LaunchFile {
    argv: Vec<String>,
    uid: u32,
    gid: u32,
    environment: BTreeMap<String, String>,
    parallel: u32,
}

/// Checks the launch file against the fixed rules and the agent's session count `sessions`.
///
/// # Errors
///
/// Returns [`ModelLaunchError`] for a file over [`MAX_MODEL_LAUNCH_BYTES`] or not in the
/// expected shape, another program, user, group or a non-empty environment, arguments that do
/// not keep the server on `127.0.0.1` with its safe flags, and a slot count other than
/// `sessions`.
///
/// # Examples
///
/// See [`ModelLaunch`].
pub fn parse_model_launch(
    bytes: &[u8],
    sessions: SessionLimit,
) -> Result<ModelLaunch, ModelLaunchError> {
    if bytes.len() > MAX_MODEL_LAUNCH_BYTES {
        return Err(ModelLaunchError::Malformed);
    }
    let file: LaunchFile =
        serde_json::from_slice(bytes).map_err(|_| ModelLaunchError::Malformed)?;
    let Some((program, arguments)) = file.argv.split_first() else {
        return Err(ModelLaunchError::Malformed);
    };
    if program != LLAMA_SERVER_PATH
        || file.uid != NOBODY_ID
        || file.gid != NOBODY_ID
        || !file.environment.is_empty()
    {
        return Err(ModelLaunchError::WrongProcess);
    }
    check_arguments(arguments)?;
    let parallel = flag_value(arguments, "--parallel");
    if file.parallel != sessions.get() || parallel != Some(sessions.get().to_string().as_str()) {
        return Err(ModelLaunchError::SessionMismatch);
    }
    Ok(ModelLaunch {
        program: program.clone(),
        arguments: arguments.to_vec(),
        uid: file.uid,
        gid: file.gid,
    })
}

/// Checks the safe flags: `--host 127.0.0.1`, `--port 8080` and every [`VALUE_FLAGS`] pair once
/// each, every required flag and no refused flag.
fn check_arguments(arguments: &[String]) -> Result<(), ModelLaunchError> {
    let has = |flag: &str| arguments.iter().any(|argument| argument == flag);
    let once = |flag: &str, value: &str| {
        flag_value(arguments, flag) == Some(value)
            && arguments
                .iter()
                .filter(|argument| *argument == flag)
                .count()
                == 1
    };
    let is_loopback_only =
        once("--host", "127.0.0.1") && once("--port", &LLAMA_SERVER_PORT.to_string());
    let joined = |flag: &str| {
        arguments
            .iter()
            .any(|argument| argument.starts_with(&format!("{flag}=")))
    };
    let refused = REFUSED_FLAGS.iter().any(|flag| has(flag) || joined(flag))
        || VALUE_FLAGS.iter().any(|(flag, _)| joined(flag));
    let values_set = VALUE_FLAGS.iter().all(|(flag, value)| once(flag, value));
    if is_loopback_only && values_set && REQUIRED_FLAGS.iter().all(|flag| has(flag)) && !refused {
        Ok(())
    } else {
        Err(ModelLaunchError::UnsafeArguments)
    }
}

/// The value after the first `flag`, if any.
fn flag_value<'args>(arguments: &'args [String], flag: &str) -> Option<&'args str> {
    arguments
        .iter()
        .skip_while(|argument| *argument != flag)
        .nth(1)
        .map(String::as_str)
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    /// The launch file the image build writes for N = 4 (model-rootfs.toml).
    fn built_file() -> Value {
        json!({
            "argv": [
                "/usr/bin/llama-server", "--model", "/models/model.gguf", "--host", "127.0.0.1",
                "--port", "8080", "--parallel", "4", "--ctx-size", "16384", "--threads", "4",
                "--threads-batch", "4", "--n-predict", "512", "--load-mode", "none",
                "--cache-ram", "0", "--jinja", "--no-webui", "--no-cache-prompt", "--cache-reuse",
                "0", "--no-slots", "--offline"
            ],
            "environment": {},
            "gid": 65534,
            "parallel": 4,
            "uid": 65534
        })
    }

    fn four() -> SessionLimit {
        SessionLimit::new(4).unwrap()
    }

    fn parse(file: &Value) -> Result<ModelLaunch, ModelLaunchError> {
        parse_model_launch(&serde_json::to_vec(file).unwrap(), four())
    }

    fn with_argv(arguments: &[&str]) -> Value {
        let mut file = built_file();
        let mut argv = vec![LLAMA_SERVER_PATH];
        argv.extend_from_slice(arguments);
        file["argv"] = json!(argv);
        file
    }

    #[test]
    fn parse_model_launch_of_the_built_file_returns_the_command_as_nobody() {
        let launch = parse(&built_file()).unwrap();

        assert_eq!(launch.program, LLAMA_SERVER_PATH);
        assert_eq!(launch.arguments.len(), 27);
        assert_eq!(launch.arguments[0], "--model");
        assert_eq!((launch.uid, launch.gid), (NOBODY_ID, NOBODY_ID));
    }

    #[test]
    fn parse_model_launch_of_malformed_files_is_refused() {
        let mut unknown = built_file();
        unknown["extra"] = json!(true);
        let mut empty_argv = built_file();
        empty_argv["argv"] = json!([]);
        let cases = [
            b"not json".to_vec(),
            serde_json::to_vec(&unknown).unwrap(),
            serde_json::to_vec(&empty_argv).unwrap(),
            vec![b' '; MAX_MODEL_LAUNCH_BYTES + 1],
        ];

        for bytes in cases {
            assert_eq!(
                parse_model_launch(&bytes, four()),
                Err(ModelLaunchError::Malformed)
            );
        }
    }

    #[test]
    fn parse_model_launch_of_another_process_is_refused() {
        let mut program = built_file();
        program["argv"][0] = json!("/bin/sh");
        let mut root = built_file();
        root["uid"] = json!(0);
        let mut group = built_file();
        group["gid"] = json!(0);
        let mut environment = built_file();
        environment["environment"] = json!({"LLAMA_ARG_HOST": "0.0.0.0"});

        for file in [program, root, group, environment] {
            assert_eq!(parse(&file), Err(ModelLaunchError::WrongProcess));
        }
    }

    #[test]
    fn parse_model_launch_with_unsafe_arguments_is_refused() {
        let safe = [
            "--port",
            "8080",
            "--load-mode",
            "none",
            "--cache-ram",
            "0",
            "--no-webui",
            "--no-cache-prompt",
            "--no-slots",
            "--offline",
            "--parallel",
            "4",
        ];
        let cases: [&[&str]; 15] = [
            &["--host", "0.0.0.0"],
            &["--host", "127.0.0.1", "--port", "9000"],
            &["--host", "127.0.0.1", "--port", "8080"],
            &["--host", "127.0.0.1", "--host", "0.0.0.0"],
            &["--host"],
            &["--host", "127.0.0.1", "--slot-save-path", "/tmp"],
            &["--host", "127.0.0.1", "--metrics=1"],
            &["--host", "127.0.0.1", "-lm", "mmap"],
            &["--host", "127.0.0.1", "--load-mode", "mmap"],
            &["--host", "127.0.0.1", "--load-mode=mmap"],
            &["--host", "127.0.0.1", "-cram", "8192"],
            &["--host", "127.0.0.1", "--cache-ram", "8192"],
            &["--host", "127.0.0.1", "--cache-ram=8192"],
            &["--host", "127.0.0.1", "--cache-ram", "0"],
            &["--parallel", "4", "--host", "127.0.0.1", "--no-webui"],
        ];
        for (index, extra) in cases.into_iter().enumerate() {
            let mut arguments: Vec<&str> = extra.to_vec();
            if index < 14 {
                arguments.extend_from_slice(&safe);
            }
            assert_eq!(
                parse(&with_argv(&arguments)),
                Err(ModelLaunchError::UnsafeArguments),
                "{arguments:?}"
            );
        }
    }

    #[test]
    fn parse_model_launch_without_load_mode_none_is_refused_so_the_weights_stay_in_memory() {
        let mut file = built_file();
        let argv: Vec<Value> = file["argv"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|argument| !matches!(argument.as_str(), Some("--load-mode" | "none")))
            .cloned()
            .collect();
        file["argv"] = Value::Array(argv);

        assert_eq!(parse(&file), Err(ModelLaunchError::UnsafeArguments));
    }

    #[test]
    fn parse_model_launch_without_cache_ram_zero_is_refused_so_no_prompt_cache_grows() {
        let mut file = built_file();
        let argv: Vec<Value> = file["argv"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|argument| argument.as_str() != Some("--cache-ram"))
            .cloned()
            .collect();
        file["argv"] = Value::Array(argv);

        assert_eq!(parse(&file), Err(ModelLaunchError::UnsafeArguments));
    }

    #[test]
    fn parse_model_launch_with_another_slot_count_than_the_sessions_is_refused() {
        let mut file_parallel = built_file();
        file_parallel["parallel"] = json!(2);
        let argument_parallel = with_argv(&[
            "--host",
            "127.0.0.1",
            "--port",
            "8080",
            "--parallel",
            "2",
            "--load-mode",
            "none",
            "--cache-ram",
            "0",
            "--no-webui",
            "--no-cache-prompt",
            "--no-slots",
            "--offline",
        ]);
        let no_parallel = with_argv(&[
            "--host",
            "127.0.0.1",
            "--port",
            "8080",
            "--load-mode",
            "none",
            "--cache-ram",
            "0",
            "--no-webui",
            "--no-cache-prompt",
            "--no-slots",
            "--offline",
        ]);

        for file in [file_parallel, argument_parallel, no_parallel] {
            assert_eq!(parse(&file), Err(ModelLaunchError::SessionMismatch));
        }
        assert_eq!(
            parse_model_launch(
                &serde_json::to_vec(&built_file()).unwrap(),
                SessionLimit::ONE
            ),
            Err(ModelLaunchError::SessionMismatch)
        );
    }

    #[test]
    fn model_launch_error_messages_end_with_a_next_step() {
        for error in [
            ModelLaunchError::Malformed,
            ModelLaunchError::WrongProcess,
            ModelLaunchError::UnsafeArguments,
            ModelLaunchError::SessionMismatch,
        ] {
            let text = error.to_string();
            assert!(text.contains("rebuild") || text.contains("boot"), "{text}");
        }
    }
}
