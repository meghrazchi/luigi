//! Tests of `luigi mcp` with in-memory standard input and output, and of `--http` with a
//! state folder in a temporary directory. The tools themselves are tested in `luigi-mcp`.

use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use rmcp::ServiceExt;

use super::*;
use crate::{
    commands::{InterruptFuture, USAGE_ERROR},
    progress::ProgressSink,
    test_harness::{FailAfter, SharedBuffer, host_probe, luigi_without_database, real_sources},
};

fn arguments(http: bool, port: Option<u16>) -> McpArguments {
    McpArguments {
        http,
        port,
        sources: real_sources(),
    }
}

fn interrupted() -> InterruptFuture {
    Box::pin(std::future::ready(Ok(())))
}

fn no_handler() -> InterruptFuture {
    Box::pin(std::future::ready(Err(std::io::Error::other(
        "no signals here",
    ))))
}

/// Runs `luigi mcp` with these arguments, environment and Ctrl-C, on empty standard input.
fn mcp(
    arguments: &McpArguments,
    environment: &dyn Fn(&str) -> Option<String>,
    interrupt: &dyn Fn() -> InterruptFuture,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let progress = SharedBuffer::default();
    let progress_sink = || progress.sink(false);
    let context = CliContext {
        make_probe: &host_probe,
        environment,
        runtime: &runtime,
        interrupt,
        progress_sink: &progress_sink,
        live: &crate::test_harness::test_live(),
    };
    run_mcp_on(arguments, &context, err, &[][..], tokio::io::sink())
}

/// One way `luigi mcp --http` cannot start: arguments, environment, Ctrl-C and the message.
type FailedStart<'case> = (
    McpArguments,
    Box<dyn Fn(&str) -> Option<String> + 'case>,
    &'case dyn Fn() -> InterruptFuture,
    &'case str,
);

fn state_home(folder: &Path) -> impl Fn(&str) -> Option<String> + '_ {
    move |name: &str| (name == "XDG_STATE_HOME").then(|| folder.display().to_string())
}

#[test]
#[expect(
    clippy::significant_drop_tightening,
    reason = "the client is consumed by `cancel`, which closes the session"
)]
fn run_mcp_on_when_a_client_connects_serves_the_tools_until_it_leaves() {
    // Arrange
    let (client_side, server_side) = tokio::io::duplex(1 << 16);
    let (server_read, server_write) = tokio::io::split(server_side);
    let client = std::thread::spawn(move || {
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async move {
                let client = ().serve(client_side).await.unwrap();
                let tools = client.list_all_tools().await.unwrap().len();
                client.cancel().await.unwrap();
                tools
            })
    });
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let progress = SharedBuffer::default();
    let progress_sink = || progress.sink(false);
    let context = CliContext {
        make_probe: &host_probe,
        environment: &|_| None,
        runtime: &runtime,
        interrupt: &interrupted,
        progress_sink: &progress_sink,
        live: &crate::test_harness::test_live(),
    };
    let mut err = Vec::new();

    // Act
    let code = run_mcp_on(
        &arguments(false, None),
        &context,
        &mut err,
        server_read,
        server_write,
    )
    .unwrap();

    // Assert
    assert_eq!(code, SUCCESS);
    assert_eq!(client.join().unwrap(), luigi_mcp::tools::Tool::ALL.len());
    assert_eq!(err, b"");
}

#[test]
fn run_mcp_on_when_no_client_starts_a_session_says_what_the_command_is_for() {
    // Arrange
    let mut err = Vec::new();

    // Act
    let code = mcp(&arguments(false, None), &|_| None, &interrupted, &mut err).unwrap();

    // Assert
    assert_eq!(code, CHECK_FAILED);
    let message = String::from_utf8(err).unwrap();
    assert!(
        message.starts_with("error: no MCP session started"),
        "{message}"
    );
    assert!(
        mcp(
            &arguments(false, None),
            &|_| None,
            &interrupted,
            &mut FailAfter { remaining: 0 }
        )
        .is_err()
    );
}

#[test]
fn execute_when_mcp_runs_on_the_test_s_empty_standard_input_ends_without_a_session() {
    // nextest gives every test an empty standard input, so the server sees no client.
    // Act
    let (code, out, err) = luigi_without_database(&["mcp"]);

    // Assert
    assert_eq!(code, CHECK_FAILED);
    assert_eq!(out, "");
    assert!(err.starts_with("error: no MCP session started"), "{err}");
}

#[test]
fn run_mcp_on_with_http_writes_a_private_token_prints_its_path_and_stops_on_ctrl_c() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let environment = state_home(folder.path());
    let mut err = Vec::new();

    // Act
    let code = mcp(&arguments(true, None), &environment, &interrupted, &mut err).unwrap();

    // Assert
    assert_eq!(code, SUCCESS);
    let path = folder.path().join("luigi/mcp-token");
    let token = fs::read_to_string(&path).unwrap();
    assert_eq!(token.len(), 64);
    assert!(token.chars().all(|digit| digit.is_ascii_hexdigit()));
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let message = String::from_utf8(err).unwrap();
    assert!(message.contains(&path.display().to_string()), "{message}");
    assert!(message.contains("http://127.0.0.1:"), "{message}");
    assert!(!message.contains(&token), "the token was printed");
}

#[test]
fn run_mcp_on_with_http_when_the_server_cannot_start_says_why() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("a-file");
    fs::write(&file, "not a folder").unwrap();
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let cases: [FailedStart<'_>; 4] = [
        (
            arguments(true, None),
            Box::new(|_| None),
            &interrupted,
            "no folder for the token file",
        ),
        (
            arguments(true, None),
            Box::new(state_home(&file)),
            &interrupted,
            "could not be written",
        ),
        (
            arguments(true, Some(port)),
            Box::new(state_home(folder.path())),
            &interrupted,
            "choose another --port",
        ),
        (
            arguments(true, None),
            Box::new(state_home(folder.path())),
            &no_handler,
            "no Ctrl-C handler",
        ),
    ];

    for (arguments, environment, interrupt, expected) in cases {
        // Act
        let mut err = Vec::new();
        let code = mcp(&arguments, &*environment, interrupt, &mut err).unwrap();

        // Assert
        assert_eq!(code, CHECK_FAILED, "{expected}");
        let message = String::from_utf8(err).unwrap();
        assert!(message.contains(expected), "{message}");
    }
}

#[test]
fn shared_environment_when_copied_keeps_only_the_server_variables() {
    // Arrange
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let progress_sink = ProgressSink::stderr;
    let environment = |name: &str| Some(format!("{name}-value"));
    let context = CliContext {
        make_probe: &host_probe,
        environment: &environment,
        runtime: &runtime,
        interrupt: &interrupted,
        progress_sink: &progress_sink,
        live: &crate::test_harness::test_live(),
    };

    // Act
    let shared = shared_environment(&context);

    // Assert
    assert_eq!(shared("USER").as_deref(), Some("USER-value"));
    assert_eq!(
        shared("LUIGI_DATABASE_URL").as_deref(),
        Some("LUIGI_DATABASE_URL-value")
    );
    assert_eq!(shared("PATH"), None);
}

#[test]
fn execute_when_port_is_given_without_http_is_a_usage_error() {
    // Act
    let (code, _out, err) = luigi_without_database(&["mcp", "--port", "7000"]);

    // Assert
    assert_eq!(code, USAGE_ERROR);
    assert!(err.contains("--http"), "{err}");
}

#[test]
fn run_mcp_on_when_the_config_file_is_invalid_and_the_error_output_breaks_fails() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let config = folder.path().join("config.toml");
    fs::write(&config, "[mcp]\nallow_live = \"yes\"\n").unwrap();
    let shown = config.display().to_string();
    let environment = move |name: &str| (name == "LUIGI_CONFIG_FILE").then(|| shown.clone());

    // Act
    let result = mcp(
        &arguments(false, None),
        &environment,
        &interrupted,
        &mut crate::test_harness::FailAfter { remaining: 0 },
    );

    // Assert
    assert!(result.is_err());
}

#[test]
fn run_mcp_on_when_the_config_file_is_invalid_stops_with_exit_code_1() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let config = folder.path().join("config.toml");
    fs::write(&config, "[mcp]\nallow_live = \"yes\"\n").unwrap();
    let shown = config.display().to_string();
    let environment = move |name: &str| (name == "LUIGI_CONFIG_FILE").then(|| shown.clone());
    let mut err = Vec::new();

    // Act
    let code = mcp(
        &arguments(false, None),
        &environment,
        &interrupted,
        &mut err,
    )
    .unwrap();

    // Assert
    assert_eq!(code, CHECK_FAILED);
    let err = String::from_utf8(err).unwrap();
    assert!(err.starts_with("error: "), "{err}");
    assert!(err.contains("config.toml"), "{err}");
}

#[test]
fn server_live_when_allow_live_is_on_keeps_the_process_environment_and_otherwise_none() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    let progress_sink = ProgressSink::stderr;
    let live = crate::live::LiveContext {
        environment: Arc::new(|name: &str| Some(format!("{name}-process"))),
        ..crate::test_harness::test_live()
    };
    let settings = |text: &str| {
        let config = folder.path().join(format!("{}.toml", text.len()));
        fs::write(&config, text).unwrap();
        let shown = config.display().to_string();
        let environment = move |name: &str| match name {
            "LUIGI_CONFIG_FILE" => Some(shown.clone()),
            "LUIGI_SCOPE_FILE" => Some("/etc/luigi/scope.toml".to_owned()),
            _ => None,
        };
        let context = CliContext {
            make_probe: &host_probe,
            environment: &environment,
            runtime: &runtime,
            interrupt: &interrupted,
            progress_sink: &progress_sink,
            live: &live,
        };
        server_live(&context).unwrap()
    };

    // Act
    let allowed = settings("[mcp]\nallow_live = true\n");
    let refused = settings("");

    // Assert
    assert!(allowed.config.mcp.allow_live);
    assert_eq!(
        (allowed.environment)("API_TOKEN").as_deref(),
        Some("API_TOKEN-process")
    );
    assert_eq!(allowed.paths.scope_file, Path::new("/etc/luigi/scope.toml"));
    assert!(!refused.config.mcp.allow_live);
    assert_eq!((refused.environment)("API_TOKEN"), None);
}
