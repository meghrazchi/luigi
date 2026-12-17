//! Tests of `luigi serve` with a state folder in a temporary directory and a Ctrl-C that has
//! already happened, so each server binds, writes its token and stops at once. The routes
//! themselves are tested in `luigi-api`.

use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use super::*;
use crate::{
    arguments::CliArguments,
    commands::InterruptFuture,
    progress::ProgressSink,
    test_harness::{FailAfter, host_probe, real_sources},
};

fn arguments(port: u16) -> ServeArguments {
    ServeArguments {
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

fn state_home(folder: &Path) -> impl Fn(&str) -> Option<String> + '_ {
    move |name: &str| (name == "XDG_STATE_HOME").then(|| folder.display().to_string())
}

/// Runs `luigi serve` with these arguments, environment and Ctrl-C.
fn serve_with(
    arguments: &ServeArguments,
    environment: &dyn Fn(&str) -> Option<String>,
    interrupt: &dyn Fn() -> InterruptFuture,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let progress_sink = ProgressSink::stderr;
    let context = CliContext {
        make_probe: &host_probe,
        environment,
        runtime: &runtime,
        interrupt,
        progress_sink: &progress_sink,
        live: &crate::test_harness::test_live(),
    };
    run_serve(arguments, &context, err)
}

/// One way `luigi serve` cannot start: arguments, environment, Ctrl-C and the message.
type FailedStart<'case> = (
    ServeArguments,
    Box<dyn Fn(&str) -> Option<String> + 'case>,
    &'case dyn Fn() -> InterruptFuture,
    &'case str,
);

#[test]
fn run_serve_when_started_writes_a_private_token_prints_its_path_and_stops_on_ctrl_c() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let environment = state_home(folder.path());
    let mut err = Vec::new();

    // Act
    let code = serve_with(&arguments(0), &environment, &interrupted, &mut err).unwrap();

    // Assert
    assert_eq!(code, SUCCESS);
    let path = folder.path().join("luigi/api-token");
    let token = fs::read_to_string(&path).unwrap();
    assert_eq!(token.len(), 64);
    assert_eq!(
        fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let message = String::from_utf8(err).unwrap();
    assert!(message.contains(&path.display().to_string()), "{message}");
    assert!(message.contains("http://127.0.0.1:"), "{message}");
    assert!(message.contains("Authorization: Bearer"), "{message}");
    assert!(!message.contains(&token), "the token was printed");
}

#[test]
fn run_serve_when_the_server_cannot_start_says_why_with_exit_code_1() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let file = folder.path().join("a-file");
    fs::write(&file, "not a folder").unwrap();
    let config = folder.path().join("config.toml");
    fs::write(&config, "[api]\nallow_live = \"yes\"\n").unwrap();
    let shown = config.display().to_string();
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = taken.local_addr().unwrap().port();
    let cases: [FailedStart<'_>; 5] = [
        (
            arguments(0),
            Box::new(move |name: &str| (name == "LUIGI_CONFIG_FILE").then(|| shown.clone())),
            &interrupted,
            "config.toml",
        ),
        (
            arguments(0),
            Box::new(|_| None),
            &interrupted,
            "no folder for the token file",
        ),
        (
            arguments(0),
            Box::new(state_home(&file)),
            &interrupted,
            "could not be written",
        ),
        (
            arguments(port),
            Box::new(state_home(folder.path())),
            &interrupted,
            "choose another --port",
        ),
        (
            arguments(0),
            Box::new(state_home(folder.path())),
            &no_handler,
            "no Ctrl-C handler",
        ),
    ];

    for (arguments, environment, interrupt, expected) in cases {
        // Act
        let mut err = Vec::new();
        let code = serve_with(&arguments, &*environment, interrupt, &mut err).unwrap();

        // Assert
        assert_eq!(code, CHECK_FAILED, "{expected}");
        let message = String::from_utf8(err).unwrap();
        assert!(message.contains("error: "), "{message}");
        assert!(message.contains(expected), "{message}");
    }
}

#[test]
fn run_serve_when_the_error_output_breaks_fails() {
    // Act
    let result = serve_with(
        &arguments(0),
        &|_| None,
        &interrupted,
        &mut FailAfter { remaining: 0 },
    );

    // Assert
    assert!(result.is_err());
}

#[test]
fn server_live_when_api_allow_live_is_on_keeps_the_process_environment_and_otherwise_none() {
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
        let environment = move |name: &str| (name == "LUIGI_CONFIG_FILE").then(|| shown.clone());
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
    let allowed = settings("[api]\nallow_live = true\n");
    let mcp_only = settings("[mcp]\nallow_live = true\n");

    // Assert
    assert!(allowed.allows_live());
    assert_eq!(
        (allowed.environment)("TOKEN").as_deref(),
        Some("TOKEN-process")
    );
    assert!(!mcp_only.allows_live());
    assert_eq!((mcp_only.environment)("TOKEN"), None);
}

#[test]
fn execute_when_serve_is_asked_for_help_names_the_port_and_the_token_file() {
    // Act
    let parsed = <CliArguments as clap::Parser>::try_parse_from(["luigi", "serve", "--help"]);

    // Assert
    let help = parsed.unwrap_err().render().to_string();
    assert!(help.contains("--port"), "{help}");
    assert!(help.contains("api-token"), "{help}");
}

#[test]
fn execute_when_serve_is_asked_with_port_0_starts_and_stops_on_ctrl_c() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let environment = state_home(folder.path());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let progress_sink = ProgressSink::stderr;
    let context = CliContext {
        make_probe: &host_probe,
        environment: &environment,
        runtime: &runtime,
        interrupt: &interrupted,
        progress_sink: &progress_sink,
        live: &crate::test_harness::test_live(),
    };
    let (mut out, mut err) = (Vec::new(), Vec::new());

    // Act
    let code = crate::execute(
        ["luigi", "serve", "--port", "0"],
        &context,
        &mut out,
        &mut err,
    );

    // Assert
    assert_eq!(code, SUCCESS);
    assert!(folder.path().join("luigi/api-token").exists());
}
