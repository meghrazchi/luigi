//! `luigi mcp`: the MCP server, on standard input and output or on 127.0.0.1 with a bearer
//! token (ADR-0009, ADR-0060 f).
//!
//! Required role: `viewer` to start it; each tool then checks its own role through the one
//! authorization check of `luigi_mcp`. Locally the server acts for the local user, who holds
//! every role (ADR-0027). Exit codes: `0` when the client ended the session or Ctrl-C stopped
//! the HTTP server, `1` when the server could not start, `2` for invalid usage.
//!
//! Every run it starts is a sandbox run on the loopback fixtures. With `[mcp] allow_live = true`
//! in the configuration file, `run_scenarios` with `mode = "live"` plans and audits a live run
//! for a person to confirm in the CLI, and `check_target` checks a target; no tool confirms or
//! starts a live run (ADR-0004 rule 4, ADR-0062 m). A configuration file that cannot be read
//! stops the server with exit code `1`. When the server stops, every run it started is aborted
//! and has recorded its end first.

use std::{io::Write, sync::Arc};

use luigi_app::live::{
    config_file::{ConfigFileError, LuigiConfig},
    evidence_keys::EvidenceKeyRing,
    files::LivePaths,
};
use luigi_mcp::{
    live::McpLive,
    server::ServerState,
    stores::{DatabaseStores, SharedEnvironment},
    token::{McpToken, TokenError, token_path},
    transport::{LocalHttpServer, TransportError, serve_io},
};
use luigi_store::config::{DATABASE_PASSWORD_VARIABLE, DATABASE_URL_VARIABLE};
use tokio::io::{AsyncRead, AsyncWrite};

use crate::{
    arguments::McpArguments,
    commands::{CHECK_FAILED, CliContext, ExitStatusCode, SUCCESS},
    output::OutputError,
};

/// The variables the server reads: the database settings, the user name for the audit log,
/// and the folders of the token file.
const SERVER_VARIABLES: [&str; 5] = [
    DATABASE_URL_VARIABLE,
    DATABASE_PASSWORD_VARIABLE,
    "USER",
    "XDG_STATE_HOME",
    "HOME",
];

/// Why the server could not start.
#[derive(Debug, thiserror::Error)]
enum McpStartError {
    /// The token could not be made or written.
    #[error(transparent)]
    Token(#[from] TokenError),
    /// The transport could not serve.
    #[error(transparent)]
    Transport(#[from] TransportError),
    /// No Ctrl-C handler could be installed, so the HTTP server stopped.
    #[error(
        "the HTTP server stopped because no Ctrl-C handler could be installed ({0}); check the \
         process's signal settings and start it again"
    )]
    Interrupt(#[source] std::io::Error),
}

/// A copy of the server's variables that background runs can keep.
pub(crate) fn shared_environment(context: &CliContext<'_>) -> SharedEnvironment {
    let values: Vec<(&'static str, String)> = SERVER_VARIABLES
        .into_iter()
        .filter_map(|name| (context.environment)(name).map(|value| (name, value)))
        .collect();
    Arc::new(move |name: &str| {
        values
            .iter()
            .find(|(known, _)| *known == name)
            .map(|(_, value)| value.clone())
    })
}

/// The live settings of the server: the configuration file, the evidence keys, the scope file
/// and targets folder of the environment, and the process environment only with `allow_live`.
fn server_live(context: &CliContext<'_>) -> Result<McpLive, ConfigFileError> {
    let config = LuigiConfig::load(context.environment)?;
    let live = context.live;
    let environment: SharedEnvironment = if config.mcp.allow_live {
        Arc::clone(&live.environment)
    } else {
        Arc::new(|_: &str| None)
    };
    Ok(McpLive {
        evidence_keys: Arc::new(EvidenceKeyRing::load(
            context.environment,
            live.keychain.as_ref(),
        )),
        keychain: Arc::clone(&live.keychain),
        resolver: Arc::clone(&live.resolver),
        paths: LivePaths::resolve(None, None, context.environment),
        environment,
        config,
    })
}

/// The server state of the arguments.
///
/// # Errors
///
/// The [`ConfigFileError`] of a configuration file that cannot be used.
fn server_state(
    arguments: &McpArguments,
    context: &CliContext<'_>,
) -> Result<Arc<ServerState<DatabaseStores>>, ConfigFileError> {
    let live = server_live(context)?;
    let environment = shared_environment(context);
    Ok(Arc::new(
        ServerState::new(
            DatabaseStores::new(Arc::clone(&environment)),
            arguments.sources.paths(),
            environment,
        )
        .with_live(live),
    ))
}

/// Runs `luigi mcp` on the process's standard input and output, or on HTTP.
///
/// # Errors
///
/// Returns [`OutputError`] when a message cannot be written.
pub fn run_mcp(
    arguments: &McpArguments,
    context: &CliContext<'_>,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    run_mcp_on(
        arguments,
        context,
        err,
        tokio::io::stdin(),
        tokio::io::stdout(),
    )
}

/// Runs `luigi mcp` with `read` and `write` as standard input and output.
///
/// # Errors
///
/// Returns [`OutputError`] when a message cannot be written.
pub fn run_mcp_on(
    arguments: &McpArguments,
    context: &CliContext<'_>,
    err: &mut dyn Write,
    read: impl AsyncRead + Send + Unpin + 'static,
    write: impl AsyncWrite + Send + Unpin + 'static,
) -> Result<ExitStatusCode, OutputError> {
    let state = match server_state(arguments, context) {
        Ok(state) => state,
        Err(error) => {
            writeln!(err, "error: {error}")?;
            return Ok(CHECK_FAILED);
        }
    };
    let served = if arguments.http {
        serve_http(arguments, context, state, err)
    } else {
        context
            .runtime
            .block_on(serve_io(
                state,
                luigi_mcp::authorization::Caller::local_user(),
                read,
                write,
            ))
            .map_err(McpStartError::from)
    };
    match served {
        Ok(()) => Ok(SUCCESS),
        Err(error) => {
            writeln!(err, "error: {error}")?;
            Ok(CHECK_FAILED)
        }
    }
}

/// Writes a new token, listens on 127.0.0.1 and serves until Ctrl-C. When no Ctrl-C handler
/// can be installed, the server stops at once rather than run with no way to stop it.
fn serve_http(
    arguments: &McpArguments,
    context: &CliContext<'_>,
    state: Arc<ServerState<DatabaseStores>>,
    err: &mut dyn Write,
) -> Result<(), McpStartError> {
    let (path, token) = token_path(context.environment).and_then(|path| {
        McpToken::generate().and_then(|token| token.write_to(&path).map(|()| (path, token)))
    })?;
    let server = context
        .runtime
        .block_on(LocalHttpServer::bind(arguments.port.unwrap_or(0)))?;
    // A message that cannot be written does not stop the server: the client can still connect.
    writeln!(
        err,
        "Luigi MCP server on {} (127.0.0.1 only). Clients send `Authorization: Bearer <token>` \
         with the token in {}, which is new at every start and readable only by you. Ctrl-C \
         stops the server and aborts the runs it started.",
        server.url(),
        path.display()
    )
    .ok();
    let interrupt = (context.interrupt)();
    let (sender, stopped) = std::sync::mpsc::channel();
    context
        .runtime
        .block_on(server.serve(state, token, async move {
            sender.send(interrupt.await).ok();
        }));
    // The server returns only after its shutdown future sent how Ctrl-C ended.
    stopped.try_recv().map_or(Ok(()), |interrupted| {
        interrupted.map_err(McpStartError::Interrupt)
    })
}

#[cfg(test)]
mod tests;
