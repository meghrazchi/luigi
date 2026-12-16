//! `luigi serve`: the local HTTP API and the web UI on 127.0.0.1 with a bearer token
//! (ADR-0065).
//!
//! Required role: `viewer` to start it; each route then checks its own role. Locally the server
//! acts for the local user, who holds every role (ADR-0027). Exit codes: `0` when Ctrl-C
//! stopped the server, `1` when it could not start, `2` for invalid usage.
//!
//! Every run it starts is a sandbox run on the loopback fixtures. With `[api] allow_live =
//! true` in the configuration file the API also plans (dry-runs) live runs, checks targets and
//! writes target configurations; it never confirms or starts a live run (ADR-0004, ADR-0065).
//! When the server stops, every run it started is aborted and has recorded its end first.

use std::{io::Write, sync::Arc};

use luigi_api::{
    security::API_TOKEN_FILE_NAME,
    server::{LocalApiServer, ServeError},
    state::{ApiLive, ApiState},
    ui::built_ui_file,
};
use luigi_app::{
    live::{
        config_file::{ConfigFileError, LuigiConfig},
        evidence_keys::EvidenceKeyRing,
        files::LivePaths,
    },
    local_token::{LocalToken, TokenError, token_path},
    stores::{DatabaseStores, SharedEnvironment},
};

use crate::{
    arguments::ServeArguments,
    commands::{CHECK_FAILED, CliContext, ExitStatusCode, SUCCESS, mcp::shared_environment},
    output::OutputError,
};

/// Why the server could not start.
#[derive(Debug, thiserror::Error)]
enum ServeStartError {
    /// The configuration file cannot be used.
    #[error(transparent)]
    Config(#[from] ConfigFileError),
    /// The token could not be made or written.
    #[error(transparent)]
    Token(#[from] TokenError),
    /// The port could not be bound.
    #[error(transparent)]
    Serve(#[from] ServeError),
    /// No Ctrl-C handler could be installed, so the server stopped.
    #[error(
        "the server stopped because no Ctrl-C handler could be installed ({0}); check the \
         process's signal settings and start it again"
    )]
    Interrupt(#[source] std::io::Error),
}

/// The live settings of the server: the configuration file, the evidence keys, the scope file
/// and targets folder, and the process environment only with `[api] allow_live`.
fn server_live(context: &CliContext<'_>) -> Result<ApiLive, ConfigFileError> {
    let config = LuigiConfig::load(context.environment)?;
    let live = context.live;
    let environment: SharedEnvironment = if config.api.allow_live {
        Arc::clone(&live.environment)
    } else {
        Arc::new(|_: &str| None)
    };
    Ok(ApiLive {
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

/// Reads the settings, writes a new token, listens and serves until Ctrl-C.
fn serve(
    arguments: &ServeArguments,
    context: &CliContext<'_>,
    err: &mut dyn Write,
) -> Result<(), ServeStartError> {
    let live = server_live(context)?;
    let environment = shared_environment(context);
    let state = Arc::new(
        ApiState::new(
            DatabaseStores::new(Arc::clone(&environment)),
            arguments.sources.paths(),
            environment,
        )
        .with_live(live),
    );
    let path = token_path(context.environment, API_TOKEN_FILE_NAME)?;
    let token = LocalToken::generate().and_then(|token| token.write_to(&path).map(|()| token))?;
    let server = context
        .runtime
        .block_on(LocalApiServer::bind(arguments.port))?;
    // A message that cannot be written does not stop the server: the UI can still connect.
    writeln!(
        err,
        "Luigi API and web UI on {} (127.0.0.1 only). API requests send `Authorization: Bearer \
         <token>` with the token in {}, which is new at every start and readable only by you; \
         the UI asks for it once. Ctrl-C stops the server and aborts the runs it started.",
        server.url(),
        path.display()
    )
    .ok();
    let interrupt = (context.interrupt)();
    let (sender, stopped) = std::sync::mpsc::channel();
    context
        .runtime
        .block_on(server.serve(state, token, built_ui_file, async move {
            sender.send(interrupt.await).ok();
        }));
    // The server returns only after its shutdown future sent how Ctrl-C ended.
    stopped.try_recv().map_or(Ok(()), |interrupted| {
        interrupted.map_err(ServeStartError::Interrupt)
    })
}

/// Runs `luigi serve`.
///
/// # Errors
///
/// Returns [`OutputError`] when a message cannot be written.
pub fn run_serve(
    arguments: &ServeArguments,
    context: &CliContext<'_>,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    match serve(arguments, context, err) {
        Ok(()) => Ok(SUCCESS),
        Err(error) => {
            writeln!(err, "error: {error}")?;
            Ok(CHECK_FAILED)
        }
    }
}

#[cfg(test)]
mod tests;
