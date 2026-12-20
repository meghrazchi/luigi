//! The bearer token of MCP over HTTP in local mode (ADR-0060 f).
//!
//! The token itself is the shared local-server token of `luigi_app::local_token`: 256 random
//! bits, written as 64 hex digits to `$XDG_STATE_HOME/luigi/mcp-token` (or
//! `~/.local/state/luigi/mcp-token`) with mode `0600`, compared in constant time and never
//! printed. Team mode replaces it with OAuth 2.1 in Phase 8.

use std::path::PathBuf;

pub use luigi_app::local_token::{
    LocalToken as McpToken, TOKEN_BYTES, TOKEN_FILE_MODE, TokenError,
};
use luigi_app::setup::Environment;

/// The file name of the token, inside the state folder's `luigi` folder.
pub const TOKEN_FILE_NAME: &str = "mcp-token";

/// Where the token file goes: `$XDG_STATE_HOME/luigi/mcp-token`, or
/// `$HOME/.local/state/luigi/mcp-token` when `XDG_STATE_HOME` is not an absolute path.
///
/// # Errors
///
/// [`TokenError::NoStateFolder`] when neither variable is an absolute path.
///
/// # Examples
///
/// ```
/// use luigi_mcp::token::token_path;
///
/// let home = |name: &str| (name == "HOME").then(|| "/home/alice".to_owned());
/// assert_eq!(token_path(&home)?, std::path::Path::new("/home/alice/.local/state/luigi/mcp-token"));
/// # Ok::<(), luigi_mcp::token::TokenError>(())
/// ```
pub fn token_path(environment: Environment<'_>) -> Result<PathBuf, TokenError> {
    luigi_app::local_token::token_path(environment, TOKEN_FILE_NAME)
}
