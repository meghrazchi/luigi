//! The bearer token of a local server: MCP over HTTP and the HTTP API (ADR-0060 f, ADR-0065).
//!
//! Each start of a local server draws a new random 256-bit token from the operating system,
//! writes it as 64 hex digits to a file in `$XDG_STATE_HOME/luigi/` (or `~/.local/state/luigi/`)
//! with mode `0600`, and prints the path, never the token. The file is written to a temporary
//! name in the same folder and renamed over the old one, so a client never reads half a token,
//! and it is never readable by other users. Requests compare the token in constant time. Team
//! mode replaces it with OAuth 2.1 and sign-in in Phase 8.

use std::{
    fmt::{self, Write as _},
    fs::{DirBuilder, OpenOptions, rename},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
};

use subtle::ConstantTimeEq;

use crate::setup::Environment;

/// The token's length in bytes: 256 bits.
pub const TOKEN_BYTES: usize = 32;

/// The mode of the token file: read and write for its owner only.
pub const TOKEN_FILE_MODE: u32 = 0o600;

/// The mode of a state folder the server creates.
const FOLDER_MODE: u32 = 0o700;

/// Why the token could not be made or written. Every message says what to do next.
#[derive(Debug, thiserror::Error)]
pub enum TokenError {
    /// The operating system gave no random bytes.
    #[error("the operating system gave no random bytes for the token ({0}); try again")]
    Random(getrandom::Error),
    /// Neither `XDG_STATE_HOME` nor `HOME` is an absolute path.
    #[error(
        "there is no folder for the token file: set HOME, or XDG_STATE_HOME, to an absolute path"
    )]
    NoStateFolder,
    /// The token file could not be written.
    #[error(
        "the token file {} could not be written ({source}); check that its folder is yours and \
         writable",
        path.display()
    )]
    Write {
        /// The token file.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

/// A bearer token. Its `Debug` never shows it.
///
/// # Examples
///
/// ```
/// use luigi_app::local_token::LocalToken;
///
/// let token = LocalToken::from_random(|bytes| {
///     bytes.fill(7);
///     Ok(())
/// })?;
/// assert!(token.matches(&"07".repeat(32)));
/// assert!(!token.matches("07"));
/// assert_eq!(format!("{token:?}"), "LocalToken(<hidden>)");
/// # Ok::<(), luigi_app::local_token::TokenError>(())
/// ```
pub struct LocalToken {
    hex: String,
}

impl LocalToken {
    /// A new token from the operating system's random source.
    ///
    /// # Errors
    ///
    /// [`TokenError::Random`] when the operating system gives no random bytes.
    pub fn generate() -> Result<Self, TokenError> {
        Self::from_random(getrandom::fill)
    }

    /// A token from the bytes `fill` writes.
    ///
    /// # Errors
    ///
    /// [`TokenError::Random`] with the error of `fill`.
    ///
    /// # Examples
    ///
    /// See [`LocalToken`].
    pub fn from_random(
        fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
    ) -> Result<Self, TokenError> {
        let mut bytes = [0_u8; TOKEN_BYTES];
        fill(&mut bytes).map_err(TokenError::Random).map(|()| Self {
            hex: bytes.iter().fold(String::new(), |mut hex, byte| {
                // Writing to a `String` does not fail.
                write!(hex, "{byte:02x}").ok();
                hex
            }),
        })
    }

    /// Whether `presented` is this token, compared in constant time.
    ///
    /// # Examples
    ///
    /// See [`LocalToken`].
    #[must_use]
    pub fn matches(&self, presented: &str) -> bool {
        self.hex.as_bytes().ct_eq(presented.as_bytes()).into()
    }

    /// Writes the token to `path` with mode `0600`: to a temporary file in the same folder,
    /// then renamed over `path`. Missing folders are created with mode `0700`.
    ///
    /// # Errors
    ///
    /// [`TokenError::Write`] when a folder or the file cannot be written.
    pub fn write_to(&self, path: &Path) -> Result<(), TokenError> {
        let error = |source| TokenError::Write {
            path: path.to_owned(),
            source,
        };
        let folder = path.parent().unwrap_or(path);
        DirBuilder::new()
            .recursive(true)
            .mode(FOLDER_MODE)
            .create(folder)
            .map_err(error)?;
        let file_name = path
            .file_name()
            .map_or_else(String::new, |name| name.to_string_lossy().into_owned());
        let temporary = folder.join(format!(".{file_name}.{}.tmp", std::process::id()));
        let written = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(TOKEN_FILE_MODE)
            .open(&temporary)
            .and_then(|mut file| {
                file.write_all(self.hex.as_bytes())
                    .and_then(|()| file.sync_all())
            })
            .and_then(|()| rename(&temporary, path));
        if written.is_err() {
            std::fs::remove_file(&temporary).ok();
        }
        written.map_err(error)
    }
}

impl fmt::Debug for LocalToken {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("LocalToken(<hidden>)")
    }
}

/// An environment variable as an absolute path, if it is one.
fn absolute(environment: Environment<'_>, name: &str) -> Option<PathBuf> {
    environment(name)
        .map(PathBuf::from)
        .filter(|path| path.is_absolute())
}

/// Where the token file `file_name` goes: `$XDG_STATE_HOME/luigi/<file_name>`, or
/// `$HOME/.local/state/luigi/<file_name>` when `XDG_STATE_HOME` is not an absolute path.
///
/// # Errors
///
/// [`TokenError::NoStateFolder`] when neither variable is an absolute path.
///
/// # Examples
///
/// ```
/// use luigi_app::local_token::token_path;
///
/// let home = |name: &str| (name == "HOME").then(|| "/home/alice".to_owned());
/// assert_eq!(token_path(&home, "mcp-token")?, std::path::Path::new("/home/alice/.local/state/luigi/mcp-token"));
/// # Ok::<(), luigi_app::local_token::TokenError>(())
/// ```
pub fn token_path(environment: Environment<'_>, file_name: &str) -> Result<PathBuf, TokenError> {
    absolute(environment, "XDG_STATE_HOME")
        .or_else(|| absolute(environment, "HOME").map(|home| home.join(".local/state")))
        .map(|state| state.join("luigi").join(file_name))
        .ok_or(TokenError::NoStateFolder)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    fn fixed(byte: u8) -> LocalToken {
        LocalToken::from_random(|bytes| {
            bytes.fill(byte);
            Ok(())
        })
        .unwrap()
    }

    #[test]
    fn generate_when_called_twice_draws_different_256_bit_tokens() {
        // Act
        let first = LocalToken::generate().unwrap();
        let second = LocalToken::generate().unwrap();

        // Assert
        assert_eq!(first.hex.len(), 64);
        assert!(first.hex.bytes().all(|byte| byte.is_ascii_hexdigit()));
        assert!(!first.matches(&second.hex));
    }

    #[test]
    fn from_random_when_the_source_fails_reports_it() {
        // Act
        let error =
            LocalToken::from_random(|_bytes| Err(getrandom::Error::UNSUPPORTED)).unwrap_err();

        // Assert
        assert!(
            error
                .to_string()
                .starts_with("the operating system gave no random bytes")
        );
    }

    #[test]
    fn write_to_when_the_folder_is_missing_creates_it_and_writes_a_private_file() {
        // Arrange
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("state/luigi").join("api-token");
        let token = fixed(171);

        // Act
        token.write_to(&path).unwrap();
        fixed(205).write_to(&path).unwrap();

        // Assert
        let written = std::fs::read_to_string(&path).unwrap();
        assert_eq!(written, "cd".repeat(32));
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, TOKEN_FILE_MODE);
        let folder_mode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(folder_mode & 0o777, FOLDER_MODE);
        let leftovers = std::fs::read_dir(path.parent().unwrap()).unwrap().count();
        assert_eq!(leftovers, 1);
    }

    #[test]
    fn write_to_when_the_path_cannot_be_written_reports_it_and_leaves_nothing() {
        // Arrange
        let root = tempfile::tempdir().unwrap();
        let blocker = root.path().join("file");
        std::fs::write(&blocker, "x").unwrap();
        let under_a_file = blocker.join("api-token");
        let onto_a_folder = root.path().join("folder");
        std::fs::create_dir(onto_a_folder.join("")).unwrap();
        std::fs::write(onto_a_folder.join("inside"), "x").unwrap();

        // Act
        let folder_error = fixed(1).write_to(&under_a_file).unwrap_err();
        let rename_error = fixed(1).write_to(&onto_a_folder).unwrap_err();
        let relative = fixed(1).write_to(Path::new("")).unwrap_err();

        // Assert
        assert!(folder_error.to_string().contains("could not be written"));
        assert!(rename_error.to_string().contains("check that its folder"));
        assert!(matches!(relative, TokenError::Write { .. }));
        let names: Vec<String> = std::fs::read_dir(root.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names.len(), 2, "{names:?}");
    }

    #[test]
    fn token_path_when_xdg_state_home_is_absolute_prefers_it_and_otherwise_uses_home() {
        // Arrange
        let variables = |state: &'static str| {
            move |name: &str| {
                [("XDG_STATE_HOME", state), ("HOME", "/home/alice")]
                    .into_iter()
                    .find(|(known, _)| *known == name)
                    .map(|(_, value)| value.to_owned())
            }
        };
        let both = variables("/state");
        let relative_state = variables("state");
        let neither = |name: &str| (name == "HOME").then(|| "relative".to_owned());

        // Act and assert
        assert_eq!(
            token_path(&both, "mcp-token").unwrap(),
            Path::new("/state/luigi/mcp-token")
        );
        assert_eq!(
            token_path(&relative_state, "mcp-token").unwrap(),
            Path::new("/home/alice/.local/state/luigi/mcp-token")
        );
        assert!(matches!(
            token_path(&neither, "mcp-token"),
            Err(TokenError::NoStateFolder)
        ));
        assert!(TokenError::NoStateFolder.to_string().contains("HOME"));
    }

    #[test]
    fn debug_when_formatted_never_shows_the_token() {
        // Arrange
        let token = LocalToken::from_random(|bytes| {
            bytes.fill(9);
            Ok(())
        })
        .unwrap();

        // Act
        let shown = format!("{token:?}");

        // Assert
        assert_eq!(shown, "LocalToken(<hidden>)");
    }
}
