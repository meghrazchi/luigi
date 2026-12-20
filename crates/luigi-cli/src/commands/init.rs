//! `luigi init`: writes a starter `.env` with the database setting and prints the next steps.
//!
//! Required role: `runner`. The command only writes one file in the given folder, and never
//! overwrites: an existing `.env` is kept as it is. The file holds no password. Luigi reads its
//! settings from the environment, so the file is loaded by the shell (or by a tool such as
//! direnv) before the other commands run. `init` does not write the config file
//! (`~/.config/luigi/config.toml`).
//!
//! `luigi init --evidence-key` (role `live-requester`) instead makes a new evidence key for live
//! runs and stores it in the OS keychain (ADR-0061 j). It prints the key ID and the reference to
//! put in `LUIGI_EVIDENCE_KEY_REF`, never the key.

use std::{
    fs::OpenOptions,
    io::{ErrorKind, Write},
    path::{Path, PathBuf},
};

use luigi_app::live::evidence_keys::{
    CreatedEvidenceKey, EVIDENCE_KEY_REF_VARIABLE, create_evidence_key,
};
use serde_json::json;

use crate::{
    arguments::{InitArguments, OutputFormat},
    commands::{CHECK_FAILED, CliContext, ExitStatusCode, SUCCESS},
    output::OutputError,
};

/// The file `luigi init` writes.
pub const ENV_FILE_NAME: &str = ".env";

/// The starter `.env`. No password: the development password goes in by hand, if at all.
pub const ENV_FILE_TEMPLATE: &str = "\
# Luigi settings for this folder, written by `luigi init`.
# Luigi reads them from the environment, so load this file first, for example with
#   set -a; . ./.env; set +a
# Never commit this file: it may hold a password.

# The PostgreSQL database that runs are stored in (ADR-0012). For development, start one with
# `docker compose up -d postgres` in the Luigi repository.
LUIGI_DATABASE_URL=postgres://luigi@localhost:5432/luigi

# The database password, kept out of the URL. Uncomment and fill in if your database needs one.
# The development database of `docker compose up -d postgres` uses luigi-dev-only.
# LUIGI_DATABASE_PASSWORD=
";

/// What to do after `luigi init`, in order.
pub const NEXT_STEPS: [&str; 6] = [
    "docker compose up -d postgres   (start the development database)",
    "edit .env                       (set LUIGI_DATABASE_PASSWORD; the development database uses luigi-dev-only)",
    "set -a; . ./.env; set +a        (load the settings into this shell)",
    "luigi db migrate                (create the tables and roles)",
    "luigi doctor                    (check the host and the database)",
    "luigi demo                      (a small run on the loopback fixtures, explained)",
];

/// What happened to the `.env` file.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EnvFileStatus {
    /// It was written.
    Created,
    /// It already existed and was left unchanged.
    Kept,
}

impl EnvFileStatus {
    /// The lowercase name used in JSON output.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_cli::commands::init::EnvFileStatus;
    ///
    /// assert_eq!(EnvFileStatus::Kept.as_str(), "kept");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Created => "created",
            Self::Kept => "kept",
        }
    }
}

/// Why `luigi init` could not write the file.
#[derive(Debug, thiserror::Error)]
#[error(
    "cannot write {path}: {source}; check that the folder exists and that you may write to it, \
     or pass another one with --directory"
)]
pub struct InitError {
    /// The file.
    pub path: String,
    /// The I/O error.
    #[source]
    pub source: std::io::Error,
}

/// Writes the starter `.env` into `directory` unless one exists.
///
/// # Errors
///
/// Returns [`InitError`] when the file cannot be created.
///
/// # Examples
///
/// ```
/// use luigi_cli::commands::init::{EnvFileStatus, write_env_file};
///
/// let folder = tempfile::tempdir()?;
/// assert_eq!(write_env_file(folder.path())?.1, EnvFileStatus::Created);
/// assert_eq!(write_env_file(folder.path())?.1, EnvFileStatus::Kept);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn write_env_file(directory: &Path) -> Result<(PathBuf, EnvFileStatus), InitError> {
    let path = directory.join(ENV_FILE_NAME);
    let created = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .and_then(|mut file| file.write_all(ENV_FILE_TEMPLATE.as_bytes()));
    match created {
        Ok(()) => Ok((path, EnvFileStatus::Created)),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => Ok((path, EnvFileStatus::Kept)),
        Err(source) => Err(InitError {
            path: path.display().to_string(),
            source,
        }),
    }
}

/// Runs `luigi init`.
///
/// Required role: `runner` (ADR-0027). Exit code `0` when the file was written or kept, `1`
/// when it could not be written.
///
/// # Errors
///
/// Returns [`OutputError`] when the result or an error message cannot be written.
pub fn run_init(
    arguments: &InitArguments,
    context: &CliContext<'_>,
    out: &mut dyn Write,
    err: &mut dyn Write,
) -> Result<ExitStatusCode, OutputError> {
    if arguments.evidence_key {
        return match create_evidence_key(context.live.keychain.as_ref()) {
            Ok(created) => render_evidence_key(&created, arguments.format, out).map(|()| SUCCESS),
            Err(error) => {
                writeln!(err, "error: {error}")?;
                Ok(CHECK_FAILED)
            }
        };
    }
    match write_env_file(&arguments.directory) {
        Ok((path, status)) => render_init(&path, status, arguments.format, out).map(|()| SUCCESS),
        Err(error) => {
            writeln!(err, "error: {error}")?;
            Ok(CHECK_FAILED)
        }
    }
}

/// Writes the new evidence key's ID and reference, never the key.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_evidence_key(
    created: &CreatedEvidenceKey,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    match format {
        OutputFormat::Json => {
            serde_json::to_writer_pretty(&mut *out, created)?;
            writeln!(out)?;
        }
        OutputFormat::Table => writeln!(
            out,
            "Created evidence key {} in the OS keychain. Live runs encrypt their evidence with \
             it.\nSet this before a live run, and keep it set to read the evidence:\n  \
             export {EVIDENCE_KEY_REF_VARIABLE}={}",
            created.key_id, created.reference
        )?,
    }
    Ok(())
}

/// Writes the result of `luigi init` as a table or as JSON.
///
/// # Errors
///
/// Returns [`OutputError`] when writing fails.
pub fn render_init(
    path: &Path,
    status: EnvFileStatus,
    format: OutputFormat,
    out: &mut dyn Write,
) -> Result<(), OutputError> {
    let shown = path.display().to_string();
    match format {
        OutputFormat::Table => {
            match status {
                EnvFileStatus::Created => {
                    writeln!(out, "Created {shown} with the database setting.")?;
                }
                EnvFileStatus::Kept => writeln!(
                    out,
                    "Kept {shown}: it already exists, so it was not changed."
                )?,
            }
            writeln!(out, "\nNext steps:")?;
            for (number, step) in (1_u8..).zip(NEXT_STEPS) {
                writeln!(out, "  {number}. {step}")?;
            }
        }
        OutputFormat::Json => {
            let document = json!({
                "file": shown,
                "status": status.as_str(),
                "next_steps": NEXT_STEPS,
            });
            serde_json::to_writer_pretty(&mut *out, &document)?;
            writeln!(out)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;
