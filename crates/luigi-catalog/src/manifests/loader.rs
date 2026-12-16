//! Loads scenario manifests from TOML files.
//!
//! [`parse_scenario_manifest_toml`] is pure: it works on a string and never touches the file
//! system. [`load_scenario_manifest`] is the only function that reads a file.
//!
//! The schema version is read first, with a tiny struct that ignores every other key. A
//! manifest with a missing or unsupported version therefore gets a clear error instead of a
//! confusing "unknown field" error from a newer schema (ADR-0035). Every other error is
//! reported with a 1-based line and column.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use luigi_core::scenarios::manifest::{SUPPORTED_SCHEMA_VERSIONS, ScenarioManifest};
use serde::Deserialize;

/// Error returned when manifest text cannot be turned into a [`ScenarioManifest`].
///
/// # Examples
///
/// ```
/// use luigi_catalog::manifests::loader::{ManifestParseError, parse_scenario_manifest_toml};
///
/// let error = parse_scenario_manifest_toml("title = \"No version\"").unwrap_err();
/// assert_eq!(error, ManifestParseError::MissingSchemaVersion);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ManifestParseError {
    /// The manifest has no `schema_version` key.
    #[error("the manifest has no schema_version")]
    MissingSchemaVersion,
    /// The manifest uses a schema version this build cannot read.
    #[error("schema version {found} is not supported (supported: {supported:?})")]
    UnsupportedSchemaVersion {
        /// The version found in the manifest.
        found: u32,
        /// The versions this build can read.
        supported: Vec<u32>,
    },
    /// The text is not valid TOML or does not match the manifest schema.
    ///
    /// `line` and `column` are 1-based. Both are 0 when the TOML library gave no position.
    #[error("line {line}, column {column}: {message}")]
    Syntax {
        /// The 1-based line of the error, or 0 when unknown.
        line: usize,
        /// The 1-based column of the error in characters, or 0 when unknown.
        column: usize,
        /// The message of the TOML library.
        message: String,
    },
}

/// Error returned when a manifest file cannot be loaded.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use luigi_catalog::manifests::loader::{ManifestLoadError, load_scenario_manifest};
///
/// let error = load_scenario_manifest(Path::new("does-not-exist.toml")).unwrap_err();
/// assert!(matches!(error, ManifestLoadError::Read { .. }));
/// ```
#[derive(Debug, thiserror::Error)]
pub enum ManifestLoadError {
    /// The file could not be read.
    #[error("cannot read {}: {source}", path.display())]
    Read {
        /// The file that failed.
        path: PathBuf,
        /// The cause.
        source: io::Error,
    },
    /// The file content is not a valid manifest.
    #[error("invalid manifest {}: {source}", path.display())]
    Parse {
        /// The file that failed.
        path: PathBuf,
        /// The cause.
        source: ManifestParseError,
    },
}

/// The only part of a manifest read before the full parse; other keys are ignored.
#[derive(Deserialize)]
struct VersionProbe {
    schema_version: Option<u32>,
}

/// Converts a byte offset into a 1-based line and column (in characters).
fn line_and_column(source: &str, offset: usize) -> (usize, usize) {
    let prefix = source.get(..offset).unwrap_or(source);
    let line = prefix.matches('\n').count().saturating_add(1);
    let column = prefix
        .chars()
        .rev()
        .take_while(|character| *character != '\n')
        .count()
        .saturating_add(1);
    (line, column)
}

/// Maps a TOML error to a [`ManifestParseError::Syntax`] with its position.
fn syntax_error(source: &str, error: &toml::de::Error) -> ManifestParseError {
    let (line, column) = error
        .span()
        .map_or((0, 0), |span| line_and_column(source, span.start));
    ManifestParseError::Syntax {
        line,
        column,
        message: error.message().to_owned(),
    }
}

/// Parses manifest text without any file access.
///
/// The schema version is checked first. Every struct of the manifest rejects unknown keys, so
/// a key such as `command` is a [`ManifestParseError::Syntax`] error. Dates such as
/// `verified_on` must be quoted strings (`"2026-12-11"`); a bare TOML date is rejected.
///
/// # Errors
///
/// Returns [`ManifestParseError::MissingSchemaVersion`] or
/// [`ManifestParseError::UnsupportedSchemaVersion`] for a bad version, and
/// [`ManifestParseError::Syntax`] for invalid TOML or a manifest that breaks the schema.
///
/// # Examples
///
/// ```
/// use luigi_catalog::manifests::loader::parse_scenario_manifest_toml;
///
/// let zeros = "0".repeat(64);
/// let source = format!(r#"
/// schema_version = 1
/// scenario_id = "demo"
/// plan_id = "08-web/01-xss"
/// plan_content_hash = "blake3:{zeros}"
/// control_ids = ["demo-control"]
/// title = "Demo"
/// safety_class = "benign-probe"
/// sandbox_profile = "fixture"
/// timeout_seconds = 60
///
/// [expected]
/// outcome = "ControlHeld"
///
/// [accuracy_review]
/// verified_by = "alice"
/// verified_on = "2026-12-11"
/// sources = ["https://example.com/reference"]
/// "#);
/// let manifest = parse_scenario_manifest_toml(&source)?;
/// assert_eq!(manifest.scenario_id.as_str(), "demo");
/// # Ok::<(), luigi_catalog::manifests::loader::ManifestParseError>(())
/// ```
pub fn parse_scenario_manifest_toml(source: &str) -> Result<ScenarioManifest, ManifestParseError> {
    let probe: VersionProbe =
        toml::from_str(source).map_err(|error| syntax_error(source, &error))?;
    let found = probe
        .schema_version
        .ok_or(ManifestParseError::MissingSchemaVersion)?;
    if !SUPPORTED_SCHEMA_VERSIONS.contains(&found) {
        return Err(ManifestParseError::UnsupportedSchemaVersion {
            found,
            supported: SUPPORTED_SCHEMA_VERSIONS.to_vec(),
        });
    }
    toml::from_str::<ScenarioManifest>(source).map_err(|error| syntax_error(source, &error))
}

/// Reads and parses a manifest file.
///
/// # Errors
///
/// Returns [`ManifestLoadError::Read`] when the file cannot be read (including when it is not
/// valid UTF-8) and [`ManifestLoadError::Parse`] when its content is not a valid manifest.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use luigi_catalog::manifests::loader::load_scenario_manifest;
///
/// assert!(load_scenario_manifest(Path::new("missing-scenario.toml")).is_err());
/// ```
pub fn load_scenario_manifest(path: &Path) -> Result<ScenarioManifest, ManifestLoadError> {
    let source = fs::read_to_string(path).map_err(|source| ManifestLoadError::Read {
        path: path.to_path_buf(),
        source,
    })?;
    parse_scenario_manifest_toml(&source).map_err(|source| ManifestLoadError::Parse {
        path: path.to_path_buf(),
        source,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use proptest::prelude::*;

    use super::{
        ManifestLoadError, ManifestParseError, line_and_column, load_scenario_manifest,
        parse_scenario_manifest_toml,
    };

    const ZEROS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

    fn minimal_toml(schema_line: &str, verified_on: &str) -> String {
        format!(
            r#"{schema_line}
scenario_id = "demo"
plan_id = "08-web/01-xss"
plan_content_hash = "blake3:{ZEROS}"
control_ids = ["demo-control"]
title = "Demo"
safety_class = "benign-probe"
sandbox_profile = "fixture"
timeout_seconds = 60

[expected]
outcome = "ControlHeld"

[accuracy_review]
verified_by = "alice"
verified_on = {verified_on}
sources = ["https://example.com/reference"]
"#
        )
    }

    #[test]
    fn parse_scenario_manifest_toml_when_valid_returns_manifest() {
        // Arrange
        let source = minimal_toml("schema_version = 1", "\"2026-12-11\"");

        // Act
        let manifest = parse_scenario_manifest_toml(&source).unwrap();

        // Assert
        assert_eq!(manifest.scenario_id.as_str(), "demo");
        assert_eq!(
            manifest.accuracy_review.verified_on.to_string(),
            "2026-12-11"
        );
    }

    #[test]
    fn parse_scenario_manifest_toml_when_date_is_unquoted_returns_syntax_error() {
        // Arrange
        let source = minimal_toml("schema_version = 1", "2026-12-11");

        // Act
        let result = parse_scenario_manifest_toml(&source);

        // Assert
        let error = result.unwrap_err();
        assert!(matches!(error, ManifestParseError::Syntax { line: 16, .. }));
        assert!(error.to_string().contains("expected a string"));
    }

    #[test]
    fn parse_scenario_manifest_toml_when_version_missing_returns_missing_schema_version() {
        // Arrange
        let source = minimal_toml("", "\"2026-12-11\"");

        // Act
        let error = parse_scenario_manifest_toml(&source).unwrap_err();

        // Assert
        assert_eq!(error, ManifestParseError::MissingSchemaVersion);
    }

    #[test]
    fn parse_scenario_manifest_toml_when_version_unsupported_returns_found_and_supported() {
        // Arrange
        let source = minimal_toml("schema_version = 2", "\"2026-12-11\"");

        // Act
        let error = parse_scenario_manifest_toml(&source).unwrap_err();

        // Assert
        assert_eq!(
            error,
            ManifestParseError::UnsupportedSchemaVersion {
                found: 2,
                supported: vec![1],
            }
        );
        assert!(error.to_string().contains("not supported"));
    }

    #[test]
    fn parse_scenario_manifest_toml_when_version_is_not_a_number_returns_syntax_error() {
        // Arrange
        let source = "schema_version = \"one\"\n";

        // Act
        let error = parse_scenario_manifest_toml(source).unwrap_err();

        // Assert
        assert!(matches!(
            error,
            ManifestParseError::Syntax {
                line: 1,
                column: 18,
                ..
            }
        ));
    }

    #[test]
    fn parse_scenario_manifest_toml_when_unknown_key_returns_syntax_error_with_position() {
        // Arrange
        let mut source = minimal_toml("schema_version = 1", "\"2026-12-11\"");
        source.push_str("command = \"placeholder\"\n");

        // Act
        let error = parse_scenario_manifest_toml(&source).unwrap_err();

        // Assert
        assert!(matches!(error, ManifestParseError::Syntax { line, column: 1, .. } if line > 1));
        assert!(error.to_string().contains("unknown field"));
    }

    #[test]
    fn parse_scenario_manifest_toml_when_toml_is_broken_returns_syntax_error() {
        // Arrange
        let source = "schema_version = 1\ntitle = \n";

        // Act
        let error = parse_scenario_manifest_toml(source).unwrap_err();

        // Assert
        assert!(matches!(error, ManifestParseError::Syntax { line: 2, .. }));
    }

    #[test]
    fn line_and_column_when_offset_is_past_the_end_uses_the_whole_text() {
        // Arrange
        let source = "ab\ncd";

        // Act
        let position = line_and_column(source, 99);

        // Assert
        assert_eq!(position, (2, 3));
    }

    #[test]
    fn line_and_column_when_offset_is_inside_a_multibyte_character_falls_back_to_whole_text() {
        // Arrange
        let source = "\u{e9}x";

        // Act
        let position = line_and_column(source, 1);

        // Assert
        assert_eq!(position, (1, 3));
    }

    #[test]
    fn line_and_column_when_offset_is_zero_returns_first_position() {
        // Arrange / Act
        let position = line_and_column("abc", 0);

        // Assert
        assert_eq!(position, (1, 1));
    }

    #[test]
    fn load_scenario_manifest_when_file_is_valid_returns_manifest() {
        // Arrange
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("demo.toml");
        fs::write(&path, minimal_toml("schema_version = 1", "\"2026-12-11\"")).unwrap();

        // Act
        let manifest = load_scenario_manifest(&path).unwrap();

        // Assert
        assert_eq!(manifest.title, "Demo");
    }

    #[test]
    fn load_scenario_manifest_when_file_is_missing_returns_read_error_with_path() {
        // Arrange
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("absent.toml");

        // Act
        let error = load_scenario_manifest(&path).unwrap_err();

        // Assert
        assert!(matches!(error, ManifestLoadError::Read { .. }));
        assert!(error.to_string().contains("absent.toml"));
    }

    #[test]
    fn load_scenario_manifest_when_content_is_invalid_returns_parse_error_with_path() {
        // Arrange
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("broken.toml");
        fs::write(&path, "title = 1").unwrap();

        // Act
        let error = load_scenario_manifest(&path).unwrap_err();

        // Assert
        assert!(matches!(
            error,
            ManifestLoadError::Parse {
                source: ManifestParseError::MissingSchemaVersion,
                ..
            }
        ));
        assert!(error.to_string().contains("broken.toml"));
    }

    proptest! {
        #[test]
        fn parse_scenario_manifest_toml_with_arbitrary_text_never_panics(source in "\\PC{0,200}") {
            // Arrange / Act
            let result = parse_scenario_manifest_toml(&source);

            // Assert
            if let Err(ManifestParseError::Syntax { line, column, .. }) = result {
                prop_assert!(line <= source.matches('\n').count().saturating_add(1));
                prop_assert!(column <= source.chars().count().saturating_add(2));
            }
        }
    }
}
