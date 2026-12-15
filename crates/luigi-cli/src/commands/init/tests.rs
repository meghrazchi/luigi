//! Tests of `luigi init`.

use super::*;
use crate::test_harness::{FailAfter, assert_fails_at_every_offset};

fn arguments(directory: &Path, format: OutputFormat) -> InitArguments {
    InitArguments {
        directory: directory.to_path_buf(),
        format,
    }
}

#[test]
fn write_env_file_when_none_exists_writes_the_template_without_a_password() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();

    // Act
    let (path, status) = write_env_file(folder.path()).unwrap();

    // Assert
    assert_eq!(status, EnvFileStatus::Created);
    let written = std::fs::read_to_string(path).unwrap();
    assert_eq!(written, ENV_FILE_TEMPLATE);
    assert!(written.contains("\nLUIGI_DATABASE_URL=postgres://luigi@localhost:5432/luigi\n"));
    assert!(written.contains("\n# LUIGI_DATABASE_PASSWORD=\n"));
}

#[test]
fn write_env_file_when_one_exists_keeps_it_unchanged() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    std::fs::write(folder.path().join(ENV_FILE_NAME), "MINE=1\n").unwrap();

    // Act
    let (path, status) = write_env_file(folder.path()).unwrap();

    // Assert
    assert_eq!(status, EnvFileStatus::Kept);
    assert_eq!(std::fs::read_to_string(path).unwrap(), "MINE=1\n");
}

#[test]
fn run_init_when_the_folder_is_missing_explains_the_fix() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let missing = folder.path().join("missing");
    let (mut out, mut err) = (Vec::new(), Vec::new());

    // Act
    let code = run_init(
        &arguments(&missing, OutputFormat::Table),
        &mut out,
        &mut err,
    )
    .unwrap();
    let unwritable = run_init(
        &arguments(&missing, OutputFormat::Table),
        &mut Vec::new(),
        &mut FailAfter { remaining: 0 },
    );

    // Assert
    assert_eq!(code, CHECK_FAILED);
    assert_eq!(out, Vec::<u8>::new());
    let message = String::from_utf8(err).unwrap();
    assert!(message.starts_with("error: cannot write "), "{message}");
    assert!(message.contains("--directory"));
    assert!(unwritable.is_err());
}

#[test]
fn run_init_when_run_twice_creates_then_keeps_the_file() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let (mut first, mut second, mut err) = (Vec::new(), Vec::new(), Vec::new());

    // Act
    let first_code = run_init(
        &arguments(folder.path(), OutputFormat::Table),
        &mut first,
        &mut err,
    )
    .unwrap();
    let second_code = run_init(
        &arguments(folder.path(), OutputFormat::Json),
        &mut second,
        &mut err,
    )
    .unwrap();

    // Assert
    assert_eq!((first_code, second_code), (SUCCESS, SUCCESS));
    assert!(String::from_utf8(first).unwrap().starts_with("Created "));
    let document: serde_json::Value = serde_json::from_slice(&second).unwrap();
    assert_eq!(document["status"], "kept");
    assert_eq!(err, Vec::<u8>::new());
}

fn rendered(status: EnvFileStatus, format: OutputFormat) -> String {
    let mut out = Vec::new();
    render_init(Path::new("project/.env"), status, format, &mut out).unwrap();
    String::from_utf8(out).unwrap()
}

#[test]
fn render_init_when_created_as_a_table_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(EnvFileStatus::Created, OutputFormat::Table));
}

#[test]
fn render_init_when_kept_as_a_table_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(EnvFileStatus::Kept, OutputFormat::Table));
}

#[test]
fn render_init_when_created_as_json_matches_the_snapshot() {
    insta::assert_snapshot!(rendered(EnvFileStatus::Created, OutputFormat::Json));
}

#[test]
fn render_init_when_the_output_breaks_anywhere_returns_an_error() {
    for format in [OutputFormat::Table, OutputFormat::Json] {
        for status in [EnvFileStatus::Created, EnvFileStatus::Kept] {
            assert_fails_at_every_offset(|out| {
                render_init(Path::new("project/.env"), status, format, out)
            });
        }
    }
}

#[test]
fn execute_when_init_is_requested_writes_the_file_in_the_given_folder() {
    // Arrange
    let folder = tempfile::tempdir().unwrap();
    let directory = folder.path().display().to_string();
    let (mut out, mut err) = (Vec::new(), Vec::new());

    // Act
    let code = crate::test_harness::with_context(
        &|_| None,
        &crate::test_harness::SharedBuffer::default(),
        |context| {
            crate::execute(
                ["luigi", "init", "--directory", &directory],
                context,
                &mut out,
                &mut err,
            )
        },
    );

    // Assert
    assert_eq!(code, SUCCESS);
    assert!(folder.path().join(ENV_FILE_NAME).is_file());
}

#[test]
fn env_file_status_as_str_when_each_status_is_named_is_lowercase() {
    assert_eq!(EnvFileStatus::Created.as_str(), "created");
    assert_eq!(EnvFileStatus::Kept.as_str(), "kept");
}
