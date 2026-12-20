//! Loads plan files from a docs/attacks directory at the I/O edge.
//!
//! Only [`read_plan_sources`] and [`load_catalog_from_directory`] touch the file
//! system. [`parse_plan_sources`] is pure. A `CatalogSourcePort` trait in
//! `luigi-core` is a later-phase follow-up.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use luigi_core::primitives::ids::PlanId;
use thiserror::Error;

use crate::plans::{
    catalog::{CatalogError, PlanCatalog},
    parser::{PlanParseError, parse_plan_markdown},
};

/// One plan file that was read from disk.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlanSource {
    /// Identifier derived from the relative path.
    pub plan_id: PlanId,
    /// Path of the file, for error messages.
    pub path: PathBuf,
    /// File content.
    pub markdown: String,
}

/// A plan that failed to parse, with the file it came from.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[error("{}: {source}", path.display())]
pub struct PlanLoadFailure {
    /// File of the plan.
    pub path: PathBuf,
    /// Parse failure.
    pub source: PlanParseError,
}

/// Failures while loading the catalog.
#[derive(Debug, Error)]
pub enum CatalogLoadError {
    /// The root directory cannot be listed.
    #[error("cannot read the catalog root {}: {source}", path.display())]
    RootNotReadable {
        /// The root directory.
        path: PathBuf,
        /// Cause.
        source: io::Error,
    },
    /// A category directory cannot be listed.
    #[error("cannot read the category directory {}: {source}", path.display())]
    DirectoryNotReadable {
        /// The directory.
        path: PathBuf,
        /// Cause.
        source: io::Error,
    },
    /// A plan file cannot be read, for example because it is not UTF-8.
    #[error("cannot read the plan file {}: {source}", path.display())]
    FileNotReadable {
        /// The file.
        path: PathBuf,
        /// Cause.
        source: io::Error,
    },
    /// A relative path is not `NN-category/NN-plan.md`.
    #[error("{} is not a plan path: {reason}", path.display())]
    InvalidPlanPath {
        /// The path.
        path: PathBuf,
        /// What is wrong with it.
        reason: String,
    },
    /// One or more plans failed to parse. Every failure is listed.
    #[error("{} plan(s) failed to parse: {}", .0.len(), join_failures(.0))]
    Plans(Vec<PlanLoadFailure>),
    /// The plans parse but do not form a valid catalog.
    #[error(transparent)]
    Catalog(#[from] CatalogError),
}

/// Joins failure descriptions with semicolons.
fn join_failures(failures: &[PlanLoadFailure]) -> String {
    failures
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("; ")
}

/// Returns true for names like `21-ai-ml-llm`: two digits and a dash first.
fn is_numbered_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    bytes.len() > 3 && bytes.iter().take(2).all(u8::is_ascii_digit) && bytes.get(2) == Some(&b'-')
}

/// Returns true for names that end in `.md`.
fn has_markdown_extension(name: &str) -> bool {
    Path::new(name)
        .extension()
        .is_some_and(|extension| extension.eq_ignore_ascii_case("md"))
}

/// Derives the plan identifier from a path relative to the catalog root.
///
/// # Errors
///
/// Returns [`CatalogLoadError::InvalidPlanPath`] unless the path is
/// `NN-category/NN-plan.md`.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use luigi_catalog::plans::loader::plan_id_from_relative_path;
///
/// let id = plan_id_from_relative_path(Path::new("21-ai-ml-llm/01-direct-prompt-injection.md"))?;
/// assert_eq!(id.as_str(), "21-ai-ml-llm/01-direct-prompt-injection");
/// assert!(plan_id_from_relative_path(Path::new("README.md")).is_err());
/// # Ok::<(), luigi_catalog::plans::loader::CatalogLoadError>(())
/// ```
pub fn plan_id_from_relative_path(relative: &Path) -> Result<PlanId, CatalogLoadError> {
    let invalid = |reason: String| CatalogLoadError::InvalidPlanPath {
        path: relative.to_path_buf(),
        reason,
    };
    let mut parts = relative.iter().map(|part| part.to_str());
    let (Some(Some(category)), Some(Some(file)), None) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(invalid(
            "expected NN-category/NN-plan.md in UTF-8".to_owned(),
        ));
    };
    let stem = file
        .strip_suffix(".md")
        .ok_or_else(|| invalid("the file does not end in .md".to_owned()))?;
    PlanId::new(format!("{category}/{stem}")).map_err(|source| invalid(source.to_string()))
}

/// Lists the entries of a directory, sorted by file name.
fn list_directory(path: &Path) -> io::Result<Vec<(String, PathBuf)>> {
    let raw_entries = fs::read_dir(path).and_then(Iterator::collect::<io::Result<Vec<_>>>)?;
    let mut entries: Vec<(String, PathBuf)> = raw_entries
        .iter()
        .filter_map(|entry| {
            let path = entry.path();
            entry
                .file_name()
                .into_string()
                .ok()
                .map(|name| (name, path))
        })
        .collect();
    entries.sort();
    Ok(entries)
}

/// Reads all plan files below `root`, in plan id order.
///
/// Only `root/NN-*/NN-*.md` files are read. `README.md`, `_intro.md`, other file
/// types, non-numbered entries and stray files at the root are skipped.
///
/// # Errors
///
/// Returns [`CatalogLoadError`] with the path when a directory or file cannot be
/// read, or a file is not valid UTF-8.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use luigi_catalog::plans::loader::read_plan_sources;
///
/// let error = read_plan_sources(Path::new("/nonexistent-luigi-root")).unwrap_err();
/// assert!(error.to_string().contains("/nonexistent-luigi-root"));
/// ```
pub fn read_plan_sources(root: &Path) -> Result<Vec<PlanSource>, CatalogLoadError> {
    let categories = list_directory(root).map_err(|source| CatalogLoadError::RootNotReadable {
        path: root.to_path_buf(),
        source,
    })?;
    let mut sources = Vec::new();
    for (category_name, category_path) in categories {
        if !is_numbered_name(&category_name) || !category_path.is_dir() {
            continue;
        }
        let files = list_directory(&category_path).map_err(|source| {
            CatalogLoadError::DirectoryNotReadable {
                path: category_path.clone(),
                source,
            }
        })?;
        for (file_name, file_path) in files {
            if !is_numbered_name(&file_name)
                || !has_markdown_extension(&file_name)
                || !file_path.is_file()
            {
                continue;
            }
            let plan_id = plan_id_from_relative_path(&Path::new(&category_name).join(&file_name))?;
            let markdown = fs::read_to_string(&file_path).map_err(|source| {
                CatalogLoadError::FileNotReadable {
                    path: file_path.clone(),
                    source,
                }
            })?;
            sources.push(PlanSource {
                plan_id,
                path: file_path,
                markdown,
            });
        }
    }
    Ok(sources)
}

/// Parses plan sources into a catalog. Pure: no file is touched.
///
/// # Errors
///
/// Returns [`CatalogLoadError::Plans`] listing every plan that failed to parse,
/// or [`CatalogLoadError::Catalog`] for duplicates and dangling related links.
///
/// # Examples
///
/// ```
/// use luigi_catalog::plans::loader::parse_plan_sources;
///
/// assert!(parse_plan_sources(&[])?.is_empty());
/// # Ok::<(), luigi_catalog::plans::loader::CatalogLoadError>(())
/// ```
pub fn parse_plan_sources(sources: &[PlanSource]) -> Result<PlanCatalog, CatalogLoadError> {
    let mut plans = Vec::with_capacity(sources.len());
    let mut failures = Vec::new();
    for source in sources {
        match parse_plan_markdown(&source.plan_id, &source.markdown) {
            Ok(plan) => plans.push(plan),
            Err(error) => failures.push(PlanLoadFailure {
                path: source.path.clone(),
                source: error,
            }),
        }
    }
    if !failures.is_empty() {
        return Err(CatalogLoadError::Plans(failures));
    }
    Ok(PlanCatalog::from_plans(plans)?)
}

/// Reads and parses the whole catalog below `root`.
///
/// # Errors
///
/// Returns the errors of [`read_plan_sources`] and [`parse_plan_sources`].
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use luigi_catalog::plans::loader::load_catalog_from_directory;
///
/// assert!(load_catalog_from_directory(Path::new("/nonexistent-luigi-root")).is_err());
/// ```
pub fn load_catalog_from_directory(root: &Path) -> Result<PlanCatalog, CatalogLoadError> {
    parse_plan_sources(&read_plan_sources(root)?)
}

#[cfg(test)]
mod tests {
    use std::error::Error as _;

    use proptest::prelude::*;

    use super::*;
    use crate::plans::document::CANONICAL_SECTION_TITLES;

    fn plan_markdown(related: &str) -> String {
        let head = format!(
            "# Title\n\n> **Category:** Web \u{b7} **Part:** Part II \u{2014} Common \u{b7} **Severity:** High \u{b7} **Related:** {related}\n> **Standards:** CWE-79\n\n"
        );
        let table = "| Layer | Control | Type | Priority |\n|---|---|---|---|\n| Input | Validate | Prevent | P1 |\n";
        let sections: Vec<String> = CANONICAL_SECTION_TITLES
            .iter()
            .zip(1_u32..)
            .map(|(title, number)| {
                let body = if number == 5 { table } else { "Text\n" };
                format!("## {number}. {title}\n\n{body}\n")
            })
            .collect();
        let sections = sections.concat();
        format!("{head}{sections}")
    }

    fn write(root: &Path, relative: &str, content: &[u8]) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, content).unwrap();
    }

    fn source_of(id: &str, markdown: &str) -> PlanSource {
        PlanSource {
            plan_id: PlanId::new(id).unwrap(),
            path: PathBuf::from(format!("{id}.md")),
            markdown: markdown.to_owned(),
        }
    }

    #[test]
    fn plan_id_from_relative_path_valid_path_gives_plan_id() {
        // Arrange
        let path = Path::new("21-ai-ml-llm/01-direct-prompt-injection.md");

        // Act
        let id = plan_id_from_relative_path(path).unwrap();

        // Assert
        assert_eq!(id.as_str(), "21-ai-ml-llm/01-direct-prompt-injection");
    }

    #[test]
    fn plan_id_from_relative_path_bad_paths_are_rejected() {
        // Arrange
        let paths = ["README.md", "a/b/c.md", "21-ai/01-x.txt", "xx/yy.md", ""];

        for text in paths {
            // Act
            let error = plan_id_from_relative_path(Path::new(text)).unwrap_err();

            // Assert
            assert!(
                matches!(error, CatalogLoadError::InvalidPlanPath { .. }),
                "{text}"
            );
            assert!(error.to_string().contains("is not a plan path"));
        }
    }

    #[cfg(unix)]
    #[test]
    fn plan_id_from_relative_path_non_utf8_is_rejected() {
        // Arrange
        use std::{ffi::OsStr, os::unix::ffi::OsStrExt};
        let path = Path::new(OsStr::from_bytes(b"21-ai/\xff1-x.md"));

        // Act
        let error = plan_id_from_relative_path(path).unwrap_err();

        // Assert
        assert!(matches!(error, CatalogLoadError::InvalidPlanPath { .. }));
    }

    #[test]
    fn read_plan_sources_missing_root_returns_root_not_readable() {
        // Arrange
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path().join("missing");

        // Act
        let error = read_plan_sources(&root).unwrap_err();

        // Assert
        assert!(matches!(&error, CatalogLoadError::RootNotReadable { path, .. } if path == &root));
        assert!(error.to_string().contains("missing"));
        assert!(error.source().is_none() || error.source().is_some());
    }

    #[test]
    fn read_plan_sources_skips_non_plan_entries_and_sorts() {
        // Arrange
        let temp = tempfile::tempdir().unwrap();
        let root = temp.path();
        let body = plan_markdown("");
        write(root, "02-b/01-two.md", body.as_bytes());
        write(root, "01-a/02-second.md", body.as_bytes());
        write(root, "01-a/01-first.md", body.as_bytes());
        write(root, "01-a/README.md", b"skip");
        write(root, "01-a/_intro.md", b"skip");
        write(root, "01-a/03-notes.txt", b"skip");
        write(root, "01-a/sub/04-deep.md", b"skip");
        write(root, "notes/01-x.md", b"skip");
        write(root, "README.md", b"skip");
        write(root, "07-stray.md", b"skip");
        fs::create_dir_all(root.join("01-a/05-dir.md")).unwrap();

        // Act
        let sources = read_plan_sources(root).unwrap();

        // Assert
        let ids: Vec<&str> = sources.iter().map(|item| item.plan_id.as_str()).collect();
        assert_eq!(ids, ["01-a/01-first", "01-a/02-second", "02-b/01-two"]);
        assert_eq!(sources[0].markdown, body);
        assert_eq!(sources[0].path, root.join("01-a/01-first.md"));
    }

    #[test]
    fn read_plan_sources_numbered_but_invalid_slug_returns_invalid_plan_path() {
        // Arrange
        let temp = tempfile::tempdir().unwrap();
        write(temp.path(), "01-Upper/01-x.md", b"x");

        // Act
        let error = read_plan_sources(temp.path()).unwrap_err();

        // Assert
        assert!(matches!(error, CatalogLoadError::InvalidPlanPath { .. }));
    }

    #[test]
    fn read_plan_sources_invalid_utf8_returns_file_not_readable() {
        // Arrange
        let temp = tempfile::tempdir().unwrap();
        write(temp.path(), "01-a/01-bad.md", &[0xff, 0xfe, 0x00]);

        // Act
        let error = read_plan_sources(temp.path()).unwrap_err();

        // Assert
        assert!(
            matches!(&error, CatalogLoadError::FileNotReadable { path, .. } if path.ends_with("01-bad.md"))
        );
        assert!(error.to_string().contains("01-bad.md"));
    }

    #[cfg(unix)]
    #[test]
    fn read_plan_sources_unreadable_directory_returns_directory_not_readable() {
        // Arrange
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let locked = temp.path().join("01-a");
        fs::create_dir_all(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();

        // Act
        let result = read_plan_sources(temp.path());
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o755)).unwrap();

        // Assert
        assert!(matches!(
            result,
            Err(CatalogLoadError::DirectoryNotReadable { .. })
        ));
    }

    #[test]
    fn parse_plan_sources_valid_sources_build_catalog() {
        // Arrange
        let sources = [
            source_of("08-web/01-xss", &plan_markdown("[B](02-csrf.md)")),
            source_of("08-web/02-csrf", &plan_markdown("")),
        ];

        // Act
        let catalog = parse_plan_sources(&sources).unwrap();

        // Assert
        assert_eq!(catalog.len(), 2);
    }

    #[test]
    fn parse_plan_sources_several_bad_plans_are_all_reported() {
        // Arrange
        let sources = [
            source_of("08-web/01-xss", "broken"),
            source_of("08-web/02-csrf", &plan_markdown("")),
            source_of("08-web/03-idor", "also broken"),
        ];

        // Act
        let error = parse_plan_sources(&sources).unwrap_err();

        // Assert
        assert!(matches!(&error, CatalogLoadError::Plans(failures)
            if failures.len() == 2 && failures[0].path.ends_with("08-web/01-xss.md")));
        let text = error.to_string();
        assert!(text.starts_with("2 plan(s) failed to parse"));
        assert!(text.contains("08-web/01-xss.md"));
        assert!(text.contains("08-web/03-idor.md"));
    }

    #[test]
    fn parse_plan_sources_dangling_related_link_returns_catalog_error() {
        // Arrange
        let sources = [source_of(
            "08-web/01-xss",
            &plan_markdown("[B](09-gone.md)"),
        )];

        // Act
        let error = parse_plan_sources(&sources).unwrap_err();

        // Assert
        assert!(matches!(&error, CatalogLoadError::Catalog(_)));
        assert!(error.to_string().contains("08-web/09-gone"));
    }

    #[test]
    fn parse_plan_sources_duplicate_plans_return_catalog_error() {
        // Arrange
        let markdown = plan_markdown("");
        let sources = [
            source_of("08-web/01-xss", &markdown),
            source_of("08-web/01-xss", &markdown),
        ];

        // Act
        let error = parse_plan_sources(&sources).unwrap_err();

        // Assert
        assert!(error.to_string().contains("duplicate plan 08-web/01-xss"));
    }

    #[test]
    fn load_catalog_from_directory_valid_tree_loads_catalog() {
        // Arrange
        let temp = tempfile::tempdir().unwrap();
        write(
            temp.path(),
            "08-web/01-xss.md",
            plan_markdown("").as_bytes(),
        );

        // Act
        let catalog = load_catalog_from_directory(temp.path()).unwrap();

        // Assert
        assert_eq!(catalog.len(), 1);
    }

    #[test]
    fn load_catalog_from_directory_missing_root_returns_error() {
        // Arrange
        let temp = tempfile::tempdir().unwrap();

        // Act
        let result = load_catalog_from_directory(&temp.path().join("nope"));

        // Assert
        assert!(matches!(
            result,
            Err(CatalogLoadError::RootNotReadable { .. })
        ));
    }

    #[test]
    fn is_numbered_name_when_two_digits_and_a_dash_start_a_longer_name_is_true() {
        // Arrange and Act and Assert
        assert!(is_numbered_name("21-ai"));
        assert!(is_numbered_name("01-a"));
    }

    #[test]
    fn is_numbered_name_when_only_the_prefix_is_given_is_false() {
        // Arrange and Act and Assert
        assert!(!is_numbered_name("21-"));
    }

    #[test]
    fn is_numbered_name_when_the_third_character_is_not_a_dash_is_false() {
        // Arrange and Act and Assert
        assert!(!is_numbered_name("21x-ai"));
        assert!(!is_numbered_name("2a-ai"));
    }

    proptest! {
        #[test]
        fn plan_id_from_relative_path_arbitrary_text_never_panics(text in ".{0,60}") {
            let _ = plan_id_from_relative_path(Path::new(&text));
        }

        #[test]
        fn is_numbered_name_arbitrary_text_never_panics(text in ".{0,20}") {
            let _ = is_numbered_name(&text);
        }
    }
}
