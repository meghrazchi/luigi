//! The pinned gVisor release, bundled with `include_str!` (ADR-0070, ADR-0079).
//!
//! `sandbox-images/gvisor-pins.toml` names one gVisor release: the archive per architecture
//! with its SHA-256, and the SHA-256 of every file Luigi installs from it (`runsc` and the
//! helper binaries in `gvisor-bin/` that `runsc` starts). The build script's `fetch-gvisor`
//! checks the archive and the files; the host checks the installed files with
//! [`GvisorPins::verify_install`] before it uses `runsc`. The file is separate from
//! `pins.toml`, whose hash every guest image records.

use std::{
    collections::BTreeMap,
    path::{Component, Path},
};

use serde::Deserialize;

use super::sha256::{Sha256Digest, sha256_file};

/// The bundled `sandbox-images/gvisor-pins.toml`.
pub const BUNDLED_GVISOR_PINS_TOML: &str =
    include_str!("../../../../sandbox-images/gvisor-pins.toml");

/// The pinned file that is the `runsc` binary itself; the others sit next to it.
pub const RUNSC_FILE: &str = "runsc";

/// Why the gVisor pins cannot be used, or an installed `runsc` does not match them.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::gvisor_pins::GvisorPinsError;
///
/// let error = GvisorPinsError::UnknownArchitecture { arch: "riscv64".to_owned() };
/// assert!(error.to_string().contains("riscv64"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GvisorPinsError {
    /// The bundled file does not parse or breaks a rule.
    #[error("sandbox-images/gvisor-pins.toml is malformed: {message}; fix it and rebuild Luigi")]
    Malformed {
        /// What is wrong.
        message: String,
    },
    /// The host architecture has no pinned release.
    #[error("gVisor is not pinned for {arch}; Luigi supports gVisor on x86_64 and aarch64")]
    UnknownArchitecture {
        /// The host architecture.
        arch: String,
    },
    /// A pinned file is missing next to `runsc`.
    #[error(
        "{file} is missing next to runsc; install the pinned gVisor release with \
         `build-guest-image.py fetch-gvisor` (sandbox-images/README.md)"
    )]
    FileMissing {
        /// The file, relative to the folder of `runsc`.
        file: String,
    },
    /// A pinned file cannot be read.
    #[error("{file} next to runsc cannot be read; check its permissions")]
    FileUnreadable {
        /// The file, relative to the folder of `runsc`.
        file: String,
    },
    /// A pinned file has another hash.
    #[error(
        "{file} does not match the pinned gVisor release; reinstall it with \
         `build-guest-image.py fetch-gvisor` (sandbox-images/README.md)"
    )]
    HashMismatch {
        /// The file, relative to the folder of `runsc`.
        file: String,
    },
}

/// The pinned release of one architecture.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GvisorArchivePin {
    /// The release archive.
    pub url: String,
    /// The SHA-256 of the archive.
    pub archive_sha256: Sha256Digest,
    /// The SHA-256 of every installed file, by its path relative to the folder of `runsc`.
    pub files: BTreeMap<String, Sha256Digest>,
}

/// One `[[gvisor.<arch>.files]]` table: the hash sits on its own line, before the path.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct PinnedFile {
    sha256: Sha256Digest,
    path: String,
}

/// One architecture as written in the file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct ArchiveTable {
    url: String,
    archive_sha256: Sha256Digest,
    files: Vec<PinnedFile>,
}

impl ArchiveTable {
    /// The pin of this architecture, or why it breaks a rule.
    fn into_pin(self) -> Result<GvisorArchivePin, GvisorPinsError> {
        let count = self.files.len();
        let files: BTreeMap<String, Sha256Digest> = self
            .files
            .into_iter()
            .map(|file| (file.path, file.sha256))
            .collect();
        if files.len() != count {
            return Err(malformed("a file is pinned twice"));
        }
        if !files.contains_key(RUNSC_FILE) {
            return Err(malformed("every architecture must pin runsc"));
        }
        if !files.keys().all(|file| is_plain_relative(file)) {
            return Err(malformed("a pinned file must be a plain relative path"));
        }
        Ok(GvisorArchivePin {
            url: self.url,
            archive_sha256: self.archive_sha256,
            files,
        })
    }
}

/// The release and its archives.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct GvisorTable {
    release: String,
    version_line: String,
    x86_64: ArchiveTable,
    aarch64: ArchiveTable,
}

/// The whole file.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
struct GvisorPinsFile {
    schema_version: u32,
    gvisor: GvisorTable,
}

/// The pinned gVisor release.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::gvisor_pins::GvisorPins;
///
/// let pins = GvisorPins::bundled()?;
/// assert!(pins.version_line.starts_with("runsc version release-"));
/// assert!(pins.for_arch("x86_64").is_ok());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GvisorPins {
    /// The release name, such as `20261214.0`.
    pub release: String,
    /// The first line `runsc --version` prints for this release.
    pub version_line: String,
    x86_64: GvisorArchivePin,
    aarch64: GvisorArchivePin,
}

impl GvisorPins {
    /// Parses gVisor pins.
    ///
    /// # Errors
    ///
    /// Returns [`GvisorPinsError::Malformed`] when the text does not parse, has another schema
    /// version, does not pin `runsc`, pins a file twice, or names a file outside the folder of
    /// `runsc`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::images::gvisor_pins::GvisorPins;
    ///
    /// assert!(GvisorPins::parse("not toml [").is_err());
    /// ```
    pub fn parse(text: &str) -> Result<Self, GvisorPinsError> {
        let file: GvisorPinsFile =
            toml::from_str(text).map_err(|error| malformed(error.message()))?;
        if file.schema_version != 1 {
            return Err(malformed("schema_version must be 1"));
        }
        let table = file.gvisor;
        let x86_64 = table.x86_64.into_pin()?;
        table.aarch64.into_pin().map(|aarch64| Self {
            release: table.release,
            version_line: table.version_line,
            x86_64,
            aarch64,
        })
    }

    /// The bundled pins.
    ///
    /// # Errors
    ///
    /// As [`Self::parse`]; a test keeps the bundled file valid.
    ///
    /// # Examples
    ///
    /// See [`GvisorPins`].
    pub fn bundled() -> Result<Self, GvisorPinsError> {
        Self::parse(BUNDLED_GVISOR_PINS_TOML)
    }

    /// The pinned archive of `arch` (`x86_64` or `aarch64`, as `std::env::consts::ARCH`).
    ///
    /// # Errors
    ///
    /// Returns [`GvisorPinsError::UnknownArchitecture`] for any other architecture.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::images::gvisor_pins::GvisorPins;
    ///
    /// let pins = GvisorPins::bundled()?;
    /// assert!(pins.for_arch("aarch64")?.files.contains_key("runsc"));
    /// assert!(pins.for_arch("riscv64").is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn for_arch(&self, arch: &str) -> Result<&GvisorArchivePin, GvisorPinsError> {
        match arch {
            "x86_64" => Ok(&self.x86_64),
            "aarch64" => Ok(&self.aarch64),
            other => Err(GvisorPinsError::UnknownArchitecture {
                arch: other.to_owned(),
            }),
        }
    }

    /// Checks every pinned file of `arch` next to `runsc` (the pinned `runsc` file is `runsc`
    /// itself, under whatever name it has, and is checked first).
    ///
    /// # Errors
    ///
    /// Returns the first missing, unreadable or mismatching file, or
    /// [`GvisorPinsError::UnknownArchitecture`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::images::gvisor_pins::GvisorPins;
    ///
    /// let pins = GvisorPins::bundled()?;
    /// assert!(pins.verify_install(std::path::Path::new("/nowhere/runsc"), "x86_64").is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn verify_install(&self, runsc: &Path, arch: &str) -> Result<(), GvisorPinsError> {
        let archive = self.for_arch(arch)?;
        let folder = runsc
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let (runsc_pin, others): (Vec<_>, Vec<_>) = archive
            .files
            .iter()
            .partition(|(file, _)| file.as_str() == RUNSC_FILE);
        runsc_pin
            .into_iter()
            .map(|(file, expected)| (file, runsc.to_path_buf(), expected))
            .chain(
                others
                    .into_iter()
                    .map(|(file, expected)| (file, folder.join(file), expected)),
            )
            .try_for_each(|(file, path, expected)| check_file(file, &path, expected))
    }
}

/// Compares the SHA-256 of one installed file with its pin.
fn check_file(file: &str, path: &Path, expected: &Sha256Digest) -> Result<(), GvisorPinsError> {
    match sha256_file(path) {
        Ok(actual) if actual == *expected => Ok(()),
        Ok(_) => Err(GvisorPinsError::HashMismatch {
            file: file.to_owned(),
        }),
        Err(super::manifest::ImageError::Missing { .. }) => Err(GvisorPinsError::FileMissing {
            file: file.to_owned(),
        }),
        Err(_) => Err(GvisorPinsError::FileUnreadable {
            file: file.to_owned(),
        }),
    }
}

/// True when `file` is relative and has only normal components.
fn is_plain_relative(file: &str) -> bool {
    let path = Path::new(file);
    !file.is_empty()
        && path
            .components()
            .all(|component| matches!(component, Component::Normal(_)))
}

fn malformed(message: &str) -> GvisorPinsError {
    GvisorPinsError::Malformed {
        message: message.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;

    use super::*;
    use crate::images::sha256::sha256_bytes;

    /// The `[[gvisor.<arch>.files]]` tables of `files`, each a (path, hash) pair.
    fn file_tables(arch: &str, files: &[(&str, &str)]) -> String {
        files
            .iter()
            .fold(String::new(), |mut text, (path, digest)| {
                let _written = writeln!(
                    text,
                    "[[gvisor.{arch}.files]]\nsha256 = \"{digest}\"\npath = \"{path}\""
                );
                text
            })
    }

    fn pins_text(files_x86: &[(&str, &str)]) -> String {
        let digest = sha256_bytes(b"runsc").to_hex();
        let x86_files = file_tables("x86_64", files_x86);
        let arm_files = file_tables("aarch64", &[("runsc", &digest)]);
        format!(
            "schema_version = 1\n[gvisor]\nrelease = \"1\"\nversion_line = \"runsc version release-1\"\n\
             [gvisor.x86_64]\nurl = \"https://example.invalid/x\"\narchive_sha256 = \"{digest}\"\n\
             {x86_files}\
             [gvisor.aarch64]\nurl = \"https://example.invalid/a\"\narchive_sha256 = \"{digest}\"\n\
             {arm_files}"
        )
    }

    fn installed(pins: &GvisorPins, folder: &Path) {
        std::fs::create_dir_all(folder.join("gvisor-bin")).unwrap();
        std::fs::write(folder.join("runsc"), b"runsc").unwrap();
        std::fs::write(folder.join("gvisor-bin/helper"), b"helper").unwrap();
        assert_eq!(pins.for_arch("x86_64").unwrap().files.len(), 2);
    }

    fn two_file_pins() -> GvisorPins {
        let helper = sha256_bytes(b"helper").to_hex();
        let runsc = sha256_bytes(b"runsc").to_hex();
        GvisorPins::parse(&pins_text(&[
            ("runsc", &runsc),
            ("gvisor-bin/helper", &helper),
        ]))
        .unwrap()
    }

    #[test]
    fn bundled_pins_parse_and_pin_runsc_and_its_sentry_for_both_architectures() {
        let pins = GvisorPins::bundled().unwrap();

        for arch in ["x86_64", "aarch64"] {
            let archive = pins.for_arch(arch).unwrap();
            assert!(archive.url.contains(&pins.release), "{arch}");
            assert!(archive.url.ends_with(&format!("/{arch}/gvisor.tar.bz2")));
            assert!(archive.files.contains_key("runsc"));
            assert!(archive.files.contains_key("gvisor-bin/gvisor_sentry"));
        }
        assert_eq!(
            pins.version_line,
            format!("runsc version release-{}", pins.release)
        );
    }

    #[test]
    fn parse_with_bad_input_returns_malformed() {
        let runsc = sha256_bytes(b"runsc").to_hex();
        let cases = [
            "not toml [".to_owned(),
            pins_text(&[("runsc", &runsc)]).replace("schema_version = 1", "schema_version = 2"),
            pins_text(&[("other", &runsc)]),
            pins_text(&[("runsc", &runsc), ("../escape", &runsc)]),
            pins_text(&[("runsc", &runsc), ("/abs", &runsc)]),
            pins_text(&[("runsc", &runsc), ("", &runsc)]),
            pins_text(&[("runsc", &runsc), ("runsc", &runsc)]),
            pins_text(&[("runsc", &runsc)]).replacen("[[gvisor.aarch64.files]]", "[[nothing]]", 1),
        ];

        for text in cases {
            assert!(
                matches!(
                    GvisorPins::parse(&text),
                    Err(GvisorPinsError::Malformed { .. })
                ),
                "{text}"
            );
        }
    }

    #[test]
    fn verify_install_when_every_file_matches_passes() {
        let pins = two_file_pins();
        let folder = tempfile::tempdir().unwrap();
        installed(&pins, folder.path());

        let verified = pins.verify_install(&folder.path().join("runsc"), "x86_64");

        assert_eq!(verified, Ok(()));
    }

    #[test]
    fn verify_install_reports_a_missing_changed_or_unreadable_file() {
        let pins = two_file_pins();
        let folder = tempfile::tempdir().unwrap();
        installed(&pins, folder.path());
        let runsc = folder.path().join("runsc");
        std::fs::write(folder.path().join("gvisor-bin/helper"), b"changed").unwrap();

        let changed = pins.verify_install(&runsc, "x86_64");
        std::fs::remove_file(folder.path().join("gvisor-bin/helper")).unwrap();
        std::fs::create_dir(folder.path().join("gvisor-bin/helper")).unwrap();
        let unreadable = pins.verify_install(&runsc, "x86_64");
        let missing = pins.verify_install(&folder.path().join("absent"), "x86_64");
        let unknown = pins.verify_install(&runsc, "riscv64");

        let file = |name: &str| name.to_owned();
        assert_eq!(
            changed,
            Err(GvisorPinsError::HashMismatch {
                file: file("gvisor-bin/helper")
            })
        );
        assert_eq!(
            unreadable,
            Err(GvisorPinsError::FileUnreadable {
                file: file("gvisor-bin/helper")
            })
        );
        assert_eq!(
            missing,
            Err(GvisorPinsError::FileMissing {
                file: file("runsc")
            })
        );
        assert!(matches!(
            unknown,
            Err(GvisorPinsError::UnknownArchitecture { .. })
        ));
    }

    #[test]
    fn verify_install_of_a_bare_runsc_name_looks_in_the_current_folder() {
        let pins = two_file_pins();

        let verified = pins.verify_install(Path::new("runsc"), "x86_64");

        assert!(verified.is_err());
    }

    #[test]
    fn errors_say_what_to_do_next() {
        let file = "runsc".to_owned();
        for error in [
            GvisorPinsError::FileMissing { file: file.clone() },
            GvisorPinsError::HashMismatch { file: file.clone() },
        ] {
            assert!(error.to_string().contains("fetch-gvisor"));
        }
        assert!(
            GvisorPinsError::FileUnreadable { file }
                .to_string()
                .contains("permissions")
        );
        assert!(malformed("x").to_string().contains("rebuild Luigi"));
    }
}
