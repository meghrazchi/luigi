//! Parsed `sandbox-images/pins.toml`, bundled with `include_str!`.

use serde::Deserialize;

use super::sha256::{Sha256Digest, sha256_bytes};

/// Text of `sandbox-images/pins.toml` bundled at build time.
pub const BUNDLED_PINS_TOML: &str = include_str!("../../../../sandbox-images/pins.toml");

/// The only supported schema version of the pins file.
const SUPPORTED_SCHEMA_VERSION: u32 = 1;

/// Error returned when the pins file is not acceptable.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::pins::{ArtifactPins, PinsError};
///
/// assert!(matches!(ArtifactPins::parse("nope"), Err(PinsError::Malformed { .. })));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum PinsError {
    /// The text is not valid TOML of the expected shape.
    #[error("sandbox-images/pins.toml is malformed: {message}")]
    Malformed {
        /// Parser message.
        message: String,
    },
    /// The schema version is not supported.
    #[error("sandbox-images/pins.toml has schema_version {found}, but only 1 is supported")]
    UnsupportedSchema {
        /// Version found in the file.
        found: u32,
    },
    /// A download URL does not use HTTPS.
    #[error("sandbox-images/pins.toml: {field} must be an https URL")]
    InsecureUrl {
        /// Dotted name of the field.
        field: &'static str,
    },
    /// A version string is empty or starts with `v`.
    #[error("sandbox-images/pins.toml: {field} must be a version without a leading v")]
    InvalidVersion {
        /// Dotted name of the field.
        field: &'static str,
    },
}

/// One pinned download.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PinnedDownload {
    /// HTTPS URL of the artifact.
    pub url: String,
    /// Expected SHA-256 of the downloaded file.
    pub sha256: Sha256Digest,
}

/// Pinned Firecracker release (the archive also holds the jailer).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FirecrackerPins {
    /// Release version without a leading `v`.
    pub version: String,
    /// Download for x86-64 hosts.
    pub x86_64: PinnedDownload,
    /// Download for aarch64 hosts.
    pub aarch64: PinnedDownload,
}

/// Pinned guest kernel.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KernelPins {
    /// Kernel version without a leading `v`.
    pub version: String,
    /// Download for x86-64 hosts.
    pub x86_64: PinnedDownload,
    /// Download for aarch64 hosts.
    pub aarch64: PinnedDownload,
}

/// Fixed inputs of the reproducible guest image build.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestImagePins {
    /// Image name.
    pub name: String,
    /// Root file system size in MiB.
    pub rootfs_size_mib: u32,
    /// Fixed file system UUID.
    pub filesystem_uuid: String,
    /// Fixed directory hash seed.
    pub hash_seed: String,
}

/// Parsed model of `sandbox-images/pins.toml`.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::pins::ArtifactPins;
///
/// let pins = ArtifactPins::bundled().unwrap();
/// assert_eq!(pins.schema_version, 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ArtifactPins {
    /// Schema version of the file.
    pub schema_version: u32,
    /// Fixed time stamp for reproducible builds, in seconds since the Unix epoch.
    pub source_date_epoch: u64,
    /// Firecracker and jailer release.
    pub firecracker: FirecrackerPins,
    /// Guest kernel.
    pub kernel: KernelPins,
    /// Guest image build inputs.
    pub guest_image: GuestImagePins,
}

/// The downloads that apply to one CPU architecture.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::pins::ArtifactPins;
///
/// let pins = ArtifactPins::bundled().unwrap();
/// assert!(pins.for_arch("x86_64").is_some());
/// assert!(pins.for_arch("riscv64").is_none());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ArchPins<'pins> {
    /// Firecracker and jailer archive.
    pub firecracker: &'pins PinnedDownload,
    /// Guest kernel.
    pub kernel: &'pins PinnedDownload,
}

impl ArtifactPins {
    /// Parses and validates a pins file.
    ///
    /// # Errors
    ///
    /// Returns [`PinsError`] when the text is malformed, the schema version is not 1, a URL is
    /// not HTTPS or a version starts with `v`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::images::pins::ArtifactPins;
    ///
    /// assert!(ArtifactPins::parse("schema_version = 2").is_err());
    /// ```
    pub fn parse(text: &str) -> Result<Self, PinsError> {
        let pins: Self = toml::from_str(text).map_err(|error| PinsError::Malformed {
            message: error.message().to_owned(),
        })?;
        if pins.schema_version != SUPPORTED_SCHEMA_VERSION {
            return Err(PinsError::UnsupportedSchema {
                found: pins.schema_version,
            });
        }
        for (field, version) in [
            ("firecracker.version", &pins.firecracker.version),
            ("kernel.version", &pins.kernel.version),
        ] {
            if version.is_empty() || version.starts_with('v') {
                return Err(PinsError::InvalidVersion { field });
            }
        }
        for (field, download) in [
            ("firecracker.x86_64.url", &pins.firecracker.x86_64),
            ("firecracker.aarch64.url", &pins.firecracker.aarch64),
            ("kernel.x86_64.url", &pins.kernel.x86_64),
            ("kernel.aarch64.url", &pins.kernel.aarch64),
        ] {
            if !download.url.starts_with("https://") {
                return Err(PinsError::InsecureUrl { field });
            }
        }
        Ok(pins)
    }

    /// Parses the bundled pins file.
    ///
    /// # Errors
    ///
    /// Returns [`PinsError`] when the bundled file is not valid.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::images::pins::ArtifactPins;
    ///
    /// assert!(ArtifactPins::bundled().is_ok());
    /// ```
    pub fn bundled() -> Result<Self, PinsError> {
        Self::parse(BUNDLED_PINS_TOML)
    }

    /// Returns the downloads for `x86_64` or `aarch64`, and `None` for any other name.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::images::pins::ArtifactPins;
    ///
    /// let pins = ArtifactPins::bundled().unwrap();
    /// assert!(pins.for_arch("aarch64").is_some());
    /// ```
    #[must_use]
    pub fn for_arch(&self, arch: &str) -> Option<ArchPins<'_>> {
        match arch {
            "x86_64" => Some(ArchPins {
                firecracker: &self.firecracker.x86_64,
                kernel: &self.kernel.x86_64,
            }),
            "aarch64" => Some(ArchPins {
                firecracker: &self.firecracker.aarch64,
                kernel: &self.kernel.aarch64,
            }),
            _ => None,
        }
    }
}

/// Returns the SHA-256 of the bundled pins file, recorded in every image manifest.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::pins::bundled_pins_sha256;
///
/// assert_eq!(bundled_pins_sha256().to_hex().len(), 64);
/// ```
#[must_use]
pub fn bundled_pins_sha256() -> Sha256Digest {
    sha256_bytes(BUNDLED_PINS_TOML.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::{ArtifactPins, BUNDLED_PINS_TOML, PinsError, bundled_pins_sha256};
    use crate::images::sha256::sha256_bytes;

    const HASH_A: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const HASH_B: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    fn pins_text(schema: u32, fc_version: &str, kernel_version: &str, urls: [&str; 4]) -> String {
        format!(
            r#"
schema_version = {schema}
source_date_epoch = 1767225600

[firecracker]
version = "{fc_version}"
[firecracker.x86_64]
url = "{u0}"
sha256 = "{HASH_A}"
[firecracker.aarch64]
url = "{u1}"
sha256 = "{HASH_B}"

[kernel]
version = "{kernel_version}"
[kernel.x86_64]
url = "{u2}"
sha256 = "{HASH_A}"
[kernel.aarch64]
url = "{u3}"
sha256 = "{HASH_B}"

[guest_image]
name = "luigi-guest-agent"
rootfs_size_mib = 32
filesystem_uuid = "5c1f0b52-3f4e-4a57-9d7a-0a6c2b1e8d10"
hash_seed = "b7d3a9e4-61c2-4f08-8a35-2e9c4d7f1a63"
"#,
            u0 = urls[0],
            u1 = urls[1],
            u2 = urls[2],
            u3 = urls[3],
        )
    }

    fn good_urls() -> [&'static str; 4] {
        [
            "https://example.test/fc-x86.tgz",
            "https://example.test/fc-arm.tgz",
            "https://example.test/k-x86",
            "https://example.test/k-arm",
        ]
    }

    #[test]
    fn parse_when_text_is_valid_returns_pins() {
        // Act
        let pins = ArtifactPins::parse(&pins_text(1, "1.2.3", "6.1.0", good_urls())).unwrap();

        // Assert
        assert_eq!(pins.firecracker.version, "1.2.3");
        assert_eq!(pins.guest_image.rootfs_size_mib, 32);
        assert_eq!(pins.source_date_epoch, 1_767_225_600);
    }

    #[test]
    fn parse_when_text_is_not_toml_returns_malformed() {
        // Act
        let error = ArtifactPins::parse("not = [toml").unwrap_err();

        // Assert
        assert!(matches!(error, PinsError::Malformed { .. }));
        assert!(error.to_string().contains("pins.toml"));
    }

    #[test]
    fn parse_when_field_is_unknown_returns_malformed() {
        // Arrange
        let text = format!(
            "{}\nextra = 1\n",
            pins_text(1, "1.2.3", "6.1.0", good_urls())
        );

        // Act
        let error = ArtifactPins::parse(&text).unwrap_err();

        // Assert
        assert!(matches!(error, PinsError::Malformed { .. }));
    }

    #[test]
    fn parse_when_hash_is_not_hex_returns_malformed() {
        // Arrange
        let text = pins_text(1, "1.2.3", "6.1.0", good_urls()).replace(HASH_A, "ABC");

        // Act
        let error = ArtifactPins::parse(&text).unwrap_err();

        // Assert
        assert!(matches!(error, PinsError::Malformed { .. }));
    }

    #[test]
    fn parse_when_schema_is_not_one_returns_unsupported_schema() {
        // Act
        let error = ArtifactPins::parse(&pins_text(2, "1.2.3", "6.1.0", good_urls())).unwrap_err();

        // Assert
        assert_eq!(error, PinsError::UnsupportedSchema { found: 2 });
        assert!(error.to_string().contains("schema_version 2"));
    }

    #[test]
    fn parse_when_a_version_is_bad_returns_invalid_version() {
        // Act
        let leading =
            ArtifactPins::parse(&pins_text(1, "v1.2.3", "6.1.0", good_urls())).unwrap_err();
        let empty = ArtifactPins::parse(&pins_text(1, "1.2.3", "", good_urls())).unwrap_err();

        // Assert
        assert_eq!(
            leading,
            PinsError::InvalidVersion {
                field: "firecracker.version"
            }
        );
        assert_eq!(
            empty,
            PinsError::InvalidVersion {
                field: "kernel.version"
            }
        );
        assert!(leading.to_string().contains("firecracker.version"));
    }

    #[test]
    fn parse_when_a_url_is_not_https_returns_insecure_url() {
        // Arrange
        let fields = [
            "firecracker.x86_64.url",
            "firecracker.aarch64.url",
            "kernel.x86_64.url",
            "kernel.aarch64.url",
        ];

        // Act and assert
        for (index, field) in fields.iter().enumerate() {
            let urls: [&str; 4] = std::array::from_fn(|slot| {
                if slot == index {
                    "http://example.test/plain"
                } else {
                    good_urls().get(slot).copied().unwrap_or_default()
                }
            });
            let error = ArtifactPins::parse(&pins_text(1, "1.2.3", "6.1.0", urls)).unwrap_err();
            assert_eq!(error, PinsError::InsecureUrl { field });
            assert!(error.to_string().contains(field));
        }
    }

    #[test]
    fn for_arch_when_architecture_is_known_returns_matching_downloads() {
        // Arrange
        let pins = ArtifactPins::parse(&pins_text(1, "1.2.3", "6.1.0", good_urls())).unwrap();

        // Act
        let x86 = pins.for_arch("x86_64").unwrap();
        let arm = pins.for_arch("aarch64").unwrap();

        // Assert
        assert!(x86.firecracker.url.ends_with("fc-x86.tgz"));
        assert!(x86.kernel.url.ends_with("k-x86"));
        assert!(arm.firecracker.url.ends_with("fc-arm.tgz"));
        assert!(arm.kernel.url.ends_with("k-arm"));
    }

    #[test]
    fn for_arch_when_architecture_is_unknown_returns_none() {
        // Arrange
        let pins = ArtifactPins::parse(&pins_text(1, "1.2.3", "6.1.0", good_urls())).unwrap();

        // Act and assert
        assert!(pins.for_arch("riscv64").is_none());
    }

    #[test]
    fn bundled_when_called_parses_and_hashes_the_bundled_file() {
        // Act
        let pins = ArtifactPins::bundled();

        // Assert
        assert!(pins.is_ok());
        assert_eq!(
            bundled_pins_sha256(),
            sha256_bytes(BUNDLED_PINS_TOML.as_bytes())
        );
    }
}
