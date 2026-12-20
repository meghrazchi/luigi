//! `guest-image.json` manifest and its verification against the pins.

use std::{
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
};

use serde::{Deserialize, Serialize};

use super::{
    pins::ArtifactPins,
    sha256::{Sha256Digest, sha256_file},
};

/// File name of the guest kernel inside the image directory.
pub const KERNEL_FILE: &str = "vmlinux";
/// File name of the root file system inside the image directory.
pub const ROOTFS_FILE: &str = "rootfs.ext4";
/// File name of the manifest inside the image directory.
pub const MANIFEST_FILE: &str = "guest-image.json";

/// Largest manifest that is read.
const MANIFEST_MAX_BYTES: u64 = 64 * 1024;
/// The only supported manifest format version.
const SUPPORTED_FORMAT_VERSION: u32 = 1;

/// Error returned when a guest image is missing or does not match the pins.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::manifest::GuestImageManifest;
///
/// let dir = std::path::Path::new("/definitely/not/here");
/// assert!(GuestImageManifest::load(dir).is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImageError {
    /// A required file does not exist.
    #[error("the guest image file {} is missing; build the image first", path.display())]
    Missing {
        /// Path of the missing file.
        path: PathBuf,
    },
    /// A file exists but cannot be read.
    #[error("the guest image file {} cannot be read: {message}", path.display())]
    Unreadable {
        /// Path of the file.
        path: PathBuf,
        /// Operating system message.
        message: String,
    },
    /// The manifest is not valid.
    #[error("the guest image manifest {} is malformed: {message}", path.display())]
    Malformed {
        /// Path of the manifest.
        path: PathBuf,
        /// Reason.
        message: String,
    },
    /// A file does not match the hash in the manifest.
    #[error("the guest image file {file} does not match its recorded SHA-256; rebuild the image")]
    HashMismatch {
        /// Name of the file.
        file: String,
    },
    /// The image was built for another Firecracker version.
    #[error("the guest image was built for Firecracker {found}, but {expected} is pinned")]
    FirecrackerVersionMismatch {
        /// Version in the pins.
        expected: String,
        /// Version in the manifest.
        found: String,
    },
    /// The image was built from a different pins file.
    #[error("the guest image was built from other pins; rebuild the image")]
    BuiltFromOtherPins,
    /// The image records something other than the pins or the recipe say.
    #[error(
        "the {image} image's {what} differs from the pins; rebuild it with \
         sandbox-images/build-guest-image.py"
    )]
    PinMismatch {
        /// The image (`model-server`, `ai-guest`, ...).
        image: &'static str,
        /// What differs.
        what: &'static str,
    },
    /// The directory holds another image than the one expected.
    #[error(
        "the image directory holds '{found}', but '{expected}' is expected there; check the \
         LUIGI_*_IMAGE_DIR settings"
    )]
    WrongImage {
        /// The expected image name.
        expected: String,
        /// The name in the manifest.
        found: String,
    },
    /// The image was built for an architecture without pins.
    #[error("the image is built for '{arch}', which has no pins; build it for x86_64 or aarch64")]
    UnknownArch {
        /// The architecture in the manifest.
        arch: String,
    },
    /// The image is not available on this host.
    #[error(
        "the {image} guest image is not available on this host; build it with \
         sandbox-images/build-guest-image.py and run `luigi doctor`"
    )]
    NotInCatalog {
        /// The image.
        image: &'static str,
    },
    /// The bundled model pins or recipe cannot be used.
    #[error(transparent)]
    ModelPins(#[from] super::model_pins::ModelPinsError),
    /// The agent in the image speaks another protocol version.
    #[error(
        "the guest agent speaks protocol {found}, but this Luigi needs {expected}; rebuild the \
         guest image with sandbox-images/build-guest-image.py"
    )]
    ProtocolMismatch {
        /// Version this Luigi needs.
        expected: u16,
        /// Version in the manifest.
        found: u16,
    },
}

/// Maps an I/O failure on `path` to an [`ImageError`].
pub(crate) fn io_error(path: &Path, error: &io::Error) -> ImageError {
    if error.kind() == io::ErrorKind::NotFound {
        ImageError::Missing {
            path: path.to_path_buf(),
        }
    } else {
        ImageError::Unreadable {
            path: path.to_path_buf(),
            message: error.to_string(),
        }
    }
}

/// Reads a JSON manifest of at most 64 KiB and parses it.
pub(crate) fn parse_manifest<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T, ImageError> {
    let file = File::open(path).map_err(|error| io_error(path, &error))?;
    let mut text = String::new();
    let limit = MANIFEST_MAX_BYTES.saturating_add(1);
    file.take(limit)
        .read_to_string(&mut text)
        .map_err(|error| io_error(path, &error))?;
    if u64::try_from(text.len()).unwrap_or(u64::MAX) > MANIFEST_MAX_BYTES {
        return Err(malformed(path, "it is larger than 64 KiB".to_owned()));
    }
    serde_json::from_str(&text).map_err(|error| malformed(path, error.to_string()))
}

/// A [`ImageError::Malformed`] for the manifest at `path`.
pub(crate) fn malformed(path: &Path, message: String) -> ImageError {
    ImageError::Malformed {
        path: path.to_path_buf(),
        message,
    }
}

/// Refuses every manifest format but version 1.
pub(crate) fn check_format(path: &Path, format_version: u32) -> Result<(), ImageError> {
    if format_version == SUPPORTED_FORMAT_VERSION {
        Ok(())
    } else {
        Err(malformed(
            path,
            format!("format_version {format_version} is not supported"),
        ))
    }
}

/// Refuses a manifest whose kernel or root file system has another name than the fixed one.
pub(crate) fn check_file_names(
    path: &Path,
    kernel: &ManifestFile,
    rootfs: &ManifestFile,
) -> Result<(), ImageError> {
    if kernel.file == KERNEL_FILE && rootfs.file == ROOTFS_FILE {
        Ok(())
    } else {
        Err(malformed(
            path,
            format!("kernel and rootfs must be named {KERNEL_FILE} and {ROOTFS_FILE}"),
        ))
    }
}

/// Checks that the file at `path` has the SHA-256 `expected`.
pub(crate) fn check_file_hash(
    name: &str,
    path: &Path,
    expected: &Sha256Digest,
) -> Result<(), ImageError> {
    if sha256_file(path)? == *expected {
        Ok(())
    } else {
        Err(ImageError::HashMismatch {
            file: name.to_owned(),
        })
    }
}

/// A file named in the manifest with its SHA-256.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestFile {
    /// File name inside the image directory.
    pub file: String,
    /// SHA-256 of the file.
    pub sha256: Sha256Digest,
}

/// The guest agent recorded in the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestAgent {
    /// SHA-256 of the agent binary.
    pub sha256: Sha256Digest,
    /// Protocol version the agent speaks.
    pub protocol_version: u16,
}

/// Contents of `guest-image.json`.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::manifest::GuestImageManifest;
///
/// assert!(GuestImageManifest::load(std::path::Path::new("/nowhere")).is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestImageManifest {
    /// Manifest format version (1).
    pub format_version: u32,
    /// Image name.
    pub image_name: String,
    /// CPU architecture of the image.
    pub arch: String,
    /// Firecracker version the image was built for.
    pub firecracker_version: String,
    /// SHA-256 of the pins file used for the build.
    pub pins_sha256: Sha256Digest,
    /// Guest kernel.
    pub kernel: ManifestFile,
    /// Root file system.
    pub rootfs: ManifestFile,
    /// Guest agent.
    pub agent: ManifestAgent,
}

/// A guest image whose files match the pins and the manifest.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::manifest::VerifiedImage;
///
/// fn kernel_of(image: &VerifiedImage) -> &std::path::Path {
///     &image.kernel_path
/// }
/// # let _ = kernel_of;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedImage {
    /// Image directory.
    pub image_dir: PathBuf,
    /// Path of the kernel.
    pub kernel_path: PathBuf,
    /// Path of the root file system.
    pub rootfs_path: PathBuf,
    /// The verified manifest.
    pub manifest: GuestImageManifest,
}

impl GuestImageManifest {
    /// Reads and parses `guest-image.json` from an image directory (at most 64 KiB).
    ///
    /// # Errors
    ///
    /// Returns [`ImageError::Missing`], [`ImageError::Unreadable`] or [`ImageError::Malformed`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::images::manifest::GuestImageManifest;
    ///
    /// assert!(GuestImageManifest::load(std::path::Path::new("/nowhere")).is_err());
    /// ```
    pub fn load(image_dir: &Path) -> Result<Self, ImageError> {
        let path = image_dir.join(MANIFEST_FILE);
        let manifest: Self = parse_manifest(&path)?;
        check_format(&path, manifest.format_version)?;
        check_file_names(&path, &manifest.kernel, &manifest.rootfs)?;
        Ok(manifest)
    }
}

/// Verifies an image directory against the pins and the protocol version.
///
/// # Errors
///
/// Returns the first [`ImageError`] found: a missing or malformed manifest, a Firecracker
/// version, pins or protocol mismatch, a missing file or a hash mismatch.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::{
///     manifest::verify_guest_image,
///     pins::{ArtifactPins, bundled_pins_sha256},
/// };
///
/// let pins = ArtifactPins::bundled().unwrap();
/// let result = verify_guest_image(
///     std::path::Path::new("/nowhere"),
///     &pins,
///     &bundled_pins_sha256(),
///     1,
/// );
/// assert!(result.is_err());
/// ```
pub fn verify_guest_image(
    image_dir: &Path,
    pins: &ArtifactPins,
    pins_sha256: &Sha256Digest,
    protocol_version: u16,
) -> Result<VerifiedImage, ImageError> {
    let manifest = GuestImageManifest::load(image_dir)?;
    if manifest.firecracker_version != pins.firecracker.version {
        return Err(ImageError::FirecrackerVersionMismatch {
            expected: pins.firecracker.version.clone(),
            found: manifest.firecracker_version,
        });
    }
    if manifest.pins_sha256 != *pins_sha256 {
        return Err(ImageError::BuiltFromOtherPins);
    }
    if manifest.agent.protocol_version != protocol_version {
        return Err(ImageError::ProtocolMismatch {
            expected: protocol_version,
            found: manifest.agent.protocol_version,
        });
    }
    let kernel_path = image_dir.join(KERNEL_FILE);
    let rootfs_path = image_dir.join(ROOTFS_FILE);
    check_file_hash(KERNEL_FILE, &kernel_path, &manifest.kernel.sha256)?;
    check_file_hash(ROOTFS_FILE, &rootfs_path, &manifest.rootfs.sha256)?;
    Ok(VerifiedImage {
        image_dir: image_dir.to_path_buf(),
        kernel_path,
        rootfs_path,
        manifest,
    })
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use tempfile::TempDir;

    use super::{
        GuestImageManifest, ImageError, MANIFEST_FILE, ManifestAgent, ManifestFile,
        verify_guest_image,
    };
    use crate::images::{
        pins::{ArtifactPins, bundled_pins_sha256},
        sha256::sha256_bytes,
    };

    const PROTOCOL: u16 = luigi_guest_agent::protocol::messages::PROTOCOL_VERSION;

    fn pins() -> ArtifactPins {
        ArtifactPins::bundled().unwrap()
    }

    fn good_manifest(pins: &ArtifactPins) -> GuestImageManifest {
        GuestImageManifest {
            format_version: 1,
            image_name: "luigi-guest-agent".to_owned(),
            arch: "x86_64".to_owned(),
            firecracker_version: pins.firecracker.version.clone(),
            pins_sha256: bundled_pins_sha256(),
            kernel: ManifestFile {
                file: "vmlinux".to_owned(),
                sha256: sha256_bytes(b"kernel"),
            },
            rootfs: ManifestFile {
                file: "rootfs.ext4".to_owned(),
                sha256: sha256_bytes(b"rootfs"),
            },
            agent: ManifestAgent {
                sha256: sha256_bytes(b"agent"),
                protocol_version: PROTOCOL,
            },
        }
    }

    fn image_dir(manifest: &GuestImageManifest) -> TempDir {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("vmlinux"), b"kernel").unwrap();
        std::fs::write(dir.path().join("rootfs.ext4"), b"rootfs").unwrap();
        write_manifest(dir.path(), &serde_json::to_string(manifest).unwrap());
        dir
    }

    fn write_manifest(dir: &Path, text: &str) {
        std::fs::write(dir.join(MANIFEST_FILE), text).unwrap();
    }

    fn verify(dir: &Path) -> Result<super::VerifiedImage, ImageError> {
        verify_guest_image(dir, &pins(), &bundled_pins_sha256(), PROTOCOL)
    }

    #[test]
    fn verify_guest_image_when_everything_matches_returns_verified_image() {
        // Arrange
        let dir = image_dir(&good_manifest(&pins()));

        // Act
        let image = verify(dir.path()).unwrap();

        // Assert
        assert_eq!(image.image_dir, dir.path());
        assert_eq!(image.kernel_path, dir.path().join("vmlinux"));
        assert_eq!(image.rootfs_path, dir.path().join("rootfs.ext4"));
        assert_eq!(image.manifest.arch, "x86_64");
    }

    #[test]
    fn verify_guest_image_when_manifest_is_missing_returns_missing() {
        // Arrange
        let dir = tempfile::tempdir().unwrap();

        // Act
        let error = verify(dir.path()).unwrap_err();

        // Assert
        assert!(matches!(error, ImageError::Missing { .. }));
    }

    #[test]
    fn load_when_manifest_is_missing_returns_missing() {
        // Arrange
        let dir = tempfile::tempdir().unwrap();

        // Act
        let error = GuestImageManifest::load(dir.path()).unwrap_err();

        // Assert
        assert!(matches!(error, ImageError::Missing { .. }));
        assert!(error.to_string().contains(MANIFEST_FILE));
    }

    #[test]
    fn load_when_manifest_is_a_directory_returns_unreadable() {
        // Arrange
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(MANIFEST_FILE)).unwrap();

        // Act
        let error = GuestImageManifest::load(dir.path()).unwrap_err();

        // Assert
        assert!(matches!(error, ImageError::Unreadable { .. }));
    }

    #[test]
    fn load_when_manifest_is_not_json_returns_malformed() {
        // Arrange
        let dir = tempfile::tempdir().unwrap();
        write_manifest(dir.path(), "{ nope");

        // Act
        let error = GuestImageManifest::load(dir.path()).unwrap_err();

        // Assert
        assert!(matches!(error, ImageError::Malformed { .. }));
    }

    #[test]
    fn load_when_manifest_is_too_large_returns_malformed() {
        // Arrange
        let dir = tempfile::tempdir().unwrap();
        write_manifest(dir.path(), &" ".repeat(70_000));

        // Act
        let error = GuestImageManifest::load(dir.path()).unwrap_err();

        // Assert
        assert!(error.to_string().contains("64 KiB"));
    }

    #[test]
    fn load_when_manifest_has_an_unknown_field_returns_malformed() {
        // Arrange
        let dir = image_dir(&good_manifest(&pins()));
        let mut value: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(dir.path().join(MANIFEST_FILE)).unwrap())
                .unwrap();
        value["extra"] = serde_json::json!(1);
        write_manifest(dir.path(), &value.to_string());

        // Act
        let error = GuestImageManifest::load(dir.path()).unwrap_err();

        // Assert
        assert!(matches!(error, ImageError::Malformed { .. }));
    }

    #[test]
    fn load_when_format_version_is_unsupported_returns_malformed() {
        // Arrange
        let mut manifest = good_manifest(&pins());
        manifest.format_version = 2;
        let dir = image_dir(&manifest);

        // Act
        let error = GuestImageManifest::load(dir.path()).unwrap_err();

        // Assert
        assert!(error.to_string().contains("format_version 2"));
    }

    #[test]
    fn load_when_file_names_are_not_the_fixed_names_returns_malformed() {
        // Arrange
        let mut manifest = good_manifest(&pins());
        manifest.kernel.file = "../vmlinux".to_owned();
        let dir = image_dir(&manifest);

        // Act
        let error = GuestImageManifest::load(dir.path()).unwrap_err();

        // Assert
        assert!(matches!(error, ImageError::Malformed { .. }));
    }

    #[test]
    fn verify_guest_image_when_firecracker_version_differs_returns_version_mismatch() {
        // Arrange
        let mut manifest = good_manifest(&pins());
        manifest.firecracker_version = "0.0.1".to_owned();
        let dir = image_dir(&manifest);

        // Act
        let error = verify(dir.path()).unwrap_err();

        // Assert
        assert!(matches!(
            error,
            ImageError::FirecrackerVersionMismatch { .. }
        ));
        assert!(error.to_string().contains("0.0.1"));
    }

    #[test]
    fn verify_guest_image_when_pins_hash_differs_returns_built_from_other_pins() {
        // Arrange
        let mut manifest = good_manifest(&pins());
        manifest.pins_sha256 = sha256_bytes(b"other pins");
        let dir = image_dir(&manifest);

        // Act
        let error = verify(dir.path()).unwrap_err();

        // Assert
        assert_eq!(error, ImageError::BuiltFromOtherPins);
    }

    #[test]
    fn verify_guest_image_when_protocol_differs_returns_protocol_mismatch() {
        // Arrange
        let mut manifest = good_manifest(&pins());
        manifest.agent.protocol_version = 9;
        let dir = image_dir(&manifest);

        // Act
        let error = verify(dir.path()).unwrap_err();

        // Assert
        assert_eq!(
            error,
            ImageError::ProtocolMismatch {
                expected: PROTOCOL,
                found: 9
            }
        );
    }

    #[test]
    fn verify_guest_image_when_the_image_has_a_version_one_agent_refuses_it() {
        // Arrange: an image built before protocol version 2 (ADR-0068 (d)).
        let mut manifest = good_manifest(&pins());
        manifest.agent.protocol_version = 1;
        let dir = image_dir(&manifest);

        // Act
        let error = verify(dir.path()).unwrap_err();

        // Assert
        assert_eq!(
            error,
            ImageError::ProtocolMismatch {
                expected: 2,
                found: 1
            }
        );
        assert!(error.to_string().contains("rebuild the guest image"));
    }

    #[test]
    fn verify_guest_image_when_kernel_is_missing_returns_missing() {
        // Arrange
        let dir = image_dir(&good_manifest(&pins()));
        std::fs::remove_file(dir.path().join("vmlinux")).unwrap();

        // Act
        let error = verify(dir.path()).unwrap_err();

        // Assert
        assert!(matches!(error, ImageError::Missing { .. }));
    }

    #[test]
    fn verify_guest_image_when_a_file_is_changed_returns_hash_mismatch() {
        // Arrange
        let dir = image_dir(&good_manifest(&pins()));
        std::fs::write(dir.path().join("rootfs.ext4"), b"tampered").unwrap();

        // Act
        let error = verify(dir.path()).unwrap_err();

        // Assert
        assert_eq!(
            error,
            ImageError::HashMismatch {
                file: "rootfs.ext4".to_owned()
            }
        );
    }

    #[test]
    fn verify_guest_image_when_kernel_is_changed_returns_hash_mismatch() {
        // Arrange
        let dir = image_dir(&good_manifest(&pins()));
        std::fs::write(dir.path().join("vmlinux"), b"tampered").unwrap();

        // Act
        let error = verify(dir.path()).unwrap_err();

        // Assert
        assert_eq!(
            error,
            ImageError::HashMismatch {
                file: "vmlinux".to_owned()
            }
        );
    }
}
