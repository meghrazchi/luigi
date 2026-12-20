//! `model-image.json` and its verification on the host (ADR-0069, ADR-0068 e).
//!
//! The host refuses a model image unless it was built from the bundled pins and model pins,
//! holds the pinned model and `llama.cpp` under allowed licences, records the exact
//! `llama-server` argument list of the recipe, mounts its weights read-only, and its kernel,
//! root file system and weights drive match their recorded (and, for the kernel, pinned)
//! SHA-256. This mirrors `verify_model_image` of the build script.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use super::{
    manifest::{
        ImageError, KERNEL_FILE, ManifestAgent, ManifestFile, ROOTFS_FILE, check_file_hash,
        check_file_names, check_format, malformed, parse_manifest,
    },
    model_pins::{
        ALLOWED_MODEL_LICENSES, LLAMA_SERVER_UID, LlamaServerSettings, ModelPins,
        WEIGHTS_MOUNT_POINT,
    },
    pins::ArtifactPins,
    sha256::Sha256Digest,
};

/// File name of the model manifest inside the image directory.
pub const MODEL_MANIFEST_FILE: &str = "model-image.json";

/// File name of the read-only weights drive inside the image directory.
pub const WEIGHTS_FILE: &str = "weights.ext4";

/// The `kind` of a model image manifest.
pub const MODEL_IMAGE_KIND: &str = "model-server";

/// The image name in messages.
const IMAGE: &str = "model-server";

/// The weights drive recorded in the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestWeights {
    /// File name inside the image directory.
    pub file: String,
    /// SHA-256 of the drive image.
    pub sha256: Sha256Digest,
    /// Always true: the drive is attached read-only.
    pub read_only: bool,
    /// Where the guest mounts it.
    pub mount_point: String,
}

/// The model recorded in the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestModel {
    /// The model ID.
    pub id: String,
    /// The publisher's repository.
    pub repository: String,
    /// The pinned revision.
    pub revision: String,
    /// The SHA-256 of the weights file.
    pub sha256: Sha256Digest,
    /// The size of the weights file.
    pub size_bytes: u64,
    /// The SPDX licence ID.
    pub spdx_license: String,
}

/// The `llama.cpp` build recorded in the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestLlamaCpp {
    /// The release version.
    pub version: String,
    /// The release commit.
    pub commit: String,
    /// The SPDX licence ID.
    pub spdx_license: String,
    /// The SHA-256 of the static `llama-server` binary.
    pub server_sha256: Sha256Digest,
}

/// How PID 1 starts `llama-server`, as recorded in the manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ManifestLlamaServer {
    /// The exact argument list.
    pub argv: Vec<String>,
    /// The user it runs as.
    pub uid: u32,
    /// The group it runs as.
    pub gid: u32,
    /// N, the slots and agent sessions.
    pub parallel: u8,
}

/// Contents of `model-image.json` (format version 1).
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::model_manifest::ModelImageManifest;
///
/// assert!(ModelImageManifest::load(std::path::Path::new("/nowhere")).is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ModelImageManifest {
    /// Manifest format version (1).
    pub format_version: u32,
    /// Always `model-server`.
    pub kind: String,
    /// Image name.
    pub image_name: String,
    /// CPU architecture of the image.
    pub arch: String,
    /// Firecracker version the image was built for.
    pub firecracker_version: String,
    /// SHA-256 of `pins.toml`.
    pub pins_sha256: Sha256Digest,
    /// SHA-256 of `model-pins.toml`.
    pub model_pins_sha256: Sha256Digest,
    /// Guest kernel.
    pub kernel: ManifestFile,
    /// Root file system.
    pub rootfs: ManifestFile,
    /// The read-only weights drive.
    pub weights: ManifestWeights,
    /// Guest agent (the model guest's PID 1).
    pub agent: ManifestAgent,
    /// The model.
    pub model: ManifestModel,
    /// The `llama.cpp` build.
    pub llama_cpp: ManifestLlamaCpp,
    /// How `llama-server` is started.
    pub llama_server: ManifestLlamaServer,
}

impl ModelImageManifest {
    /// Reads and parses `model-image.json` (at most 64 KiB), with the fixed kind and file names.
    ///
    /// # Errors
    ///
    /// Returns [`ImageError::Missing`], [`ImageError::Unreadable`] or [`ImageError::Malformed`].
    ///
    /// # Examples
    ///
    /// See [`ModelImageManifest`].
    pub fn load(image_dir: &Path) -> Result<Self, ImageError> {
        let path = image_dir.join(MODEL_MANIFEST_FILE);
        let manifest: Self = parse_manifest(&path)?;
        check_format(&path, manifest.format_version)?;
        if manifest.kind != MODEL_IMAGE_KIND {
            return Err(malformed(&path, format!("kind must be {MODEL_IMAGE_KIND}")));
        }
        check_file_names(&path, &manifest.kernel, &manifest.rootfs)?;
        if manifest.weights.file != WEIGHTS_FILE {
            return Err(malformed(
                &path,
                format!("weights must be named {WEIGHTS_FILE}"),
            ));
        }
        Ok(manifest)
    }
}

/// What a model image is checked against.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::{
///     model_manifest::ModelImageExpectations,
///     model_pins::{LlamaServerSettings, ModelPins, bundled_model_pins_sha256},
///     pins::{ArtifactPins, bundled_pins_sha256},
/// };
///
/// let pins = ArtifactPins::bundled()?;
/// let model_pins = ModelPins::bundled()?;
/// let expectations = ModelImageExpectations {
///     pins: &pins,
///     pins_sha256: bundled_pins_sha256(),
///     model_pins: &model_pins,
///     model_pins_sha256: bundled_model_pins_sha256(),
///     settings: LlamaServerSettings::bundled()?,
///     protocol_version: 2,
/// };
/// assert_eq!(expectations.settings.parallel, 2);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, Copy)]
pub struct ModelImageExpectations<'pins> {
    /// The artifact pins (Firecracker, kernel).
    pub pins: &'pins ArtifactPins,
    /// The SHA-256 of `pins.toml`.
    pub pins_sha256: Sha256Digest,
    /// The model pins.
    pub model_pins: &'pins ModelPins,
    /// The SHA-256 of `model-pins.toml`.
    pub model_pins_sha256: Sha256Digest,
    /// The recipe's `llama-server` settings.
    pub settings: LlamaServerSettings,
    /// The guest protocol version this Luigi speaks.
    pub protocol_version: u16,
}

/// A model image whose files match its manifest, the pins and the recipe.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::model_manifest::VerifiedModelImage;
///
/// fn sessions(image: &VerifiedModelImage) -> u8 {
///     image.agent_sessions
/// }
/// # let _ = sessions;
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedModelImage {
    /// Image directory.
    pub image_dir: PathBuf,
    /// Path of the kernel.
    pub kernel_path: PathBuf,
    /// Path of the root file system.
    pub rootfs_path: PathBuf,
    /// Path of the read-only weights drive.
    pub weights_path: PathBuf,
    /// N: the agent sessions the model guest serves.
    pub agent_sessions: u8,
    /// The verified manifest.
    pub manifest: ModelImageManifest,
}

/// Returns an error naming `what` unless `matches`.
const fn require(matches: bool, what: &'static str) -> Result<(), ImageError> {
    if matches {
        Ok(())
    } else {
        Err(ImageError::PinMismatch { image: IMAGE, what })
    }
}

/// Checks the recorded model and `llama.cpp` against the model pins.
fn check_model_pins(
    manifest: &ModelImageManifest,
    model_pins: &ModelPins,
) -> Result<(), ImageError> {
    let model = &manifest.model;
    let pinned = &model_pins.model;
    require(
        model.id == pinned.id
            && model.repository == pinned.repository
            && model.revision == pinned.revision,
        "model ID, repository or revision",
    )?;
    require(
        model.sha256 == pinned.sha256 && model.size_bytes == pinned.size_bytes,
        "model hash or size",
    )?;
    require(
        model.spdx_license == pinned.spdx_license
            && ALLOWED_MODEL_LICENSES.contains(&model.spdx_license.as_str()),
        "model licence",
    )?;
    let llama = &manifest.llama_cpp;
    require(
        llama.version == model_pins.llama_cpp.version
            && llama.commit == model_pins.llama_cpp.commit,
        "llama.cpp version or commit",
    )?;
    require(
        llama.spdx_license == model_pins.llama_cpp.spdx_license
            && ALLOWED_MODEL_LICENSES.contains(&llama.spdx_license.as_str()),
        "llama.cpp licence",
    )
}

/// Checks the recorded `llama-server` launch and the weights drive against the recipe.
fn check_launch(
    manifest: &ModelImageManifest,
    settings: &LlamaServerSettings,
) -> Result<(), ImageError> {
    let server = &manifest.llama_server;
    require(server.argv == settings.argv(), "llama-server arguments")?;
    require(
        server.uid == LLAMA_SERVER_UID && server.gid == LLAMA_SERVER_UID,
        "llama-server user",
    )?;
    require(
        server.parallel == settings.parallel,
        "llama-server slot count",
    )?;
    require(
        manifest.weights.read_only && manifest.weights.mount_point == WEIGHTS_MOUNT_POINT,
        "weights drive mount",
    )
}

/// Verifies a model image directory (see the module documentation).
///
/// # Errors
///
/// Returns the first [`ImageError`] found: a missing or malformed manifest, a version, pins,
/// model, licence, argument or protocol mismatch, an unknown architecture, a missing file or a
/// hash mismatch.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::{
///     model_manifest::{ModelImageExpectations, verify_model_image},
///     model_pins::{LlamaServerSettings, ModelPins, bundled_model_pins_sha256},
///     pins::{ArtifactPins, bundled_pins_sha256},
/// };
///
/// let pins = ArtifactPins::bundled()?;
/// let model_pins = ModelPins::bundled()?;
/// let expectations = ModelImageExpectations {
///     pins: &pins,
///     pins_sha256: bundled_pins_sha256(),
///     model_pins: &model_pins,
///     model_pins_sha256: bundled_model_pins_sha256(),
///     settings: LlamaServerSettings::bundled()?,
///     protocol_version: 2,
/// };
/// assert!(verify_model_image(std::path::Path::new("/nowhere"), &expectations).is_err());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
pub fn verify_model_image(
    image_dir: &Path,
    expected: &ModelImageExpectations<'_>,
) -> Result<VerifiedModelImage, ImageError> {
    let manifest = ModelImageManifest::load(image_dir)?;
    if manifest.firecracker_version != expected.pins.firecracker.version {
        return Err(ImageError::FirecrackerVersionMismatch {
            expected: expected.pins.firecracker.version.clone(),
            found: manifest.firecracker_version,
        });
    }
    if manifest.pins_sha256 != expected.pins_sha256 {
        return Err(ImageError::BuiltFromOtherPins);
    }
    require(
        manifest.model_pins_sha256 == expected.model_pins_sha256,
        "model pins",
    )?;
    if manifest.agent.protocol_version != expected.protocol_version {
        return Err(ImageError::ProtocolMismatch {
            expected: expected.protocol_version,
            found: manifest.agent.protocol_version,
        });
    }
    check_model_pins(&manifest, expected.model_pins)?;
    check_launch(&manifest, &expected.settings)?;
    let arch_pins =
        expected
            .pins
            .for_arch(&manifest.arch)
            .ok_or_else(|| ImageError::UnknownArch {
                arch: manifest.arch.clone(),
            })?;
    require(manifest.kernel.sha256 == arch_pins.kernel.sha256, "kernel")?;
    let kernel_path = image_dir.join(KERNEL_FILE);
    let rootfs_path = image_dir.join(ROOTFS_FILE);
    let weights_path = image_dir.join(WEIGHTS_FILE);
    check_file_hash(KERNEL_FILE, &kernel_path, &manifest.kernel.sha256)?;
    check_file_hash(ROOTFS_FILE, &rootfs_path, &manifest.rootfs.sha256)?;
    check_file_hash(WEIGHTS_FILE, &weights_path, &manifest.weights.sha256)?;
    Ok(VerifiedModelImage {
        image_dir: image_dir.to_path_buf(),
        kernel_path,
        rootfs_path,
        weights_path,
        agent_sessions: manifest.llama_server.parallel,
        manifest,
    })
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;

    use super::*;
    use crate::images::{
        sha256::sha256_bytes,
        testing::{Bundled, bundled_with_stand_in_kernel, good_model_manifest, write_model_image},
    };

    fn image_with(adjust: impl FnOnce(&mut ModelImageManifest)) -> (Bundled, TempDir) {
        let bundled = bundled_with_stand_in_kernel();
        let mut manifest = good_model_manifest(&bundled, sha256_bytes(b"kernel"));
        adjust(&mut manifest);
        let dir = tempfile::tempdir().unwrap();
        write_model_image(dir.path(), &manifest);
        (bundled, dir)
    }

    fn verify_with(
        adjust: impl FnOnce(&mut ModelImageManifest),
    ) -> Result<VerifiedModelImage, ImageError> {
        let (bundled, dir) = image_with(adjust);
        verify_model_image(dir.path(), &bundled.expectations())
    }

    /// A change to a good manifest.
    type Adjust = fn(&mut ModelImageManifest);

    fn pin_mismatch(what: &'static str) -> ImageError {
        ImageError::PinMismatch {
            image: "model-server",
            what,
        }
    }

    #[test]
    fn verify_model_image_when_everything_matches_returns_paths_and_sessions() {
        let (bundled, dir) = image_with(|_| {});

        let image = verify_model_image(dir.path(), &bundled.expectations()).unwrap();

        assert_eq!(image.weights_path, dir.path().join("weights.ext4"));
        assert_eq!(image.kernel_path, dir.path().join("vmlinux"));
        assert_eq!(image.rootfs_path, dir.path().join("rootfs.ext4"));
        assert_eq!(image.image_dir, dir.path());
        assert_eq!(image.agent_sessions, 2);
        assert_eq!(image.manifest.kind, "model-server");
    }

    #[test]
    fn verify_model_image_when_the_manifest_is_missing_returns_missing() {
        let bundled = Bundled::load();
        let dir = tempfile::tempdir().unwrap();

        let error = verify_model_image(dir.path(), &bundled.expectations()).unwrap_err();

        assert!(matches!(error, ImageError::Missing { .. }));
    }

    #[test]
    fn load_when_kind_or_file_names_are_wrong_returns_malformed() {
        let cases: [fn(&mut ModelImageManifest); 4] = [
            |manifest| manifest.kind = "guest-agent".to_owned(),
            |manifest| manifest.format_version = 2,
            |manifest| manifest.rootfs.file = "../rootfs.ext4".to_owned(),
            |manifest| manifest.weights.file = "../weights.ext4".to_owned(),
        ];
        for adjust in cases {
            let error = verify_with(adjust).unwrap_err();

            assert!(matches!(error, ImageError::Malformed { .. }), "{error}");
        }
    }

    #[test]
    fn verify_model_image_built_from_other_pins_is_refused() {
        let firecracker = verify_with(|manifest| manifest.firecracker_version = "0.0.1".to_owned());
        let pins = verify_with(|manifest| manifest.pins_sha256 = sha256_bytes(b"other"));
        let model_pins =
            verify_with(|manifest| manifest.model_pins_sha256 = sha256_bytes(b"other"));

        assert!(matches!(
            firecracker.unwrap_err(),
            ImageError::FirecrackerVersionMismatch { .. }
        ));
        assert_eq!(pins.unwrap_err(), ImageError::BuiltFromOtherPins);
        assert_eq!(model_pins.unwrap_err(), pin_mismatch("model pins"));
    }

    #[test]
    fn verify_model_image_with_a_version_one_agent_is_refused() {
        let error = verify_with(|manifest| manifest.agent.protocol_version = 1).unwrap_err();

        assert!(matches!(
            error,
            ImageError::ProtocolMismatch { found: 1, .. }
        ));
    }

    #[test]
    fn verify_model_image_with_other_model_or_llama_cpp_is_refused() {
        let cases: [(Adjust, &str); 8] = [
            (
                |manifest| manifest.model.id = "other".to_owned(),
                "model ID, repository or revision",
            ),
            (
                |manifest| manifest.model.repository = "other".to_owned(),
                "model ID, repository or revision",
            ),
            (
                |manifest| manifest.model.revision = "other".to_owned(),
                "model ID, repository or revision",
            ),
            (
                |manifest| manifest.model.sha256 = sha256_bytes(b"x"),
                "model hash or size",
            ),
            (
                |manifest| manifest.model.size_bytes = 1,
                "model hash or size",
            ),
            (
                |manifest| manifest.llama_cpp.version = "9".to_owned(),
                "llama.cpp version or commit",
            ),
            (
                |manifest| manifest.llama_cpp.commit = "9".to_owned(),
                "llama.cpp version or commit",
            ),
            (
                |manifest| manifest.llama_cpp.spdx_license = "Apache-2.0".to_owned(),
                "llama.cpp licence",
            ),
        ];
        for (adjust, what) in cases {
            let error = verify_with(adjust).unwrap_err();

            assert_eq!(error, pin_mismatch(what));
            assert!(error.to_string().contains("rebuild it"));
        }
    }

    #[test]
    fn verify_model_image_with_a_licence_that_is_not_allowed_is_refused_even_when_pinned() {
        let (mut bundled, dir) = image_with(|manifest| {
            manifest.model.spdx_license = "GPL-3.0".to_owned();
            manifest.llama_cpp.spdx_license = "GPL-3.0".to_owned();
        });
        bundled.model_pins.model.spdx_license = "GPL-3.0".to_owned();

        let error = verify_model_image(dir.path(), &bundled.expectations()).unwrap_err();

        assert_eq!(error, pin_mismatch("model licence"));
        let other = verify_with(|manifest| manifest.model.spdx_license = "MIT".to_owned());
        assert_eq!(other.unwrap_err(), pin_mismatch("model licence"));
    }

    #[test]
    fn verify_model_image_with_a_llama_cpp_licence_not_allowed_is_refused_even_when_pinned() {
        let (mut bundled, dir) =
            image_with(|manifest| manifest.llama_cpp.spdx_license = "GPL-3.0".to_owned());
        bundled.model_pins.llama_cpp.spdx_license = "GPL-3.0".to_owned();

        let error = verify_model_image(dir.path(), &bundled.expectations()).unwrap_err();

        assert_eq!(error, pin_mismatch("llama.cpp licence"));
    }

    #[test]
    fn verify_model_image_with_other_launch_settings_is_refused() {
        let cases: [(Adjust, &str); 7] = [
            (
                |manifest| {
                    manifest
                        .llama_server
                        .argv
                        .push("--slot-save-path".to_owned());
                },
                "llama-server arguments",
            ),
            (
                |manifest| manifest.llama_server.uid = 0,
                "llama-server user",
            ),
            (
                |manifest| manifest.llama_server.gid = 0,
                "llama-server user",
            ),
            (
                |manifest| manifest.llama_server.parallel = 8,
                "llama-server slot count",
            ),
            (
                |manifest| manifest.weights.read_only = false,
                "weights drive mount",
            ),
            (
                |manifest| manifest.weights.mount_point = "/".to_owned(),
                "weights drive mount",
            ),
            (
                |manifest| manifest.kernel.sha256 = sha256_bytes(b"other kernel"),
                "kernel",
            ),
        ];
        for (adjust, what) in cases {
            let error = verify_with(adjust).unwrap_err();

            assert_eq!(error, pin_mismatch(what));
        }
    }

    #[test]
    fn verify_model_image_for_an_unknown_arch_is_refused() {
        let error = verify_with(|manifest| manifest.arch = "riscv64".to_owned()).unwrap_err();

        assert_eq!(
            error,
            ImageError::UnknownArch {
                arch: "riscv64".to_owned()
            }
        );
        assert!(error.to_string().contains("x86_64 or aarch64"));
    }

    #[test]
    fn verify_model_image_with_a_changed_file_returns_hash_mismatch_naming_it() {
        for file in ["vmlinux", "rootfs.ext4", "weights.ext4"] {
            let (bundled, dir) = image_with(|_| {});
            std::fs::write(dir.path().join(file), b"tampered").unwrap();

            let error = verify_model_image(dir.path(), &bundled.expectations()).unwrap_err();

            assert_eq!(
                error,
                ImageError::HashMismatch {
                    file: file.to_owned()
                }
            );
        }
    }
}
