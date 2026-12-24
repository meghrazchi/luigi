//! The guest image catalog: which verified image each guest boots (ADR-0068 e).
//!
//! Three images exist: the probe image (`guest-image.json`, ADR-0054), the AI guest
//! (`guest-image.json` named `luigi-ai-guest`, built from `sandbox-images/ai-guest/`) and the
//! model image (`model-image.json`, ADR-0069). The probe image is required, as before; the
//! other two are verified when their directory exists, and a route to one that is missing or
//! does not verify fails with the verification error, so a mismatching image never boots.

use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use luigi_core::execution::guest_routing::GuestImage;

use super::{
    manifest::{ImageError, VerifiedImage, verify_guest_image},
    model_manifest::{ModelImageExpectations, VerifiedModelImage, verify_model_image},
    model_pins::{LlamaServerSettings, ModelPins, ModelPinsError, bundled_model_pins_sha256},
    pins::{ArtifactPins, bundled_pins_sha256},
    sha256::Sha256Digest,
};
use crate::host::sandbox_config::SandboxConfig;

/// The `image_name` an AI guest image records in its `guest-image.json`.
pub const AI_GUEST_IMAGE_NAME: &str = "luigi-ai-guest";

/// What a guest boots: a kernel, a read-only root file system and, for the model image, one
/// read-only data drive.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::guest_routing::GuestImage;
/// use luigi_sandbox::images::catalog::BootImage;
///
/// let boot = BootImage::new(GuestImage::Probe, "/img/vmlinux".into(), "/img/rootfs.ext4".into());
/// assert!(boot.read_only_data_drive.is_none());
/// assert_eq!(boot.agent_sessions, 1);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootImage {
    /// Which image this is.
    pub image: GuestImage,
    /// Path of the kernel.
    pub kernel_path: PathBuf,
    /// Path of the root file system (always attached read-only).
    pub rootfs_path: PathBuf,
    /// Path of the data drive (always attached read-only), for the model image only.
    pub read_only_data_drive: Option<PathBuf>,
    /// The agent sessions the guest serves: 1, or N for the model guest.
    pub agent_sessions: u8,
    /// The SHA-256 of the agent binary from the image manifest, for a verified probe or AI
    /// guest image. The gVisor backend runs that binary from the image folder (ADR-0079 d).
    pub agent_sha256: Option<Sha256Digest>,
}

impl BootImage {
    /// A boot image without a data drive and with one agent session.
    ///
    /// # Examples
    ///
    /// See [`BootImage`].
    #[must_use]
    pub const fn new(image: GuestImage, kernel_path: PathBuf, rootfs_path: PathBuf) -> Self {
        Self {
            image,
            kernel_path,
            rootfs_path,
            read_only_data_drive: None,
            agent_sessions: 1,
            agent_sha256: None,
        }
    }

    /// The boot image of a verified probe or AI guest image.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::guest_routing::GuestImage;
    /// use luigi_sandbox::images::{catalog::BootImage, manifest::VerifiedImage};
    ///
    /// fn boot(image: VerifiedImage) -> BootImage {
    ///     BootImage::from_guest_image(GuestImage::AiGuest, image)
    /// }
    /// # let _ = boot;
    /// ```
    #[must_use]
    pub fn from_guest_image(image: GuestImage, verified: VerifiedImage) -> Self {
        Self {
            agent_sha256: Some(verified.manifest.agent.sha256),
            ..Self::new(image, verified.kernel_path, verified.rootfs_path)
        }
    }

    /// The boot image of a verified model image: its weights drive and its N sessions.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::images::{catalog::BootImage, model_manifest::VerifiedModelImage};
    ///
    /// fn boot(image: VerifiedModelImage) -> BootImage {
    ///     BootImage::from_model_image(image)
    /// }
    /// # let _ = boot;
    /// ```
    #[must_use]
    pub fn from_model_image(verified: VerifiedModelImage) -> Self {
        Self {
            read_only_data_drive: Some(verified.weights_path),
            agent_sessions: verified.agent_sessions,
            ..Self::new(
                GuestImage::ModelServer,
                verified.kernel_path,
                verified.rootfs_path,
            )
        }
    }
}

/// The image directories of a host.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::{host::sandbox_config::SandboxConfig, images::catalog::ImageDirs};
///
/// let config = SandboxConfig::from_lookup(&|_| None, 1000, 1000)?;
/// let dirs = ImageDirs::from_config(&config);
/// assert!(dirs.model.ends_with("luigi-model-server"));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageDirs {
    /// The probe image.
    pub probe: PathBuf,
    /// The AI guest image.
    pub ai_guest: PathBuf,
    /// The model image.
    pub model: PathBuf,
}

impl ImageDirs {
    /// The directories of a host configuration.
    ///
    /// # Examples
    ///
    /// See [`ImageDirs`].
    #[must_use]
    pub fn from_config(config: &SandboxConfig) -> Self {
        Self {
            probe: config.guest_image_dir.clone(),
            ai_guest: config.ai_guest_image_dir.clone(),
            model: config.model_image_dir.clone(),
        }
    }
}

/// What the catalog checks images against.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::{
///     catalog::CatalogExpectations,
///     model_pins::{LlamaServerSettings, ModelPins},
///     pins::{ArtifactPins, bundled_pins_sha256},
/// };
///
/// let pins = ArtifactPins::bundled()?;
/// let expectations = CatalogExpectations {
///     pins: &pins,
///     pins_sha256: bundled_pins_sha256(),
///     protocol_version: 2,
///     model_pins: ModelPins::bundled(),
///     settings: LlamaServerSettings::bundled(),
/// };
/// assert_eq!(expectations.protocol_version, 2);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone)]
pub struct CatalogExpectations<'pins> {
    /// The bundled artifact pins.
    pub pins: &'pins ArtifactPins,
    /// Their SHA-256.
    pub pins_sha256: Sha256Digest,
    /// The guest protocol version this Luigi speaks.
    pub protocol_version: u16,
    /// The bundled model pins (only the model image needs them).
    pub model_pins: Result<ModelPins, ModelPinsError>,
    /// The bundled `llama-server` settings (only the model image needs them).
    pub settings: Result<LlamaServerSettings, ModelPinsError>,
}

impl<'pins> CatalogExpectations<'pins> {
    /// The expectations of this build of Luigi: the bundled pins, model pins and recipe.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::images::{catalog::CatalogExpectations, pins::ArtifactPins};
    ///
    /// let pins = ArtifactPins::bundled()?;
    /// assert!(CatalogExpectations::bundled(&pins, 2).model_pins.is_ok());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn bundled(pins: &'pins ArtifactPins, protocol_version: u16) -> Self {
        Self {
            pins,
            pins_sha256: bundled_pins_sha256(),
            protocol_version,
            model_pins: ModelPins::bundled(),
            settings: LlamaServerSettings::bundled(),
        }
    }
}

/// The verified boot image of each guest image, or why it cannot boot.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::guest_routing::GuestImage;
/// use luigi_sandbox::images::catalog::{BootImage, ImageCatalog};
///
/// let probe = BootImage::new(GuestImage::Probe, "/k".into(), "/r".into());
/// let catalog = ImageCatalog::with_probe(probe.clone());
/// assert_eq!(catalog.image(GuestImage::Probe), Ok(&probe));
/// assert!(catalog.image(GuestImage::ModelServer).is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ImageCatalog {
    entries: BTreeMap<GuestImage, Result<BootImage, ImageError>>,
}

impl ImageCatalog {
    /// A catalog with only the probe image.
    ///
    /// # Examples
    ///
    /// See [`ImageCatalog`].
    #[must_use]
    pub fn with_probe(probe: BootImage) -> Self {
        Self {
            entries: BTreeMap::from([(GuestImage::Probe, Ok(probe))]),
        }
    }

    /// Adds (or replaces) the entry of one image.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::guest_routing::GuestImage;
    /// use luigi_sandbox::images::catalog::{BootImage, ImageCatalog};
    ///
    /// let ai = BootImage::new(GuestImage::AiGuest, "/k".into(), "/r".into());
    /// let catalog = ImageCatalog::with_probe(BootImage::new(GuestImage::Probe, "/k".into(), "/r".into()))
    ///     .with_entry(GuestImage::AiGuest, Ok(ai.clone()));
    /// assert_eq!(catalog.image(GuestImage::AiGuest), Ok(&ai));
    /// ```
    #[must_use]
    pub fn with_entry(mut self, image: GuestImage, entry: Result<BootImage, ImageError>) -> Self {
        self.entries.insert(image, entry);
        self
    }

    /// The boot image of `image`.
    ///
    /// # Errors
    ///
    /// Returns the image's verification error, or [`ImageError::NotInCatalog`] when it was never
    /// checked.
    ///
    /// # Examples
    ///
    /// See [`ImageCatalog`].
    pub fn image(&self, image: GuestImage) -> Result<&BootImage, ImageError> {
        match self.entries.get(&image) {
            Some(Ok(boot)) => Ok(boot),
            Some(Err(error)) => Err(error.clone()),
            None => Err(ImageError::NotInCatalog {
                image: image.as_str(),
            }),
        }
    }

    /// Verifies the images of a host: the probe image must verify; the AI guest and model images
    /// are verified when their directory exists, and recorded as not available otherwise.
    ///
    /// # Errors
    ///
    /// Returns the probe image's [`ImageError`] when it does not verify.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::images::{
    ///     catalog::{CatalogExpectations, ImageCatalog, ImageDirs},
    ///     pins::ArtifactPins,
    /// };
    ///
    /// let pins = ArtifactPins::bundled()?;
    /// let expectations = CatalogExpectations::bundled(&pins, 2);
    /// let dirs = ImageDirs { probe: "/nowhere/p".into(), ai_guest: "/nowhere/a".into(), model: "/nowhere/m".into() };
    /// assert!(ImageCatalog::verify(&dirs, &expectations).is_err());
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn verify(
        dirs: &ImageDirs,
        expected: &CatalogExpectations<'_>,
    ) -> Result<Self, ImageError> {
        let probe = verify_named(
            &dirs.probe,
            expected,
            &expected.pins.guest_image.name,
            GuestImage::Probe,
        )?;
        let optional = OptionalImages::verify(dirs, expected);
        Ok(Self::with_probe(probe)
            .with_entry(GuestImage::AiGuest, optional.ai_guest)
            .with_entry(GuestImage::ModelServer, optional.model))
    }
}

/// The verification results of the AI guest and model images, which a host may lack.
///
/// An image whose directory does not exist is [`ImageError::NotInCatalog`]. `luigi doctor`
/// shows them, and the catalog keeps them.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::{
///     catalog::{CatalogExpectations, ImageDirs, OptionalImages},
///     manifest::ImageError,
///     pins::ArtifactPins,
/// };
///
/// let pins = ArtifactPins::bundled()?;
/// let dirs = ImageDirs { probe: "/nowhere/p".into(), ai_guest: "/nowhere/a".into(), model: "/nowhere/m".into() };
/// let images = OptionalImages::verify(&dirs, &CatalogExpectations::bundled(&pins, 2));
/// assert_eq!(images.ai_guest, Err(ImageError::NotInCatalog { image: "ai-guest" }));
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OptionalImages {
    /// The AI guest image.
    pub ai_guest: Result<BootImage, ImageError>,
    /// The model image.
    pub model: Result<BootImage, ImageError>,
}

impl OptionalImages {
    /// Verifies the AI guest and model images whose directories exist.
    ///
    /// # Examples
    ///
    /// See [`OptionalImages`].
    #[must_use]
    pub fn verify(dirs: &ImageDirs, expected: &CatalogExpectations<'_>) -> Self {
        let ai_guest = present(&dirs.ai_guest, GuestImage::AiGuest).and_then(|()| {
            verify_named(
                &dirs.ai_guest,
                expected,
                AI_GUEST_IMAGE_NAME,
                GuestImage::AiGuest,
            )
        });
        let model = present(&dirs.model, GuestImage::ModelServer)
            .and_then(|()| verify_bundled_model(&dirs.model, expected));
        Self { ai_guest, model }
    }
}

/// [`ImageError::NotInCatalog`] when the image directory does not exist.
fn present(dir: &Path, image: GuestImage) -> Result<(), ImageError> {
    if dir.is_dir() {
        Ok(())
    } else {
        Err(ImageError::NotInCatalog {
            image: image.as_str(),
        })
    }
}

/// Verifies a `guest-image.json` image and checks its name.
fn verify_named(
    dir: &Path,
    expected: &CatalogExpectations<'_>,
    name: &str,
    image: GuestImage,
) -> Result<BootImage, ImageError> {
    let verified = verify_guest_image(
        dir,
        expected.pins,
        &expected.pins_sha256,
        expected.protocol_version,
    )?;
    if verified.manifest.image_name != name {
        return Err(ImageError::WrongImage {
            expected: name.to_owned(),
            found: verified.manifest.image_name,
        });
    }
    Ok(BootImage::from_guest_image(image, verified))
}

/// Verifies a model image against the bundled model pins and recipe.
fn verify_bundled_model(
    dir: &Path,
    expected: &CatalogExpectations<'_>,
) -> Result<BootImage, ImageError> {
    let model_pins = expected.model_pins.clone()?;
    let settings = expected.settings.clone()?;
    verify_model_image(
        dir,
        &ModelImageExpectations {
            pins: expected.pins,
            pins_sha256: expected.pins_sha256,
            model_pins: &model_pins,
            model_pins_sha256: bundled_model_pins_sha256(),
            settings,
            protocol_version: expected.protocol_version,
        },
    )
    .map(BootImage::from_model_image)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use luigi_core::execution::guest_routing::GuestImage;
    use tempfile::TempDir;

    use super::*;
    use crate::images::{
        manifest::{GuestImageManifest, MANIFEST_FILE, ManifestAgent, ManifestFile},
        model_pins::ModelPinsError,
        sha256::sha256_bytes,
        testing::{bundled_with_stand_in_kernel, good_model_manifest, write_model_image},
    };

    const PROTOCOL: u16 = luigi_guest_agent::protocol::messages::PROTOCOL_VERSION;

    fn write_guest_image(dir: &Path, pins: &ArtifactPins, name: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join("vmlinux"), b"kernel").unwrap();
        std::fs::write(dir.join("rootfs.ext4"), b"rootfs").unwrap();
        let manifest = GuestImageManifest {
            format_version: 1,
            image_name: name.to_owned(),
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
        };
        std::fs::write(
            dir.join(MANIFEST_FILE),
            serde_json::to_string(&manifest).unwrap(),
        )
        .unwrap();
    }

    fn dirs_in(root: &TempDir) -> ImageDirs {
        ImageDirs {
            probe: root.path().join("probe"),
            ai_guest: root.path().join("ai"),
            model: root.path().join("model"),
        }
    }

    fn verify(dirs: &ImageDirs, pins: &ArtifactPins) -> Result<ImageCatalog, ImageError> {
        ImageCatalog::verify(dirs, &CatalogExpectations::bundled(pins, PROTOCOL))
    }

    #[test]
    fn verify_with_only_the_probe_image_marks_the_others_not_available() {
        let root = tempfile::tempdir().unwrap();
        let dirs = dirs_in(&root);
        let pins = ArtifactPins::bundled().unwrap();
        write_guest_image(&dirs.probe, &pins, "luigi-guest-agent");

        let catalog = verify(&dirs, &pins).unwrap();

        let probe = catalog.image(GuestImage::Probe).unwrap();
        assert_eq!(probe.kernel_path, dirs.probe.join("vmlinux"));
        assert_eq!(probe.rootfs_path, dirs.probe.join("rootfs.ext4"));
        assert_eq!(probe.read_only_data_drive, None);
        for image in [GuestImage::AiGuest, GuestImage::ModelServer] {
            let error = catalog.image(image).unwrap_err();
            assert_eq!(
                error,
                ImageError::NotInCatalog {
                    image: image.as_str()
                }
            );
            assert!(error.to_string().contains("build-guest-image.py"));
        }
    }

    #[test]
    fn verify_with_all_three_images_gives_each_its_boot_image() {
        let root = tempfile::tempdir().unwrap();
        let dirs = dirs_in(&root);
        let bundled = bundled_with_stand_in_kernel();
        write_guest_image(&dirs.probe, &bundled.pins, "luigi-guest-agent");
        write_guest_image(&dirs.ai_guest, &bundled.pins, "luigi-ai-guest");
        std::fs::create_dir_all(&dirs.model).unwrap();
        write_model_image(
            &dirs.model,
            &good_model_manifest(&bundled, sha256_bytes(b"kernel")),
        );

        let catalog = verify(&dirs, &bundled.pins).unwrap();

        let ai_guest = catalog.image(GuestImage::AiGuest).unwrap();
        assert_eq!(ai_guest.image, GuestImage::AiGuest);
        assert_eq!(ai_guest.rootfs_path, dirs.ai_guest.join("rootfs.ext4"));
        let model = catalog.image(GuestImage::ModelServer).unwrap();
        assert_eq!(
            model.read_only_data_drive,
            Some(dirs.model.join("weights.ext4"))
        );
        assert_eq!(model.agent_sessions, 2);
    }

    #[test]
    fn verify_when_the_probe_image_is_missing_fails() {
        let root = tempfile::tempdir().unwrap();
        let pins = ArtifactPins::bundled().unwrap();

        let error = verify(&dirs_in(&root), &pins).unwrap_err();

        assert!(matches!(error, ImageError::Missing { .. }));
    }

    #[test]
    fn verify_when_a_directory_holds_another_image_refuses_that_image() {
        let root = tempfile::tempdir().unwrap();
        let dirs = dirs_in(&root);
        let pins = ArtifactPins::bundled().unwrap();
        write_guest_image(&dirs.probe, &pins, "luigi-ai-guest");
        let probe_error = verify(&dirs, &pins).unwrap_err();
        write_guest_image(&dirs.probe, &pins, "luigi-guest-agent");
        write_guest_image(&dirs.ai_guest, &pins, "luigi-guest-agent");

        let catalog = verify(&dirs, &pins).unwrap();

        assert_eq!(
            probe_error,
            ImageError::WrongImage {
                expected: "luigi-guest-agent".to_owned(),
                found: "luigi-ai-guest".to_owned()
            }
        );
        let ai_error = catalog.image(GuestImage::AiGuest).unwrap_err();
        assert!(
            ai_error
                .to_string()
                .contains("'luigi-ai-guest' is expected")
        );
    }

    #[test]
    fn verify_when_the_model_or_ai_image_does_not_verify_records_the_reason() {
        let root = tempfile::tempdir().unwrap();
        let dirs = dirs_in(&root);
        let pins = ArtifactPins::bundled().unwrap();
        write_guest_image(&dirs.probe, &pins, "luigi-guest-agent");
        std::fs::create_dir_all(&dirs.model).unwrap();
        std::fs::create_dir_all(&dirs.ai_guest).unwrap();

        let catalog = verify(&dirs, &pins).unwrap();

        for image in [GuestImage::ModelServer, GuestImage::AiGuest] {
            assert!(matches!(
                catalog.image(image),
                Err(ImageError::Missing { .. })
            ));
        }
    }

    #[test]
    fn verify_when_the_bundled_model_pins_or_recipe_are_broken_refuses_the_model_image() {
        let root = tempfile::tempdir().unwrap();
        let dirs = dirs_in(&root);
        let bundled = bundled_with_stand_in_kernel();
        write_guest_image(&dirs.probe, &bundled.pins, "luigi-guest-agent");
        std::fs::create_dir_all(&dirs.model).unwrap();
        write_model_image(
            &dirs.model,
            &good_model_manifest(&bundled, sha256_bytes(b"kernel")),
        );
        let broken = ModelPinsError::InvalidSettings {
            message: "threads is 8".to_owned(),
        };
        let mut no_pins = CatalogExpectations::bundled(&bundled.pins, PROTOCOL);
        no_pins.model_pins = Err(broken.clone());
        let mut no_settings = CatalogExpectations::bundled(&bundled.pins, PROTOCOL);
        no_settings.settings = Err(broken.clone());

        for expectations in [no_pins, no_settings] {
            let catalog = ImageCatalog::verify(&dirs, &expectations).unwrap();

            let error = catalog.image(GuestImage::ModelServer).unwrap_err();
            assert_eq!(error, ImageError::ModelPins(broken.clone()));
            assert!(error.to_string().contains("threads is 8"));
        }
    }

    #[test]
    fn image_of_an_image_never_checked_is_not_in_the_catalog() {
        let catalog = ImageCatalog::with_probe(BootImage::new(
            GuestImage::Probe,
            PathBuf::from("/k"),
            PathBuf::from("/r"),
        ));

        let error = catalog.image(GuestImage::ModelServer).unwrap_err();

        assert_eq!(
            error,
            ImageError::NotInCatalog {
                image: "model-server"
            }
        );
    }

    #[test]
    fn image_dirs_from_config_copies_the_three_directories() {
        let config = SandboxConfig::from_lookup(
            &|name| (name == "LUIGI_AI_GUEST_IMAGE_DIR").then(|| "/ai".to_owned()),
            1000,
            1000,
        )
        .unwrap();

        let dirs = ImageDirs::from_config(&config);

        assert_eq!(dirs.probe, config.guest_image_dir);
        assert_eq!(dirs.ai_guest, PathBuf::from("/ai"));
        assert_eq!(dirs.model, config.model_image_dir);
    }
}
