//! A valid model image on disk, for the tests of the image modules.

use std::path::Path;

use super::{
    manifest::{KERNEL_FILE, ManifestAgent, ManifestFile, ROOTFS_FILE},
    model_manifest::{
        MODEL_MANIFEST_FILE, ManifestLlamaCpp, ManifestLlamaServer, ManifestModel, ManifestWeights,
        ModelImageExpectations, ModelImageManifest, WEIGHTS_FILE,
    },
    model_pins::{LlamaServerSettings, ModelPins},
    pins::ArtifactPins,
    sha256::Sha256Digest,
};
use crate::images::{
    model_pins::bundled_model_pins_sha256,
    pins::bundled_pins_sha256,
    sha256::{sha256_bytes, sha256_file},
};

/// The bundled pins, model pins and settings.
pub(super) struct Bundled {
    pub(super) pins: ArtifactPins,
    pub(super) model_pins: ModelPins,
    pub(super) settings: LlamaServerSettings,
}

impl Bundled {
    pub(super) fn load() -> Self {
        Self {
            pins: ArtifactPins::bundled().unwrap(),
            model_pins: ModelPins::bundled().unwrap(),
            settings: LlamaServerSettings::bundled().unwrap(),
        }
    }

    pub(super) fn expectations(&self) -> ModelImageExpectations<'_> {
        ModelImageExpectations {
            pins: &self.pins,
            pins_sha256: bundled_pins_sha256(),
            model_pins: &self.model_pins,
            model_pins_sha256: bundled_model_pins_sha256(),
            settings: self.settings,
            protocol_version: luigi_guest_agent::protocol::messages::PROTOCOL_VERSION,
        }
    }
}

/// A manifest that matches the bundled pins, recording `kernel_hash` for the kernel.
pub(super) fn good_model_manifest(
    bundled: &Bundled,
    kernel_hash: Sha256Digest,
) -> ModelImageManifest {
    let model = &bundled.model_pins.model;
    let llama = &bundled.model_pins.llama_cpp;
    ModelImageManifest {
        format_version: 1,
        kind: "model-server".to_owned(),
        image_name: "luigi-model-server".to_owned(),
        arch: "x86_64".to_owned(),
        firecracker_version: bundled.pins.firecracker.version.clone(),
        pins_sha256: bundled_pins_sha256(),
        model_pins_sha256: bundled_model_pins_sha256(),
        kernel: ManifestFile {
            file: KERNEL_FILE.to_owned(),
            sha256: kernel_hash,
        },
        rootfs: ManifestFile {
            file: ROOTFS_FILE.to_owned(),
            sha256: sha256_bytes(b"rootfs"),
        },
        weights: ManifestWeights {
            file: WEIGHTS_FILE.to_owned(),
            sha256: sha256_bytes(b"weights"),
            read_only: true,
            mount_point: "/models".to_owned(),
        },
        agent: ManifestAgent {
            sha256: sha256_bytes(b"agent"),
            protocol_version: luigi_guest_agent::protocol::messages::PROTOCOL_VERSION,
        },
        model: ManifestModel {
            id: model.id.clone(),
            repository: model.repository.clone(),
            revision: model.revision.clone(),
            sha256: model.sha256,
            size_bytes: model.size_bytes,
            spdx_license: model.spdx_license.clone(),
        },
        llama_cpp: ManifestLlamaCpp {
            version: llama.version.clone(),
            commit: llama.commit.clone(),
            spdx_license: llama.spdx_license.clone(),
            server_sha256: sha256_bytes(b"llama-server"),
        },
        llama_server: ManifestLlamaServer {
            argv: bundled.settings.argv(),
            uid: 65_534,
            gid: 65_534,
            parallel: bundled.settings.parallel,
        },
    }
}

/// Writes a model image with stand-in kernel, root file system and weights files.
pub(super) fn write_model_image(dir: &Path, manifest: &ModelImageManifest) {
    std::fs::write(dir.join(KERNEL_FILE), b"kernel").unwrap();
    std::fs::write(dir.join(ROOTFS_FILE), b"rootfs").unwrap();
    std::fs::write(dir.join(WEIGHTS_FILE), b"weights").unwrap();
    std::fs::write(
        dir.join(MODEL_MANIFEST_FILE),
        serde_json::to_string(manifest).unwrap(),
    )
    .unwrap();
    assert_eq!(
        sha256_file(&dir.join(KERNEL_FILE)).unwrap(),
        sha256_bytes(b"kernel")
    );
}

/// Pins whose `x86_64` kernel hash is the stand-in kernel's.
pub(super) fn bundled_with_stand_in_kernel() -> Bundled {
    let mut bundled = Bundled::load();
    bundled.pins.kernel.x86_64.sha256 = sha256_bytes(b"kernel");
    bundled
}
