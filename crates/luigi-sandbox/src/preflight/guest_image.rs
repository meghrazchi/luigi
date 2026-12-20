//! Doctor check `guest-image`: the image is built and matches its recorded hashes and the pins.

use std::path::Path;

use super::report::{CheckId, CheckStatus, PreflightCheck};
use crate::images::manifest::{ImageError, VerifiedImage};

const REQUIREMENT: &str = "A verified guest image for sandbox runs.";

/// Turns the result of verifying the guest image into a check.
///
/// # Examples
///
/// ```
/// use std::path::{Path, PathBuf};
/// use luigi_sandbox::images::manifest::ImageError;
/// use luigi_sandbox::preflight::{guest_image::evaluate_guest_image, report::CheckStatus};
/// let missing = Err(ImageError::Missing { path: PathBuf::from("/srv/luigi/images/x/guest-image.json") });
/// let check = evaluate_guest_image(&missing, Path::new("/srv/luigi/images/x"), "linux");
/// assert_eq!(check.status, CheckStatus::Warn);
/// assert_eq!(check.summary, "guest image not found in /srv/luigi/images/x");
/// ```
#[must_use]
pub fn evaluate_guest_image(
    result: &Result<VerifiedImage, ImageError>,
    image_dir: &Path,
    host_os: &str,
) -> PreflightCheck {
    let id = CheckId::GuestImage;
    if host_os != "linux" {
        return PreflightCheck::problem(
            id,
            CheckStatus::Warn,
            "not checked: sandbox runs need Linux",
            "Linux with KVM for sandbox runs.",
            "Nothing to do on this host. Use a Linux host for sandbox runs.",
        );
    }
    let dir = image_dir.display();
    let problem = |status: CheckStatus, summary: String, fix: &str| {
        PreflightCheck::problem(id, status, summary, REQUIREMENT, fix)
    };
    match result {
        Ok(image) => PreflightCheck::pass(
            id,
            format!("guest image {} verified", image.manifest.image_name),
        ),
        Err(ImageError::Missing { .. }) => problem(
            CheckStatus::Warn,
            format!("guest image not found in {dir}"),
            "Build it with sandbox-images/build-guest-image.py or set LUIGI_GUEST_IMAGE_DIR.",
        ),
        Err(ImageError::HashMismatch { file }) => problem(
            CheckStatus::Fail,
            format!("guest image file {file} does not match its recorded hash"),
            "Rebuild the image. Do not run sandbox tests with this one.",
        ),
        Err(
            ImageError::BuiltFromOtherPins
            | ImageError::FirecrackerVersionMismatch { .. }
            | ImageError::ProtocolMismatch { .. }
            | ImageError::PinMismatch { .. }
            | ImageError::UnknownArch { .. }
            | ImageError::ModelPins(_),
        ) => problem(
            CheckStatus::Fail,
            "guest image was built for another Luigi version".to_owned(),
            "Rebuild the image with this version.",
        ),
        Err(
            ImageError::Malformed { .. }
            | ImageError::Unreadable { .. }
            | ImageError::WrongImage { .. }
            | ImageError::NotInCatalog { .. },
        ) => problem(
            CheckStatus::Fail,
            format!("guest image record in {dir} cannot be read"),
            "Rebuild the image.",
        ),
    }
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::*;
    use crate::images::{
        manifest::{GuestImageManifest, ManifestAgent, ManifestFile},
        pins::bundled_pins_sha256,
        sha256::sha256_bytes,
    };

    const DIR: &str = "/srv/luigi/images/luigi-guest-agent";

    fn check_of(result: &Result<VerifiedImage, ImageError>, host_os: &str) -> PreflightCheck {
        evaluate_guest_image(result, Path::new(DIR), host_os)
    }

    fn verified_image() -> VerifiedImage {
        let file = |name: &str| ManifestFile {
            file: name.to_owned(),
            sha256: sha256_bytes(name.as_bytes()),
        };
        VerifiedImage {
            image_dir: PathBuf::from(DIR),
            kernel_path: PathBuf::from(DIR).join("vmlinux"),
            rootfs_path: PathBuf::from(DIR).join("rootfs.ext4"),
            manifest: GuestImageManifest {
                format_version: 1,
                image_name: "luigi-guest-agent".to_owned(),
                arch: "x86_64".to_owned(),
                firecracker_version: "1.18.0".to_owned(),
                pins_sha256: bundled_pins_sha256(),
                kernel: file("vmlinux"),
                rootfs: file("rootfs.ext4"),
                agent: ManifestAgent {
                    sha256: sha256_bytes(b"agent"),
                    protocol_version: luigi_guest_agent::protocol::messages::PROTOCOL_VERSION,
                },
            },
        }
    }

    fn path() -> PathBuf {
        PathBuf::from(DIR).join("guest-image.json")
    }

    #[test]
    fn evaluate_guest_image_when_verified_passes_with_the_image_name() {
        let check = check_of(&Ok(verified_image()), "linux");
        assert_eq!(check.status, CheckStatus::Pass);
        assert_eq!(check.summary, "guest image luigi-guest-agent verified");
        assert_eq!(check.fix, None);
    }

    #[test]
    fn evaluate_guest_image_when_missing_warns_with_the_build_hint() {
        let check = check_of(&Err(ImageError::Missing { path: path() }), "linux");
        assert_eq!(check.status, CheckStatus::Warn);
        assert_eq!(
            check.summary,
            "guest image not found in /srv/luigi/images/luigi-guest-agent"
        );
        assert_eq!(check.requirement.as_deref(), Some(REQUIREMENT));
        assert_eq!(
            check.fix.as_deref(),
            Some("Build it with sandbox-images/build-guest-image.py or set LUIGI_GUEST_IMAGE_DIR.")
        );
    }

    #[test]
    fn evaluate_guest_image_when_hash_differs_fails_and_names_the_file() {
        let error = ImageError::HashMismatch {
            file: "rootfs.ext4".to_owned(),
        };
        let check = check_of(&Err(error), "linux");
        assert_eq!(check.status, CheckStatus::Fail);
        assert_eq!(
            check.summary,
            "guest image file rootfs.ext4 does not match its recorded hash"
        );
        assert_eq!(
            check.fix.as_deref(),
            Some("Rebuild the image. Do not run sandbox tests with this one.")
        );
    }

    #[test]
    fn evaluate_guest_image_when_built_for_another_version_fails() {
        let errors = [
            ImageError::BuiltFromOtherPins,
            ImageError::FirecrackerVersionMismatch {
                expected: "1.18.0".to_owned(),
                found: "1.2.3".to_owned(),
            },
            ImageError::ProtocolMismatch {
                expected: 2,
                found: 1,
            },
        ];
        for error in errors {
            let check = check_of(&Err(error), "linux");
            assert_eq!(check.status, CheckStatus::Fail);
            assert_eq!(
                check.summary,
                "guest image was built for another Luigi version"
            );
            assert_eq!(
                check.fix.as_deref(),
                Some("Rebuild the image with this version.")
            );
        }
    }

    #[test]
    fn evaluate_guest_image_when_record_cannot_be_read_fails() {
        let errors = [
            ImageError::Malformed {
                path: path(),
                message: "bad".to_owned(),
            },
            ImageError::Unreadable {
                path: path(),
                message: "denied".to_owned(),
            },
        ];
        for error in errors {
            let check = check_of(&Err(error), "linux");
            assert_eq!(check.status, CheckStatus::Fail);
            assert_eq!(
                check.summary,
                "guest image record in /srv/luigi/images/luigi-guest-agent cannot be read"
            );
            assert_eq!(check.fix.as_deref(), Some("Rebuild the image."));
        }
    }

    #[test]
    fn evaluate_guest_image_when_host_is_not_linux_warns_without_looking_at_the_result() {
        let check = check_of(&Ok(verified_image()), "macos");
        assert_eq!(check.status, CheckStatus::Warn);
        assert_eq!(check.summary, "not checked: sandbox runs need Linux");
        assert_eq!(
            check.requirement.as_deref(),
            Some("Linux with KVM for sandbox runs.")
        );
        assert_eq!(
            check.fix.as_deref(),
            Some("Nothing to do on this host. Use a Linux host for sandbox runs.")
        );
    }
}
