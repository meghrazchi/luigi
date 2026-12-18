//! Doctor checks `ai-guest-image` and `model-image`: the images a host may lack, from the
//! image catalog's verification ([`OptionalImages`](crate::images::catalog::OptionalImages),
//! ADR-0068 e).
//!
//! Sandbox runs need the AI guest image: without it `luigi run` takes the loopback backend
//! (no VM isolation). Only `luigi run --model local` (Phase 2c-2) needs the model image. A
//! missing image is a warning; an image that exists but does not verify is a failure, because
//! it must never boot.

use std::path::Path;

use super::report::{CheckId, CheckStatus, PreflightCheck};
use crate::images::{catalog::BootImage, manifest::ImageError};

/// What one optional image check says about its image.
struct ImageWording {
    id: CheckId,
    /// The image as a sentence starts with it, such as "AI guest image".
    name: &'static str,
    requirement: &'static str,
    /// What a missing image means for runs.
    when_missing: &'static str,
    build_fix: &'static str,
}

const AI_GUEST: ImageWording = ImageWording {
    id: CheckId::AiGuestImage,
    name: "AI guest image",
    requirement: "A verified AI guest image, so the fixture apps run in Firecracker guests.",
    when_missing: "sandbox runs use loopback, no VM isolation",
    build_fix: "Build it with `sandbox-images/build-guest-image.py build --recipe ai-guest`, or set \
                LUIGI_AI_GUEST_IMAGE_DIR.",
};

const MODEL: ImageWording = ImageWording {
    id: CheckId::ModelImage,
    name: "model image",
    requirement: "A verified local model image, for `luigi run --model local` only.",
    when_missing: "only `--model local` needs it",
    build_fix: "Nothing to do unless you run the local model. Build it with \
                `sandbox-images/build-guest-image.py build --recipe model-server`, or set \
                LUIGI_MODEL_IMAGE_DIR.",
};

/// The check of one optional image.
fn evaluate(
    wording: &ImageWording,
    result: &Result<BootImage, ImageError>,
    image_dir: &Path,
    host_os: &str,
) -> PreflightCheck {
    let id = wording.id;
    let name = wording.name;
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
        PreflightCheck::problem(id, status, summary, wording.requirement, fix)
    };
    match result {
        Ok(_) => PreflightCheck::pass(id, format!("{name} verified")),
        Err(ImageError::NotInCatalog { .. } | ImageError::Missing { .. }) => problem(
            CheckStatus::Warn,
            format!("{name} not found in {dir} ({})", wording.when_missing),
            wording.build_fix,
        ),
        Err(ImageError::HashMismatch { file }) => problem(
            CheckStatus::Fail,
            format!("{name} file {file} does not match its recorded hash"),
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
            format!("{name} was built for another Luigi version"),
            "Rebuild the image with this version.",
        ),
        Err(ImageError::WrongImage { found, .. }) => problem(
            CheckStatus::Fail,
            format!("{dir} holds the image {found}, not the {name}"),
            wording.build_fix,
        ),
        Err(ImageError::Malformed { .. } | ImageError::Unreadable { .. }) => problem(
            CheckStatus::Fail,
            format!("{name} record in {dir} cannot be read"),
            "Rebuild the image.",
        ),
    }
}

/// Turns the AI guest image's verification into the `ai-guest-image` check.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use luigi_sandbox::images::manifest::ImageError;
/// use luigi_sandbox::preflight::{optional_images::evaluate_ai_guest_image, report::CheckStatus};
///
/// let missing = Err(ImageError::NotInCatalog { image: "ai-guest" });
/// let check = evaluate_ai_guest_image(&missing, Path::new("/srv/luigi/images/luigi-ai-guest"), "linux");
/// assert_eq!(check.status, CheckStatus::Warn);
/// assert_eq!(
///     check.summary,
///     "AI guest image not found in /srv/luigi/images/luigi-ai-guest \
///      (sandbox runs use loopback, no VM isolation)"
/// );
/// ```
#[must_use]
pub fn evaluate_ai_guest_image(
    result: &Result<BootImage, ImageError>,
    image_dir: &Path,
    host_os: &str,
) -> PreflightCheck {
    evaluate(&AI_GUEST, result, image_dir, host_os)
}

/// Turns the model image's verification into the `model-image` check.
///
/// # Examples
///
/// ```
/// use std::path::Path;
/// use luigi_sandbox::images::manifest::ImageError;
/// use luigi_sandbox::preflight::{optional_images::evaluate_model_image, report::CheckStatus};
///
/// let missing = Err(ImageError::NotInCatalog { image: "model-server" });
/// let check = evaluate_model_image(&missing, Path::new("/srv/luigi/images/luigi-model-server"), "linux");
/// assert_eq!(check.status, CheckStatus::Warn);
/// assert!(check.summary.ends_with("(only `--model local` needs it)"));
/// ```
#[must_use]
pub fn evaluate_model_image(
    result: &Result<BootImage, ImageError>,
    image_dir: &Path,
    host_os: &str,
) -> PreflightCheck {
    evaluate(&MODEL, result, image_dir, host_os)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use luigi_core::execution::guest_routing::GuestImage;

    use super::*;
    use crate::images::model_pins::ModelPinsError;

    const DIR: &str = "/srv/luigi/images/x";

    fn ai_guest(result: &Result<BootImage, ImageError>) -> PreflightCheck {
        evaluate_ai_guest_image(result, Path::new(DIR), "linux")
    }

    fn model(result: &Result<BootImage, ImageError>) -> PreflightCheck {
        evaluate_model_image(result, Path::new(DIR), "linux")
    }

    fn boot_image() -> BootImage {
        BootImage::new(GuestImage::AiGuest, "/k".into(), "/r".into())
    }

    #[test]
    fn evaluate_when_verified_passes_with_the_image_named() {
        // Arrange
        let verified = Ok(boot_image());

        // Act
        let checks = [ai_guest(&verified), model(&verified)];

        // Assert
        assert_eq!(
            checks[0],
            PreflightCheck::pass(CheckId::AiGuestImage, "AI guest image verified")
        );
        assert_eq!(
            checks[1],
            PreflightCheck::pass(CheckId::ModelImage, "model image verified")
        );
    }

    #[test]
    fn evaluate_when_missing_warns_with_what_it_means_and_the_build_hint() {
        for missing in [
            ImageError::NotInCatalog { image: "ai-guest" },
            ImageError::Missing {
                path: PathBuf::from(DIR),
            },
        ] {
            // Act
            let fixtures = ai_guest(&Err(missing.clone()));
            let local = model(&Err(missing));

            // Assert
            assert_eq!(fixtures.status, CheckStatus::Warn);
            assert!(
                fixtures.summary.contains("sandbox runs use loopback"),
                "{}",
                fixtures.summary
            );
            assert!(fixtures.fix.unwrap().contains("--recipe ai-guest"));
            assert_eq!(local.status, CheckStatus::Warn);
            assert!(local.fix.unwrap().contains("--recipe model-server"));
        }
    }

    #[test]
    fn evaluate_when_the_image_does_not_verify_fails_with_the_reason() {
        let cases = [
            (
                ImageError::HashMismatch {
                    file: "rootfs.ext4".to_owned(),
                },
                "AI guest image file rootfs.ext4 does not match its recorded hash",
            ),
            (
                ImageError::BuiltFromOtherPins,
                "AI guest image was built for another Luigi version",
            ),
            (
                ImageError::ModelPins(ModelPinsError::Malformed {
                    file: "model-pins.toml",
                    message: "bad".to_owned(),
                }),
                "AI guest image was built for another Luigi version",
            ),
            (
                ImageError::WrongImage {
                    expected: "luigi-ai-guest".to_owned(),
                    found: "luigi-guest-agent".to_owned(),
                },
                "/srv/luigi/images/x holds the image luigi-guest-agent, not the AI guest image",
            ),
            (
                ImageError::Unreadable {
                    path: PathBuf::from(DIR),
                    message: "denied".to_owned(),
                },
                "AI guest image record in /srv/luigi/images/x cannot be read",
            ),
        ];
        for (error, summary) in cases {
            // Act
            let check = ai_guest(&Err(error));

            // Assert
            assert_eq!(check.status, CheckStatus::Fail);
            assert_eq!(check.summary, summary);
            assert!(check.fix.is_some());
        }
    }

    #[test]
    fn evaluate_when_the_host_is_not_linux_warns_without_looking_at_the_result() {
        // Act
        let checks = [
            evaluate_ai_guest_image(&Ok(boot_image()), Path::new(DIR), "macos"),
            evaluate_model_image(&Ok(boot_image()), Path::new(DIR), "macos"),
        ];

        // Assert
        for check in checks {
            assert_eq!(check.status, CheckStatus::Warn);
            assert_eq!(check.summary, "not checked: sandbox runs need Linux");
        }
    }
}
