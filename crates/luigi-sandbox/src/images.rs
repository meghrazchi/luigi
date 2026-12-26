//! Guest image pins, manifests, the image catalog and hashing (ADR-0054 (j), ADR-0068 e).
//!
//! `sandbox-images/pins.toml` is bundled into the crate, and a built guest image is accepted only
//! when its `guest-image.json` manifest and file hashes match those pins.

pub mod catalog;
pub mod gvisor_pins;
pub mod manifest;
pub mod model_manifest;
pub mod model_pins;
pub mod pins;
pub mod sha256;

#[cfg(test)]
mod testing;
