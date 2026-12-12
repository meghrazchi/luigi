//! Guest image pins, manifest and hashing (ADR-0054 (j)).
//!
//! `sandbox-images/pins.toml` is bundled into the crate, and a built guest image is accepted only
//! when its `guest-image.json` manifest and file hashes match those pins.

pub mod manifest;
pub mod pins;
pub mod sha256;
