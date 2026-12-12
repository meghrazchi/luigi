//! Streaming SHA-256 of files and byte slices.

use std::{
    fmt::{self, Write as _},
    fs::File,
    io::Read,
    path::Path,
    str::FromStr,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};

use super::manifest::{ImageError, io_error};

/// Size of the read buffer used to hash files.
const BUFFER_BYTES: usize = 64 * 1024;
/// Length of a SHA-256 digest in hexadecimal characters.
const HEX_LEN: usize = 64;

/// A SHA-256 digest.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::sha256::sha256_bytes;
///
/// let digest = sha256_bytes(b"");
/// assert!(digest.to_hex().starts_with("e3b0c442"));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Sha256Digest([u8; 32]);

/// Error returned when a digest string is not 64 lowercase hexadecimal characters.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::sha256::Sha256Digest;
///
/// assert!("zz".parse::<Sha256Digest>().is_err());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("a SHA-256 value must be 64 lowercase hexadecimal characters")]
pub struct Sha256ParseError;

impl Sha256Digest {
    /// Returns the lowercase hexadecimal form.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_sandbox::images::sha256::sha256_bytes;
    ///
    /// assert_eq!(sha256_bytes(b"abc").to_hex().len(), 64);
    /// ```
    #[must_use]
    pub fn to_hex(&self) -> String {
        self.0
            .iter()
            .fold(String::with_capacity(HEX_LEN), |mut hex, byte| {
                let _written = write!(hex, "{byte:02x}");
                hex
            })
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.to_hex())
    }
}

impl FromStr for Sha256Digest {
    type Err = Sha256ParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let valid = text.len() == HEX_LEN
            && text
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
        if !valid {
            return Err(Sha256ParseError);
        }
        let nibbles: Vec<u8> = text
            .bytes()
            .map(|byte| {
                char::from(byte)
                    .to_digit(16)
                    .and_then(|digit| u8::try_from(digit).ok())
                    .unwrap_or(0)
            })
            .collect();
        let mut bytes = [0_u8; 32];
        let (pairs, _rest) = nibbles.as_chunks::<2>();
        for (slot, [high, low]) in bytes.iter_mut().zip(pairs) {
            *slot = high.rotate_left(4) | low;
        }
        Ok(Self(bytes))
    }
}

impl Serialize for Sha256Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(&self.to_hex())
    }
}

impl<'de> Deserialize<'de> for Sha256Digest {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse().map_err(serde::de::Error::custom)
    }
}

/// Hashes a byte slice.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::sha256::sha256_bytes;
///
/// assert_eq!(
///     sha256_bytes(b"abc").to_hex(),
///     "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
/// );
/// ```
#[must_use]
pub fn sha256_bytes(bytes: &[u8]) -> Sha256Digest {
    Sha256Digest(Sha256::digest(bytes).into())
}

/// Hashes a file while streaming it through a 64 KiB buffer.
///
/// # Errors
///
/// Returns [`ImageError::Missing`] when the file does not exist and [`ImageError::Unreadable`]
/// for any other read failure.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::images::sha256::sha256_file;
///
/// assert!(sha256_file(std::path::Path::new("/definitely/not/here")).is_err());
/// ```
pub fn sha256_file(path: &Path) -> Result<Sha256Digest, ImageError> {
    let mut file = File::open(path).map_err(|error| io_error(path, &error))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; BUFFER_BYTES];
    loop {
        let count = file
            .read(&mut buffer)
            .map_err(|error| io_error(path, &error))?;
        if count == 0 {
            break;
        }
        hasher.update(buffer.get(..count).unwrap_or_default());
    }
    Ok(Sha256Digest(hasher.finalize().into()))
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Sha256Digest, sha256_bytes, sha256_file};
    use crate::images::manifest::ImageError;

    const ABC_HEX: &str = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

    #[test]
    fn sha256_bytes_when_input_is_abc_returns_known_digest() {
        // Act
        let digest = sha256_bytes(b"abc");

        // Assert
        assert_eq!(digest.to_hex(), ABC_HEX);
        assert_eq!(digest.to_string(), ABC_HEX);
    }

    #[test]
    fn from_str_when_text_is_valid_round_trips() {
        // Act
        let digest: Sha256Digest = ABC_HEX.parse().unwrap();

        // Assert
        assert_eq!(digest, sha256_bytes(b"abc"));
    }

    #[test]
    fn from_str_when_text_is_invalid_returns_error() {
        // Arrange
        let upper = ABC_HEX.to_uppercase();
        let short = &ABC_HEX[..63];
        let bad = format!("g{}", &ABC_HEX[1..]);

        // Act and assert
        for text in ["", short, upper.as_str(), bad.as_str()] {
            let error = text.parse::<Sha256Digest>().unwrap_err();
            assert!(error.to_string().contains("64 lowercase"));
        }
    }

    #[test]
    fn serde_when_digest_is_round_tripped_keeps_value() {
        // Arrange
        let digest = sha256_bytes(b"abc");

        // Act
        let json = serde_json::to_string(&digest).unwrap();
        let back: Sha256Digest = serde_json::from_str(&json).unwrap();
        let bad = serde_json::from_str::<Sha256Digest>("\"nope\"");

        // Assert
        assert!(serde_json::from_str::<Sha256Digest>("1").is_err());
        assert_eq!(json, format!("\"{ABC_HEX}\""));
        assert_eq!(back, digest);
        assert!(bad.is_err());
    }

    #[test]
    fn sha256_file_when_file_is_larger_than_buffer_matches_bytes_digest() {
        // Arrange
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("big.bin");
        let content = vec![7_u8; 200_000];
        std::fs::write(&path, &content).unwrap();

        // Act
        let digest = sha256_file(&path).unwrap();

        // Assert
        assert_eq!(digest, sha256_bytes(&content));
    }

    #[test]
    fn sha256_file_when_file_is_missing_returns_missing() {
        // Act
        let error = sha256_file(Path::new("/definitely/not/here")).unwrap_err();

        // Assert
        assert!(matches!(error, ImageError::Missing { .. }));
    }

    #[test]
    fn sha256_file_when_path_is_a_directory_returns_unreadable() {
        // Arrange
        let dir = tempfile::tempdir().unwrap();

        // Act
        let error = sha256_file(dir.path()).unwrap_err();

        // Assert
        assert!(matches!(error, ImageError::Unreadable { .. }));
    }
}
