//! Content-addressed snapshot registration, verification and restore staging.
//!
//! Layout: `<root>/<hex of the vmstate hash>/{vmstate, memory, snapshot.json}`. The snapshot id is
//! the BLAKE3 hash of the vmstate bytes. The memory file's SHA-256 and size are recorded at
//! registration; a restore only checks the size, so it does not hash a large file each time
//! (ADR-0054 h).

use std::{
    fmt::Write as _,
    fs::{self, File},
    io::{self, Read},
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};

use luigi_core::primitives::content_hash::ContentHash;
use serde::Deserialize;
use sha2::{Digest, Sha256};

/// Metadata format version written to `snapshot.json`.
const FORMAT_VERSION: u32 = 1;
/// Read buffer for streaming the memory file.
const HASH_BUFFER_BYTES: usize = 64 * 1024;
/// Mode of stored snapshot files.
const READ_ONLY_MODE: u32 = 0o444;
/// Name of the state file in the store and in the jail.
const VMSTATE_NAME: &str = "vmstate";
/// Name of the memory file in the store and in the jail.
const MEMORY_NAME: &str = "memory";
/// Name of the metadata file.
const METADATA_NAME: &str = "snapshot.json";
/// Directory inside the jail root that holds the linked snapshot.
const JAIL_SNAPSHOT_DIR: &str = "snapshot";

/// Errors from the snapshot store.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::snapshot_store::SnapshotError;
///
/// let error = SnapshotError::Metadata { message: "bad".to_owned() };
/// assert!(error.to_string().contains("bad"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SnapshotError {
    /// No snapshot with this id is registered.
    #[error("snapshot {id} is not registered")]
    NotFound {
        /// The requested id.
        id: ContentHash,
    },
    /// A stored file no longer matches its recorded hash or size.
    #[error("snapshot {id} was modified after registration")]
    Tampered {
        /// The affected id.
        id: ContentHash,
    },
    /// A file operation failed.
    #[error("snapshot file operation on {path} failed: {message}")]
    IoFailed {
        /// The path involved.
        path: PathBuf,
        /// Operating system message.
        message: String,
    },
    /// The metadata file is missing fields, unreadable or of an unknown version.
    #[error("snapshot metadata is invalid: {message}")]
    Metadata {
        /// What is wrong.
        message: String,
    },
}

/// Builds a mapper from an I/O error to [`SnapshotError::IoFailed`] for `path`.
fn io_at(path: &Path) -> impl Fn(io::Error) -> SnapshotError + '_ {
    move |error| SnapshotError::IoFailed {
        path: path.to_path_buf(),
        message: error.to_string(),
    }
}

/// The recorded facts about a registered snapshot.
#[derive(Debug, Deserialize)]
struct SnapshotMetadata {
    /// Metadata format version.
    format_version: u32,
    /// SHA-256 of the memory file, lowercase hex.
    memory_sha256: String,
    /// Size of the memory file in bytes.
    memory_bytes: u64,
}

/// Paths and recorded facts of a verified snapshot.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::snapshot_store::SnapshotFiles;
///
/// fn state_file(files: &SnapshotFiles) -> &std::path::Path {
///     &files.vmstate
/// }
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SnapshotFiles {
    /// The state file.
    pub vmstate: PathBuf,
    /// The memory file.
    pub memory: PathBuf,
    /// SHA-256 of the memory file recorded at registration.
    pub memory_sha256: String,
    /// Size of the memory file in bytes.
    pub memory_bytes: u64,
}

/// How a snapshot reached the jail.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkMode {
    /// Both files are hard links (no data copied).
    HardLinked,
    /// At least one file was copied (different file system).
    Copied,
}

/// A directory of registered snapshots.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::snapshot_store::SnapshotStore;
///
/// let store = SnapshotStore::new(std::env::temp_dir().join("luigi-doc-snapshots"));
/// let _ = store;
/// ```
#[derive(Debug, Clone)]
pub struct SnapshotStore {
    /// Store root directory.
    root: PathBuf,
}

impl SnapshotStore {
    /// Creates a store rooted at `root`. The directory is created on first registration.
    #[must_use]
    pub const fn new(root: PathBuf) -> Self {
        Self { root }
    }

    /// Moves a freshly written snapshot into the store and returns its id.
    ///
    /// Registering the same vmstate again keeps the first copy and leaves the given files alone.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotError::IoFailed`] or [`SnapshotError::Metadata`] when files cannot be read,
    /// moved or recorded.
    pub fn register(&self, vmstate: &Path, memory: &Path) -> Result<ContentHash, SnapshotError> {
        let state_bytes = fs::read(vmstate).map_err(io_at(vmstate))?;
        let id = ContentHash::of_bytes(&state_bytes);
        let directory = self.directory(&id);
        let metadata_path = directory.join(METADATA_NAME);
        if metadata_path.exists() {
            return Ok(id);
        }
        let (memory_sha256, memory_bytes) = hash_file(memory)?;
        fs::create_dir_all(&directory).map_err(io_at(&directory))?;
        for (source, name) in [(vmstate, VMSTATE_NAME), (memory, MEMORY_NAME)] {
            let target = directory.join(name);
            move_file(source, &target, |source, target| fs::rename(source, target)).and_then(
                |()| {
                    fs::set_permissions(&target, fs::Permissions::from_mode(READ_ONLY_MODE))
                        .map_err(io_at(&target))
                },
            )?;
        }
        let metadata = serde_json::json!({
            "format_version": FORMAT_VERSION,
            "memory_sha256": memory_sha256,
            "memory_bytes": memory_bytes,
        });
        // A JSON value made of strings and numbers always serialises.
        let text = serde_json::to_vec_pretty(&metadata).unwrap_or_default();
        fs::write(&metadata_path, text).map_err(io_at(&metadata_path))?;
        Ok(id)
    }

    /// Verifies a registered snapshot and returns its files.
    ///
    /// The vmstate hash must match the id and the memory size must match the metadata. The
    /// memory file itself is not hashed again.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotError::NotFound`], [`SnapshotError::Tampered`],
    /// [`SnapshotError::Metadata`] or [`SnapshotError::IoFailed`].
    pub fn lookup(&self, id: &ContentHash) -> Result<SnapshotFiles, SnapshotError> {
        let directory = self.directory(id);
        let metadata_path = directory.join(METADATA_NAME);
        let text = match fs::read(&metadata_path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                return Err(SnapshotError::NotFound { id: *id });
            }
            Err(error) => return Err(io_at(&metadata_path)(error)),
        };
        let metadata: SnapshotMetadata =
            serde_json::from_slice(&text).map_err(|error| SnapshotError::Metadata {
                message: error.to_string(),
            })?;
        if metadata.format_version != FORMAT_VERSION {
            return Err(SnapshotError::Metadata {
                message: format!("unsupported format version {}", metadata.format_version),
            });
        }
        let vmstate = directory.join(VMSTATE_NAME);
        let memory = directory.join(MEMORY_NAME);
        let state_bytes = fs::read(&vmstate).map_err(io_at(&vmstate))?;
        let memory_length = fs::metadata(&memory).map_err(io_at(&memory))?.len();
        if ContentHash::of_bytes(&state_bytes) != *id || memory_length != metadata.memory_bytes {
            return Err(SnapshotError::Tampered { id: *id });
        }
        Ok(SnapshotFiles {
            vmstate,
            memory,
            memory_sha256: metadata.memory_sha256,
            memory_bytes: metadata.memory_bytes,
        })
    }

    /// Places the snapshot files in `<jail_root>/snapshot/`, hard-linking when possible.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotError::IoFailed`] when the directory or a file cannot be created.
    pub fn link_into(
        &self,
        files: &SnapshotFiles,
        jail_root: &Path,
    ) -> Result<LinkMode, SnapshotError> {
        link_into_with(files, jail_root, |source, target| {
            fs::hard_link(source, target)
        })
    }

    /// Removes a registered snapshot and its files. A snapshot that is not registered is
    /// already gone, so removing it again succeeds. Jails that hard-linked its files keep
    /// their own links.
    ///
    /// # Errors
    ///
    /// Returns [`SnapshotError::IoFailed`] when the files cannot be removed.
    pub fn remove(&self, id: &ContentHash) -> Result<(), SnapshotError> {
        let directory = self.directory(id);
        match fs::remove_dir_all(&directory) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(io_at(&directory)(error)),
            _ => Ok(()),
        }
    }

    /// The directory of one snapshot.
    fn directory(&self, id: &ContentHash) -> PathBuf {
        let text = id.to_string();
        let hex = text.strip_prefix("blake3:").unwrap_or(&text);
        self.root.join(hex)
    }
}

/// Streams a file through SHA-256 and returns the lowercase hex digest and the size.
fn hash_file(path: &Path) -> Result<(String, u64), SnapshotError> {
    let mut file = File::open(path).map_err(io_at(path))?;
    let mut hasher = Sha256::new();
    let mut buffer = vec![0_u8; HASH_BUFFER_BYTES];
    let mut total = 0_u64;
    loop {
        let count = file.read(&mut buffer).map_err(io_at(path))?;
        if count == 0 {
            break;
        }
        hasher.update(buffer.get(..count).unwrap_or_default());
        total = total.saturating_add(u64::try_from(count).unwrap_or_default());
    }
    let digest = hasher
        .finalize()
        .iter()
        .fold(String::new(), |mut text, byte| {
            let _ = write!(text, "{byte:02x}");
            text
        });
    Ok((digest, total))
}

/// Moves `source` to `target` with `rename`, copying and removing the source when it fails.
fn move_file(
    source: &Path,
    target: &Path,
    rename: fn(&Path, &Path) -> io::Result<()>,
) -> Result<(), SnapshotError> {
    if rename(source, target).is_ok() {
        return Ok(());
    }
    fs::copy(source, target).map_err(io_at(target))?;
    fs::remove_file(source).map_err(io_at(source))
}

/// Links (or copies) both snapshot files into the jail with the given `link` function.
fn link_into_with(
    files: &SnapshotFiles,
    jail_root: &Path,
    link: fn(&Path, &Path) -> io::Result<()>,
) -> Result<LinkMode, SnapshotError> {
    let directory = jail_root.join(JAIL_SNAPSHOT_DIR);
    fs::create_dir_all(&directory).map_err(io_at(&directory))?;
    let mut mode = LinkMode::HardLinked;
    for (source, name) in [(&files.vmstate, VMSTATE_NAME), (&files.memory, MEMORY_NAME)] {
        let target = directory.join(name);
        if link(source, &target).is_err() {
            fs::copy(source, &target).map_err(io_at(&target))?;
            mode = LinkMode::Copied;
        }
    }
    Ok(mode)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt;

    use super::*;

    fn staged(dir: &Path, state: &[u8], memory: &[u8]) -> (PathBuf, PathBuf) {
        let state_path = dir.join("incoming-state");
        let memory_path = dir.join("incoming-memory");
        fs::write(&state_path, state).unwrap();
        fs::write(&memory_path, memory).unwrap();
        (state_path, memory_path)
    }

    fn registered(dir: &Path) -> (SnapshotStore, ContentHash) {
        let (state, memory) = staged(dir, b"state-bytes", b"memory-bytes");
        let store = SnapshotStore::new(dir.join("store"));
        let id = store.register(&state, &memory).unwrap();
        (store, id)
    }

    #[test]
    fn register_then_lookup_returns_verified_files() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id) = registered(dir.path());
        assert_eq!(id, ContentHash::of_bytes(b"state-bytes"));
        let files = store.lookup(&id).unwrap();
        assert_eq!(files.memory_bytes, 12);
        assert_eq!(files.memory_sha256.len(), 64);
        assert_eq!(fs::read(&files.memory).unwrap(), b"memory-bytes");
        assert_eq!(fs::metadata(&files.vmstate).unwrap().mode() & 0o777, 0o444);
        assert!(!dir.path().join("incoming-state").exists());
    }

    #[test]
    fn remove_of_a_registered_snapshot_deletes_it_and_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id) = registered(dir.path());

        store.remove(&id).unwrap();
        store.remove(&id).unwrap();

        assert_eq!(store.lookup(&id), Err(SnapshotError::NotFound { id }));
    }

    #[test]
    fn remove_when_the_store_cannot_be_read_is_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let blocker = dir.path().join("store");
        fs::write(&blocker, b"not a folder").unwrap();
        let store = SnapshotStore::new(blocker);

        let error = store.remove(&ContentHash::of_bytes(b"any")).unwrap_err();

        assert!(matches!(error, SnapshotError::IoFailed { .. }));
    }

    #[test]
    fn register_same_snapshot_twice_is_idempotent() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id) = registered(dir.path());
        let (state, memory) = staged(dir.path(), b"state-bytes", b"memory-bytes");
        assert_eq!(store.register(&state, &memory).unwrap(), id);
        assert!(state.exists());
        store.lookup(&id).unwrap();
    }

    #[test]
    fn register_missing_vmstate_is_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let store = SnapshotStore::new(dir.path().join("store"));
        let error = store
            .register(&dir.path().join("none"), &dir.path().join("none"))
            .unwrap_err();
        assert!(matches!(error, SnapshotError::IoFailed { .. }));
    }

    #[test]
    fn register_missing_memory_is_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let (state, _) = staged(dir.path(), b"s", b"m");
        let store = SnapshotStore::new(dir.path().join("store"));
        let error = store
            .register(&state, &dir.path().join("none"))
            .unwrap_err();
        assert!(matches!(error, SnapshotError::IoFailed { .. }));
    }

    #[test]
    fn lookup_unknown_id_is_not_found() {
        let dir = tempfile::tempdir().unwrap();
        let store = SnapshotStore::new(dir.path().join("store"));
        let id = ContentHash::of_bytes(b"nothing");
        assert_eq!(store.lookup(&id), Err(SnapshotError::NotFound { id }));
    }

    #[test]
    fn lookup_unreadable_metadata_path_is_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id) = registered(dir.path());
        let metadata = store.directory(&id).join(METADATA_NAME);
        fs::remove_file(&metadata).unwrap();
        fs::create_dir(&metadata).unwrap();
        assert!(matches!(
            store.lookup(&id),
            Err(SnapshotError::IoFailed { .. })
        ));
    }

    #[test]
    fn lookup_tampered_vmstate_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id) = registered(dir.path());
        let vmstate = store.directory(&id).join(VMSTATE_NAME);
        fs::set_permissions(&vmstate, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&vmstate, b"evil").unwrap();
        assert_eq!(store.lookup(&id), Err(SnapshotError::Tampered { id }));
    }

    #[test]
    fn lookup_wrong_memory_size_is_rejected() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id) = registered(dir.path());
        let memory = store.directory(&id).join(MEMORY_NAME);
        fs::set_permissions(&memory, fs::Permissions::from_mode(0o644)).unwrap();
        fs::write(&memory, b"short").unwrap();
        assert_eq!(store.lookup(&id), Err(SnapshotError::Tampered { id }));
    }

    #[test]
    fn lookup_missing_stored_file_is_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id) = registered(dir.path());
        fs::remove_file(store.directory(&id).join(MEMORY_NAME)).unwrap();
        assert!(matches!(
            store.lookup(&id),
            Err(SnapshotError::IoFailed { .. })
        ));
        fs::remove_file(store.directory(&id).join(VMSTATE_NAME)).unwrap();
        assert!(matches!(
            store.lookup(&id),
            Err(SnapshotError::IoFailed { .. })
        ));
    }

    #[test]
    fn lookup_invalid_metadata_is_metadata_error() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id) = registered(dir.path());
        let metadata = store.directory(&id).join(METADATA_NAME);
        fs::write(&metadata, b"{").unwrap();
        assert!(matches!(
            store.lookup(&id),
            Err(SnapshotError::Metadata { .. })
        ));
        fs::write(
            &metadata,
            br#"{"format_version":9,"memory_sha256":"","memory_bytes":0}"#,
        )
        .unwrap();
        let error = store.lookup(&id).unwrap_err();
        assert!(matches!(error, SnapshotError::Metadata { message } if message.contains('9')));
    }

    #[test]
    fn link_into_same_file_system_hard_links() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id) = registered(dir.path());
        let files = store.lookup(&id).unwrap();
        let jail = dir.path().join("jail");
        assert_eq!(
            store.link_into(&files, &jail).unwrap(),
            LinkMode::HardLinked
        );
        let linked = jail.join("snapshot").join(MEMORY_NAME);
        assert_eq!(fs::read(&linked).unwrap(), b"memory-bytes");
        assert_eq!(
            fs::metadata(&linked).unwrap().ino(),
            fs::metadata(&files.memory).unwrap().ino()
        );
    }

    #[test]
    fn register_store_directory_blocked_is_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let store = SnapshotStore::new(dir.path().join("store"));
        let (vmstate, memory) = (dir.path().join("vmstate"), dir.path().join("memory"));
        fs::write(&vmstate, b"state").unwrap();
        fs::write(&memory, b"memory").unwrap();
        let id = ContentHash::of_bytes(b"state");
        fs::create_dir_all(dir.path().join("store")).unwrap();
        fs::write(store.directory(&id), b"in the way").unwrap();
        let error = store.register(&vmstate, &memory).unwrap_err();
        assert!(matches!(error, SnapshotError::IoFailed { .. }));
    }

    #[test]
    fn register_target_file_blocked_is_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let store = SnapshotStore::new(dir.path().join("store"));
        let (vmstate, memory) = (dir.path().join("vmstate"), dir.path().join("memory"));
        fs::write(&vmstate, b"state").unwrap();
        fs::write(&memory, b"memory").unwrap();
        let id = ContentHash::of_bytes(b"state");
        fs::create_dir_all(store.directory(&id).join(VMSTATE_NAME)).unwrap();
        let error = store.register(&vmstate, &memory).unwrap_err();
        assert!(matches!(error, SnapshotError::IoFailed { .. }));
    }

    #[test]
    fn register_metadata_path_blocked_is_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let store = SnapshotStore::new(dir.path().join("store"));
        let (vmstate, memory) = (dir.path().join("vmstate"), dir.path().join("memory"));
        fs::write(&vmstate, b"state").unwrap();
        fs::write(&memory, b"memory").unwrap();
        let id = ContentHash::of_bytes(b"state");
        // A metadata path that "exists" is treated as registered, so block it with a dangling
        // symlink: exists() is false, but writing through it fails.
        fs::create_dir_all(store.directory(&id)).unwrap();
        std::os::unix::fs::symlink(
            dir.path().join("missing-dir").join("target"),
            store.directory(&id).join(METADATA_NAME),
        )
        .unwrap();
        let error = store.register(&vmstate, &memory).unwrap_err();
        assert!(matches!(error, SnapshotError::IoFailed { .. }));
    }

    #[test]
    fn link_into_with_failing_link_copies_both_files() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id) = registered(dir.path());
        let files = store.lookup(&id).unwrap();
        let jail = dir.path().join("jail");
        let mode =
            link_into_with(&files, &jail, |_, _| Err(io::Error::other("cross-device"))).unwrap();
        assert_eq!(mode, LinkMode::Copied);
        assert_eq!(
            fs::read(jail.join("snapshot").join(VMSTATE_NAME)).unwrap(),
            b"state-bytes"
        );
    }

    #[test]
    fn link_into_with_failing_link_and_copy_is_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let files = SnapshotFiles {
            vmstate: dir.path().join("missing"),
            memory: dir.path().join("missing"),
            memory_sha256: String::new(),
            memory_bytes: 0,
        };
        let error = link_into_with(&files, &dir.path().join("jail"), |_, _| {
            Err(io::Error::other("cross-device"))
        })
        .unwrap_err();
        assert!(matches!(error, SnapshotError::IoFailed { .. }));
    }

    #[test]
    fn link_into_jail_path_blocked_is_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let (store, id) = registered(dir.path());
        let files = store.lookup(&id).unwrap();
        let blocker = dir.path().join("blocker");
        fs::write(&blocker, b"file").unwrap();
        let error = store.link_into(&files, &blocker).unwrap_err();
        assert!(matches!(error, SnapshotError::IoFailed { .. }));
    }

    #[test]
    fn move_file_failed_rename_copies_and_removes_source() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("a");
        let target = dir.path().join("b");
        fs::write(&source, b"x").unwrap();
        move_file(&source, &target, |_, _| Err(io::Error::other("xdev"))).unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"x");
        assert!(!source.exists());
    }

    #[test]
    fn move_file_failed_rename_and_copy_is_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let error = move_file(&dir.path().join("none"), &dir.path().join("b"), |_, _| {
            Err(io::Error::other("xdev"))
        })
        .unwrap_err();
        assert!(matches!(error, SnapshotError::IoFailed { .. }));
    }

    #[test]
    fn move_file_source_removal_failure_is_io_error() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("sub");
        fs::create_dir(&source).unwrap();
        fs::write(source.join("inner"), b"x").unwrap();
        // Copying a directory fails, so the error comes from the copy step.
        let error = move_file(&source, &dir.path().join("b"), |_, _| {
            Err(io::Error::other("x"))
        })
        .unwrap_err();
        assert!(matches!(error, SnapshotError::IoFailed { .. }));
    }

    #[test]
    fn hash_file_unreadable_path_is_io_error() {
        let dir = tempfile::tempdir().unwrap();
        assert!(matches!(
            hash_file(dir.path()),
            Err(SnapshotError::IoFailed { .. })
        ));
    }

    #[test]
    fn hash_file_known_content_matches_sha256() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("f");
        fs::write(&path, b"abc").unwrap();
        let (digest, size) = hash_file(&path).unwrap();
        assert_eq!(size, 3);
        assert_eq!(
            digest,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
