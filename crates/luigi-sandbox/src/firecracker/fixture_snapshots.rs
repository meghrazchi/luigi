//! One snapshot per fixture target, taken once and restored for every attempt (ADR-0068 c).
//!
//! The first instance of a fixture target is cold-booted, started (the guest starts its fixture
//! before it accepts the agent connection) and snapshotted; every instance of that target,
//! the first included, is then restored from the snapshot, so no state crosses attempts. Many
//! first instances of one target may arrive at once (ADR-0047): they wait on that target's own
//! lock while one of them takes the snapshot, and other targets are not held up. A failed take
//! is not remembered, so the next instance tries again. Dropping the store removes every
//! snapshot it took.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use luigi_core::{
    ports::execution_target::ExecutionTargetError,
    primitives::{content_hash::ContentHash, ids::TargetId},
};

use super::snapshot_store::SnapshotStore;

fn locked<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The snapshot of one fixture target, once it is taken.
type SnapshotCell = Arc<Mutex<Option<ContentHash>>>;

/// The fixture snapshots of one target: at most one per fixture target ID.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::{content_hash::ContentHash, ids::TargetId};
/// use luigi_sandbox::firecracker::{
///     fixture_snapshots::FixtureSnapshots, snapshot_store::SnapshotStore,
/// };
///
/// let snapshots = FixtureSnapshots::new(SnapshotStore::new("/nowhere/snapshots".into()));
/// let target_id = TargetId::new("fixture-chatbot")?;
/// let taken = snapshots.snapshot_for(&target_id, || Ok(ContentHash::of_bytes(b"state")))?;
/// // The snapshot is taken once: a second call gets the first one.
/// let again = snapshots.snapshot_for(&target_id, || Ok(ContentHash::of_bytes(b"other")))?;
/// assert_eq!(taken, again);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug)]
pub struct FixtureSnapshots {
    store: SnapshotStore,
    cells: Mutex<BTreeMap<TargetId, SnapshotCell>>,
}

impl FixtureSnapshots {
    /// No snapshots yet; the ones taken later are removed from `store` on drop.
    ///
    /// # Examples
    ///
    /// See [`FixtureSnapshots`].
    #[must_use]
    pub const fn new(store: SnapshotStore) -> Self {
        Self {
            store,
            cells: Mutex::new(BTreeMap::new()),
        }
    }

    /// The snapshot of `target_id`; `take` takes it when there is none yet. Callers for the
    /// same target wait while it is taken; callers for other targets do not.
    ///
    /// # Errors
    ///
    /// Returns the error of `take`. Nothing is remembered then, so the next call takes again.
    ///
    /// # Examples
    ///
    /// See [`FixtureSnapshots`].
    pub fn snapshot_for(
        &self,
        target_id: &TargetId,
        take: impl FnOnce() -> Result<ContentHash, ExecutionTargetError>,
    ) -> Result<ContentHash, ExecutionTargetError> {
        let cell = Arc::clone(locked(&self.cells).entry(target_id.clone()).or_default());
        let mut snapshot = locked(&cell);
        if let Some(taken) = *snapshot {
            return Ok(taken);
        }
        let taken = take()?;
        *snapshot = Some(taken);
        drop(snapshot);
        Ok(taken)
    }
}

impl Drop for FixtureSnapshots {
    fn drop(&mut self) {
        let cells = std::mem::take(&mut *locked(&self.cells));
        for cell in cells.into_values() {
            let snapshot = *locked(&cell);
            if let Some(taken) = snapshot {
                // A snapshot that cannot be removed only costs disk space; nothing else can be
                // done while the target goes away.
                let _removed = self.store.remove(&taken);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::{
        sync::atomic::{AtomicU32, Ordering},
        thread,
    };

    use luigi_core::ports::target_lifecycle::LifecycleStage;

    use super::*;

    fn target(name: &str) -> TargetId {
        TargetId::new(name).unwrap()
    }

    fn failure() -> ExecutionTargetError {
        ExecutionTargetError::AdapterFailure {
            operation: LifecycleStage::Created,
            message: "the cold boot failed".to_owned(),
        }
    }

    fn registered(store: &SnapshotStore, directory: &std::path::Path, state: &[u8]) -> ContentHash {
        let state_path = directory.join("incoming-state");
        let memory_path = directory.join("incoming-memory");
        std::fs::write(&state_path, state).unwrap();
        std::fs::write(&memory_path, b"memory").unwrap();
        store.register(&state_path, &memory_path).unwrap()
    }

    #[test]
    fn snapshot_for_when_many_callers_ask_at_once_takes_one_snapshot_per_target() {
        // Arrange
        let snapshots = FixtureSnapshots::new(SnapshotStore::new("/nowhere".into()));
        let takes = AtomicU32::new(0);
        let take = |name: &str| {
            takes.fetch_add(1, Ordering::SeqCst);
            Ok(ContentHash::of_bytes(name.as_bytes()))
        };

        // Act
        let results: Vec<ContentHash> = thread::scope(|scope| {
            let workers: Vec<_> = ["fixture-rag", "fixture-chatbot"]
                .into_iter()
                .cycle()
                .take(8)
                .map(|name| {
                    let snapshots = &snapshots;
                    let take = &take;
                    scope.spawn(move || snapshots.snapshot_for(&target(name), || take(name)))
                })
                .collect();
            workers
                .into_iter()
                .map(|worker| worker.join().unwrap().unwrap())
                .collect()
        });

        // Assert
        assert_eq!(takes.load(Ordering::SeqCst), 2);
        assert_eq!(results[0], ContentHash::of_bytes(b"fixture-rag"));
        assert_eq!(results[7], ContentHash::of_bytes(b"fixture-chatbot"));
    }

    #[test]
    fn snapshot_for_when_the_take_fails_returns_the_error_and_takes_again_next_time() {
        // Arrange
        let snapshots = FixtureSnapshots::new(SnapshotStore::new("/nowhere".into()));
        let target_id = target("fixture-rag");

        // Act
        let failed = snapshots.snapshot_for(&target_id, || Err(failure()));
        let retried = snapshots.snapshot_for(&target_id, || Ok(ContentHash::of_bytes(b"state")));

        // Assert
        assert_eq!(failed, Err(failure()));
        assert_eq!(retried, Ok(ContentHash::of_bytes(b"state")));
    }

    #[test]
    fn dropping_the_snapshots_removes_every_snapshot_taken_and_keeps_the_others() {
        // Arrange
        let directory = tempfile::tempdir().unwrap();
        let store = SnapshotStore::new(directory.path().join("snapshots"));
        let taken = registered(&store, directory.path(), b"taken");
        let other = registered(&store, directory.path(), b"other");
        let snapshots = FixtureSnapshots::new(store.clone());
        snapshots
            .snapshot_for(&target("fixture-rag"), || Ok(taken))
            .unwrap();
        let _failed = snapshots.snapshot_for(&target("fixture-chatbot"), || Err(failure()));

        // Act
        drop(snapshots);

        // Assert
        assert!(store.lookup(&taken).is_err());
        assert!(store.lookup(&other).is_ok());
    }
}
