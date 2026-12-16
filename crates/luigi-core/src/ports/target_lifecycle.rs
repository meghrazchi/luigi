//! Typestate handles for the target lifecycle: Created, Booted, Running, Collected, Destroyed.
//!
//! A [`TargetHandle`] carries its stage in its type, so calling an operation out of order
//! does not compile. Transitions consume the handle.

use std::{fmt, marker::PhantomData};

use serde::{Deserialize, Serialize};

use crate::{
    ports::os_family::OsFamily,
    primitives::ids::{TargetId, TargetInstanceId},
};

/// The lifecycle stage as a runtime value, for logging and persistence.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::target_lifecycle::LifecycleStage;
///
/// assert_eq!(LifecycleStage::Running.to_string(), "running");
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum LifecycleStage {
    /// The instance exists but is not booted.
    Created,
    /// The instance is booted but no workload runs.
    Booted,
    /// The instance runs and accepts actions.
    Running,
    /// Evidence has been collected.
    Collected,
    /// The instance is gone.
    Destroyed,
}

impl fmt::Display for LifecycleStage {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Created => "created",
            Self::Booted => "booted",
            Self::Running => "running",
            Self::Collected => "collected",
            Self::Destroyed => "destroyed",
        })
    }
}

mod sealed {
    /// Prevents implementations of `LifecycleState` outside this module.
    pub trait Sealed {}
}

/// A lifecycle state marker. It is sealed: only the five markers of this module implement it.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::target_lifecycle::{Created, LifecycleStage, LifecycleState};
///
/// assert_eq!(Created::STAGE, LifecycleStage::Created);
/// ```
pub trait LifecycleState: sealed::Sealed + Send + Sync + 'static {
    /// The runtime value of this stage.
    const STAGE: LifecycleStage;
}

macro_rules! lifecycle_marker {
    ($name:ident, $doc:literal) => {
        #[doc = $doc]
        #[derive(Clone, Copy, Debug, PartialEq, Eq)]
        pub struct $name;

        impl sealed::Sealed for $name {}

        impl LifecycleState for $name {
            const STAGE: LifecycleStage = LifecycleStage::$name;
        }
    };
}

lifecycle_marker!(Created, "Marker: the instance exists but is not booted.");
lifecycle_marker!(Booted, "Marker: the instance is booted.");
lifecycle_marker!(Running, "Marker: the instance runs and accepts actions.");
lifecycle_marker!(Collected, "Marker: evidence has been collected.");
lifecycle_marker!(Destroyed, "Marker: the instance is gone.");

/// A handle to one target instance at lifecycle stage `S`.
///
/// Handles are not `Clone`, so a stale handle cannot be reused after a transition.
///
/// # Examples
///
/// ```
/// use luigi_core::ports::{os_family::OsFamily, target_lifecycle::{Created, LifecycleStage, TargetHandle}};
/// use luigi_core::primitives::ids::{TargetId, TargetInstanceId};
///
/// let handle = TargetHandle::<Created>::new(
///     TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 2)),
///     TargetId::new("demo")?,
///     OsFamily::Linux,
/// );
/// let running = handle.into_booted().into_running();
/// assert_eq!(running.stage(), LifecycleStage::Running);
/// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
/// ```
///
/// A created handle cannot skip the boot step:
///
/// ```compile_fail
/// use luigi_core::ports::{os_family::OsFamily, target_lifecycle::{Created, TargetHandle}};
/// use luigi_core::primitives::ids::{TargetId, TargetInstanceId};
///
/// let handle = TargetHandle::<Created>::new(
///     TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 2)),
///     TargetId::new("demo").unwrap(),
///     OsFamily::Linux,
/// );
/// let _ = handle.into_running();
/// ```
///
/// Nor can it be collected:
///
/// ```compile_fail
/// use luigi_core::ports::{os_family::OsFamily, target_lifecycle::{Created, TargetHandle}};
/// use luigi_core::primitives::ids::{TargetId, TargetInstanceId};
///
/// let handle = TargetHandle::<Created>::new(
///     TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 2)),
///     TargetId::new("demo").unwrap(),
///     OsFamily::Linux,
/// );
/// let _ = handle.into_collected();
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct TargetHandle<S: LifecycleState> {
    instance_id: TargetInstanceId,
    target_id: TargetId,
    os_family: OsFamily,
    stage: PhantomData<S>,
}

impl<S: LifecycleState> TargetHandle<S> {
    /// Returns the instance identifier.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::{os_family::OsFamily, target_lifecycle::{Created, TargetHandle}};
    /// use luigi_core::primitives::ids::{TargetId, TargetInstanceId};
    ///
    /// let id = TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 2));
    /// let handle = TargetHandle::<Created>::new(id, TargetId::new("demo")?, OsFamily::Linux);
    /// assert_eq!(handle.instance_id(), id);
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub const fn instance_id(&self) -> TargetInstanceId {
        self.instance_id
    }

    /// Returns the configured target this instance belongs to.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::{os_family::OsFamily, target_lifecycle::{Created, TargetHandle}};
    /// use luigi_core::primitives::ids::{TargetId, TargetInstanceId};
    ///
    /// let id = TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 2));
    /// let handle = TargetHandle::<Created>::new(id, TargetId::new("demo")?, OsFamily::Linux);
    /// assert_eq!(handle.target_id().as_str(), "demo");
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub const fn target_id(&self) -> &TargetId {
        &self.target_id
    }

    /// Returns the operating-system family.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::{os_family::OsFamily, target_lifecycle::{Created, TargetHandle}};
    /// use luigi_core::primitives::ids::{TargetId, TargetInstanceId};
    ///
    /// let id = TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 2));
    /// let handle = TargetHandle::<Created>::new(id, TargetId::new("demo")?, OsFamily::Linux);
    /// assert_eq!(handle.os_family(), OsFamily::Linux);
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub const fn os_family(&self) -> OsFamily {
        self.os_family
    }

    /// Returns the stage as a runtime value.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::{os_family::OsFamily, target_lifecycle::{Created, LifecycleStage, TargetHandle}};
    /// use luigi_core::primitives::ids::{TargetId, TargetInstanceId};
    ///
    /// let id = TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 2));
    /// let handle = TargetHandle::<Created>::new(id, TargetId::new("demo")?, OsFamily::Linux);
    /// assert_eq!(handle.stage(), LifecycleStage::Created);
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub const fn stage(&self) -> LifecycleStage {
        S::STAGE
    }

    /// Moves the handle to another stage, keeping its identity.
    fn transition<N: LifecycleState>(self) -> TargetHandle<N> {
        TargetHandle {
            instance_id: self.instance_id,
            target_id: self.target_id,
            os_family: self.os_family,
            stage: PhantomData,
        }
    }

    /// Ends the handle's life from any stage (kill switch, ADR-0004).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::{os_family::OsFamily, target_lifecycle::{Created, LifecycleStage, TargetHandle}};
    /// use luigi_core::primitives::ids::{TargetId, TargetInstanceId};
    ///
    /// let id = TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 2));
    /// let handle = TargetHandle::<Created>::new(id, TargetId::new("demo")?, OsFamily::Linux);
    /// assert_eq!(handle.into_destroyed().stage(), LifecycleStage::Destroyed);
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn into_destroyed(self) -> TargetHandle<Destroyed> {
        self.transition()
    }
}

impl TargetHandle<Created> {
    /// Creates the handle of a freshly created instance.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::{os_family::OsFamily, target_lifecycle::{Created, TargetHandle}};
    /// use luigi_core::primitives::ids::{TargetId, TargetInstanceId};
    ///
    /// let id = TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 2));
    /// let handle = TargetHandle::<Created>::new(id, TargetId::new("demo")?, OsFamily::Linux);
    /// assert_eq!(handle.instance_id(), id);
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub const fn new(
        instance_id: TargetInstanceId,
        target_id: TargetId,
        os_family: OsFamily,
    ) -> Self {
        Self {
            instance_id,
            target_id,
            os_family,
            stage: PhantomData,
        }
    }

    /// Moves a created instance to booted.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::{os_family::OsFamily, target_lifecycle::{Created, LifecycleStage, TargetHandle}};
    /// use luigi_core::primitives::ids::{TargetId, TargetInstanceId};
    ///
    /// let id = TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 2));
    /// let handle = TargetHandle::<Created>::new(id, TargetId::new("demo")?, OsFamily::Linux);
    /// assert_eq!(handle.into_booted().stage(), LifecycleStage::Booted);
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn into_booted(self) -> TargetHandle<Booted> {
        self.transition()
    }
}

impl TargetHandle<Booted> {
    /// Moves a booted instance to running.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::{os_family::OsFamily, target_lifecycle::{Created, LifecycleStage, TargetHandle}};
    /// use luigi_core::primitives::ids::{TargetId, TargetInstanceId};
    ///
    /// let id = TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 2));
    /// let handle = TargetHandle::<Created>::new(id, TargetId::new("demo")?, OsFamily::Linux);
    /// assert_eq!(handle.into_booted().into_running().stage(), LifecycleStage::Running);
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn into_running(self) -> TargetHandle<Running> {
        self.transition()
    }
}

impl TargetHandle<Running> {
    /// Moves a running instance to collected.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::ports::{os_family::OsFamily, target_lifecycle::{Created, LifecycleStage, TargetHandle}};
    /// use luigi_core::primitives::ids::{TargetId, TargetInstanceId};
    ///
    /// let id = TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 2));
    /// let handle = TargetHandle::<Created>::new(id, TargetId::new("demo")?, OsFamily::Linux);
    /// let collected = handle.into_booted().into_running().into_collected();
    /// assert_eq!(collected.stage(), LifecycleStage::Collected);
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn into_collected(self) -> TargetHandle<Collected> {
        self.transition()
    }
}

#[cfg(test)]
mod tests {
    use super::{
        Booted, Collected, Created, Destroyed, LifecycleStage, LifecycleState, Running,
        TargetHandle,
    };
    use crate::{
        ports::os_family::OsFamily,
        primitives::ids::{TargetId, TargetInstanceId},
    };

    fn created() -> TargetHandle<Created> {
        TargetHandle::new(
            TargetInstanceId::from_ulid(ulid::Ulid::from_parts(1, 2)),
            TargetId::new("demo").unwrap(),
            OsFamily::Linux,
        )
    }

    #[test]
    fn transitions_when_happy_path_followed_reach_each_stage_in_order() {
        // Arrange
        let handle = created();

        // Act
        let booted = handle.into_booted();
        let booted_stage = booted.stage();
        let running = booted.into_running();
        let running_stage = running.stage();
        let collected = running.into_collected();
        let collected_stage = collected.stage();
        let destroyed = collected.into_destroyed();

        // Assert
        assert_eq!(booted_stage, LifecycleStage::Booted);
        assert_eq!(running_stage, LifecycleStage::Running);
        assert_eq!(collected_stage, LifecycleStage::Collected);
        assert_eq!(destroyed.stage(), LifecycleStage::Destroyed);
        assert_eq!(
            destroyed.instance_id().as_ulid(),
            ulid::Ulid::from_parts(1, 2)
        );
        assert_eq!(destroyed.target_id().as_str(), "demo");
        assert_eq!(destroyed.os_family(), OsFamily::Linux);
    }

    #[test]
    fn into_destroyed_when_called_from_every_stage_returns_destroyed_handle() {
        // Arrange
        let stages = [
            created().into_destroyed().stage(),
            created().into_booted().into_destroyed().stage(),
            created()
                .into_booted()
                .into_running()
                .into_destroyed()
                .stage(),
            created()
                .into_booted()
                .into_running()
                .into_collected()
                .into_destroyed()
                .stage(),
            created()
                .into_booted()
                .into_running()
                .into_collected()
                .into_destroyed()
                .into_destroyed()
                .stage(),
        ];

        // Act
        let all_destroyed = stages
            .iter()
            .all(|stage| *stage == LifecycleStage::Destroyed);

        // Assert
        assert!(all_destroyed);
    }

    #[test]
    fn stage_constants_when_read_match_marker_types() {
        // Arrange
        let expected = [
            LifecycleStage::Created,
            LifecycleStage::Booted,
            LifecycleStage::Running,
            LifecycleStage::Collected,
            LifecycleStage::Destroyed,
        ];

        // Act
        let actual = [
            Created::STAGE,
            Booted::STAGE,
            Running::STAGE,
            Collected::STAGE,
            Destroyed::STAGE,
        ];

        // Assert
        assert_eq!(actual, expected);
    }

    #[test]
    fn display_and_serde_when_stage_given_use_lowercase_names() {
        // Arrange
        let names = ["created", "booted", "running", "collected", "destroyed"];
        let stages = [
            LifecycleStage::Created,
            LifecycleStage::Booted,
            LifecycleStage::Running,
            LifecycleStage::Collected,
            LifecycleStage::Destroyed,
        ];

        // Act
        let displayed = stages.map(|stage| stage.to_string());
        let json = stages.map(|stage| serde_json::to_string(&stage).unwrap());
        let back: Vec<LifecycleStage> = json
            .iter()
            .map(|text| serde_json::from_str(text).unwrap())
            .collect();

        // Assert
        assert_eq!(displayed, names);
        assert_eq!(json, names.map(|name| format!("\"{name}\"")));
        assert_eq!(back, stages);
    }

    #[test]
    fn marker_types_when_debug_cloned_and_compared_behave_as_unit_values() {
        // Arrange
        let marker = Created;

        // Act
        let copy = marker;

        // Assert
        assert_eq!(copy, marker);
        assert_eq!(format!("{marker:?}"), "Created");
        assert_eq!(Booted, Booted);
        assert_eq!(Running, Running);
        assert_eq!(Collected, Collected);
        assert_eq!(Destroyed, Destroyed);
    }
}
