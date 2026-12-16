//! The display time zone of `--tz` (ADR-0043).
//!
//! Times are stored and computed in UTC. Only the output shows them in a zone: the host's local
//! zone by default, or the IANA zone named with `--tz`.

use std::{fmt, str::FromStr};

use jiff::tz::TimeZone;
use luigi_core::primitives::time::UtcTimestamp;

/// The `--tz` value that means the host's local zone.
pub const LOCAL_ZONE: &str = "local";

/// An unknown `--tz` value.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "unknown time zone `{name}`: use an IANA name such as Europe/Berlin or UTC, or `local` for \
     this host's zone"
)]
pub struct UnknownTimeZone {
    /// The value that was given.
    pub name: String,
}

/// A time zone to show times in, with the label printed next to them.
///
/// # Examples
///
/// ```
/// use luigi_cli::time_zone::DisplayZone;
/// use luigi_core::primitives::time::UtcTimestamp;
///
/// let zone: DisplayZone = "UTC".parse()?;
/// let noon = UtcTimestamp::from_unix_milliseconds(1_765_800_000_000)?;
/// assert_eq!(zone.format(noon), "2025-12-15 12:00:00 +00:00 (UTC)");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DisplayZone {
    zone: TimeZone,
    label: String,
}

impl DisplayZone {
    /// A zone with an explicit label, for tests and fixed offsets.
    ///
    /// # Examples
    ///
    /// ```
    /// use jiff::tz::TimeZone;
    /// use luigi_cli::time_zone::DisplayZone;
    ///
    /// assert_eq!(DisplayZone::new(TimeZone::UTC, "UTC").label(), "UTC");
    /// ```
    #[must_use]
    pub fn new(zone: TimeZone, label: impl Into<String>) -> Self {
        Self {
            zone,
            label: label.into(),
        }
    }

    /// The label printed next to every time: the IANA name, or `local`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_cli::time_zone::DisplayZone;
    ///
    /// assert_eq!("local".parse::<DisplayZone>()?.label(), "local");
    /// # Ok::<(), luigi_cli::time_zone::UnknownTimeZone>(())
    /// ```
    #[must_use]
    pub fn label(&self) -> &str {
        &self.label
    }

    /// Formats a UTC time in this zone, with its offset and the zone label.
    ///
    /// # Examples
    ///
    /// See [`DisplayZone`].
    #[must_use]
    pub fn format(&self, time: UtcTimestamp) -> String {
        let zoned = time.as_jiff().to_zoned_datetime(self.zone.clone());
        format!(
            "{} ({})",
            zoned.strftime("%Y-%m-%d %H:%M:%S %:z"),
            self.label
        )
    }
}

impl FromStr for DisplayZone {
    type Err = UnknownTimeZone;

    fn from_str(name: &str) -> Result<Self, Self::Err> {
        if name == LOCAL_ZONE {
            return Ok(Self::new(TimeZone::system(), LOCAL_ZONE));
        }
        TimeZone::get(name)
            .map(|zone| Self::new(zone, name))
            .map_err(|_lookup_error| UnknownTimeZone {
                name: name.to_owned(),
            })
    }
}

impl fmt::Display for DisplayZone {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.label)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noon_utc() -> UtcTimestamp {
        UtcTimestamp::from_unix_milliseconds(1_765_800_000_000).unwrap()
    }

    #[test]
    fn from_str_when_an_iana_name_is_given_shows_its_offset_and_name() {
        // Arrange
        let name = "Asia/Tokyo";

        // Act
        let zone: DisplayZone = name.parse().unwrap();

        // Assert
        assert_eq!(
            zone.format(noon_utc()),
            "2025-12-15 21:00:00 +09:00 (Asia/Tokyo)"
        );
        assert_eq!(zone.to_string(), "Asia/Tokyo");
    }

    #[test]
    fn from_str_when_local_is_given_uses_the_system_zone() {
        // Arrange
        let name = LOCAL_ZONE;

        // Act
        let zone: DisplayZone = name.parse().unwrap();

        // Assert
        assert_eq!(zone, DisplayZone::new(TimeZone::system(), LOCAL_ZONE));
        assert!(zone.format(noon_utc()).ends_with(" (local)"));
    }

    #[test]
    fn from_str_when_the_name_is_unknown_says_what_to_use() {
        // Arrange
        let name = "Mars/Olympus";

        // Act
        let error = name.parse::<DisplayZone>().unwrap_err();

        // Assert
        assert_eq!(error.name, "Mars/Olympus");
        assert!(
            error
                .to_string()
                .contains("IANA name such as Europe/Berlin")
        );
    }
}
