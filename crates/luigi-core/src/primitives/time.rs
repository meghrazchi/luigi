//! UTC timestamps, calendar dates and the `ClockPort` (ADR-0043).
//!
//! Timestamps are stored and exchanged in UTC. Showing them in local time is an
//! interface concern and does not belong in the core.

use std::{borrow::Cow, fmt, str::FromStr};

use jiff::SignedDuration;
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Serialize};

/// Error returned by time and date operations.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::time::UtcTimestamp;
///
/// let error = "2026-01-01T00:00:00".parse::<UtcTimestamp>().unwrap_err();
/// assert!(error.to_string().contains("2026-01-01T00:00:00"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TimeError {
    /// The text is not an RFC 3339 timestamp with an offset.
    #[error("invalid timestamp {input:?}: {reason}")]
    InvalidTimestamp {
        /// The rejected input.
        input: String,
        /// Why parsing failed.
        reason: String,
    },
    /// The text is not a `YYYY-MM-DD` date.
    #[error("invalid date {input:?}: {reason}")]
    InvalidDate {
        /// The rejected input.
        input: String,
        /// Why parsing failed.
        reason: String,
    },
    /// A value falls outside the range of representable timestamps.
    #[error("{operation} is out of range: {reason}")]
    OutOfRange {
        /// The operation that failed.
        operation: &'static str,
        /// Why it failed.
        reason: String,
    },
}

/// An instant in time, stored in UTC.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::time::UtcTimestamp;
///
/// let moment: UtcTimestamp = "2026-12-11T10:00:00+02:00".parse()?;
/// assert_eq!(moment.to_string(), "2026-12-11T08:00:00Z");
/// # Ok::<(), luigi_core::primitives::time::TimeError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct UtcTimestamp(jiff::Timestamp);

impl UtcTimestamp {
    /// Wraps a jiff timestamp.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let moment = UtcTimestamp::from_jiff(jiff::Timestamp::UNIX_EPOCH);
    /// assert_eq!(moment.as_unix_milliseconds(), 0);
    /// ```
    #[must_use]
    pub const fn from_jiff(timestamp: jiff::Timestamp) -> Self {
        Self(timestamp)
    }

    /// Returns the wrapped jiff timestamp.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let moment = UtcTimestamp::from_jiff(jiff::Timestamp::UNIX_EPOCH);
    /// assert_eq!(moment.as_jiff(), jiff::Timestamp::UNIX_EPOCH);
    /// ```
    #[must_use]
    pub const fn as_jiff(self) -> jiff::Timestamp {
        self.0
    }

    /// Rounds to the microsecond, as PostgreSQL does when it stores a `timestamptz`.
    ///
    /// Clocks on Linux report nanoseconds, PostgreSQL keeps microseconds. A time read back from
    /// a database column and the same time folded from the event log only compare equal once
    /// both are at the database's precision. Ties round to even, like PostgreSQL; a timestamp at
    /// the very end of the supported range is returned unchanged.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let moment: UtcTimestamp = "2026-12-16T04:31:56.589604428Z".parse()?;
    /// assert_eq!(moment.rounded_to_microseconds().to_string(), "2026-12-16T04:31:56.589604Z");
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn rounded_to_microseconds(self) -> Self {
        self.0
            .round(
                jiff::TimestampRound::new()
                    .smallest(jiff::Unit::Microsecond)
                    .mode(jiff::RoundMode::HalfEven),
            )
            .map_or(self, Self)
    }

    /// Creates a timestamp from milliseconds since the Unix epoch.
    ///
    /// # Errors
    ///
    /// Returns [`TimeError::OutOfRange`] when the value is outside the supported range.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// assert_eq!(UtcTimestamp::from_unix_milliseconds(1_000)?.to_string(), "1970-01-01T00:00:01Z");
    /// assert!(UtcTimestamp::from_unix_milliseconds(i64::MAX).is_err());
    /// # Ok::<(), luigi_core::primitives::time::TimeError>(())
    /// ```
    pub fn from_unix_milliseconds(milliseconds: i64) -> Result<Self, TimeError> {
        jiff::Timestamp::from_millisecond(milliseconds)
            .map(Self)
            .map_err(|source| TimeError::OutOfRange {
                operation: "from_unix_milliseconds",
                reason: source.to_string(),
            })
    }

    /// Returns milliseconds since the Unix epoch.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// assert_eq!(UtcTimestamp::from_unix_milliseconds(42)?.as_unix_milliseconds(), 42);
    /// # Ok::<(), luigi_core::primitives::time::TimeError>(())
    /// ```
    #[must_use]
    pub fn as_unix_milliseconds(self) -> i64 {
        self.0.as_millisecond()
    }

    /// Adds a duration.
    ///
    /// # Errors
    ///
    /// Returns [`TimeError::OutOfRange`] when the result cannot be represented.
    ///
    /// # Examples
    ///
    /// ```
    /// use jiff::SignedDuration;
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let start = UtcTimestamp::from_unix_milliseconds(0)?;
    /// assert_eq!(start.checked_add(SignedDuration::from_secs(2))?.as_unix_milliseconds(), 2_000);
    /// # Ok::<(), luigi_core::primitives::time::TimeError>(())
    /// ```
    pub fn checked_add(self, duration: SignedDuration) -> Result<Self, TimeError> {
        self.0
            .checked_add(duration)
            .map(Self)
            .map_err(|source| TimeError::OutOfRange {
                operation: "checked_add",
                reason: source.to_string(),
            })
    }

    /// Returns the time elapsed since `earlier`, negative when `earlier` is later.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::time::UtcTimestamp;
    ///
    /// let early = UtcTimestamp::from_unix_milliseconds(1_000)?;
    /// let late = UtcTimestamp::from_unix_milliseconds(3_500)?;
    /// assert_eq!(late.duration_since(early).as_millis(), 2_500);
    /// # Ok::<(), luigi_core::primitives::time::TimeError>(())
    /// ```
    #[must_use]
    pub fn duration_since(self, earlier: Self) -> SignedDuration {
        self.0.duration_since(earlier.0)
    }
}

impl fmt::Display for UtcTimestamp {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl FromStr for UtcTimestamp {
    type Err = TimeError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.parse::<jiff::Timestamp>()
            .map(Self)
            .map_err(|source| TimeError::InvalidTimestamp {
                input: text.to_owned(),
                reason: source.to_string(),
            })
    }
}

impl TryFrom<String> for UtcTimestamp {
    type Error = TimeError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<UtcTimestamp> for String {
    fn from(value: UtcTimestamp) -> Self {
        value.to_string()
    }
}

impl JsonSchema for UtcTimestamp {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("UtcTimestamp")
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({ "type": "string", "format": "date-time" })
    }
}

/// Source of the current time.
///
/// The domain core never reads the system clock. The system-clock adapter lives
/// at the edge and arrives in a later phase; `FixedClock` is in `luigi-test-support`.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::time::{ClockPort, UtcTimestamp};
///
/// struct Epoch;
/// impl ClockPort for Epoch {
///     fn now(&self) -> UtcTimestamp {
///         UtcTimestamp::from_jiff(jiff::Timestamp::UNIX_EPOCH)
///     }
/// }
/// assert_eq!(Epoch.now().as_unix_milliseconds(), 0);
/// ```
pub trait ClockPort: Send + Sync {
    /// Returns the current instant.
    fn now(&self) -> UtcTimestamp;
}

/// A calendar date without a time zone, such as the `verified_on` manifest field.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::time::CalendarDate;
///
/// let date: CalendarDate = "2026-12-11".parse()?;
/// assert_eq!(date, CalendarDate::from_ymd(2026, 12, 11)?);
/// # Ok::<(), luigi_core::primitives::time::TimeError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct CalendarDate(jiff::civil::Date);

impl CalendarDate {
    /// Creates a date from year, month and day.
    ///
    /// # Errors
    ///
    /// Returns [`TimeError::InvalidDate`] when the combination is not a real date.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::time::CalendarDate;
    ///
    /// assert!(CalendarDate::from_ymd(2024, 2, 29).is_ok());
    /// assert!(CalendarDate::from_ymd(2025, 2, 29).is_err());
    /// ```
    pub fn from_ymd(year: i16, month: i8, day: i8) -> Result<Self, TimeError> {
        jiff::civil::Date::new(year, month, day)
            .map(Self)
            .map_err(|source| TimeError::InvalidDate {
                input: format!("{year}-{month}-{day}"),
                reason: source.to_string(),
            })
    }
}

impl fmt::Display for CalendarDate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}", self.0)
    }
}

impl FromStr for CalendarDate {
    type Err = TimeError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let parsed =
            text.parse::<jiff::civil::Date>()
                .map_err(|source| TimeError::InvalidDate {
                    input: text.to_owned(),
                    reason: source.to_string(),
                })?;
        if parsed.to_string() == text {
            Ok(Self(parsed))
        } else {
            Err(TimeError::InvalidDate {
                input: text.to_owned(),
                reason: "expected exactly YYYY-MM-DD".to_owned(),
            })
        }
    }
}

impl TryFrom<String> for CalendarDate {
    type Error = TimeError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<CalendarDate> for String {
    fn from(value: CalendarDate) -> Self {
        value.to_string()
    }
}

impl JsonSchema for CalendarDate {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("CalendarDate")
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({ "type": "string", "format": "date" })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    struct EpochClock;

    impl ClockPort for EpochClock {
        fn now(&self) -> UtcTimestamp {
            UtcTimestamp::from_jiff(jiff::Timestamp::UNIX_EPOCH)
        }
    }

    #[test]
    fn clock_port_when_implemented_returns_the_fixed_instant() {
        assert_eq!(EpochClock.now().as_jiff(), jiff::Timestamp::UNIX_EPOCH);
    }

    #[test]
    fn from_str_when_offset_is_given_normalizes_to_utc() {
        let moment: UtcTimestamp = "2026-12-11T10:00:00+02:00".parse().unwrap();

        assert_eq!(moment.to_string(), "2026-12-11T08:00:00Z");
    }

    #[test]
    fn from_str_when_offset_is_missing_returns_invalid_timestamp() {
        let result = "2026-12-11T10:00:00".parse::<UtcTimestamp>();

        assert!(
            matches!(&result, Err(TimeError::InvalidTimestamp { input, .. }) if input == "2026-12-11T10:00:00")
        );
        assert!(
            result
                .unwrap_err()
                .to_string()
                .contains("invalid timestamp")
        );
    }

    #[test]
    fn unix_milliseconds_when_in_range_round_trip() {
        let moment = UtcTimestamp::from_unix_milliseconds(1_700_000_000_123).unwrap();

        assert_eq!(moment.as_unix_milliseconds(), 1_700_000_000_123);
        assert_eq!(UtcTimestamp::from_jiff(moment.as_jiff()), moment);
    }

    #[test]
    fn from_unix_milliseconds_when_out_of_range_returns_error() {
        let result = UtcTimestamp::from_unix_milliseconds(i64::MAX);

        assert!(matches!(
            &result,
            Err(TimeError::OutOfRange {
                operation: "from_unix_milliseconds",
                ..
            })
        ));
        assert!(result.unwrap_err().to_string().contains("out of range"));
    }

    #[test]
    fn checked_add_when_result_fits_moves_the_instant() {
        let start = UtcTimestamp::from_unix_milliseconds(0).unwrap();

        let later = start.checked_add(SignedDuration::from_secs(90)).unwrap();

        assert_eq!(later.as_unix_milliseconds(), 90_000);
    }

    #[test]
    fn checked_add_when_result_overflows_returns_error() {
        let start = UtcTimestamp::from_unix_milliseconds(0).unwrap();

        let result = start.checked_add(SignedDuration::MAX);

        assert!(matches!(
            &result,
            Err(TimeError::OutOfRange {
                operation: "checked_add",
                ..
            })
        ));
    }

    #[test]
    fn duration_since_when_earlier_is_later_is_negative() {
        let early = UtcTimestamp::from_unix_milliseconds(1_000).unwrap();
        let late = UtcTimestamp::from_unix_milliseconds(4_000).unwrap();

        assert_eq!(late.duration_since(early), SignedDuration::from_secs(3));
        assert_eq!(early.duration_since(late), SignedDuration::from_secs(-3));
    }

    #[test]
    fn timestamp_serde_when_round_tripped_uses_rfc_3339() {
        let moment = UtcTimestamp::from_unix_milliseconds(1_000).unwrap();

        let json = serde_json::to_string(&moment).unwrap();

        assert_eq!(json, "\"1970-01-01T00:00:01Z\"");
        assert_eq!(serde_json::from_str::<UtcTimestamp>(&json).unwrap(), moment);
        assert!(serde_json::from_str::<UtcTimestamp>("\"nope\"").is_err());
    }

    #[test]
    fn timestamp_schema_when_generated_is_a_date_time_string() {
        let schema = serde_json::to_value(schemars::schema_for!(UtcTimestamp)).unwrap();

        assert_eq!(<UtcTimestamp as JsonSchema>::schema_name(), "UtcTimestamp");
        assert_eq!(schema["format"], "date-time");
        assert_eq!(schema["type"], "string");
    }

    #[test]
    fn calendar_date_when_valid_round_trips() {
        let date: CalendarDate = "2026-12-11".parse().unwrap();

        assert_eq!(date, CalendarDate::from_ymd(2026, 12, 11).unwrap());
        assert_eq!(date.to_string(), "2026-12-11");
        let json = serde_json::to_string(&date).unwrap();
        assert_eq!(json, "\"2026-12-11\"");
        assert_eq!(serde_json::from_str::<CalendarDate>(&json).unwrap(), date);
        assert!(serde_json::from_str::<CalendarDate>("\"nope\"").is_err());
    }

    #[test]
    fn calendar_date_when_not_a_real_date_returns_error() {
        let from_parts = CalendarDate::from_ymd(2025, 2, 30);
        let from_text = "2025-13-01".parse::<CalendarDate>();

        assert!(
            matches!(&from_parts, Err(TimeError::InvalidDate { input, .. }) if input == "2025-2-30")
        );
        assert!(
            matches!(&from_text, Err(TimeError::InvalidDate { input, .. }) if input == "2025-13-01")
        );
        assert!(from_text.unwrap_err().to_string().contains("invalid date"));
    }

    #[test]
    fn calendar_date_when_text_has_extra_parts_returns_error() {
        let result = "2026-12-11T10:00:00".parse::<CalendarDate>();

        assert!(
            matches!(&result, Err(TimeError::InvalidDate { reason, .. }) if reason.contains("YYYY-MM-DD"))
        );
    }

    #[test]
    fn calendar_date_schema_when_generated_is_a_date_string() {
        let schema = serde_json::to_value(schemars::schema_for!(CalendarDate)).unwrap();

        assert_eq!(<CalendarDate as JsonSchema>::schema_name(), "CalendarDate");
        assert_eq!(schema["format"], "date");
    }

    proptest! {
        #[test]
        fn unix_milliseconds_when_in_supported_range_round_trip(
            milliseconds in -62_135_596_800_000_i64..253_402_207_200_000_i64
        ) {
            let moment = UtcTimestamp::from_unix_milliseconds(milliseconds).unwrap();
            prop_assert_eq!(moment.as_unix_milliseconds(), milliseconds);
        }

        #[test]
        fn timestamp_when_displayed_round_trips(
            milliseconds in -62_135_596_800_000_i64..253_402_207_200_000_i64
        ) {
            let moment = UtcTimestamp::from_unix_milliseconds(milliseconds).unwrap();
            prop_assert_eq!(moment.to_string().parse::<UtcTimestamp>().unwrap(), moment);
        }

        #[test]
        fn parsers_when_given_arbitrary_text_never_panic(text in any::<String>()) {
            let _ = text.parse::<UtcTimestamp>();
            let _ = text.parse::<CalendarDate>();
        }

        #[test]
        fn calendar_date_when_displayed_round_trips(year in 1_i16..=9999, month in 1_i8..=12, day in 1_i8..=28) {
            let date = CalendarDate::from_ymd(year, month, day).unwrap();
            prop_assert_eq!(date.to_string().parse::<CalendarDate>().unwrap(), date);
        }
    }

    #[test]
    fn rounded_to_microseconds_when_given_nanoseconds_matches_postgresql() {
        // Arrange
        let cases = [
            (
                "2026-12-16T04:31:56.589604428Z",
                "2026-12-16T04:31:56.589604Z",
            ),
            (
                "2026-12-16T04:31:56.589604501Z",
                "2026-12-16T04:31:56.589605Z",
            ),
            (
                "2026-12-16T04:31:56.589604500Z",
                "2026-12-16T04:31:56.589604Z",
            ),
            (
                "2026-12-16T04:31:56.589605500Z",
                "2026-12-16T04:31:56.589606Z",
            ),
            ("2026-12-16T04:31:56Z", "2026-12-16T04:31:56Z"),
        ];

        // Act
        let rounded: Vec<String> = cases
            .iter()
            .map(|(input, _)| {
                input
                    .parse::<UtcTimestamp>()
                    .unwrap()
                    .rounded_to_microseconds()
                    .to_string()
            })
            .collect();

        // Assert
        let expected: Vec<String> = cases
            .iter()
            .map(|(_, output)| (*output).to_owned())
            .collect();
        assert_eq!(rounded, expected);
    }

    #[test]
    fn rounded_to_microseconds_when_at_the_end_of_the_range_is_unchanged() {
        // Arrange
        let last = UtcTimestamp::from_jiff(jiff::Timestamp::MAX);

        // Act
        let rounded = last.rounded_to_microseconds();

        // Assert
        assert_eq!(rounded, last);
    }
}
