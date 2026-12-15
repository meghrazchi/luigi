//! The `--since` and `--until` values of the read commands (ADR-0043, ADR-0058 k).
//!
//! A bound is either an age, counted back from now (`30d` for days, `12h` for hours), or an
//! RFC 3339 time such as `2026-12-01T00:00:00Z` or `2026-12-01T09:00:00+01:00`. Times are
//! compared in UTC, to the microsecond, the precision the database keeps.

use std::{fmt, str::FromStr};

use jiff::{SignedDuration, Timestamp};
use luigi_core::primitives::time::{TimeError, UtcTimestamp};

/// How far back a read looks when neither `--run` nor `--since` is given.
pub const DEFAULT_WINDOW: TimeBound = TimeBound::Ago {
    amount: 30,
    unit: AgeUnit::Days,
};

/// Seconds in an hour.
const SECONDS_PER_HOUR: i64 = 3_600;

/// Hours in a day.
const HOURS_PER_DAY: i64 = 24;

/// The unit of an age.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AgeUnit {
    /// `d`: days of 24 hours.
    Days,
    /// `h`: hours.
    Hours,
}

/// A `--since` or `--until` value that could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error(
    "`{input}` is not a time: use an age such as 30d (days) or 12h (hours), or an RFC 3339 time \
     such as 2026-12-01T00:00:00Z"
)]
pub struct InvalidTimeBound {
    /// The value that was given.
    pub input: String,
}

/// One end of a time window.
///
/// # Examples
///
/// ```
/// use luigi_cli::time_window::TimeBound;
/// use luigi_core::primitives::time::UtcTimestamp;
///
/// let now: UtcTimestamp = "2026-12-15T10:00:00Z".parse()?;
/// let since: TimeBound = "12h".parse()?;
/// assert_eq!(since.resolve(now)?.to_string(), "2026-12-14T22:00:00Z");
/// let fixed: TimeBound = "2026-12-01T00:00:00+01:00".parse()?;
/// assert_eq!(fixed.resolve(now)?.to_string(), "2026-11-30T23:00:00Z");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TimeBound {
    /// This long before now.
    Ago {
        /// How many units.
        amount: u32,
        /// Days or hours.
        unit: AgeUnit,
    },
    /// This exact time.
    Exactly(UtcTimestamp),
}

impl TimeBound {
    /// The bound as a UTC time, with ages counted back from `now`, cut to whole microseconds.
    ///
    /// # Errors
    ///
    /// Returns [`TimeError`] when the age reaches before the earliest representable time.
    ///
    /// # Examples
    ///
    /// See [`TimeBound`].
    pub fn resolve(self, now: UtcTimestamp) -> Result<UtcTimestamp, TimeError> {
        match self {
            Self::Ago { amount, unit } => {
                let hours = match unit {
                    AgeUnit::Days => i64::from(amount).saturating_mul(HOURS_PER_DAY),
                    AgeUnit::Hours => i64::from(amount),
                };
                let seconds = hours.saturating_mul(SECONDS_PER_HOUR);
                now.checked_add(SignedDuration::from_secs(seconds.saturating_neg()))
                    .map(whole_microseconds)
            }
            Self::Exactly(time) => Ok(whole_microseconds(time)),
        }
    }
}

/// `time` without its sub-microsecond part.
///
/// # Examples
///
/// ```
/// use luigi_cli::time_window::whole_microseconds;
///
/// let precise = "2026-12-15T10:00:00.123456789Z".parse()?;
/// assert_eq!(whole_microseconds(precise).to_string(), "2026-12-15T10:00:00.123456Z");
/// # Ok::<(), luigi_core::primitives::time::TimeError>(())
/// ```
#[must_use]
pub fn whole_microseconds(time: UtcTimestamp) -> UtcTimestamp {
    Timestamp::from_microsecond(time.as_jiff().as_microsecond())
        .map_or(time, UtcTimestamp::from_jiff)
}

impl FromStr for TimeBound {
    type Err = InvalidTimeBound;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let invalid = || InvalidTimeBound {
            input: text.to_owned(),
        };
        let age = text
            .strip_suffix('d')
            .map(|digits| (digits, AgeUnit::Days))
            .or_else(|| {
                text.strip_suffix('h')
                    .map(|digits| (digits, AgeUnit::Hours))
            });
        match age {
            Some((digits, unit))
                if !digits.is_empty() && digits.bytes().all(|byte| byte.is_ascii_digit()) =>
            {
                digits
                    .parse::<u32>()
                    .map(|amount| Self::Ago { amount, unit })
                    .map_err(|_overflow| invalid())
            }
            _ => text
                .parse::<UtcTimestamp>()
                .map(Self::Exactly)
                .map_err(|_bad_time| invalid()),
        }
    }
}

impl fmt::Display for TimeBound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Ago {
                amount,
                unit: AgeUnit::Days,
            } => write!(formatter, "{amount}d"),
            Self::Ago {
                amount,
                unit: AgeUnit::Hours,
            } => write!(formatter, "{amount}h"),
            Self::Exactly(time) => write!(formatter, "{time}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn now() -> UtcTimestamp {
        "2026-12-15T10:00:00.987654321Z".parse().unwrap()
    }

    #[test]
    fn from_str_when_an_age_in_days_is_given_counts_back_whole_days() {
        // Arrange
        let text = "30d";

        // Act
        let bound: TimeBound = text.parse().unwrap();

        // Assert
        assert_eq!(bound, DEFAULT_WINDOW);
        assert_eq!(bound.to_string(), "30d");
        assert_eq!(
            bound.resolve(now()).unwrap().to_string(),
            "2026-11-15T10:00:00.987654Z"
        );
    }

    #[test]
    fn from_str_when_an_age_in_hours_is_given_counts_back_hours() {
        // Act
        let bound: TimeBound = "12h".parse().unwrap();

        // Assert
        assert_eq!(bound.to_string(), "12h");
        assert_eq!(
            bound.resolve(now()).unwrap().to_string(),
            "2026-12-14T22:00:00.987654Z"
        );
    }

    #[test]
    fn from_str_when_an_rfc_3339_time_is_given_keeps_it_in_utc() {
        // Act
        let bound: TimeBound = "2026-12-01T09:30:00+01:00".parse().unwrap();

        // Assert
        assert_eq!(bound.to_string(), "2026-12-01T08:30:00Z");
        assert_eq!(
            bound.resolve(now()).unwrap().to_string(),
            "2026-12-01T08:30:00Z"
        );
    }

    #[test]
    fn from_str_when_the_value_is_not_a_time_says_which_forms_work() {
        // Arrange
        let inputs = [
            "",
            "d",
            "h",
            "-3d",
            "3w",
            "99999999999d",
            "yesterday",
            "1.5h",
        ];

        // Act
        let errors: Vec<InvalidTimeBound> = inputs
            .iter()
            .map(|input| input.parse::<TimeBound>().unwrap_err())
            .collect();

        // Assert
        for (input, error) in inputs.iter().zip(&errors) {
            assert_eq!(error.input, *input);
        }
        assert!(errors[0].to_string().contains("30d (days) or 12h (hours)"));
    }

    #[test]
    fn resolve_when_the_age_reaches_before_the_earliest_time_is_an_error() {
        // Arrange
        let bound = TimeBound::Ago {
            amount: u32::MAX,
            unit: AgeUnit::Days,
        };

        // Act
        let resolved = bound.resolve(now());

        // Assert
        assert!(resolved.is_err());
    }
}
