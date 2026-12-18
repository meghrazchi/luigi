//! Seeded, value-stable shuffling (ADR-0047, ADR-0050).
//!
//! The algorithm is in-house so a recorded seed reproduces the same order
//! across versions. Changing it breaks recorded seeds and needs an ADR.

use std::{borrow::Cow, fmt, str::FromStr};

use schemars::{JsonSchema, Schema, SchemaGenerator, json_schema};
use serde::{Deserialize, Serialize};

/// A recorded shuffle seed. Serialized as 16 lowercase hex digits so JSON
/// consumers do not lose precision above 2^53.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::shuffle::ShuffleSeed;
///
/// let seed = ShuffleSeed::new(255);
/// assert_eq!(seed.to_string(), "00000000000000ff");
/// assert_eq!("00000000000000ff".parse::<ShuffleSeed>(), Ok(seed));
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(try_from = "String", into = "String")]
pub struct ShuffleSeed(u64);

/// Error returned when text is not 16 lowercase hex digits.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::shuffle::ShuffleSeed;
///
/// assert_eq!("zz".parse::<ShuffleSeed>().unwrap_err().input, "zz");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("invalid shuffle seed `{input}` (expected 16 lowercase hex digits)")]
pub struct ShuffleSeedParseError {
    /// The text that failed to parse.
    pub input: String,
}

impl ShuffleSeed {
    /// Wraps a raw seed value.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::shuffle::ShuffleSeed;
    ///
    /// assert_eq!(ShuffleSeed::new(7).get(), 7);
    /// ```
    #[must_use]
    pub const fn new(value: u64) -> Self {
        Self(value)
    }

    /// The raw seed value.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::shuffle::ShuffleSeed;
    ///
    /// assert_eq!(ShuffleSeed::new(9).get(), 9);
    /// ```
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for ShuffleSeed {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:016x}", self.0)
    }
}

impl FromStr for ShuffleSeed {
    type Err = ShuffleSeedParseError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let is_lower_hex = |byte: u8| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte);
        if text.len() == 16
            && text.bytes().all(is_lower_hex)
            && let Ok(value) = u64::from_str_radix(text, 16)
        {
            return Ok(Self(value));
        }
        Err(ShuffleSeedParseError {
            input: text.to_owned(),
        })
    }
}

impl TryFrom<String> for ShuffleSeed {
    type Error = ShuffleSeedParseError;

    fn try_from(text: String) -> Result<Self, Self::Error> {
        text.parse()
    }
}

impl From<ShuffleSeed> for String {
    fn from(seed: ShuffleSeed) -> Self {
        seed.to_string()
    }
}

impl JsonSchema for ShuffleSeed {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("ShuffleSeed")
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        json_schema!({ "type": "string", "pattern": "^[0-9a-f]{16}$" })
    }
}

/// Vigna's `SplitMix64` generator.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::shuffle::{ShuffleSeed, SplitMix64Sequence};
///
/// let mut sequence = SplitMix64Sequence::new(ShuffleSeed::new(0));
/// assert_eq!(sequence.next_u64(), 0xe220_a839_7b1d_cdaf);
/// ```
#[derive(Debug, Clone)]
pub struct SplitMix64Sequence {
    state: u64,
}

impl SplitMix64Sequence {
    /// Starts a sequence from a seed.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::shuffle::{ShuffleSeed, SplitMix64Sequence};
    ///
    /// let _sequence = SplitMix64Sequence::new(ShuffleSeed::new(1));
    /// ```
    #[must_use]
    pub const fn new(seed: ShuffleSeed) -> Self {
        Self { state: seed.get() }
    }

    /// The next 64-bit output.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::shuffle::{ShuffleSeed, SplitMix64Sequence};
    ///
    /// let mut sequence = SplitMix64Sequence::new(ShuffleSeed::new(0));
    /// let first = sequence.next_u64();
    /// assert_ne!(first, sequence.next_u64());
    /// ```
    pub const fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut mixed = self.state;
        mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        mixed ^ (mixed >> 31)
    }

    /// A value in `0..bound`, or `None` when `bound` is zero. Always
    /// advances the sequence. The modulo bias is negligible for bounds far
    /// below 2^64 and acceptable for ordering work.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::primitives::shuffle::{ShuffleSeed, SplitMix64Sequence};
    ///
    /// let mut sequence = SplitMix64Sequence::new(ShuffleSeed::new(3));
    /// assert!(sequence.next_below(10).is_some_and(|value| value < 10));
    /// assert_eq!(sequence.next_below(0), None);
    /// ```
    pub const fn next_below(&mut self, bound: u64) -> Option<u64> {
        self.next_u64().checked_rem(bound)
    }
}

/// Shuffles `items` in place (Fisher-Yates from the end). The same seed
/// always gives the same order for the same length.
///
/// # Examples
///
/// ```
/// use luigi_core::primitives::shuffle::{shuffle_in_place, ShuffleSeed};
///
/// let mut items = [1, 2, 3, 4, 5];
/// shuffle_in_place(&mut items, ShuffleSeed::new(42));
/// let mut sorted = items;
/// sorted.sort();
/// assert_eq!(sorted, [1, 2, 3, 4, 5]);
/// ```
pub fn shuffle_in_place<T>(items: &mut [T], seed: ShuffleSeed) {
    let mut sequence = SplitMix64Sequence::new(seed);
    for upper in (1..items.len()).rev() {
        // Conversions cannot fail for real slice lengths; if one ever did,
        // that position would simply stay where it is.
        let pick = u64::try_from(upper)
            .ok()
            .and_then(|value| value.checked_add(1))
            .and_then(|bound| sequence.next_below(bound))
            .and_then(|value| usize::try_from(value).ok());
        let _swapped: Option<()> = pick.map(|pick_index| items.swap(upper, pick_index));
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{ShuffleSeed, ShuffleSeedParseError, SplitMix64Sequence, shuffle_in_place};

    #[test]
    fn next_u64_when_seed_is_zero_matches_reference_outputs() {
        // Arrange
        let mut sequence = SplitMix64Sequence::new(ShuffleSeed::new(0));

        // Act
        let outputs = [
            sequence.next_u64(),
            sequence.next_u64(),
            sequence.next_u64(),
        ];

        // Assert
        assert_eq!(
            outputs,
            [
                0xe220_a839_7b1d_cdaf,
                0x6e78_9e6a_a1b9_65f4,
                0x06c4_5d18_8009_454f
            ]
        );
    }

    #[test]
    fn next_below_when_bound_is_zero_returns_none() {
        // Arrange
        let mut sequence = SplitMix64Sequence::new(ShuffleSeed::new(1));

        // Act
        let result = sequence.next_below(0);

        // Assert
        assert_eq!(result, None);
    }

    #[test]
    fn next_below_when_bound_is_positive_stays_below_bound() {
        // Arrange
        let mut sequence = SplitMix64Sequence::new(ShuffleSeed::new(1));

        // Act
        let values: Vec<Option<u64>> = (0..50).map(|_| sequence.next_below(7)).collect();

        // Assert
        assert!(
            values
                .iter()
                .all(|value| value.is_some_and(|inner| inner < 7))
        );
    }

    #[test]
    fn shuffle_when_seed_is_42_gives_frozen_order() {
        // Arrange
        let mut items: Vec<u32> = (0..10).collect();

        // Act
        shuffle_in_place(&mut items, ShuffleSeed::new(42));

        // Assert
        // FROZEN: changing the algorithm breaks recorded seeds and needs an ADR.
        assert_eq!(items, FROZEN_ORDER_SEED_42);
    }

    const FROZEN_ORDER_SEED_42: [u32; 10] = [0, 9, 5, 8, 6, 4, 7, 2, 1, 3];

    #[test]
    fn shuffle_when_slice_is_empty_or_single_leaves_it_unchanged() {
        // Arrange
        let mut empty: Vec<u8> = Vec::new();
        let mut single = vec![9_u8];

        // Act
        shuffle_in_place(&mut empty, ShuffleSeed::new(5));
        shuffle_in_place(&mut single, ShuffleSeed::new(5));

        // Assert
        assert_eq!(empty, Vec::<u8>::new());
        assert_eq!(single, vec![9]);
    }

    #[test]
    fn seed_when_formatted_is_sixteen_lowercase_hex_digits() {
        // Arrange
        let seed = ShuffleSeed::new(u64::MAX - 1);

        // Act
        let text = seed.to_string();

        // Assert
        assert_eq!(text, "fffffffffffffffe");
        assert_eq!(text.parse::<ShuffleSeed>(), Ok(seed));
    }

    #[test]
    fn seed_parse_when_text_is_malformed_returns_error_with_input() {
        // Arrange
        let inputs = [
            "",
            "ff",
            "00000000000000FF",
            "+000000000000001",
            "000000000000000g",
            "00000000000000000",
        ];

        // Act / Assert
        for input in inputs {
            assert_eq!(
                input.parse::<ShuffleSeed>(),
                Err(ShuffleSeedParseError {
                    input: input.to_owned()
                }),
                "{input}"
            );
        }
        assert!(
            "zz".parse::<ShuffleSeed>()
                .unwrap_err()
                .to_string()
                .contains("`zz`")
        );
    }

    #[test]
    fn seed_serde_when_above_2_pow_53_round_trips_as_hex_string() {
        // Arrange
        let seed = ShuffleSeed::new(u64::MAX);

        // Act
        let json = serde_json::to_string(&seed);
        let back: Result<ShuffleSeed, _> = serde_json::from_str("\"ffffffffffffffff\"");
        let bad: Result<ShuffleSeed, _> = serde_json::from_str("\"nope\"");

        // Assert
        assert_eq!(json.ok().as_deref(), Some("\"ffffffffffffffff\""));
        assert_eq!(back.ok(), Some(seed));
        assert!(bad.is_err());
    }

    #[test]
    fn seed_schema_name_when_read_is_shuffle_seed() {
        assert_eq!(
            <ShuffleSeed as schemars::JsonSchema>::schema_name(),
            "ShuffleSeed"
        );
    }

    #[test]
    fn seed_schema_when_generated_has_hex_pattern() {
        // Arrange / Act
        let schema = schemars::schema_for!(ShuffleSeed);
        let pattern = schema
            .as_value()
            .get("pattern")
            .and_then(|value| value.as_str());

        // Assert
        assert_eq!(pattern, Some("^[0-9a-f]{16}$"));
    }

    proptest! {
        #[test]
        fn shuffle_when_applied_keeps_a_permutation_and_is_deterministic(
            items in proptest::collection::vec(any::<u16>(), 0..64),
            seed in any::<u64>(),
        ) {
            // Arrange
            let mut first = items.clone();
            let mut second = items.clone();

            // Act
            shuffle_in_place(&mut first, ShuffleSeed::new(seed));
            shuffle_in_place(&mut second, ShuffleSeed::new(seed));

            // Assert
            prop_assert_eq!(&first, &second);
            let mut sorted_input = items;
            sorted_input.sort_unstable();
            first.sort_unstable();
            prop_assert_eq!(first, sorted_input);
        }

        #[test]
        fn seed_when_formatted_round_trips(value in any::<u64>()) {
            // Arrange
            let seed = ShuffleSeed::new(value);

            // Act
            let parsed = seed.to_string().parse::<ShuffleSeed>();

            // Assert
            prop_assert_eq!(parsed, Ok(seed));
        }
    }
}
