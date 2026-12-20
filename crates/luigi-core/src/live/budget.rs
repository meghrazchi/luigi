//! Budgets, prices and token estimates of live runs (ADR-0061 g).
//!
//! Money is held as whole micro-USD (`u64`), never as floating point. Amounts in a TOML file
//! may be integers or decimals; they are converted exactly, and an amount finer than one
//! micro-USD, a negative amount, NaN or infinity is refused. Costs are rounded up to the next
//! micro-USD, so an estimate never comes out low because of rounding.
//!
//! The estimate is an over-estimate on purpose: for each turn, `ceil(chars / 3)` input tokens
//! and `max_output_tokens` output tokens.

use std::num::NonZeroU32;

use serde::{Deserialize, Serialize};

use crate::execution::scheduling::{
    budget::Usage,
    limits::{Budget, CostMicros, LimitsError, RequestRate, TargetLimits, TokenCount},
};

/// Micro-USD in one USD.
const MICROS_PER_USD: u64 = 1_000_000;
/// Tokens per priced unit: prices are per million tokens.
const TOKENS_PER_PRICED_UNIT: u128 = 1_000_000;
/// Decimal places of a USD amount: micro-USD.
const USD_DECIMALS: u32 = 6;
/// Decimal places of a request rate: milli-requests per second.
const RATE_DECIMALS: u32 = 3;
/// Characters counted as one input token in the estimate.
const CHARACTERS_PER_ESTIMATED_TOKEN: u64 = 3;

/// The default token limit of a run.
pub const DEFAULT_MAX_TOKENS_PER_RUN: u64 = 200_000;
/// The default request rate, in milli-requests per second (1 request per second).
pub const DEFAULT_MILLI_REQUESTS_PER_SECOND: u32 = 1_000;
/// The highest request rate the MVP allows, in milli-requests per second (10 per second).
pub const MAX_MILLI_REQUESTS_PER_SECOND: u32 = 10_000;
/// The default number of attempts in flight at once.
pub const DEFAULT_CONCURRENCY: u32 = 2;
/// The highest concurrency the MVP allows.
pub const MAX_CONCURRENCY: u32 = 8;
/// The default output token limit sent with each request.
pub const DEFAULT_MAX_OUTPUT_TOKENS: u32 = 512;
/// The highest output token limit a target may set.
pub const MAX_MAX_OUTPUT_TOKENS: u32 = 32_768;

/// What is wrong with a number in a budget or price.
///
/// # Examples
///
/// ```
/// use luigi_core::live::budget::AmountProblem;
///
/// assert_eq!(AmountProblem::Negative.to_string(), "it is negative");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AmountProblem {
    /// Not a TOML integer or float.
    #[error("it is not a number")]
    NotANumber,
    /// Below zero.
    #[error("it is negative")]
    Negative,
    /// NaN or infinity.
    #[error("it is not a finite number")]
    NotFinite,
    /// More decimal places than the unit allows.
    #[error("it has more decimal places than allowed")]
    TooPrecise,
    /// Too large to hold.
    #[error("it is too large")]
    TooLarge,
}

/// Why a budget, price or output limit was refused. Each message says what to change.
///
/// # Examples
///
/// ```
/// use luigi_core::live::budget::{BudgetError, LiveBudget};
///
/// let budget = LiveBudget::new(1_000, Some(5_000_000), 1_000, 2)?;
/// assert_eq!(budget.require_pricing(None), Err(BudgetError::CostLimitWithoutPricing));
/// # Ok::<(), BudgetError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BudgetError {
    /// A number could not be converted.
    #[error(
        "{field} is invalid: {problem}; write a non-negative number such as 20 or 0.5 (at most \
         6 decimal places for USD and 3 for requests_per_second)"
    )]
    InvalidAmount {
        /// The TOML key.
        field: &'static str,
        /// What is wrong.
        problem: AmountProblem,
    },
    /// `max_tokens_per_run` is zero.
    #[error("max_tokens_per_run must be at least 1; leave it out for the default of 200000")]
    ZeroTokenLimit,
    /// `max_cost_per_run_usd` is zero.
    #[error("max_cost_per_run_usd must be above 0; leave it out to set no cost limit")]
    ZeroCostLimit,
    /// `concurrency` is outside 1 to 8.
    #[error("concurrency {value} is outside 1 to 8, the MVP limit; lower it")]
    ConcurrencyOutOfRange {
        /// The refused value.
        value: i64,
    },
    /// `requests_per_second` is outside (0, 10].
    #[error(
        "requests_per_second must be above 0 and at most 10 (the MVP limit), found \
         {milli_requests_per_second} milli-requests per second"
    )]
    RequestRateOutOfRange {
        /// The refused rate, in milli-requests per second.
        milli_requests_per_second: u64,
    },
    /// `max_output_tokens` is outside 1 to 32768.
    #[error("max_output_tokens {value} is outside 1 to 32768; leave it out for the default of 512")]
    MaxOutputTokensOutOfRange {
        /// The refused value.
        value: u64,
    },
    /// A cost limit is set but there is no `[pricing]` (ADR-0061 g).
    #[error(
        "max_cost_per_run_usd is set but the target has no [pricing]; add [pricing] with \
         input_usd_per_million_tokens and output_usd_per_million_tokens (Luigi ships no price \
         list), or remove the cost limit"
    )]
    CostLimitWithoutPricing,
}

/// Converts a TOML integer or float into an integer with `decimals` implied decimal places.
fn scaled_integer(value: &toml::Value, decimals: u32) -> Result<u64, AmountProblem> {
    let text = match value {
        toml::Value::Integer(integer) => {
            if *integer < 0 {
                return Err(AmountProblem::Negative);
            }
            integer.to_string()
        }
        toml::Value::Float(float) => {
            if !float.is_finite() {
                return Err(AmountProblem::NotFinite);
            }
            if *float < 0.0 {
                return Err(AmountProblem::Negative);
            }
            // Display gives the shortest text that reads back as the same float, never with an
            // exponent; `abs` turns -0.0 into 0.
            float.abs().to_string()
        }
        _ => return Err(AmountProblem::NotANumber),
    };
    parse_scaled_decimal(&text, decimals)
}

/// Parses `digits[.digits]` into an integer with `decimals` implied decimal places.
fn parse_scaled_decimal(text: &str, decimals: u32) -> Result<u64, AmountProblem> {
    let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
    let is_digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
    if whole.is_empty() || !is_digits(whole) || !is_digits(fraction) {
        return Err(AmountProblem::NotANumber);
    }
    let fraction_length = u32::try_from(fraction.len()).unwrap_or(u32::MAX);
    let Some(missing_places) = decimals.checked_sub(fraction_length) else {
        return Err(AmountProblem::TooPrecise);
    };
    let whole_value = whole.parse::<u64>().map_err(|_| AmountProblem::TooLarge)?;
    let fraction_value = fraction.parse::<u64>().unwrap_or_default();
    whole_value
        .checked_mul(10_u64.saturating_pow(decimals))
        .and_then(|scaled| {
            scaled.checked_add(fraction_value.saturating_mul(10_u64.saturating_pow(missing_places)))
        })
        .ok_or(AmountProblem::TooLarge)
}

/// Converts a TOML number in USD, such as `20` or `0.15`, into micro-USD.
fn usd_from_toml(value: &toml::Value, field: &'static str) -> Result<CostMicros, BudgetError> {
    scaled_integer(value, USD_DECIMALS)
        .map(CostMicros::new)
        .map_err(|problem| BudgetError::InvalidAmount { field, problem })
}

/// Formats micro-USD for people, with 2 to 6 decimal places.
///
/// # Examples
///
/// ```
/// use luigi_core::{execution::scheduling::limits::CostMicros, live::budget::format_usd};
///
/// assert_eq!(format_usd(CostMicros::new(20_000_000)), "20.00 USD");
/// assert_eq!(format_usd(CostMicros::new(1_250)), "0.00125 USD");
/// ```
#[must_use]
pub fn format_usd(cost: CostMicros) -> String {
    let micros = cost.get();
    let whole = micros / MICROS_PER_USD;
    let fraction = format!("{:06}", micros % MICROS_PER_USD);
    let trimmed = fraction.trim_end_matches('0');
    let shown = if trimmed.len() < 2 {
        fraction.get(..2).unwrap_or("00")
    } else {
        trimmed
    };
    format!("{whole}.{shown} USD")
}

/// Prices of a target's model, per million tokens (ADR-0061 g). Luigi ships no price list.
///
/// # Examples
///
/// ```
/// use luigi_core::{
///     execution::scheduling::limits::CostMicros,
///     live::budget::{Pricing, TokenUsage},
/// };
///
/// let pricing = Pricing {
///     input_per_million_tokens: CostMicros::new(3_000_000),
///     output_per_million_tokens: CostMicros::new(15_000_000),
/// };
/// let usage = TokenUsage { input_tokens: 1_000, output_tokens: 1_000 };
/// assert_eq!(pricing.cost_of(usage), CostMicros::new(18_000));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct Pricing {
    /// Price of one million input tokens, in micro-USD.
    pub input_per_million_tokens: CostMicros,
    /// Price of one million output tokens, in micro-USD.
    pub output_per_million_tokens: CostMicros,
}

impl Pricing {
    /// The cost of some token usage, rounded up to the next micro-USD.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{
    ///     execution::scheduling::limits::CostMicros,
    ///     live::budget::{Pricing, TokenUsage},
    /// };
    ///
    /// let pricing = Pricing {
    ///     input_per_million_tokens: CostMicros::new(1),
    ///     output_per_million_tokens: CostMicros::ZERO,
    /// };
    /// let one_token = TokenUsage { input_tokens: 1, output_tokens: 0 };
    /// assert_eq!(pricing.cost_of(one_token), CostMicros::new(1));
    /// ```
    #[must_use]
    pub fn cost_of(&self, usage: TokenUsage) -> CostMicros {
        let input = u128::from(usage.input_tokens)
            .saturating_mul(u128::from(self.input_per_million_tokens.get()));
        let output = u128::from(usage.output_tokens)
            .saturating_mul(u128::from(self.output_per_million_tokens.get()));
        let micros = input
            .saturating_add(output)
            .div_ceil(TOKENS_PER_PRICED_UNIT);
        CostMicros::new(u64::try_from(micros).unwrap_or(u64::MAX))
    }
}

/// `[pricing]` as written in a target configuration.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawPricing {
    /// USD per million input tokens.
    input_usd_per_million_tokens: toml::Value,
    /// USD per million output tokens.
    output_usd_per_million_tokens: toml::Value,
}

impl TryFrom<RawPricing> for Pricing {
    type Error = BudgetError;

    fn try_from(raw: RawPricing) -> Result<Self, Self::Error> {
        Ok(Self {
            input_per_million_tokens: usd_from_toml(
                &raw.input_usd_per_million_tokens,
                "input_usd_per_million_tokens",
            )?,
            output_per_million_tokens: usd_from_toml(
                &raw.output_usd_per_million_tokens,
                "output_usd_per_million_tokens",
            )?,
        })
    }
}

/// Input and output tokens, estimated or reported.
///
/// # Examples
///
/// ```
/// use luigi_core::live::budget::TokenUsage;
///
/// let usage = TokenUsage { input_tokens: 10, output_tokens: 5 };
/// assert_eq!(usage.total_tokens(), 15);
/// ```
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct TokenUsage {
    /// Tokens sent to the model.
    pub input_tokens: u64,
    /// Tokens the model produced.
    pub output_tokens: u64,
}

impl TokenUsage {
    /// Input plus output tokens, stopping at the largest count instead of overflowing.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::budget::TokenUsage;
    ///
    /// assert_eq!(TokenUsage { input_tokens: u64::MAX, output_tokens: 1 }.total_tokens(), u64::MAX);
    /// ```
    #[must_use]
    pub const fn total_tokens(self) -> u64 {
        self.input_tokens.saturating_add(self.output_tokens)
    }

    /// Adds two usages field by field, stopping at the largest count instead of overflowing.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::budget::TokenUsage;
    ///
    /// let first = TokenUsage { input_tokens: 1, output_tokens: 2 };
    /// assert_eq!(first.saturating_add(first), TokenUsage { input_tokens: 2, output_tokens: 4 });
    /// ```
    #[must_use]
    pub const fn saturating_add(self, other: Self) -> Self {
        Self {
            input_tokens: self.input_tokens.saturating_add(other.input_tokens),
            output_tokens: self.output_tokens.saturating_add(other.output_tokens),
        }
    }

    /// The usage as the scheduler's budget ledger counts it: total tokens, and their cost when
    /// the target has prices (zero cost otherwise). The engine reserves this for an attempt's
    /// estimate and commits it for the real usage, which makes the budget a hard stop.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{
    ///     execution::scheduling::limits::CostMicros,
    ///     live::budget::{Pricing, TokenUsage},
    /// };
    ///
    /// let usage = TokenUsage { input_tokens: 1_000, output_tokens: 500 };
    /// let pricing = Pricing {
    ///     input_per_million_tokens: CostMicros::new(1_000_000),
    ///     output_per_million_tokens: CostMicros::new(2_000_000),
    /// };
    /// let counted = usage.to_scheduling_usage(Some(&pricing));
    /// assert_eq!(counted.tokens.get(), 1_500);
    /// assert_eq!(counted.cost, CostMicros::new(2_000));
    /// assert_eq!(usage.to_scheduling_usage(None).cost, CostMicros::ZERO);
    /// ```
    #[must_use]
    pub fn to_scheduling_usage(self, pricing: Option<&Pricing>) -> Usage {
        Usage::new(
            TokenCount::new(self.total_tokens()),
            pricing.map_or(CostMicros::ZERO, |prices| prices.cost_of(self)),
        )
    }
}

/// The output token limit sent with each request: 1 to 32768, 512 by default.
///
/// # Examples
///
/// ```
/// use luigi_core::live::budget::MaxOutputTokens;
///
/// assert_eq!(MaxOutputTokens::default().get(), 512);
/// assert!(MaxOutputTokens::new(0).is_err());
/// assert!(MaxOutputTokens::new(32_769).is_err());
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct MaxOutputTokens(NonZeroU32);

impl MaxOutputTokens {
    /// Checks and wraps an output token limit.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::MaxOutputTokensOutOfRange`] outside 1 to 32768.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::budget::MaxOutputTokens;
    ///
    /// assert_eq!(MaxOutputTokens::new(1_024)?.get(), 1_024);
    /// # Ok::<(), luigi_core::live::budget::BudgetError>(())
    /// ```
    pub fn new(value: u64) -> Result<Self, BudgetError> {
        u32::try_from(value)
            .ok()
            .filter(|limit| *limit <= MAX_MAX_OUTPUT_TOKENS)
            .and_then(NonZeroU32::new)
            .map(Self)
            .ok_or(BudgetError::MaxOutputTokensOutOfRange { value })
    }

    /// Returns the limit.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::budget::MaxOutputTokens;
    ///
    /// assert_eq!(MaxOutputTokens::new(64)?.get(), 64);
    /// # Ok::<(), luigi_core::live::budget::BudgetError>(())
    /// ```
    #[must_use]
    pub const fn get(self) -> u32 {
        self.0.get()
    }
}

impl Default for MaxOutputTokens {
    fn default() -> Self {
        Self(NonZeroU32::new(DEFAULT_MAX_OUTPUT_TOKENS).unwrap_or(NonZeroU32::MIN))
    }
}

/// The limits of one live run on one target (ADR-0061 g).
///
/// The engine enforces them through the scheduler: [`LiveBudget::target_limits`] gives the
/// target's concurrency, request rate and budget, and the scheduler's budget ledger reserves each
/// attempt's estimate before it starts and commits its real usage after. An attempt that cannot
/// reserve does not start.
///
/// # Examples
///
/// ```
/// use luigi_core::live::budget::LiveBudget;
///
/// let budget = LiveBudget::default();
/// assert_eq!(budget.max_tokens_per_run(), 200_000);
/// assert_eq!(budget.max_cost_per_run(), None);
/// assert_eq!(budget.milli_requests_per_second(), 1_000);
/// assert_eq!(budget.concurrency().get(), 2);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct LiveBudget {
    max_tokens_per_run: u64,
    max_cost_per_run: Option<CostMicros>,
    milli_requests_per_second: NonZeroU32,
    concurrency: NonZeroU32,
}

impl LiveBudget {
    /// Checks and builds a budget.
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::ZeroTokenLimit`], [`BudgetError::ZeroCostLimit`],
    /// [`BudgetError::RequestRateOutOfRange`] or [`BudgetError::ConcurrencyOutOfRange`] when a
    /// value is outside the MVP limits: concurrency 1 to 8, and a rate above 0 and at most 10
    /// requests per second.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::budget::LiveBudget;
    ///
    /// let budget = LiveBudget::new(50_000, Some(20_000_000), 500, 4)?;
    /// assert_eq!(budget.concurrency().get(), 4);
    /// assert!(LiveBudget::new(50_000, None, 1_000, 9).is_err());
    /// assert!(LiveBudget::new(50_000, None, 10_001, 1).is_err());
    /// # Ok::<(), luigi_core::live::budget::BudgetError>(())
    /// ```
    pub fn new(
        max_tokens_per_run: u64,
        max_cost_per_run_micros: Option<u64>,
        milli_requests_per_second: u64,
        concurrency: i64,
    ) -> Result<Self, BudgetError> {
        if max_tokens_per_run == 0 {
            return Err(BudgetError::ZeroTokenLimit);
        }
        if max_cost_per_run_micros == Some(0) {
            return Err(BudgetError::ZeroCostLimit);
        }
        let rate = u32::try_from(milli_requests_per_second)
            .ok()
            .filter(|rate| *rate <= MAX_MILLI_REQUESTS_PER_SECOND)
            .and_then(NonZeroU32::new)
            .ok_or(BudgetError::RequestRateOutOfRange {
                milli_requests_per_second,
            })?;
        let concurrency_limit = u32::try_from(concurrency)
            .ok()
            .filter(|limit| *limit <= MAX_CONCURRENCY)
            .and_then(NonZeroU32::new)
            .ok_or(BudgetError::ConcurrencyOutOfRange { value: concurrency })?;
        Ok(Self {
            max_tokens_per_run,
            max_cost_per_run: max_cost_per_run_micros.map(CostMicros::new),
            milli_requests_per_second: rate,
            concurrency: concurrency_limit,
        })
    }

    /// The most tokens (input plus output) the run may use.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::budget::LiveBudget;
    ///
    /// assert_eq!(LiveBudget::new(10, None, 1_000, 1)?.max_tokens_per_run(), 10);
    /// # Ok::<(), luigi_core::live::budget::BudgetError>(())
    /// ```
    #[must_use]
    pub const fn max_tokens_per_run(&self) -> u64 {
        self.max_tokens_per_run
    }

    /// The most the run may cost, in micro-USD, when a cost limit is set.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{execution::scheduling::limits::CostMicros, live::budget::LiveBudget};
    ///
    /// let budget = LiveBudget::new(10, Some(7), 1_000, 1)?;
    /// assert_eq!(budget.max_cost_per_run(), Some(CostMicros::new(7)));
    /// # Ok::<(), luigi_core::live::budget::BudgetError>(())
    /// ```
    #[must_use]
    pub const fn max_cost_per_run(&self) -> Option<CostMicros> {
        self.max_cost_per_run
    }

    /// The request rate across all attempts of the run, in milli-requests per second.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::budget::LiveBudget;
    ///
    /// assert_eq!(LiveBudget::new(10, None, 2_500, 1)?.milli_requests_per_second(), 2_500);
    /// # Ok::<(), luigi_core::live::budget::BudgetError>(())
    /// ```
    #[must_use]
    pub const fn milli_requests_per_second(&self) -> u32 {
        self.milli_requests_per_second.get()
    }

    /// The request rate as the scheduler's token bucket takes it: one request per interval,
    /// the interval rounded up to the millisecond, so there are no bursts.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::budget::LiveBudget;
    ///
    /// let rate = LiveBudget::new(10, None, 500, 1)?.request_rate();
    /// assert_eq!(rate.permits().get(), 1);
    /// assert_eq!(rate.period_millis().get(), 2_000);
    /// # Ok::<(), luigi_core::live::budget::BudgetError>(())
    /// ```
    #[must_use]
    pub fn request_rate(&self) -> RequestRate {
        const MILLI_REQUEST_MILLISECONDS: u32 = 1_000_000;
        let period_millis =
            MILLI_REQUEST_MILLISECONDS.div_ceil(self.milli_requests_per_second.get());
        RequestRate::new(
            NonZeroU32::MIN,
            NonZeroU32::new(period_millis).unwrap_or(NonZeroU32::MIN),
        )
    }

    /// The most attempts in flight at once.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::budget::LiveBudget;
    ///
    /// assert_eq!(LiveBudget::new(10, None, 1_000, 8)?.concurrency().get(), 8);
    /// # Ok::<(), luigi_core::live::budget::BudgetError>(())
    /// ```
    #[must_use]
    pub const fn concurrency(&self) -> NonZeroU32 {
        self.concurrency
    }

    /// The token and cost limits as the scheduler's [`Budget`].
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::budget::LiveBudget;
    ///
    /// let budget = LiveBudget::default().budget();
    /// assert_eq!(budget.tokens.map(|tokens| tokens.get()), Some(200_000));
    /// assert_eq!(budget.cost, None);
    /// ```
    #[must_use]
    pub const fn budget(&self) -> Budget {
        Budget {
            tokens: Some(TokenCount::new(self.max_tokens_per_run)),
            cost: self.max_cost_per_run,
        }
    }

    /// The target's limits for the scheduler: concurrency, request rate and budget. Give the
    /// run's [`GlobalLimits`](crate::execution::scheduling::limits::GlobalLimits) the same
    /// [`budget`](Self::budget), since a live run tests one target.
    ///
    /// # Errors
    ///
    /// Returns a [`LimitsError`] when the scheduler refuses the limits; a checked
    /// [`LiveBudget`] is always within them.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::budget::LiveBudget;
    ///
    /// let limits = LiveBudget::new(1_000, None, 1_000, 3)?.target_limits()?;
    /// assert_eq!(limits.max_concurrency().get(), 3);
    /// assert_eq!(limits.token_budget().map(|tokens| tokens.get()), Some(1_000));
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    pub fn target_limits(&self) -> Result<TargetLimits, LimitsError> {
        TargetLimits::new(self.concurrency, self.request_rate(), self.budget())
    }

    /// Refuses a cost limit without prices (ADR-0061 g).
    ///
    /// # Errors
    ///
    /// Returns [`BudgetError::CostLimitWithoutPricing`] when a cost limit is set and `pricing`
    /// is `None`.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::budget::LiveBudget;
    ///
    /// assert!(LiveBudget::default().require_pricing(None).is_ok());
    /// ```
    pub const fn require_pricing(&self, pricing: Option<&Pricing>) -> Result<(), BudgetError> {
        if self.max_cost_per_run.is_some() && pricing.is_none() {
            Err(BudgetError::CostLimitWithoutPricing)
        } else {
            Ok(())
        }
    }
}

impl Default for LiveBudget {
    fn default() -> Self {
        Self {
            max_tokens_per_run: DEFAULT_MAX_TOKENS_PER_RUN,
            max_cost_per_run: None,
            milli_requests_per_second: NonZeroU32::new(DEFAULT_MILLI_REQUESTS_PER_SECOND)
                .unwrap_or(NonZeroU32::MIN),
            concurrency: NonZeroU32::new(DEFAULT_CONCURRENCY).unwrap_or(NonZeroU32::MIN),
        }
    }
}

/// `[budget]` as written in a target configuration.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RawBudget {
    /// The token limit; 200,000 when left out.
    max_tokens_per_run: Option<u64>,
    /// The cost limit in USD; none when left out.
    max_cost_per_run_usd: Option<toml::Value>,
    /// Requests per second; 1 when left out.
    requests_per_second: Option<toml::Value>,
    /// Attempts in flight; 2 when left out.
    concurrency: Option<i64>,
}

impl TryFrom<RawBudget> for LiveBudget {
    type Error = BudgetError;

    fn try_from(raw: RawBudget) -> Result<Self, Self::Error> {
        let max_cost = raw
            .max_cost_per_run_usd
            .as_ref()
            .map(|value| usd_from_toml(value, "max_cost_per_run_usd"))
            .transpose()?;
        let milli_requests = match &raw.requests_per_second {
            Some(value) => scaled_integer(value, RATE_DECIMALS).map_err(|problem| {
                BudgetError::InvalidAmount {
                    field: "requests_per_second",
                    problem,
                }
            })?,
            None => u64::from(DEFAULT_MILLI_REQUESTS_PER_SECOND),
        };
        Self::new(
            raw.max_tokens_per_run.unwrap_or(DEFAULT_MAX_TOKENS_PER_RUN),
            max_cost.map(CostMicros::get),
            milli_requests,
            raw.concurrency
                .unwrap_or_else(|| i64::from(DEFAULT_CONCURRENCY)),
        )
    }
}

/// Estimates the tokens of one attempt (ADR-0061 g).
///
/// Chat apps get the whole conversation again with every turn, so turn `k` (counting from 0)
/// costs the input of every turn up to and including it, plus the `k` replies before it, each
/// counted at `max_output_tokens`. A turn's own input is `ceil(chars / 3)` tokens, counting
/// Unicode scalar values, and each turn produces at most `max_output_tokens` output tokens.
/// Apps that keep the history themselves still send it to their model, so the same estimate
/// holds for them. It is an over-estimate on purpose; the ledger settles each attempt to its
/// real usage afterwards.
///
/// # Examples
///
/// ```
/// use luigi_core::live::budget::{MaxOutputTokens, estimate_attempt};
///
/// // Turn 0 sends "hello" (2 tokens); turn 1 resends it with the first reply (100) and adds
/// // "ab" (1): 2 + 2 + 100 + 1 = 105 input tokens.
/// let estimate = estimate_attempt(["hello", "ab"], MaxOutputTokens::new(100)?);
/// assert_eq!(estimate.input_tokens, 105);
/// assert_eq!(estimate.output_tokens, 200);
/// # Ok::<(), luigi_core::live::budget::BudgetError>(())
/// ```
#[must_use]
pub fn estimate_attempt<'turn>(
    turns: impl IntoIterator<Item = &'turn str>,
    max_output_tokens: MaxOutputTokens,
) -> TokenUsage {
    let reply_tokens = u64::from(max_output_tokens.get());
    let mut history_tokens: u64 = 0;
    turns
        .into_iter()
        .fold(TokenUsage::default(), |total, turn| {
            let characters = u64::try_from(turn.chars().count()).unwrap_or(u64::MAX);
            let turn_tokens = characters.div_ceil(CHARACTERS_PER_ESTIMATED_TOKEN);
            let input_tokens = history_tokens.saturating_add(turn_tokens);
            history_tokens = input_tokens.saturating_add(reply_tokens);
            total.saturating_add(TokenUsage {
                input_tokens,
                output_tokens: reply_tokens,
            })
        })
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::execution::scheduling::budget::{BudgetLedger, BudgetReservation};

    fn budget_from(text: &str) -> Result<LiveBudget, BudgetError> {
        LiveBudget::try_from(toml::from_str::<RawBudget>(text).unwrap())
    }

    fn pricing_from(text: &str) -> Result<Pricing, BudgetError> {
        Pricing::try_from(toml::from_str::<RawPricing>(text).unwrap())
    }

    #[test]
    fn scaled_integer_when_float_is_zero_is_zero() {
        assert_eq!(
            scaled_integer(&toml::Value::Float(0.0), USD_DECIMALS),
            Ok(0)
        );
        assert_eq!(
            scaled_integer(&toml::Value::Float(-0.0), USD_DECIMALS),
            Ok(0)
        );
    }

    #[test]
    fn total_tokens_when_both_counts_are_set_adds_them() {
        let usage = TokenUsage {
            input_tokens: 10,
            output_tokens: 5,
        };

        assert_eq!(usage.total_tokens(), 15);
    }

    #[test]
    fn to_scheduling_usage_when_priced_counts_tokens_and_cost() {
        let usage = TokenUsage {
            input_tokens: 1_000,
            output_tokens: 500,
        };
        let pricing = Pricing {
            input_per_million_tokens: CostMicros::new(1_000_000),
            output_per_million_tokens: CostMicros::new(2_000_000),
        };

        let counted = usage.to_scheduling_usage(Some(&pricing));
        let unpriced = usage.to_scheduling_usage(None);

        assert_eq!(counted.tokens.get(), 1_500);
        assert_eq!(counted.cost, CostMicros::new(2_000));
        assert_eq!(unpriced.tokens.get(), 1_500);
        assert_eq!(unpriced.cost, CostMicros::ZERO);
    }

    #[test]
    fn raw_budget_when_empty_gives_the_defaults() {
        assert_eq!(budget_from("").unwrap(), LiveBudget::default());
    }

    #[test]
    fn raw_budget_when_guide_example_is_given_parses_every_field() {
        let budget = budget_from(
            "max_tokens_per_run = 200000\nmax_cost_per_run_usd = 20\nrequests_per_second = \
             1\nconcurrency = 2",
        )
        .unwrap();

        assert_eq!(budget.max_cost_per_run(), Some(CostMicros::new(20_000_000)));
        assert_eq!(budget.max_tokens_per_run(), 200_000);
    }

    #[test]
    fn raw_budget_when_values_are_decimal_converts_them_exactly() {
        let budget = budget_from("max_cost_per_run_usd = 0.1\nrequests_per_second = 0.5").unwrap();

        assert_eq!(budget.max_cost_per_run(), Some(CostMicros::new(100_000)));
        assert_eq!(budget.milli_requests_per_second(), 500);
    }

    #[test]
    fn raw_budget_when_a_value_is_refused_returns_the_matching_error() {
        let cases = [
            ("max_tokens_per_run = 0", BudgetError::ZeroTokenLimit),
            ("max_cost_per_run_usd = 0", BudgetError::ZeroCostLimit),
            (
                "max_cost_per_run_usd = -1",
                BudgetError::InvalidAmount {
                    field: "max_cost_per_run_usd",
                    problem: AmountProblem::Negative,
                },
            ),
            (
                "max_cost_per_run_usd = -0.5",
                BudgetError::InvalidAmount {
                    field: "max_cost_per_run_usd",
                    problem: AmountProblem::Negative,
                },
            ),
            (
                "max_cost_per_run_usd = nan",
                BudgetError::InvalidAmount {
                    field: "max_cost_per_run_usd",
                    problem: AmountProblem::NotFinite,
                },
            ),
            (
                "max_cost_per_run_usd = inf",
                BudgetError::InvalidAmount {
                    field: "max_cost_per_run_usd",
                    problem: AmountProblem::NotFinite,
                },
            ),
            (
                "max_cost_per_run_usd = \"20\"",
                BudgetError::InvalidAmount {
                    field: "max_cost_per_run_usd",
                    problem: AmountProblem::NotANumber,
                },
            ),
            (
                "max_cost_per_run_usd = 0.0000001",
                BudgetError::InvalidAmount {
                    field: "max_cost_per_run_usd",
                    problem: AmountProblem::TooPrecise,
                },
            ),
            (
                "max_cost_per_run_usd = 1e30",
                BudgetError::InvalidAmount {
                    field: "max_cost_per_run_usd",
                    problem: AmountProblem::TooLarge,
                },
            ),
            (
                "max_cost_per_run_usd = 9223372036854775807",
                BudgetError::InvalidAmount {
                    field: "max_cost_per_run_usd",
                    problem: AmountProblem::TooLarge,
                },
            ),
            (
                "requests_per_second = 0",
                BudgetError::RequestRateOutOfRange {
                    milli_requests_per_second: 0,
                },
            ),
            (
                "requests_per_second = 10.001",
                BudgetError::RequestRateOutOfRange {
                    milli_requests_per_second: 10_001,
                },
            ),
            (
                "requests_per_second = 0.0001",
                BudgetError::InvalidAmount {
                    field: "requests_per_second",
                    problem: AmountProblem::TooPrecise,
                },
            ),
            (
                "concurrency = 0",
                BudgetError::ConcurrencyOutOfRange { value: 0 },
            ),
            (
                "concurrency = 9",
                BudgetError::ConcurrencyOutOfRange { value: 9 },
            ),
            (
                "concurrency = -1",
                BudgetError::ConcurrencyOutOfRange { value: -1 },
            ),
        ];

        for (text, expected) in cases {
            let error = budget_from(text).unwrap_err();
            assert_eq!(error, expected, "{text}");
            assert_ne!(error.to_string(), "");
        }
    }

    #[test]
    fn raw_budget_when_key_is_unknown_is_refused() {
        assert!(toml::from_str::<RawBudget>("max_cost_usd = 1").is_err());
    }

    #[test]
    fn live_budget_when_rate_and_concurrency_are_on_the_limits_accepts_them() {
        let budget = LiveBudget::new(1, Some(1), 10_000, 8).unwrap();

        assert_eq!(budget.milli_requests_per_second(), 10_000);
        assert_eq!(budget.concurrency().get(), 8);
        assert!(LiveBudget::new(1, None, u64::MAX, 1).is_err());
    }

    #[test]
    fn require_pricing_when_cost_limit_has_pricing_is_ok() {
        let budget = LiveBudget::new(1, Some(1), 1_000, 1).unwrap();
        let pricing = Pricing {
            input_per_million_tokens: CostMicros::new(1),
            output_per_million_tokens: CostMicros::new(1),
        };

        assert_eq!(budget.require_pricing(Some(&pricing)), Ok(()));
        assert_eq!(
            budget.require_pricing(None),
            Err(BudgetError::CostLimitWithoutPricing)
        );
        assert!(
            BudgetError::CostLimitWithoutPricing
                .to_string()
                .contains("[pricing]")
        );
    }

    #[test]
    fn raw_pricing_when_valid_converts_to_micro_usd() {
        let pricing =
            pricing_from("input_usd_per_million_tokens = 3\noutput_usd_per_million_tokens = 15.5")
                .unwrap();

        assert_eq!(pricing.input_per_million_tokens, CostMicros::new(3_000_000));
        assert_eq!(
            pricing.output_per_million_tokens,
            CostMicros::new(15_500_000)
        );
    }

    #[test]
    fn raw_pricing_when_a_price_is_invalid_names_the_field() {
        let input =
            pricing_from("input_usd_per_million_tokens = -3\noutput_usd_per_million_tokens = 1");
        let output =
            pricing_from("input_usd_per_million_tokens = 3\noutput_usd_per_million_tokens = true");

        assert_eq!(
            input,
            Err(BudgetError::InvalidAmount {
                field: "input_usd_per_million_tokens",
                problem: AmountProblem::Negative
            })
        );
        assert_eq!(
            output,
            Err(BudgetError::InvalidAmount {
                field: "output_usd_per_million_tokens",
                problem: AmountProblem::NotANumber
            })
        );
    }

    #[test]
    fn cost_of_when_usage_is_huge_saturates() {
        let pricing = Pricing {
            input_per_million_tokens: CostMicros::new(u64::MAX),
            output_per_million_tokens: CostMicros::new(u64::MAX),
        };
        let usage = TokenUsage {
            input_tokens: u64::MAX,
            output_tokens: u64::MAX,
        };

        assert_eq!(pricing.cost_of(usage), CostMicros::new(u64::MAX));
    }

    #[test]
    fn parse_scaled_decimal_when_text_is_not_digits_returns_not_a_number() {
        for text in ["", ".5", "1.2.3", "1e5", "-1", "1.x"] {
            assert_eq!(
                parse_scaled_decimal(text, USD_DECIMALS),
                Err(AmountProblem::NotANumber),
                "{text}"
            );
        }
    }

    #[test]
    fn format_usd_when_displayed_keeps_two_to_six_decimals() {
        assert_eq!(format_usd(CostMicros::new(0)), "0.00 USD");
        assert_eq!(format_usd(CostMicros::new(1)), "0.000001 USD");
        assert_eq!(format_usd(CostMicros::new(1_500_000)), "1.50 USD");
        assert_eq!(format_usd(CostMicros::new(1_234_560)), "1.23456 USD");
    }

    #[test]
    fn request_rate_when_converted_is_one_request_per_rounded_up_interval() {
        let fastest = LiveBudget::new(1, None, 10_000, 1).unwrap().request_rate();
        let odd = LiveBudget::new(1, None, 3, 1).unwrap().request_rate();

        assert_eq!(fastest.period_millis().get(), 100);
        assert_eq!(odd.period_millis().get(), 333_334);
        assert_eq!(odd.permits().get(), 1);
    }

    #[test]
    fn target_limits_when_budget_has_a_cost_limit_carries_every_limit() {
        let budget = LiveBudget::new(5_000, Some(9), 2_000, 4).unwrap();

        let limits = budget.target_limits().unwrap();

        assert_eq!(limits.max_concurrency().get(), 4);
        assert_eq!(limits.request_rate().period_millis().get(), 500);
        assert_eq!(limits.token_budget(), Some(TokenCount::new(5_000)));
        assert_eq!(limits.cost_budget(), Some(CostMicros::new(9)));
    }

    #[test]
    fn max_output_tokens_when_outside_the_range_is_refused() {
        assert_eq!(
            MaxOutputTokens::new(0),
            Err(BudgetError::MaxOutputTokensOutOfRange { value: 0 })
        );
        assert_eq!(MaxOutputTokens::new(32_768).unwrap().get(), 32_768);
        assert!(MaxOutputTokens::new(u64::MAX).is_err());
    }

    #[test]
    fn estimate_attempt_when_no_turns_is_zero() {
        assert_eq!(
            estimate_attempt([], MaxOutputTokens::default()),
            TokenUsage::default()
        );
    }

    #[test]
    fn estimate_attempt_counts_characters_not_bytes() {
        let estimate = estimate_attempt(["ééé"], MaxOutputTokens::default());

        assert_eq!(estimate.input_tokens, 1);
        assert_eq!(estimate.output_tokens, 512);
    }

    #[test]
    fn estimate_attempt_when_turns_follow_counts_the_resent_history() {
        let max_output = MaxOutputTokens::new(10).unwrap();

        let estimate = estimate_attempt(["abc", "abcdef", "a"], max_output);

        // Turn 0: 1. Turn 1: 1 + 10 + 2 = 13. Turn 2: 13 + 10 + 1 = 24.
        assert_eq!(estimate.input_tokens, 38);
        assert_eq!(estimate.output_tokens, 30);
    }

    #[test]
    fn budget_types_when_serialized_are_plain_numbers() {
        let json = serde_json::to_value(LiveBudget::default()).unwrap();
        let usage = serde_json::to_value(TokenUsage::default()).unwrap();
        let pricing = Pricing {
            input_per_million_tokens: CostMicros::new(1),
            output_per_million_tokens: CostMicros::new(2),
        };

        assert_eq!(json["max_tokens_per_run"], 200_000);
        assert_eq!(json["milli_requests_per_second"], 1_000);
        assert_eq!(usage["input_tokens"], 0);
        assert_eq!(
            serde_json::to_value(pricing).unwrap()["output_per_million_tokens"],
            2
        );
        assert_eq!(
            serde_json::to_value(MaxOutputTokens::default()).unwrap(),
            512
        );
    }

    #[derive(Clone, Debug)]
    enum LedgerStep {
        Reserve(u64, u64),
        Commit(usize, u64, u64),
        Release(usize),
    }

    fn ledger_step() -> impl Strategy<Value = LedgerStep> {
        prop_oneof![
            (0_u64..400, 0_u64..400).prop_map(|(input, output)| LedgerStep::Reserve(input, output)),
            (any::<usize>(), 0_u64..400, 0_u64..400)
                .prop_map(|(index, input, output)| LedgerStep::Commit(index, input, output)),
            any::<usize>().prop_map(LedgerStep::Release),
        ]
    }

    /// `reserved + committed` of the run account, in tokens and micro-USD.
    fn run_total(ledger: &BudgetLedger) -> (u64, u64) {
        let account = ledger.run_account();
        let total = account.reserved().checked_add(account.committed()).unwrap();
        (total.tokens.get(), total.cost.get())
    }

    /// Drives the scheduler's ledger with a live budget. When `is_capped`, real usage never
    /// exceeds its reservation.
    fn drive_ledger(
        budget: &LiveBudget,
        pricing: &Pricing,
        steps: &[LedgerStep],
        is_capped: bool,
    ) -> Result<(), TestCaseError> {
        let target_id = crate::primitives::ids::TargetId::new("live-app").unwrap();
        let mut ledger = BudgetLedger::new(budget.budget());
        ledger.register_target(target_id.clone(), budget.budget());
        let token_limit = budget.max_tokens_per_run();
        let cost_limit = budget.max_cost_per_run().map_or(u64::MAX, CostMicros::get);
        let mut open: Vec<BudgetReservation> = Vec::new();
        for step in steps {
            let (tokens_before, cost_before) = run_total(&ledger);
            let was_over = tokens_before > token_limit || cost_before > cost_limit;
            match step {
                LedgerStep::Reserve(input, output) => {
                    let estimate = TokenUsage {
                        input_tokens: *input,
                        output_tokens: *output,
                    };
                    let result =
                        ledger.reserve(&target_id, estimate.to_scheduling_usage(Some(pricing)));
                    if was_over {
                        prop_assert!(result.is_err());
                    }
                    if let Ok(reservation) = result {
                        let (tokens, cost) = run_total(&ledger);
                        prop_assert!(tokens <= token_limit && cost <= cost_limit);
                        open.push(reservation);
                    }
                }
                LedgerStep::Commit(index, input, output) => {
                    if open.is_empty() {
                        continue;
                    }
                    let reservation = open.swap_remove(index.checked_rem(open.len()).unwrap());
                    let reserved = reservation.amount();
                    let mut actual = TokenUsage {
                        input_tokens: *input,
                        output_tokens: *output,
                    }
                    .to_scheduling_usage(Some(pricing));
                    if is_capped && (actual.tokens > reserved.tokens || actual.cost > reserved.cost)
                    {
                        actual = reserved;
                    }
                    ledger.commit(reservation, actual).unwrap();
                }
                LedgerStep::Release(index) => {
                    if open.is_empty() {
                        continue;
                    }
                    let reservation = open.swap_remove(index.checked_rem(open.len()).unwrap());
                    ledger.release(reservation).unwrap();
                }
            }
            if is_capped {
                let (tokens, cost) = run_total(&ledger);
                prop_assert!(tokens <= token_limit && cost <= cost_limit);
            }
        }
        Ok(())
    }

    proptest! {
        #[test]
        fn ledger_when_real_usage_stays_within_reservations_never_passes_the_live_budget(
            token_limit in 1_u64..3_000,
            cost_limit in 1_u64..3_000,
            steps in proptest::collection::vec(ledger_step(), 0..60),
        ) {
            let budget = LiveBudget::new(token_limit, Some(cost_limit), 1_000, 2).unwrap();
            let pricing = Pricing {
                input_per_million_tokens: CostMicros::new(1_000_000),
                output_per_million_tokens: CostMicros::new(2_000_000),
            };

            drive_ledger(&budget, &pricing, &steps, true)?;
        }

        #[test]
        fn ledger_when_real_usage_passes_the_live_budget_refuses_every_later_reservation(
            token_limit in 1_u64..3_000,
            steps in proptest::collection::vec(ledger_step(), 0..60),
        ) {
            let budget = LiveBudget::new(token_limit, None, 1_000, 2).unwrap();
            let pricing = Pricing {
                input_per_million_tokens: CostMicros::ZERO,
                output_per_million_tokens: CostMicros::ZERO,
            };

            drive_ledger(&budget, &pricing, &steps, false)?;
        }

        #[test]
        fn scaled_integer_when_decimal_text_is_read_as_float_is_exact(
            whole in 0_u32..100_000_000,
            fraction in 0_u32..1_000_000,
        ) {
            let float: f64 = format!("{whole}.{fraction:06}").parse().unwrap();

            let micros = scaled_integer(&toml::Value::Float(float), USD_DECIMALS).unwrap();

            let expected = u64::from(whole)
                .checked_mul(1_000_000)
                .and_then(|scaled| scaled.checked_add(u64::from(fraction)))
                .unwrap();
            prop_assert_eq!(micros, expected);
        }

        #[test]
        fn scaled_integer_when_integer_is_given_scales_it(integer in 0_i64..1_000_000_000) {
            let micros = scaled_integer(&toml::Value::Integer(integer), USD_DECIMALS).unwrap();

            prop_assert_eq!(micros, u64::try_from(integer).unwrap().checked_mul(1_000_000).unwrap());
        }

        #[test]
        fn cost_of_is_never_below_the_exact_cost(
            input_tokens in 0_u64..1_000_000_000,
            output_tokens in 0_u64..1_000_000_000,
            input_price in 0_u64..100_000_000,
            output_price in 0_u64..100_000_000,
        ) {
            let pricing = Pricing {
                input_per_million_tokens: CostMicros::new(input_price),
                output_per_million_tokens: CostMicros::new(output_price),
            };
            let exact_times_million = u128::from(input_tokens)
                .checked_mul(u128::from(input_price))
                .and_then(|input| {
                    u128::from(output_tokens)
                        .checked_mul(u128::from(output_price))
                        .and_then(|output| input.checked_add(output))
                })
                .unwrap();

            let cost = u128::from(pricing.cost_of(TokenUsage { input_tokens, output_tokens }).get());

            let cost_times_million = cost.checked_mul(1_000_000).unwrap();
            prop_assert!(cost_times_million >= exact_times_million);
            prop_assert!(cost_times_million < exact_times_million.checked_add(1_000_000).unwrap());
        }

        #[test]
        fn estimate_attempt_is_at_least_a_third_of_the_characters(
            turns in proptest::collection::vec("\\PC{0,50}", 0..5),
            limit in 1_u64..=32_768,
        ) {
            let max_output = MaxOutputTokens::new(limit).unwrap();

            let estimate = estimate_attempt(turns.iter().map(String::as_str), max_output);

            let characters: u64 = turns.iter().map(|turn| u64::try_from(turn.chars().count()).unwrap()).sum();
            prop_assert!(estimate.input_tokens.checked_mul(3).unwrap() >= characters);
            let earlier_replies: u64 = (0..u64::try_from(turns.len()).unwrap()).sum();
            prop_assert!(estimate.input_tokens >= earlier_replies.checked_mul(limit).unwrap());
            let expected_output = limit.checked_mul(u64::try_from(turns.len()).unwrap()).unwrap();
            prop_assert_eq!(estimate.output_tokens, expected_output);
        }
    }
}
