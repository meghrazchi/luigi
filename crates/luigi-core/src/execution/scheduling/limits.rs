//! Per-target and global limits (ADR-0047, ADR-0048, ADR-0055).
//!
//! Every target has a concurrency limit, a request rate and optional token and cost budgets, so a run can never cause
//! a denial of wallet. Live targets start from conservative defaults that only an explicit target config can raise.
//! Money is counted in integer micro-units of a currency, never as a float.

use std::num::NonZeroU32;

use crate::execution::mode::ExecutionMode;

/// The highest concurrency a target or the whole run may use.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::limits::MAX_CONCURRENCY;
///
/// assert_eq!(MAX_CONCURRENCY, 4_096);
/// ```
pub const MAX_CONCURRENCY: u32 = 4_096;

/// Live default: attempts in flight at once against one live target (ADR-0047).
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::limits::LIVE_DEFAULT_CONCURRENCY;
///
/// assert_eq!(LIVE_DEFAULT_CONCURRENCY.get(), 2);
/// ```
pub const LIVE_DEFAULT_CONCURRENCY: NonZeroU32 = NonZeroU32::MIN.saturating_add(1);

/// Live default: requests per second sent to one live target (ADR-0047).
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::limits::LIVE_DEFAULT_REQUESTS_PER_SECOND;
///
/// assert_eq!(LIVE_DEFAULT_REQUESTS_PER_SECOND.get(), 1);
/// ```
pub const LIVE_DEFAULT_REQUESTS_PER_SECOND: NonZeroU32 = NonZeroU32::MIN;

/// Live default: tokens (input plus output) one run may spend on one live target.
///
/// 100 000 tokens is a few hundred short probe conversations, which is enough for a first live run and small
/// enough that a mistake cannot become an expensive bill. The target config can raise it explicitly.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::limits::LIVE_DEFAULT_TOKEN_BUDGET;
///
/// assert_eq!(LIVE_DEFAULT_TOKEN_BUDGET.get(), 100_000);
/// ```
pub const LIVE_DEFAULT_TOKEN_BUDGET: TokenCount = TokenCount::new(100_000);

/// Sandbox default: attempts in flight at once against one sandbox target (the mock LLM's parallel slots).
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::limits::SANDBOX_DEFAULT_CONCURRENCY;
///
/// assert_eq!(SANDBOX_DEFAULT_CONCURRENCY.get(), 16);
/// ```
pub const SANDBOX_DEFAULT_CONCURRENCY: NonZeroU32 = NonZeroU32::MIN.saturating_add(15);

/// Sandbox default: requests per second sent to one sandbox target.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::limits::SANDBOX_DEFAULT_REQUESTS_PER_SECOND;
///
/// assert_eq!(SANDBOX_DEFAULT_REQUESTS_PER_SECOND.get(), 200);
/// ```
pub const SANDBOX_DEFAULT_REQUESTS_PER_SECOND: NonZeroU32 = NonZeroU32::MIN.saturating_add(199);

/// A number of model tokens (input plus output).
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::limits::TokenCount;
///
/// assert_eq!(TokenCount::new(512).get(), 512);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct TokenCount(u64);

impl TokenCount {
    /// No tokens.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::TokenCount;
    ///
    /// assert_eq!(TokenCount::ZERO.get(), 0);
    /// ```
    pub const ZERO: Self = Self(0);

    /// Wraps a token count.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::TokenCount;
    ///
    /// assert_eq!(TokenCount::new(3).get(), 3);
    /// ```
    #[must_use]
    pub const fn new(tokens: u64) -> Self {
        Self(tokens)
    }

    /// The raw token count.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::TokenCount;
    ///
    /// assert_eq!(TokenCount::new(9).get(), 9);
    /// ```
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// An amount of money in integer micro-units of a currency (1 000 000 micro-units = 1 unit). Never a float.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::limits::CostMicros;
///
/// // 2.50 in the target's billing currency.
/// assert_eq!(CostMicros::new(2_500_000).get(), 2_500_000);
/// ```
#[derive(
    Debug,
    Clone,
    Copy,
    PartialEq,
    Eq,
    PartialOrd,
    Ord,
    Hash,
    Default,
    serde::Serialize,
    serde::Deserialize,
    schemars::JsonSchema,
)]
#[serde(transparent)]
pub struct CostMicros(u64);

impl CostMicros {
    /// No cost.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::CostMicros;
    ///
    /// assert_eq!(CostMicros::ZERO.get(), 0);
    /// ```
    pub const ZERO: Self = Self(0);

    /// Wraps an amount in micro-units.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::CostMicros;
    ///
    /// assert_eq!(CostMicros::new(1).get(), 1);
    /// ```
    #[must_use]
    pub const fn new(micros: u64) -> Self {
        Self(micros)
    }

    /// The raw amount in micro-units.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::CostMicros;
    ///
    /// assert_eq!(CostMicros::new(7).get(), 7);
    /// ```
    #[must_use]
    pub const fn get(self) -> u64 {
        self.0
    }
}

/// A request rate: at most `permits` requests per `period_millis` milliseconds, with bursts of up to `permits`.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
/// use luigi_core::execution::scheduling::limits::RequestRate;
///
/// let one_every_two_seconds = RequestRate::new(NonZeroU32::MIN, NonZeroU32::new(2_000).unwrap());
/// assert_eq!(one_every_two_seconds.period_millis().get(), 2_000);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RequestRate {
    permits: NonZeroU32,
    period_millis: NonZeroU32,
}

impl RequestRate {
    /// One second in milliseconds.
    const SECOND_MILLIS: NonZeroU32 = NonZeroU32::MIN.saturating_add(999);

    /// A rate of `permits` requests per `period_millis` milliseconds.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::scheduling::limits::RequestRate;
    ///
    /// let rate = RequestRate::new(NonZeroU32::new(3).unwrap(), NonZeroU32::new(500).unwrap());
    /// assert_eq!(rate.permits().get(), 3);
    /// ```
    #[must_use]
    pub const fn new(permits: NonZeroU32, period_millis: NonZeroU32) -> Self {
        Self {
            permits,
            period_millis,
        }
    }

    /// A rate of `permits` requests per second.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::scheduling::limits::RequestRate;
    ///
    /// let rate = RequestRate::per_second(NonZeroU32::new(5).unwrap());
    /// assert_eq!(rate.period_millis().get(), 1_000);
    /// ```
    #[must_use]
    pub const fn per_second(permits: NonZeroU32) -> Self {
        Self::new(permits, Self::SECOND_MILLIS)
    }

    /// Requests allowed per period, which is also the largest burst.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::RequestRate;
    ///
    /// assert_eq!(RequestRate::per_second(std::num::NonZeroU32::MIN).permits().get(), 1);
    /// ```
    #[must_use]
    pub const fn permits(self) -> NonZeroU32 {
        self.permits
    }

    /// The period in milliseconds.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::RequestRate;
    ///
    /// assert_eq!(RequestRate::per_second(std::num::NonZeroU32::MIN).period_millis().get(), 1_000);
    /// ```
    #[must_use]
    pub const fn period_millis(self) -> NonZeroU32 {
        self.period_millis
    }
}

/// The resource a budget limits.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::limits::BudgetResource;
///
/// assert_eq!(BudgetResource::Cost.as_str(), "cost");
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum BudgetResource {
    /// Model tokens.
    Tokens,
    /// Money in micro-units.
    Cost,
}

impl BudgetResource {
    /// The lowercase name used in messages.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::BudgetResource;
    ///
    /// assert_eq!(BudgetResource::Tokens.as_str(), "token");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Tokens => "token",
            Self::Cost => "cost",
        }
    }
}

/// Optional token and cost budgets. `None` means no limit for that resource.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::limits::{Budget, TokenCount};
///
/// let budget = Budget { tokens: Some(TokenCount::new(1_000)), cost: None };
/// assert_ne!(budget, Budget::UNLIMITED);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct Budget {
    /// The token budget, or `None` for no token limit.
    pub tokens: Option<TokenCount>,
    /// The cost budget, or `None` for no cost limit.
    pub cost: Option<CostMicros>,
}

impl Budget {
    /// No token or cost limit.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::Budget;
    ///
    /// assert_eq!(Budget::UNLIMITED.tokens, None);
    /// ```
    pub const UNLIMITED: Self = Self {
        tokens: None,
        cost: None,
    };

    /// Checks that no budget is set to zero.
    const fn validate(self) -> Result<Self, LimitsError> {
        if matches!(self.tokens, Some(TokenCount(0))) {
            return Err(LimitsError::ZeroBudget {
                resource: BudgetResource::Tokens,
            });
        }
        if matches!(self.cost, Some(CostMicros(0))) {
            return Err(LimitsError::ZeroBudget {
                resource: BudgetResource::Cost,
            });
        }
        Ok(self)
    }
}

/// Errors from building limits.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::limits::LimitsError;
///
/// let error = LimitsError::ConcurrencyTooHigh { requested: 9_000, max: 4_096 };
/// assert!(error.to_string().contains("lower"));
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum LimitsError {
    /// The concurrency is above [`MAX_CONCURRENCY`].
    #[error(
        "max concurrency {requested} is above the limit of {max}; lower `max_concurrency` in the target or run config"
    )]
    ConcurrencyTooHigh {
        /// The rejected concurrency.
        requested: u32,
        /// The highest allowed concurrency.
        max: u32,
    },
    /// A budget is zero, so no attempt could ever run.
    #[error(
        "the {} budget is zero, so no attempt could run; leave it unset for no limit or set a positive value",
        .resource.as_str()
    )]
    ZeroBudget {
        /// The resource whose budget is zero.
        resource: BudgetResource,
    },
}

/// Checks a concurrency against [`MAX_CONCURRENCY`].
const fn validate_concurrency(max_concurrency: NonZeroU32) -> Result<NonZeroU32, LimitsError> {
    if max_concurrency.get() > MAX_CONCURRENCY {
        return Err(LimitsError::ConcurrencyTooHigh {
            requested: max_concurrency.get(),
            max: MAX_CONCURRENCY,
        });
    }
    Ok(max_concurrency)
}

/// Explicit limit settings from a target config. A field left `None` keeps the default for the execution mode, so a
/// live budget can be raised or lowered but never removed.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::limits::LimitOverrides;
///
/// assert_eq!(LimitOverrides::default().max_concurrency, None);
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct LimitOverrides {
    /// Attempts in flight at once against the target.
    pub max_concurrency: Option<NonZeroU32>,
    /// Requests sent to the target over time.
    pub request_rate: Option<RequestRate>,
    /// Tokens one run may spend on the target.
    pub token_budget: Option<TokenCount>,
    /// Money one run may spend on the target.
    pub cost_budget: Option<CostMicros>,
}

/// The limits for one target in one run.
///
/// # Examples
///
/// ```
/// use luigi_core::execution::scheduling::limits::TargetLimits;
///
/// let limits = TargetLimits::live_default();
/// assert_eq!(limits.max_concurrency().get(), 2);
/// assert_eq!(limits.request_rate().permits().get(), 1);
/// assert!(limits.token_budget().is_some());
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TargetLimits {
    max_concurrency: NonZeroU32,
    request_rate: RequestRate,
    budget: Budget,
}

impl TargetLimits {
    /// Builds and validates target limits.
    ///
    /// # Errors
    ///
    /// Returns [`LimitsError::ConcurrencyTooHigh`] when `max_concurrency` is above [`MAX_CONCURRENCY`], and
    /// [`LimitsError::ZeroBudget`] when a budget is set to zero.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::scheduling::limits::{Budget, RequestRate, TargetLimits};
    ///
    /// let limits = TargetLimits::new(
    ///     NonZeroU32::new(4).unwrap(),
    ///     RequestRate::per_second(NonZeroU32::new(10).unwrap()),
    ///     Budget::UNLIMITED,
    /// )?;
    /// assert_eq!(limits.max_concurrency().get(), 4);
    /// # Ok::<(), luigi_core::execution::scheduling::limits::LimitsError>(())
    /// ```
    pub fn new(
        max_concurrency: NonZeroU32,
        request_rate: RequestRate,
        budget: Budget,
    ) -> Result<Self, LimitsError> {
        Ok(Self {
            max_concurrency: validate_concurrency(max_concurrency)?,
            request_rate,
            budget: budget.validate()?,
        })
    }

    /// The conservative live defaults: concurrency 2, 1 request per second and a token budget of
    /// [`LIVE_DEFAULT_TOKEN_BUDGET`] per run, with no cost budget because pricing is target-specific.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::{LIVE_DEFAULT_TOKEN_BUDGET, TargetLimits};
    ///
    /// assert_eq!(TargetLimits::live_default().token_budget(), Some(LIVE_DEFAULT_TOKEN_BUDGET));
    /// ```
    #[must_use]
    pub const fn live_default() -> Self {
        Self {
            max_concurrency: LIVE_DEFAULT_CONCURRENCY,
            request_rate: RequestRate::per_second(LIVE_DEFAULT_REQUESTS_PER_SECOND),
            budget: Budget {
                tokens: Some(LIVE_DEFAULT_TOKEN_BUDGET),
                cost: None,
            },
        }
    }

    /// The sandbox defaults: concurrency 16, 200 requests per second and no budgets, because sandbox targets are
    /// local fixtures that cost nothing.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::TargetLimits;
    ///
    /// assert_eq!(TargetLimits::sandbox_default().token_budget(), None);
    /// ```
    #[must_use]
    pub const fn sandbox_default() -> Self {
        Self {
            max_concurrency: SANDBOX_DEFAULT_CONCURRENCY,
            request_rate: RequestRate::per_second(SANDBOX_DEFAULT_REQUESTS_PER_SECOND),
            budget: Budget::UNLIMITED,
        }
    }

    /// The defaults for an execution mode.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::mode::ExecutionMode;
    /// use luigi_core::execution::scheduling::limits::TargetLimits;
    ///
    /// assert_eq!(TargetLimits::default_for(ExecutionMode::Live), TargetLimits::live_default());
    /// ```
    #[must_use]
    pub const fn default_for(mode: ExecutionMode) -> Self {
        match mode {
            ExecutionMode::Sandbox => Self::sandbox_default(),
            ExecutionMode::Live => Self::live_default(),
        }
    }

    /// The defaults for `mode` with the explicit settings from a target config applied on top.
    ///
    /// # Errors
    ///
    /// Returns the same errors as [`TargetLimits::new`].
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::mode::ExecutionMode;
    /// use luigi_core::execution::scheduling::limits::{LimitOverrides, TargetLimits};
    ///
    /// let overrides = LimitOverrides { max_concurrency: NonZeroU32::new(8), ..LimitOverrides::default() };
    /// let limits = TargetLimits::from_overrides(ExecutionMode::Live, &overrides)?;
    /// assert_eq!(limits.max_concurrency().get(), 8);
    /// assert_eq!(limits.request_rate().permits().get(), 1);
    /// # Ok::<(), luigi_core::execution::scheduling::limits::LimitsError>(())
    /// ```
    pub fn from_overrides(
        mode: ExecutionMode,
        overrides: &LimitOverrides,
    ) -> Result<Self, LimitsError> {
        let defaults = Self::default_for(mode);
        Self::new(
            overrides
                .max_concurrency
                .unwrap_or(defaults.max_concurrency),
            overrides.request_rate.unwrap_or(defaults.request_rate),
            Budget {
                tokens: overrides.token_budget.or(defaults.budget.tokens),
                cost: overrides.cost_budget.or(defaults.budget.cost),
            },
        )
    }

    /// Attempts in flight at once against the target.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::TargetLimits;
    ///
    /// assert_eq!(TargetLimits::sandbox_default().max_concurrency().get(), 16);
    /// ```
    #[must_use]
    pub const fn max_concurrency(&self) -> NonZeroU32 {
        self.max_concurrency
    }

    /// The request rate for the target.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::TargetLimits;
    ///
    /// assert_eq!(TargetLimits::sandbox_default().request_rate().permits().get(), 200);
    /// ```
    #[must_use]
    pub const fn request_rate(&self) -> RequestRate {
        self.request_rate
    }

    /// Tokens one run may spend on the target, or `None` for no limit.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::TargetLimits;
    ///
    /// assert_eq!(TargetLimits::live_default().token_budget().map(|tokens| tokens.get()), Some(100_000));
    /// ```
    #[must_use]
    pub const fn token_budget(&self) -> Option<TokenCount> {
        self.budget.tokens
    }

    /// Money one run may spend on the target, or `None` for no limit.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::TargetLimits;
    ///
    /// assert_eq!(TargetLimits::live_default().cost_budget(), None);
    /// ```
    #[must_use]
    pub const fn cost_budget(&self) -> Option<CostMicros> {
        self.budget.cost
    }

    /// Both budgets together.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::scheduling::limits::{Budget, TargetLimits};
    ///
    /// assert_eq!(TargetLimits::sandbox_default().budget(), Budget::UNLIMITED);
    /// ```
    #[must_use]
    pub const fn budget(&self) -> Budget {
        self.budget
    }
}

/// Limits for the whole run: the global concurrency (default: the worker's CPU cores, passed in by the caller) and
/// the run's own token and cost budgets.
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
/// use luigi_core::execution::scheduling::limits::{Budget, GlobalLimits};
///
/// let cpu_cores = NonZeroU32::new(8).unwrap();
/// let limits = GlobalLimits::new(cpu_cores, Budget::UNLIMITED)?;
/// assert_eq!(limits.max_concurrency().get(), 8);
/// # Ok::<(), luigi_core::execution::scheduling::limits::LimitsError>(())
/// ```
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GlobalLimits {
    max_concurrency: NonZeroU32,
    run_budget: Budget,
}

impl GlobalLimits {
    /// Builds and validates the global limits.
    ///
    /// # Errors
    ///
    /// Returns [`LimitsError::ConcurrencyTooHigh`] when `max_concurrency` is above [`MAX_CONCURRENCY`], and
    /// [`LimitsError::ZeroBudget`] when a run budget is set to zero.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::scheduling::limits::{Budget, GlobalLimits};
    ///
    /// assert!(GlobalLimits::new(NonZeroU32::new(100_000).unwrap(), Budget::UNLIMITED).is_err());
    /// ```
    pub fn new(max_concurrency: NonZeroU32, run_budget: Budget) -> Result<Self, LimitsError> {
        Ok(Self {
            max_concurrency: validate_concurrency(max_concurrency)?,
            run_budget: run_budget.validate()?,
        })
    }

    /// Attempts in flight at once across all targets.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::scheduling::limits::{Budget, GlobalLimits};
    ///
    /// let limits = GlobalLimits::new(NonZeroU32::MIN, Budget::UNLIMITED)?;
    /// assert_eq!(limits.max_concurrency().get(), 1);
    /// # Ok::<(), luigi_core::execution::scheduling::limits::LimitsError>(())
    /// ```
    #[must_use]
    pub const fn max_concurrency(&self) -> NonZeroU32 {
        self.max_concurrency
    }

    /// The run's own token and cost budgets.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::num::NonZeroU32;
    /// use luigi_core::execution::scheduling::limits::{Budget, GlobalLimits};
    ///
    /// let limits = GlobalLimits::new(NonZeroU32::MIN, Budget::UNLIMITED)?;
    /// assert_eq!(limits.run_budget(), Budget::UNLIMITED);
    /// # Ok::<(), luigi_core::execution::scheduling::limits::LimitsError>(())
    /// ```
    #[must_use]
    pub const fn run_budget(&self) -> Budget {
        self.run_budget
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn non_zero(value: u32) -> NonZeroU32 {
        NonZeroU32::new(value).unwrap()
    }

    #[test]
    fn live_default_when_built_uses_adr_0047_limits() {
        // Arrange
        let expected_rate = RequestRate::new(non_zero(1), non_zero(1_000));

        // Act
        let limits = TargetLimits::live_default();

        // Assert
        assert_eq!(limits.max_concurrency(), non_zero(2));
        assert_eq!(limits.request_rate(), expected_rate);
        assert_eq!(limits.token_budget(), Some(TokenCount::new(100_000)));
        assert_eq!(limits.cost_budget(), None);
    }

    #[test]
    fn sandbox_default_when_built_has_no_budgets() {
        // Arrange
        let expected_rate = RequestRate::per_second(non_zero(200));

        // Act
        let limits = TargetLimits::sandbox_default();

        // Assert
        assert_eq!(limits.max_concurrency(), non_zero(16));
        assert_eq!(limits.request_rate(), expected_rate);
        assert_eq!(limits.budget(), Budget::UNLIMITED);
    }

    #[test]
    fn default_for_when_mode_is_sandbox_returns_sandbox_default() {
        // Arrange
        let mode = ExecutionMode::Sandbox;

        // Act
        let limits = TargetLimits::default_for(mode);

        // Assert
        assert_eq!(limits, TargetLimits::sandbox_default());
    }

    #[test]
    fn default_for_when_mode_is_live_returns_live_default() {
        // Arrange
        let mode = ExecutionMode::Live;

        // Act
        let limits = TargetLimits::default_for(mode);

        // Assert
        assert_eq!(limits, TargetLimits::live_default());
    }

    #[test]
    fn from_overrides_when_empty_keeps_live_defaults() {
        // Arrange
        let overrides = LimitOverrides::default();

        // Act
        let limits = TargetLimits::from_overrides(ExecutionMode::Live, &overrides).unwrap();

        // Assert
        assert_eq!(limits, TargetLimits::live_default());
    }

    #[test]
    fn from_overrides_when_every_field_is_set_applies_each_one() {
        // Arrange
        let rate = RequestRate::new(non_zero(5), non_zero(250));
        let overrides = LimitOverrides {
            max_concurrency: Some(non_zero(6)),
            request_rate: Some(rate),
            token_budget: Some(TokenCount::new(7)),
            cost_budget: Some(CostMicros::new(8)),
        };

        // Act
        let limits = TargetLimits::from_overrides(ExecutionMode::Live, &overrides).unwrap();

        // Assert
        assert_eq!(limits.max_concurrency(), non_zero(6));
        assert_eq!(limits.request_rate(), rate);
        assert_eq!(limits.token_budget(), Some(TokenCount::new(7)));
        assert_eq!(limits.cost_budget(), Some(CostMicros::new(8)));
    }

    #[test]
    fn from_overrides_when_concurrency_is_too_high_is_rejected() {
        // Arrange
        let overrides = LimitOverrides {
            max_concurrency: Some(non_zero(MAX_CONCURRENCY.saturating_add(1))),
            ..LimitOverrides::default()
        };

        // Act
        let result = TargetLimits::from_overrides(ExecutionMode::Sandbox, &overrides);

        // Assert
        assert_eq!(
            result,
            Err(LimitsError::ConcurrencyTooHigh {
                requested: 4_097,
                max: 4_096
            })
        );
    }

    #[test]
    fn new_when_concurrency_is_at_maximum_is_accepted() {
        // Arrange
        let concurrency = non_zero(MAX_CONCURRENCY);

        // Act
        let result = TargetLimits::new(
            concurrency,
            RequestRate::per_second(non_zero(1)),
            Budget::UNLIMITED,
        );

        // Assert
        assert_eq!(
            result.map(|limits| limits.max_concurrency()),
            Ok(concurrency)
        );
    }

    #[test]
    fn new_when_token_budget_is_zero_is_rejected() {
        // Arrange
        let budget = Budget {
            tokens: Some(TokenCount::ZERO),
            cost: None,
        };

        // Act
        let result = TargetLimits::new(non_zero(1), RequestRate::per_second(non_zero(1)), budget);

        // Assert
        assert_eq!(
            result,
            Err(LimitsError::ZeroBudget {
                resource: BudgetResource::Tokens
            })
        );
    }

    #[test]
    fn new_when_cost_budget_is_zero_is_rejected() {
        // Arrange
        let budget = Budget {
            tokens: Some(TokenCount::new(1)),
            cost: Some(CostMicros::ZERO),
        };

        // Act
        let result = TargetLimits::new(non_zero(1), RequestRate::per_second(non_zero(1)), budget);

        // Assert
        assert_eq!(
            result,
            Err(LimitsError::ZeroBudget {
                resource: BudgetResource::Cost
            })
        );
    }

    #[test]
    fn global_limits_new_when_valid_keeps_values() {
        // Arrange
        let budget = Budget {
            tokens: Some(TokenCount::new(10)),
            cost: Some(CostMicros::new(20)),
        };

        // Act
        let limits = GlobalLimits::new(non_zero(12), budget).unwrap();

        // Assert
        assert_eq!(limits.max_concurrency(), non_zero(12));
        assert_eq!(limits.run_budget(), budget);
    }

    #[test]
    fn global_limits_new_when_concurrency_is_too_high_is_rejected() {
        // Arrange
        let concurrency = non_zero(u32::MAX);

        // Act
        let result = GlobalLimits::new(concurrency, Budget::UNLIMITED);

        // Assert
        assert!(matches!(
            result,
            Err(LimitsError::ConcurrencyTooHigh { .. })
        ));
    }

    #[test]
    fn global_limits_new_when_budget_is_zero_is_rejected() {
        // Arrange
        let budget = Budget {
            tokens: None,
            cost: Some(CostMicros::ZERO),
        };

        // Act
        let result = GlobalLimits::new(non_zero(1), budget);

        // Assert
        assert!(matches!(result, Err(LimitsError::ZeroBudget { .. })));
    }

    #[test]
    fn limits_error_when_displayed_names_resource_and_next_step() {
        // Arrange
        let error = LimitsError::ZeroBudget {
            resource: BudgetResource::Tokens,
        };

        // Act
        let message = error.to_string();

        // Assert
        assert!(message.contains("token budget is zero"));
        assert!(message.contains("leave it unset"));
    }

    #[test]
    fn budget_resource_when_named_returns_lowercase_words() {
        // Arrange
        let resources = [BudgetResource::Tokens, BudgetResource::Cost];

        // Act
        let names = resources.map(BudgetResource::as_str);

        // Assert
        assert_eq!(names, ["token", "cost"]);
    }

    #[test]
    fn counts_when_wrapped_round_trip_raw_values() {
        // Arrange
        let raw = 42_u64;

        // Act
        let tokens = TokenCount::new(raw);
        let cost = CostMicros::new(raw);

        // Assert
        assert_eq!(tokens.get(), raw);
        assert_eq!(cost.get(), raw);
        assert_eq!(TokenCount::default(), TokenCount::ZERO);
        assert_eq!(CostMicros::default(), CostMicros::ZERO);
    }
}
