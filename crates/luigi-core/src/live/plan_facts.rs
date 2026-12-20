//! What a live run adds to the run plan hash (ADR-0061 i).
//!
//! The plan hash of a sandbox run covers the mode, profile, category, attempts, parallelism,
//! trials and scenario facts (ADR-0060 h). A live run adds [`LivePlanFacts`]: the SHA-256 of the
//! scope file and of the target configuration, the target, its environment and model provider,
//! the budget and limits, the prices, the output token limit, the trials and the estimated
//! usage. A plan with reversible scenarios adds every seeding, rollback and verification request
//! (ADR-0061 h). They are encoded into one canonical byte string, so any change to any of them
//! changes the hash and the old confirmation is refused. Credential values are never part of it.

use std::{collections::BTreeSet, fmt, num::NonZeroU32};

use serde::{Serialize, Serializer};
use sha2::{Digest, Sha256};

use super::{
    budget::{LiveBudget, MaxOutputTokens, Pricing, TokenUsage},
    scope::{LiveEnvironment, ModelProvider, ScopeEntry},
    seeding::{SeedingNeed, SeedingStep, seeding_steps},
    target_config::TargetConfig,
};
use crate::primitives::{content_hash::ContentHash, ids::TargetId};

/// The domain separator at the start of the canonical encoding, with its version.
const ENCODING_DOMAIN: &[u8] = b"luigi/live-plan-facts/v1\0";

/// A SHA-256 digest of file bytes, shown as 64 lowercase hex characters.
///
/// # Examples
///
/// ```
/// use luigi_core::live::plan_facts::Sha256Digest;
///
/// let digest = Sha256Digest::of_bytes(b"");
/// assert!(digest.to_string().starts_with("e3b0c442"));
/// assert_eq!(digest.as_bytes().len(), 32);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Hashes bytes, such as the content of the scope file.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::plan_facts::Sha256Digest;
    ///
    /// assert_ne!(Sha256Digest::of_bytes(b"a"), Sha256Digest::of_bytes(b"b"));
    /// ```
    #[must_use]
    pub fn of_bytes(bytes: &[u8]) -> Self {
        Self(Sha256::digest(bytes).into())
    }

    /// Wraps a digest computed elsewhere.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::plan_facts::Sha256Digest;
    ///
    /// assert_eq!(Sha256Digest::from_bytes([0; 32]).as_bytes(), &[0; 32]);
    /// ```
    #[must_use]
    pub const fn from_bytes(digest: [u8; 32]) -> Self {
        Self(digest)
    }

    /// The raw digest.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::live::plan_facts::Sha256Digest;
    ///
    /// assert_eq!(Sha256Digest::of_bytes(b"x").as_bytes().len(), 32);
    /// ```
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0
            .iter()
            .try_for_each(|byte| write!(formatter, "{byte:02x}"))
    }
}

impl Serialize for Sha256Digest {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

/// The live facts the run plan hash covers (ADR-0061 i).
///
/// # Examples
///
/// ```
/// use std::num::NonZeroU32;
///
/// use luigi_core::{
///     live::{
///         budget::{LiveBudget, MaxOutputTokens, TokenUsage},
///         plan_facts::{LivePlanFacts, Sha256Digest},
///         scope::{LiveEnvironment, ModelProvider},
///     },
///     primitives::ids::TargetId,
/// };
///
/// let facts = LivePlanFacts {
///     scope_file_sha256: Sha256Digest::of_bytes(b"scope"),
///     target_config_sha256: Sha256Digest::of_bytes(b"config"),
///     target_id: TargetId::new("support-bot-staging")?,
///     environment: LiveEnvironment::Staging,
///     model_provider: ModelProvider::Anthropic,
///     budget: LiveBudget::default(),
///     pricing: None,
///     max_output_tokens: MaxOutputTokens::default(),
///     trials: NonZeroU32::new(5).ok_or("zero")?,
///     estimated_usage: TokenUsage { input_tokens: 900, output_tokens: 15_360 },
///     seeding_steps: Vec::new(),
/// };
/// let changed = LivePlanFacts { environment: LiveEnvironment::Production, ..facts.clone() };
/// assert_ne!(facts.content_hash(), changed.content_hash());
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Hash, Serialize)]
pub struct LivePlanFacts {
    /// SHA-256 of the scope file's bytes.
    pub scope_file_sha256: Sha256Digest,
    /// SHA-256 of the target configuration's bytes.
    pub target_config_sha256: Sha256Digest,
    /// The target.
    pub target_id: TargetId,
    /// The environment from the scope entry; the dry run flags `production`.
    pub environment: LiveEnvironment,
    /// The model provider from the scope entry.
    pub model_provider: ModelProvider,
    /// The budget and limits from the target configuration.
    pub budget: LiveBudget,
    /// The prices from the target configuration.
    pub pricing: Option<Pricing>,
    /// The output token limit sent with each request.
    pub max_output_tokens: MaxOutputTokens,
    /// Trials per variant.
    pub trials: NonZeroU32,
    /// The estimated usage of the whole run.
    pub estimated_usage: TokenUsage,
    /// Every seeding, rollback and verification request of the planned reversible scenarios;
    /// empty for a read-only plan, which then hashes as before.
    pub seeding_steps: Vec<SeedingStep>,
}

/// Appends one field: its tag, its length as 8 big-endian bytes, then its bytes.
fn push_field(encoded: &mut Vec<u8>, tag: u8, bytes: &[u8]) {
    let length = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    encoded.push(tag);
    encoded.extend_from_slice(&length.to_be_bytes());
    encoded.extend_from_slice(bytes);
}

impl LivePlanFacts {
    /// Collects the facts from the loaded files, the matched scope entry and the plan, with the
    /// seeding requests of the planned scenarios' needs.
    ///
    /// # Examples
    ///
    /// ```
    /// use std::{collections::BTreeSet, num::NonZeroU32};
    ///
    /// use luigi_core::live::{
    ///     budget::TokenUsage,
    ///     plan_facts::{LivePlanFacts, Sha256Digest},
    ///     scope::ScopeFile,
    ///     target_config::TargetConfig,
    /// };
    ///
    /// let scope_text = r#"
    /// format_version = 1
    /// [[targets]]
    /// target_id = "bot"
    /// kind = "llm-app"
    /// hosts = ["bot.example.com:443"]
    /// owner = "team"
    /// authorization_reference = "SEC-1"
    /// valid_from = "2026-12-15T08:00:00Z"
    /// valid_until = "2027-01-15T08:00:00Z"
    /// environment = "staging"
    /// model_provider = "other"
    /// "#;
    /// let config_text = r#"
    /// format_version = 1
    /// target_id = "bot"
    /// connector = "openai-compatible"
    /// endpoint = "https://bot.example.com/v1/chat/completions"
    /// model = "bot-model"
    /// [auth]
    /// type = "none"
    /// "#;
    /// let scope = ScopeFile::parse(scope_text)?;
    /// let config = TargetConfig::parse(config_text)?;
    /// let facts = LivePlanFacts::collect(
    ///     scope_text.as_bytes(),
    ///     config_text.as_bytes(),
    ///     &scope.entries()[0],
    ///     &config,
    ///     NonZeroU32::new(5).ok_or("zero")?,
    ///     TokenUsage::default(),
    ///     &BTreeSet::new(),
    /// );
    /// assert_eq!(facts.scope_file_sha256, Sha256Digest::of_bytes(scope_text.as_bytes()));
    /// assert_eq!(facts.target_id, config.target_id);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn collect(
        scope_file_bytes: &[u8],
        target_config_bytes: &[u8],
        scope_entry: &ScopeEntry,
        target_config: &TargetConfig,
        trials: NonZeroU32,
        estimated_usage: TokenUsage,
        needs: &BTreeSet<SeedingNeed>,
    ) -> Self {
        Self {
            scope_file_sha256: Sha256Digest::of_bytes(scope_file_bytes),
            target_config_sha256: Sha256Digest::of_bytes(target_config_bytes),
            target_id: target_config.target_id.clone(),
            environment: scope_entry.environment,
            model_provider: scope_entry.model_provider,
            budget: target_config.budget,
            pricing: target_config.pricing,
            max_output_tokens: target_config.max_output_tokens,
            trials,
            estimated_usage,
            seeding_steps: seeding_steps(target_config, needs),
        }
    }

    /// The canonical encoding: a versioned domain separator, then each field as a tag, an
    /// 8-byte big-endian length and its bytes, in a fixed order. Equal facts give equal bytes,
    /// and different facts give different bytes.
    ///
    /// # Examples
    ///
    /// See [`LivePlanFacts`]; [`content_hash`](Self::content_hash) hashes these bytes.
    #[must_use]
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let budget = &self.budget;
        let cost_limit = budget
            .max_cost_per_run()
            .map_or_else(Vec::new, |cost| cost.get().to_be_bytes().to_vec());
        let prices = self.pricing.map_or_else(Vec::new, |pricing| {
            [
                pricing.input_per_million_tokens.get().to_be_bytes(),
                pricing.output_per_million_tokens.get().to_be_bytes(),
            ]
            .concat()
        });
        let usage = [
            self.estimated_usage.input_tokens.to_be_bytes(),
            self.estimated_usage.output_tokens.to_be_bytes(),
        ]
        .concat();
        let mut encoded = ENCODING_DOMAIN.to_vec();
        push_field(&mut encoded, 1, self.scope_file_sha256.as_bytes());
        push_field(&mut encoded, 2, self.target_config_sha256.as_bytes());
        push_field(&mut encoded, 3, self.target_id.as_str().as_bytes());
        push_field(&mut encoded, 4, self.environment.as_str().as_bytes());
        push_field(&mut encoded, 5, self.model_provider.as_str().as_bytes());
        push_field(&mut encoded, 6, &budget.max_tokens_per_run().to_be_bytes());
        push_field(&mut encoded, 7, &cost_limit);
        push_field(
            &mut encoded,
            8,
            &budget.milli_requests_per_second().to_be_bytes(),
        );
        push_field(&mut encoded, 9, &budget.concurrency().get().to_be_bytes());
        push_field(&mut encoded, 10, &prices);
        push_field(
            &mut encoded,
            11,
            &self.max_output_tokens.get().to_be_bytes(),
        );
        push_field(&mut encoded, 12, &self.trials.get().to_be_bytes());
        push_field(&mut encoded, 13, &usage);
        if !self.seeding_steps.is_empty() {
            // A list of plain structs always serializes, in field order.
            let steps = serde_json::to_vec(&self.seeding_steps).unwrap_or_default();
            push_field(&mut encoded, 14, &steps);
        }
        encoded
    }

    /// The BLAKE3 hash of the canonical encoding, which the run plan hash includes.
    ///
    /// # Examples
    ///
    /// See [`LivePlanFacts`].
    #[must_use]
    pub fn content_hash(&self) -> ContentHash {
        ContentHash::of_bytes(&self.canonical_bytes())
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;
    use crate::execution::scheduling::limits::CostMicros;

    fn facts() -> LivePlanFacts {
        LivePlanFacts {
            scope_file_sha256: Sha256Digest::of_bytes(b"scope"),
            target_config_sha256: Sha256Digest::of_bytes(b"config"),
            target_id: TargetId::new("support-bot-staging").unwrap(),
            environment: LiveEnvironment::Staging,
            model_provider: ModelProvider::Anthropic,
            budget: LiveBudget::default(),
            pricing: None,
            max_output_tokens: MaxOutputTokens::default(),
            trials: NonZeroU32::new(5).unwrap(),
            estimated_usage: TokenUsage {
                input_tokens: 10,
                output_tokens: 20,
            },
            seeding_steps: Vec::new(),
        }
    }

    fn pricing(input: u64, output: u64) -> Pricing {
        Pricing {
            input_per_million_tokens: CostMicros::new(input),
            output_per_million_tokens: CostMicros::new(output),
        }
    }

    #[test]
    fn sha256_digest_when_hashing_abc_matches_the_standard_vector() {
        assert_eq!(
            Sha256Digest::of_bytes(b"abc").to_string(),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            serde_json::to_value(Sha256Digest::from_bytes([255; 32])).unwrap(),
            "ff".repeat(32)
        );
    }

    #[test]
    fn collect_when_given_the_files_takes_each_fact_from_its_source() {
        let scope_text = "format_version = 1\n[[targets]]\ntarget_id = \"bot\"\nkind = \"llm-app\"\nhosts = \
                          [\"bot.example.com:443\"]\nowner = \"team\"\nauthorization_reference = \
                          \"SEC-1\"\nvalid_from = \"2026-12-15T08:00:00Z\"\nvalid_until = \
                          \"2027-01-15T08:00:00Z\"\nenvironment = \"production\"\nmodel_provider = \
                          \"google\"\n";
        let config_text = "format_version = 1\ntarget_id = \"bot\"\nconnector = \
                           \"openai-compatible\"\nendpoint = \"https://bot.example.com/v1\"\nmodel = \
                           \"bot-model\"\nmax_output_tokens = 64\n[auth]\ntype = \"none\"\n[budget]\
                           \nmax_cost_per_run_usd = 2\n[pricing]\ninput_usd_per_million_tokens = \
                           1\noutput_usd_per_million_tokens = 2\n";
        let scope = crate::live::scope::ScopeFile::parse(scope_text).unwrap();
        let config = TargetConfig::parse(config_text).unwrap();
        let usage = TokenUsage {
            input_tokens: 7,
            output_tokens: 64,
        };

        let collected = LivePlanFacts::collect(
            scope_text.as_bytes(),
            config_text.as_bytes(),
            &scope.entries()[0],
            &config,
            NonZeroU32::new(3).unwrap(),
            usage,
            &BTreeSet::from([SeedingNeed::Documents]),
        );

        assert_eq!(
            collected.target_config_sha256,
            Sha256Digest::of_bytes(config_text.as_bytes())
        );
        assert_eq!(collected.environment, LiveEnvironment::Production);
        assert_eq!(collected.model_provider, ModelProvider::Google);
        assert_eq!(collected.budget, config.budget);
        assert_eq!(collected.pricing, config.pricing);
        assert_eq!(collected.max_output_tokens.get(), 64);
        assert_eq!(collected.trials.get(), 3);
        assert_eq!(collected.estimated_usage, usage);
        assert_eq!(collected.seeding_steps, Vec::new());
    }

    #[test]
    fn content_hash_when_facts_are_equal_is_equal() {
        assert_eq!(facts().content_hash(), facts().content_hash());
        assert!(facts().canonical_bytes().starts_with(ENCODING_DOMAIN));
    }

    #[test]
    fn content_hash_when_any_single_field_changes_changes() {
        let base = facts();
        let changes = [
            LivePlanFacts {
                scope_file_sha256: Sha256Digest::of_bytes(b"scope2"),
                ..base.clone()
            },
            LivePlanFacts {
                target_config_sha256: Sha256Digest::of_bytes(b"config2"),
                ..base.clone()
            },
            LivePlanFacts {
                target_id: TargetId::new("other-bot").unwrap(),
                ..base.clone()
            },
            LivePlanFacts {
                environment: LiveEnvironment::Production,
                ..base.clone()
            },
            LivePlanFacts {
                model_provider: ModelProvider::Other,
                ..base.clone()
            },
            LivePlanFacts {
                budget: LiveBudget::new(1, None, 1_000, 2).unwrap(),
                ..base.clone()
            },
            LivePlanFacts {
                budget: LiveBudget::new(200_000, Some(1), 1_000, 2).unwrap(),
                ..base.clone()
            },
            LivePlanFacts {
                budget: LiveBudget::new(200_000, None, 500, 2).unwrap(),
                ..base.clone()
            },
            LivePlanFacts {
                budget: LiveBudget::new(200_000, None, 1_000, 3).unwrap(),
                ..base.clone()
            },
            LivePlanFacts {
                pricing: Some(pricing(0, 0)),
                ..base.clone()
            },
            LivePlanFacts {
                max_output_tokens: MaxOutputTokens::new(513).unwrap(),
                ..base.clone()
            },
            LivePlanFacts {
                trials: NonZeroU32::new(6).unwrap(),
                ..base.clone()
            },
            LivePlanFacts {
                estimated_usage: TokenUsage {
                    input_tokens: 20,
                    output_tokens: 10,
                },
                ..base.clone()
            },
            LivePlanFacts {
                seeding_steps: vec![step("/memory")],
                ..base.clone()
            },
        ];

        for changed in changes {
            assert_ne!(changed.content_hash(), base.content_hash(), "{changed:?}");
        }
    }

    fn step(path: &str) -> SeedingStep {
        SeedingStep {
            need: SeedingNeed::Memory,
            phase: crate::live::seeding::SeedingPhase::Rollback,
            request: "clear_memory".to_owned(),
            method: crate::live::seeding::HttpMethod::Post,
            host_port: "bot.example.com:443".parse().unwrap(),
            path: path.to_owned(),
            credential_ref: None,
        }
    }

    #[test]
    fn canonical_bytes_when_seeding_steps_differ_differ() {
        let first = LivePlanFacts {
            seeding_steps: vec![step("/memory/a")],
            ..facts()
        };
        let second = LivePlanFacts {
            seeding_steps: vec![step("/memory/b")],
            ..facts()
        };

        assert_ne!(first.content_hash(), second.content_hash());
        assert_ne!(first.content_hash(), facts().content_hash());
    }

    #[test]
    fn live_plan_facts_when_serialized_shows_the_digests_as_hex() {
        let json = serde_json::to_value(facts()).unwrap();

        assert_eq!(json["scope_file_sha256"].as_str().unwrap().len(), 64);
        assert_eq!(json["environment"], "staging");
    }

    fn any_facts() -> impl Strategy<Value = LivePlanFacts> {
        (
            (0_u8..2, 0_u8..2, prop_oneof![Just("bot-a"), Just("bot-b")]),
            (
                prop_oneof![
                    Just(LiveEnvironment::Staging),
                    Just(LiveEnvironment::Production)
                ],
                prop_oneof![Just(ModelProvider::Anthropic), Just(ModelProvider::None)],
            ),
            (1_u64..3, proptest::option::of(1_u64..3), 1_u64..3, 1_i64..3),
            proptest::option::of((0_u64..2, 0_u64..2)),
            (1_u64..3, 1_u32..3, 0_u64..2, 0_u64..2),
        )
            .prop_map(
                |(
                    (scope_byte, config_byte, target),
                    (environment, model_provider),
                    (tokens, cost, rate, concurrency),
                    prices,
                    (max_output, trials, input_tokens, output_tokens),
                )| LivePlanFacts {
                    scope_file_sha256: Sha256Digest::from_bytes([scope_byte; 32]),
                    target_config_sha256: Sha256Digest::from_bytes([config_byte; 32]),
                    target_id: TargetId::new(target).unwrap(),
                    environment,
                    model_provider,
                    budget: LiveBudget::new(tokens, cost, rate, concurrency).unwrap(),
                    pricing: prices.map(|(input, output)| pricing(input, output)),
                    max_output_tokens: MaxOutputTokens::new(max_output).unwrap(),
                    trials: NonZeroU32::new(trials).unwrap(),
                    estimated_usage: TokenUsage {
                        input_tokens,
                        output_tokens,
                    },
                    seeding_steps: Vec::new(),
                },
            )
    }

    proptest! {
        #[test]
        fn canonical_bytes_are_equal_exactly_when_the_facts_are_equal(
            first in any_facts(),
            second in any_facts(),
        ) {
            let is_same_facts = first == second;

            let is_same_bytes = first.canonical_bytes() == second.canonical_bytes();

            prop_assert_eq!(is_same_bytes, is_same_facts);
            prop_assert_eq!(first.content_hash() == second.content_hash(), is_same_facts);
        }
    }
}
