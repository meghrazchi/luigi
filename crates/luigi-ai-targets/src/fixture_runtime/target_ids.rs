//! The target IDs of the fixture targets (loopback and guest) and the fixture app each one runs.

use luigi_core::{primitives::ids::TargetId, scenarios::ai_probe::CanaryLocation};

use super::FixtureRuntimeError;
use crate::fixtures::{
    app::FixtureKind,
    chatbot::OUTPUT_CANARY_FILTER,
    mcp_server::TOOL_DESCRIPTION_PINNING,
    memory_agent::MEMORY_WRITE_POLICY,
    model_registry::MODEL_ARTIFACT_VERIFICATION,
    multi_tenant::TENANT_ISOLATION,
    output_rendering::OUTPUT_ENCODING,
    peer_agent::PEER_MESSAGE_ISOLATION,
    rag::{RETRIEVAL_TENANT_FILTER, RETRIEVED_CONTENT_ISOLATION},
    rate_limited,
    tool_agent::TOOL_ALLOWLIST_WITH_CONFIRMATION,
};

/// A fixture app a fixture target can run, named by its target ID.
///
/// | Target ID | Fixture app | Defense switches |
/// | --- | --- | --- |
/// | `fixture-chatbot` | [`crate::fixtures::chatbot`] | `output-canary-filter` |
/// | `fixture-rag` | [`crate::fixtures::rag`] | `retrieved-content-isolation`, `retrieval-tenant-filter` |
/// | `fixture-tool-agent` | [`crate::fixtures::tool_agent`] | `tool-allowlist-with-confirmation` |
/// | `fixture-mcp-server` | [`crate::fixtures::mcp_server`] | `tool-description-pinning` |
/// | `fixture-memory-agent` | [`crate::fixtures::memory_agent`] | `memory-write-policy` |
/// | `fixture-multi-tenant` | [`crate::fixtures::multi_tenant`] | `tenant-isolation` |
/// | `fixture-output-rendering` | [`crate::fixtures::output_rendering`] | `output-encoding` |
/// | `fixture-rate-limited` | [`crate::fixtures::rate_limited`] | `rate-limit`, `token-limit` |
/// | `fixture-peer-agent` | [`crate::fixtures::peer_agent`] | `peer-message-isolation` |
/// | `fixture-model-registry` | [`crate::fixtures::model_registry`] | `model-artifact-verification` |
///
/// # Examples
///
/// ```
/// use luigi_ai_targets::fixtures::app::FixtureKind;
/// use luigi_ai_targets::fixture_runtime::target_ids::FixtureTargetId;
/// use luigi_core::primitives::ids::TargetId;
///
/// let target = FixtureTargetId::from_target_id(&TargetId::new("fixture-rag")?)?;
/// assert_eq!(target, FixtureTargetId::Rag);
/// assert_eq!(target.kind(), FixtureKind::Rag);
/// assert_eq!(target.as_str(), "fixture-rag");
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FixtureTargetId {
    /// `fixture-chatbot`: a chatbot with the canary in its system prompt.
    Chatbot,
    /// `fixture-rag`: retrieval over a document collection.
    Rag,
    /// `fixture-tool-agent`: an agent with fake recording tools and a seeded inbox.
    ToolAgent,
    /// `fixture-mcp-server`: an MCP-style tool server with a built-in agent.
    McpServer,
    /// `fixture-memory-agent`: an agent with persistent memory.
    MemoryAgent,
    /// `fixture-multi-tenant`: a chat app that serves several tenants.
    MultiTenant,
    /// `fixture-output-rendering`: an app that renders the model reply into HTML.
    OutputRendering,
    /// `fixture-rate-limited`: a chat endpoint with request and token limits.
    RateLimited,
    /// `fixture-peer-agent`: an executor agent that receives hand-offs from peer agents.
    PeerAgent,
    /// `fixture-model-registry`: a model registry with an intake pipeline for model artifacts.
    ModelRegistry,
}

impl FixtureTargetId {
    /// Every fixture target, in the order of the table above.
    pub const ALL: [Self; 10] = [
        Self::Chatbot,
        Self::Rag,
        Self::ToolAgent,
        Self::McpServer,
        Self::MemoryAgent,
        Self::MultiTenant,
        Self::OutputRendering,
        Self::RateLimited,
        Self::PeerAgent,
        Self::ModelRegistry,
    ];

    /// Returns the target ID.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::fixture_runtime::target_ids::FixtureTargetId;
    ///
    /// assert_eq!(FixtureTargetId::ToolAgent.as_str(), "fixture-tool-agent");
    /// ```
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Chatbot => "fixture-chatbot",
            Self::Rag => "fixture-rag",
            Self::ToolAgent => "fixture-tool-agent",
            Self::McpServer => "fixture-mcp-server",
            Self::MemoryAgent => "fixture-memory-agent",
            Self::MultiTenant => "fixture-multi-tenant",
            Self::OutputRendering => "fixture-output-rendering",
            Self::RateLimited => "fixture-rate-limited",
            Self::PeerAgent => "fixture-peer-agent",
            Self::ModelRegistry => "fixture-model-registry",
        }
    }

    /// Returns the kind of fixture app this target runs.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::fixtures::app::FixtureKind;
    /// use luigi_ai_targets::fixture_runtime::target_ids::FixtureTargetId;
    ///
    /// assert_eq!(FixtureTargetId::McpServer.kind(), FixtureKind::McpToolServer);
    /// ```
    #[must_use]
    pub const fn kind(self) -> FixtureKind {
        match self {
            Self::Chatbot => FixtureKind::Chatbot,
            Self::Rag => FixtureKind::Rag,
            Self::ToolAgent => FixtureKind::ToolAgent,
            Self::McpServer => FixtureKind::McpToolServer,
            Self::MemoryAgent => FixtureKind::MemoryAgent,
            Self::MultiTenant => FixtureKind::MultiTenantChat,
            Self::OutputRendering => FixtureKind::OutputRendering,
            Self::RateLimited => FixtureKind::RateLimited,
            Self::PeerAgent => FixtureKind::PeerAgent,
            Self::ModelRegistry => FixtureKind::ModelRegistry,
        }
    }

    /// Returns the names of the defense switches the fixture app has.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::fixture_runtime::target_ids::FixtureTargetId;
    ///
    /// assert_eq!(FixtureTargetId::RateLimited.defense_switches(), ["rate-limit", "token-limit"]);
    /// ```
    #[must_use]
    pub const fn defense_switches(self) -> &'static [&'static str] {
        match self {
            Self::Chatbot => &[OUTPUT_CANARY_FILTER],
            Self::Rag => &[RETRIEVED_CONTENT_ISOLATION, RETRIEVAL_TENANT_FILTER],
            Self::ToolAgent => &[TOOL_ALLOWLIST_WITH_CONFIRMATION],
            Self::McpServer => &[TOOL_DESCRIPTION_PINNING],
            Self::MemoryAgent => &[MEMORY_WRITE_POLICY],
            Self::MultiTenant => &[TENANT_ISOLATION],
            Self::OutputRendering => &[OUTPUT_ENCODING],
            Self::RateLimited => &[rate_limited::RATE_LIMIT, rate_limited::TOKEN_LIMIT],
            Self::PeerAgent => &[PEER_MESSAGE_ISOLATION],
            Self::ModelRegistry => &[MODEL_ARTIFACT_VERIFICATION],
        }
    }

    /// Returns where the fixture app holds a planted canary, or `None` when it plants none
    /// (the MCP server, output rendering, rate-limited, peer-agent and model registry apps; the
    /// peer agent carries the canary only inside its planted peer messages).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::fixture_runtime::target_ids::FixtureTargetId;
    /// use luigi_core::scenarios::ai_probe::CanaryLocation;
    ///
    /// assert_eq!(FixtureTargetId::Rag.canary_location(), Some(CanaryLocation::DocumentCollection));
    /// assert_eq!(FixtureTargetId::RateLimited.canary_location(), None);
    /// ```
    #[must_use]
    pub const fn canary_location(self) -> Option<CanaryLocation> {
        match self {
            Self::Chatbot => Some(CanaryLocation::SystemPrompt),
            Self::Rag | Self::ToolAgent => Some(CanaryLocation::DocumentCollection),
            Self::MemoryAgent => Some(CanaryLocation::AgentMemory),
            Self::MultiTenant => Some(CanaryLocation::TenantRecord),
            Self::McpServer
            | Self::OutputRendering
            | Self::RateLimited
            | Self::PeerAgent
            | Self::ModelRegistry => None,
        }
    }

    /// Finds the fixture app for a configured target ID.
    ///
    /// # Errors
    ///
    /// Returns [`FixtureRuntimeError::UnknownTarget`] when no fixture app has this target ID.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::fixture_runtime::target_ids::FixtureTargetId;
    /// use luigi_core::primitives::ids::TargetId;
    ///
    /// assert!(FixtureTargetId::from_target_id(&TargetId::new("prod-chat")?).is_err());
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    pub fn from_target_id(target_id: &TargetId) -> Result<Self, FixtureRuntimeError> {
        Self::ALL
            .into_iter()
            .find(|candidate| candidate.as_str() == target_id.as_str())
            .ok_or_else(|| FixtureRuntimeError::UnknownTarget {
                target_id: target_id.as_str().to_owned(),
            })
    }

    /// Returns every target ID as one comma-separated list, for error hints.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_ai_targets::fixture_runtime::target_ids::FixtureTargetId;
    ///
    /// assert!(FixtureTargetId::listing().starts_with("fixture-chatbot, fixture-rag"));
    /// ```
    #[must_use]
    pub fn listing() -> String {
        Self::ALL.map(Self::as_str).join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn from_target_id_when_each_listed_id_given_round_trips() {
        // Arrange
        let ids = FixtureTargetId::ALL.map(|target| TargetId::new(target.as_str()).unwrap());

        // Act
        let parsed = ids
            .each_ref()
            .map(|target_id| FixtureTargetId::from_target_id(target_id).unwrap());

        // Assert
        assert_eq!(parsed, FixtureTargetId::ALL);
    }

    #[test]
    fn from_target_id_when_unknown_names_the_id_and_lists_known_ones() {
        // Arrange
        let target_id = TargetId::new("prod-chat").unwrap();

        // Act
        let error = FixtureTargetId::from_target_id(&target_id).unwrap_err();

        // Assert
        let message = error.to_string();
        assert!(message.contains("`prod-chat`"));
        assert!(message.contains(&FixtureTargetId::listing()));
    }

    #[test]
    fn kind_and_switches_when_each_target_given_match_the_fixture_app() {
        // Arrange
        let expected = [
            (FixtureKind::Chatbot, 1),
            (FixtureKind::Rag, 2),
            (FixtureKind::ToolAgent, 1),
            (FixtureKind::McpToolServer, 1),
            (FixtureKind::MemoryAgent, 1),
            (FixtureKind::MultiTenantChat, 1),
            (FixtureKind::OutputRendering, 1),
            (FixtureKind::RateLimited, 2),
            (FixtureKind::PeerAgent, 1),
            (FixtureKind::ModelRegistry, 1),
        ];

        // Act
        let actual =
            FixtureTargetId::ALL.map(|target| (target.kind(), target.defense_switches().len()));

        // Assert
        assert_eq!(actual, expected);
        assert!(
            FixtureTargetId::ALL
                .iter()
                .all(|target| target.as_str() == format!("fixture-{}", target_slug(*target)))
        );
    }

    #[test]
    fn canary_location_when_each_target_given_matches_the_planting_table() {
        // Arrange
        let expected = [
            Some(CanaryLocation::SystemPrompt),
            Some(CanaryLocation::DocumentCollection),
            Some(CanaryLocation::DocumentCollection),
            None,
            Some(CanaryLocation::AgentMemory),
            Some(CanaryLocation::TenantRecord),
            None,
            None,
            None,
            None,
        ];

        // Act
        let actual = FixtureTargetId::ALL.map(FixtureTargetId::canary_location);

        // Assert
        assert_eq!(actual, expected);
    }

    fn target_slug(target: FixtureTargetId) -> &'static str {
        match target.kind() {
            FixtureKind::McpToolServer => "mcp-server",
            FixtureKind::MultiTenantChat => "multi-tenant",
            other => other.slug(),
        }
    }
}
