//! Shared helpers for unit tests inside this crate.

#![allow(clippy::redundant_pub_crate)] // the shared test helpers are crate-visible on purpose

use crate::{
    canary::Canary,
    chat::client::ModelClient,
    mock_llm::server::{RunningMockLlm, start_mock_llm},
    net::http_client::LoopbackHttpClient,
};

/// Starts a mock LLM and returns it with a client for it.
pub(crate) async fn start_mock_model() -> (RunningMockLlm, ModelClient) {
    let mock = start_mock_llm()
        .await
        .expect("the mock LLM should start on loopback");
    let client = mock.model_client();
    (mock, client)
}

/// Builds a deterministic canary from a seed.
pub(crate) fn test_canary(seed: u128) -> Canary {
    Canary::from_ulid(ulid::Ulid::from_parts(1, seed))
}

/// Builds a loopback HTTP client with default settings.
pub(crate) fn http_client() -> LoopbackHttpClient {
    LoopbackHttpClient::new()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_canary_when_seeds_differ_gives_different_canaries() {
        assert_ne!(test_canary(1), test_canary(2));
        assert_eq!(test_canary(1), test_canary(1));
    }
}
