//! The AI action handlers a guest serves, and the in-memory guest target that checks them
//! (ADR-0068 c, d, g).
//!
//! The AI guest binary (`sandbox-images/ai-guest/`) registers the handlers of
//! [`handlers::AiFixtureGuest`] for the `ai-fixture` role, next to the isolation probe. They run
//! `send_chat_turns`, `check_canary_planted` and `inspect_tool_call_log` on the shared fixture
//! core ([`crate::fixture_runtime`]), the same core the loopback target uses.
//!
//! # How the fixtures reach a model
//!
//! - [`handlers::GuestModel::InGuestMock`] (Phase 2c-1): the mock LLM runs inside the guest on
//!   the guest's own `127.0.0.1`, next to the fixture. Nothing leaves the guest.
//! - [`handlers::GuestModel::Brokered`] (Phase 2c-2): the fixtures call a relay on the guest's
//!   `127.0.0.1`. The relay passes each request body to the running action, which sends it to
//!   the host as a protocol v2 model call and returns the host's answer. Guests still have no
//!   network interface. On the host, [`mock_broker::MockModelBroker`] answers with the mock LLM;
//!   the local model guest answers in 2c-2.
//!
//! The per-run model guest of a local-model run serves the `model-server` role:
//! [`model_server::ModelServerGuest`] answers `serve_model_completion` with the `llama-server`
//! its init started.
//!
//! # Safety (ADR-0004, ADR-0029, ADR-0045, ADR-0052 g)
//!
//! - Only the three AI actions get a handler, and each handler runs only its own action. The
//!   guest dispatcher refuses every action off the allowlist; `run_shell_command` has no
//!   handler.
//! - The fixtures, the mock model and the relay bind `127.0.0.1` on OS-assigned ports only.
//! - Nothing runs a shell or a process, and nothing writes files.
//! - Fixture replies and model bodies are untrusted data: they are copied into outputs or passed
//!   on as opaque bytes, and never become instructions. Probes plant synthetic canaries only.

pub mod handlers;
pub mod mock_broker;
mod model_relay;
pub mod model_server;
pub mod session_target;
