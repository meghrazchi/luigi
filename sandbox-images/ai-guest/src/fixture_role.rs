//! The `ai-fixture` role: start the named fixture app with its model (the mock LLM inside the
//! guest, or the relay of a brokered guest) and return the three AI action handlers
//! (ADR-0068 c, d).

use std::sync::OnceLock;

use luigi_ai_targets::{
    fixture_runtime::target_ids::FixtureTargetId,
    guest::handlers::{AiFixtureGuest, GuestModel},
};
use luigi_guest_agent::{
    dispatch::dispatcher::NamedHandler,
    runtime::{
        command_line::{AgentRole, FixtureModel, ServeSettings},
        entry::RoleSetupError,
    },
};
use tokio::runtime::{Builder, Runtime};

/// The model name a brokered fixture puts in its requests. The local model guest serves one
/// model, so `llama-server` does not route by it.
pub(crate) const BROKERED_MODEL_NAME: &str = "luigi-local-model";

/// The fixture of this guest and the runtime it runs on. They live as long as the process: the
/// guest serves one fixture, and the host restores a fresh guest for every attempt.
struct RunningFixture {
    /// Keeps the fixture session and the mock model of the handlers in one place.
    _guest: AiFixtureGuest,
    /// Drives the fixture, the mock model and the handlers' `block_on` calls.
    _runtime: Runtime,
}

/// The roles of the AI guest. It starts at most one fixture per process.
#[derive(Default)]
pub(crate) struct AiGuestRoles {
    running: OnceLock<RunningFixture>,
}

impl AiGuestRoles {
    /// The handlers of `settings.role`: none for the probe, the three AI handlers of the named
    /// fixture for `ai-fixture`. The model server role is not served by this image.
    ///
    /// Call it from a plain thread, never from an async task: starting the fixture blocks on the
    /// runtime, and so do the handlers when an action runs.
    ///
    /// # Errors
    ///
    /// Returns [`RoleSetupError::UnsupportedRole`] for the model server role,
    /// [`RoleSetupError::UnsupportedFixture`] when `--fixture` names no fixture app, and
    /// [`RoleSetupError::StartFailed`] when the runtime or the fixture did not start, or a
    /// fixture already runs.
    pub(crate) fn handlers_for(
        &self,
        settings: &ServeSettings,
    ) -> Result<Vec<NamedHandler>, RoleSetupError> {
        match settings.role {
            AgentRole::Probe => Ok(Vec::new()),
            AgentRole::ModelServer => Err(RoleSetupError::UnsupportedRole),
            AgentRole::AiFixture => {
                // The command line already requires --fixture for this role.
                let target_id = settings
                    .fixture
                    .as_ref()
                    .ok_or(RoleSetupError::UnsupportedFixture)?;
                let fixture = FixtureTargetId::from_target_id(target_id)
                    .map_err(|_| RoleSetupError::UnsupportedFixture)?;
                self.start(fixture, &guest_model(settings.model))
            }
        }
    }

    fn start(
        &self,
        fixture: FixtureTargetId,
        model: &GuestModel,
    ) -> Result<Vec<NamedHandler>, RoleSetupError> {
        if self.running.get().is_some() {
            return Err(RoleSetupError::StartFailed);
        }
        let runtime = Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|_| RoleSetupError::StartFailed)?;
        // With the mock, nothing leaves the guest; a brokered guest sends its model calls to
        // the host over the agent protocol, never over a network.
        let guest = AiFixtureGuest::start(runtime.handle(), fixture, model)
            .map_err(|_| RoleSetupError::StartFailed)?;
        let handlers = guest.handlers();
        self.running
            .set(RunningFixture {
                _guest: guest,
                _runtime: runtime,
            })
            .map_err(|_| RoleSetupError::StartFailed)?;
        Ok(handlers)
    }
}

/// The model of the fixture for `--model`.
fn guest_model(model: FixtureModel) -> GuestModel {
    match model {
        FixtureModel::Mock => GuestModel::InGuestMock,
        FixtureModel::Brokered => GuestModel::Brokered {
            model: BROKERED_MODEL_NAME.to_owned(),
        },
    }
}

#[cfg(test)]
mod tests {
    use luigi_ai_targets::{
        fixture_runtime::target_ids::FixtureTargetId, guest::handlers::GuestModel,
    };
    use luigi_guest_agent::runtime::{
        agent_server::build_guest_dispatcher_with,
        command_line::{AgentRole, FixtureModel, ServeSettings, SessionLimit},
        entry::RoleSetupError,
    };

    use super::{AiGuestRoles, BROKERED_MODEL_NAME, guest_model};

    fn fixture_settings(fixture: &str) -> ServeSettings {
        ServeSettings {
            role: AgentRole::AiFixture,
            sessions: SessionLimit::ONE,
            fixture: Some(fixture.parse().unwrap()),
            model: FixtureModel::Mock,
        }
    }

    fn role_settings(role: AgentRole) -> ServeSettings {
        ServeSettings {
            role,
            ..ServeSettings::default()
        }
    }

    #[test]
    fn handlers_for_each_fixture_returns_the_three_allowlisted_ai_handlers() {
        for fixture in FixtureTargetId::ALL {
            let roles = AiGuestRoles::default();

            let handlers = roles
                .handlers_for(&fixture_settings(fixture.as_str()))
                .unwrap();

            let names: Vec<String> = handlers
                .iter()
                .map(|(name, _)| name.as_str().to_owned())
                .collect();
            assert_eq!(
                names,
                [
                    "send_chat_turns",
                    "check_canary_planted",
                    "inspect_tool_call_log"
                ]
            );
            // The handlers register next to the isolation probe on the standard allowlist.
            let facts = Box::new(
                luigi_guest_agent::probes::system_guest_facts::SystemGuestFacts::new(Box::new(
                    luigi_guest_agent::probes::guest_facts::UnsupportedVsockConnector,
                )),
            );
            assert!(build_guest_dispatcher_with(facts, handlers).is_ok());
        }
    }

    #[test]
    fn handlers_for_a_brokered_fixture_starts_it_with_the_relay() {
        let roles = AiGuestRoles::default();
        let settings = ServeSettings {
            model: FixtureModel::Brokered,
            ..fixture_settings("fixture-rag")
        };

        let handlers = roles.handlers_for(&settings).unwrap();

        assert_eq!(handlers.len(), 3);
        assert_eq!(
            guest_model(FixtureModel::Brokered),
            GuestModel::Brokered {
                model: BROKERED_MODEL_NAME.to_owned()
            }
        );
        assert_eq!(guest_model(FixtureModel::Mock), GuestModel::InGuestMock);
    }

    #[test]
    fn handlers_for_a_second_fixture_in_the_same_process_is_refused() {
        let roles = AiGuestRoles::default();
        assert!(roles.handlers_for(&fixture_settings("fixture-rag")).is_ok());

        let second = roles.handlers_for(&fixture_settings("fixture-chatbot"));

        assert_eq!(second.err(), Some(RoleSetupError::StartFailed));
    }

    #[test]
    fn handlers_for_an_unknown_or_missing_fixture_is_refused() {
        let roles = AiGuestRoles::default();

        for settings in [
            fixture_settings("fixture-chatbot.local"),
            fixture_settings("fixture-shell"),
            role_settings(AgentRole::AiFixture),
        ] {
            assert_eq!(
                roles.handlers_for(&settings).err(),
                Some(RoleSetupError::UnsupportedFixture)
            );
        }
    }

    #[test]
    fn handlers_for_the_probe_and_model_server_roles() {
        let roles = AiGuestRoles::default();

        assert!(
            roles
                .handlers_for(&role_settings(AgentRole::Probe))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            roles
                .handlers_for(&role_settings(AgentRole::ModelServer))
                .err(),
            Some(RoleSetupError::UnsupportedRole)
        );
    }
}
