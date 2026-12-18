//! The `model-server` role: the `serve_model_completion` handler over the `llama-server` that
//! init started (ADR-0068 d, ADR-0069).

use std::sync::OnceLock;

use luigi_ai_targets::guest::model_server::{ModelServerGuest, ModelServerSettings};
use luigi_guest_agent::{
    dispatch::dispatcher::NamedHandler,
    runtime::{
        command_line::{AgentRole, ServeSettings},
        entry::RoleSetupError,
    },
};
use tokio::runtime::{Builder, Runtime};

/// The handler state and the runtime it blocks on. They live as long as the process: the model
/// guest lives for one run.
struct RunningRole {
    /// Keeps the handler's client in one place.
    _guest: ModelServerGuest,
    /// Drives the client for every session's `block_on` call.
    _runtime: Runtime,
}

/// The roles of the model guest. It starts the model-server role at most once per process.
#[derive(Default)]
pub(crate) struct ModelGuestRoles {
    running: OnceLock<RunningRole>,
}

impl ModelGuestRoles {
    /// The handlers of `settings.role`: none for the probe, `serve_model_completion` for the
    /// model server. The `ai-fixture` role is not served by this image.
    ///
    /// Call it from a plain thread, never from an async task: the handler blocks on the runtime
    /// when an action runs.
    ///
    /// # Errors
    ///
    /// Returns [`RoleSetupError::UnsupportedRole`] for the `ai-fixture` role and
    /// [`RoleSetupError::StartFailed`] when the runtime did not start or the role already runs.
    pub(crate) fn handlers_for(
        &self,
        settings: &ServeSettings,
    ) -> Result<Vec<NamedHandler>, RoleSetupError> {
        match settings.role {
            AgentRole::Probe => Ok(Vec::new()),
            AgentRole::AiFixture => Err(RoleSetupError::UnsupportedRole),
            AgentRole::ModelServer => self.start(),
        }
    }

    fn start(&self) -> Result<Vec<NamedHandler>, RoleSetupError> {
        if self.running.get().is_some() {
            return Err(RoleSetupError::StartFailed);
        }
        let runtime = Builder::new_multi_thread()
            .enable_all()
            .build()
            .map_err(|_| RoleSetupError::StartFailed)?;
        let settings =
            ModelServerSettings::guest_default().map_err(|_| RoleSetupError::StartFailed)?;
        let guest = ModelServerGuest::new(runtime.handle(), settings);
        let handlers = guest.handlers();
        self.running
            .set(RunningRole {
                _guest: guest,
                _runtime: runtime,
            })
            .map_err(|_| RoleSetupError::StartFailed)?;
        Ok(handlers)
    }
}

#[cfg(test)]
mod tests {
    use luigi_guest_agent::runtime::{
        agent_server::build_guest_dispatcher_with,
        command_line::{AgentRole, ServeSettings, SessionLimit},
        entry::RoleSetupError,
    };

    use super::ModelGuestRoles;

    fn role_settings(role: AgentRole) -> ServeSettings {
        ServeSettings {
            role,
            ..ServeSettings::default()
        }
    }

    #[test]
    fn handlers_for_the_model_server_returns_the_allowlisted_completion_handler() {
        let roles = ModelGuestRoles::default();
        let settings = ServeSettings {
            sessions: SessionLimit::new(4).unwrap(),
            ..role_settings(AgentRole::ModelServer)
        };

        let handlers = roles.handlers_for(&settings).unwrap();

        let names: Vec<&str> = handlers.iter().map(|(name, _)| name.as_str()).collect();
        assert_eq!(names, ["serve_model_completion"]);
        let facts = Box::new(
            luigi_guest_agent::probes::system_guest_facts::SystemGuestFacts::new(Box::new(
                luigi_guest_agent::probes::guest_facts::UnsupportedVsockConnector,
            )),
        );
        assert!(build_guest_dispatcher_with(facts, handlers).is_ok());
    }

    #[test]
    fn handlers_for_the_model_server_twice_in_one_process_is_refused() {
        let roles = ModelGuestRoles::default();
        assert!(
            roles
                .handlers_for(&role_settings(AgentRole::ModelServer))
                .is_ok()
        );

        let second = roles.handlers_for(&role_settings(AgentRole::ModelServer));

        assert_eq!(second.err(), Some(RoleSetupError::StartFailed));
    }

    #[test]
    fn handlers_for_the_probe_and_ai_fixture_roles() {
        let roles = ModelGuestRoles::default();

        assert!(
            roles
                .handlers_for(&role_settings(AgentRole::Probe))
                .unwrap()
                .is_empty()
        );
        assert_eq!(
            roles
                .handlers_for(&role_settings(AgentRole::AiFixture))
                .err(),
            Some(RoleSetupError::UnsupportedRole)
        );
    }
}
