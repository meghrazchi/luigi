//! The per-run model guest of a local-model run on Firecracker (ADR-0068 d, ADR-0069).
//!
//! [`start_local_model`] boots one guest of the `model-server` target with the same jailer,
//! images and limits as the run's fixture guests, opens its N agent sessions (N from the
//! verified `model-image.json`), and returns the brokers to wire into the run's
//! [`FirecrackerTarget`] with [`FirecrackerTarget::with_model_brokers`]. The guest is torn down
//! when the last broker is dropped, at the latest when the target is. [`with_run_model`] does
//! both for the model a run asks for.

use std::sync::Arc;

use luigi_core::{
    execution::{guest_routing::GuestImage, run_model::RunModel},
    ports::execution_target::ExecutionTargetError,
    primitives::ids::{IdSourcePort, TargetInstanceId},
};

use super::{adapter::FirecrackerTarget, machine::FirecrackerMachine};
use crate::guest_session::model_guest::{LocalModelBrokers, ModelGuest};

/// Starts the model guest of a local-model run and returns its brokers.
///
/// # Errors
///
/// Returns [`ExecutionTargetError::Unavailable`] with a build hint when the model image is
/// missing or does not verify, and with the start failure when the guest does not boot or its
/// sessions do not open; a guest that fails is torn down.
///
/// # Examples
///
/// ```no_run
/// use std::sync::Arc;
/// use luigi_sandbox::{
///     firecracker::{adapter::FirecrackerTarget, local_model::start_local_model},
///     host::instance_ids::SystemIdSource,
/// };
///
/// let target = FirecrackerTarget::from_environment()?;
/// let brokers = start_local_model(&target, &SystemIdSource)?;
/// let sessions = brokers.sessions();
/// let target = target.with_model_brokers(Arc::new(brokers));
/// # let _ = (sessions, target);
/// # Ok::<(), luigi_core::ports::execution_target::ExecutionTargetError>(())
/// ```
pub fn start_local_model(
    target: &FirecrackerTarget,
    id_source: &dyn IdSourcePort,
) -> Result<LocalModelBrokers<FirecrackerMachine>, ExecutionTargetError> {
    let backend = target.backend();
    let image = backend
        .settings()
        .images
        .image(GuestImage::ModelServer)
        .map_err(|error| unavailable(&error))?;
    ModelGuest::start(
        backend,
        TargetInstanceId::generate(id_source),
        image.agent_sessions,
    )
    .map(LocalModelBrokers::new)
    .map_err(|error| unavailable(&error))
}

/// The run target of a Firecracker run with `model`: `built` as it is for the mock model, and
/// with the brokers of a started model guest for the local model (ADR-0069 e).
///
/// # Errors
///
/// The error of `built`, and those of [`start_local_model`].
///
/// # Examples
///
/// ```no_run
/// use luigi_core::execution::run_model::RunModel;
/// use luigi_sandbox::{
///     firecracker::{adapter::FirecrackerTarget, local_model::with_run_model},
///     host::instance_ids::SystemIdSource,
/// };
///
/// let target =
///     with_run_model(FirecrackerTarget::from_environment(), RunModel::Local, &SystemIdSource)?;
/// # let _ = target;
/// # Ok::<(), luigi_core::ports::execution_target::ExecutionTargetError>(())
/// ```
pub fn with_run_model(
    built: Result<FirecrackerTarget, ExecutionTargetError>,
    model: RunModel,
    id_source: &dyn IdSourcePort,
) -> Result<FirecrackerTarget, ExecutionTargetError> {
    let target = built?;
    match model {
        RunModel::Mock => Ok(target),
        RunModel::Local => start_local_model(&target, id_source)
            .map(|brokers| target.with_model_brokers(Arc::new(brokers))),
    }
}

fn unavailable(error: &dyn std::error::Error) -> ExecutionTargetError {
    ExecutionTargetError::Unavailable {
        reason: format!("the local model cannot run: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use std::{sync::Arc, time::Instant};

    use luigi_core::{
        primitives::ids::TargetId,
        scenarios::actions::{ActionAllowlist, ActionName},
    };
    use luigi_guest_agent::{
        dispatch::{
            dispatcher::ActionDispatcher,
            handler::{ActionHandler, DispatchError, EvidenceSink},
        },
        protocol::messages::CallId,
        serving::model_completion::{COMPLETION_REPLY_KIND, SERVE_MODEL_COMPLETION},
        session::model_broker::UpcallRequest,
    };
    use luigi_test_support::sequential_id_source::SequentialIdSource;

    use super::*;
    use crate::{
        firecracker::testing::{FakeVmmLauncher, LaunchMode, test_settings},
        guest_session::model_brokers::ModelBrokerSource,
        images::manifest::ImageError,
    };

    /// A model guest that answers every call with "local".
    struct Answers;

    impl ActionHandler for Answers {
        fn run(
            &self,
            _request: &luigi_core::ports::execution_target::ActionRequest,
            sink: &mut dyn EvidenceSink,
        ) -> Result<luigi_core::ports::execution_target::ActionExit, DispatchError> {
            sink.emit(COMPLETION_REPLY_KIND, b"local")
                .map(|()| luigi_core::ports::execution_target::ActionExit::Succeeded)
        }
    }

    fn target_with(
        directory: &tempfile::TempDir,
        launcher: &Arc<FakeVmmLauncher>,
        adjust: impl FnOnce(&mut crate::firecracker::adapter::FirecrackerSettings),
    ) -> FirecrackerTarget {
        let mut settings = test_settings(directory.path());
        adjust(&mut settings);
        let port: Arc<dyn crate::firecracker::launcher::VmmLauncher> = launcher.clone();
        FirecrackerTarget::new(
            settings,
            port,
            Arc::new(SequentialIdSource::new(1)),
            ActionAllowlist::standard(),
        )
    }

    /// One session: the fake agent serves one connection at a time.
    fn one_session(settings: &mut crate::firecracker::adapter::FirecrackerSettings) {
        let mut model = settings
            .images
            .image(GuestImage::ModelServer)
            .unwrap()
            .clone();
        model.agent_sessions = 1;
        settings.images = settings
            .images
            .clone()
            .with_entry(GuestImage::ModelServer, Ok(model));
    }

    #[test]
    fn start_local_model_boots_the_model_guest_and_relays_local_fixture_calls() {
        let directory = tempfile::tempdir().unwrap();
        let launcher = Arc::new(FakeVmmLauncher::new());
        launcher.set_dispatcher(Arc::new(|| {
            let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
            dispatcher
                .register(
                    ActionName::new(SERVE_MODEL_COMPLETION).unwrap(),
                    Box::new(Answers),
                )
                .unwrap();
            dispatcher
        }));
        let target = target_with(&directory, &launcher, one_session);

        let brokers = start_local_model(&target, &SequentialIdSource::new(90)).unwrap();
        let mut broker = brokers.broker_for(&TargetId::new("fixture-rag.local").unwrap());
        let action = ActionName::new("send_chat_turns").unwrap();
        let answer = broker.answer(&UpcallRequest {
            action: &action,
            call_id: CallId::FIRST,
            body: b"{}",
            deadline: Instant::now().checked_add(std::time::Duration::from_secs(5)),
        });

        assert_eq!(answer, Ok(b"local".to_vec()));
        assert_eq!(brokers.sessions(), 1);
        assert_eq!(launcher.live_count(), 1);
        drop(broker);
        drop(brokers);
        assert_eq!(launcher.live_count(), 0);
    }

    #[test]
    fn with_run_model_keeps_the_target_for_the_mock_model_and_passes_errors_on() {
        let directory = tempfile::tempdir().unwrap();
        let launcher = Arc::new(FakeVmmLauncher::new());
        let built = Ok(target_with(&directory, &launcher, one_session));
        let failed = Err(ExecutionTargetError::Unavailable {
            reason: "no KVM".to_owned(),
        });

        let mock = with_run_model(built, RunModel::Mock, &SequentialIdSource::new(90));
        let refused = with_run_model(failed, RunModel::Local, &SequentialIdSource::new(90));

        assert!(mock.is_ok());
        assert_eq!(launcher.launched_commands().len(), 0);
        assert_eq!(
            refused.err().map(|error| error.to_string()),
            Some("execution target unavailable: no KVM".to_owned())
        );
    }

    #[test]
    fn with_run_model_for_the_local_model_starts_the_model_guest_or_refuses() {
        let directory = tempfile::tempdir().unwrap();
        let launcher = Arc::new(FakeVmmLauncher::new());
        launcher.set_dispatcher(Arc::new(|| {
            let mut dispatcher = ActionDispatcher::new(ActionAllowlist::standard());
            dispatcher
                .register(
                    ActionName::new(SERVE_MODEL_COMPLETION).unwrap(),
                    Box::new(Answers),
                )
                .unwrap();
            dispatcher
        }));
        let built = Ok(target_with(&directory, &launcher, one_session));

        let local = with_run_model(built, RunModel::Local, &SequentialIdSource::new(90));

        assert!(local.is_ok());
        assert_eq!(launcher.live_count(), 1, "the model guest runs");
        drop(local);
        assert_eq!(
            launcher.live_count(),
            0,
            "dropping the target ends the model guest"
        );

        launcher.set_mode(LaunchMode::SpawnFails);
        let built = Ok(target_with(&directory, &launcher, one_session));
        let refused = with_run_model(built, RunModel::Local, &SequentialIdSource::new(91));
        assert!(matches!(
            refused,
            Err(ExecutionTargetError::Unavailable { .. })
        ));
    }

    #[test]
    fn start_local_model_without_the_model_image_is_unavailable_with_a_build_hint() {
        let directory = tempfile::tempdir().unwrap();
        let launcher = Arc::new(FakeVmmLauncher::new());
        let target = target_with(&directory, &launcher, |settings| {
            settings.images = settings.images.clone().with_entry(
                GuestImage::ModelServer,
                Err(ImageError::NotInCatalog {
                    image: "model-server",
                }),
            );
        });

        let error = start_local_model(&target, &SequentialIdSource::new(90))
            .err()
            .unwrap();

        let message = error.to_string();
        assert!(matches!(error, ExecutionTargetError::Unavailable { .. }));
        assert!(message.starts_with("execution target unavailable: the local model cannot run"));
        assert!(message.contains("build-guest-image.py"));
        assert_eq!(launcher.launched_commands().len(), 0);
    }

    #[test]
    fn start_local_model_when_the_guest_does_not_boot_is_unavailable_and_reaped() {
        let directory = tempfile::tempdir().unwrap();
        let launcher = Arc::new(FakeVmmLauncher::new());
        launcher.set_mode(LaunchMode::SpawnFails);
        let target = target_with(&directory, &launcher, one_session);

        let error = start_local_model(&target, &SequentialIdSource::new(90))
            .err()
            .unwrap();

        assert!(matches!(error, ExecutionTargetError::Unavailable { .. }));
        assert_eq!(launcher.live_count(), 0);
    }
}
