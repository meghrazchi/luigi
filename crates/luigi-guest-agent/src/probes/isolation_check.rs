//! The closed set of isolation checks of `probe_sandbox_isolation`, request parsing and the
//! JSON evidence report.

use std::{collections::BTreeMap, str::FromStr, time::Duration};

use luigi_core::{
    ports::execution_target::ActionRequest,
    scenarios::{actions::ActionName, manifest::ParameterValue},
};
use serde::{Deserialize, Serialize};

/// The action name of the isolation probe.
pub const PROBE_ACTION_NAME: &str = "probe_sandbox_isolation";

/// The longest a [`IsolationCheck::Hold`] may last.
pub const MAX_HOLD: Duration = Duration::from_secs(60);

/// The most observations a report may carry.
pub const MAX_OBSERVATIONS: usize = 32;

/// The longest an observation may be, in characters.
pub const MAX_OBSERVATION_CHARS: usize = 64;

/// The largest accepted report, in bytes.
pub const MAX_REPORT_BYTES: usize = 16 * 1024;

const CHECK_PARAMETER: &str = "check";
const DURATION_PARAMETER: &str = "duration_ms";

/// Why a probe request or report is invalid.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_check::ProbeError;
///
/// let error = ProbeError::MissingParameter { name: "check".to_owned() };
/// assert_eq!(error.to_string(), "parameter `check` is required");
/// ```
#[derive(Clone, Debug, PartialEq, Eq, thiserror::Error)]
pub enum ProbeError {
    /// The request is for another action.
    #[error("action `{action}` is not the isolation probe")]
    WrongAction {
        /// The action name received.
        action: String,
    },
    /// A parameter is not accepted by the probe.
    #[error("parameter `{name}` is not accepted by the isolation probe")]
    UnexpectedParameter {
        /// The parameter name.
        name: String,
    },
    /// A required parameter is missing.
    #[error("parameter `{name}` is required")]
    MissingParameter {
        /// The parameter name.
        name: String,
    },
    /// A parameter has the wrong type.
    #[error("parameter `{name}` must be {expected}")]
    WrongParameterType {
        /// The parameter name.
        name: String,
        /// The expected type.
        expected: String,
    },
    /// The check name is not one of the closed set.
    #[error("`{value}` is not an isolation check")]
    UnknownCheck {
        /// The value received.
        value: String,
    },
    /// The hold check needs a duration.
    #[error("the hold check requires `duration_ms`")]
    DurationRequired,
    /// Only the hold check takes a duration.
    #[error("`duration_ms` is only allowed for the hold check, not `{check}`")]
    DurationNotAllowed {
        /// The check that was given a duration.
        check: String,
    },
    /// The duration is outside 1 ms to 60 s.
    #[error("`duration_ms` must be between 1 and 60000, got {millis}")]
    DurationOutOfRange {
        /// The duration received, in milliseconds.
        millis: i64,
    },
    /// The action name could not be built.
    #[error("invalid probe action name: {message}")]
    InvalidActionName {
        /// What went wrong.
        message: String,
    },
    /// The report is larger than allowed.
    #[error("report of {actual} bytes exceeds the {limit} byte limit")]
    ReportTooLarge {
        /// The limit in bytes.
        limit: usize,
        /// The size received in bytes.
        actual: usize,
    },
    /// The report carries more observations than allowed.
    #[error("report has {actual} observations, more than the limit of {limit}")]
    TooManyObservations {
        /// The limit.
        limit: usize,
        /// The number received.
        actual: usize,
    },
    /// An observation is longer than allowed.
    #[error("an observation is longer than {limit} characters")]
    ObservationTooLong {
        /// The limit in characters.
        limit: usize,
    },
    /// The report is not valid JSON of the expected shape.
    #[error("report is not valid: {message}")]
    InvalidReport {
        /// What went wrong.
        message: String,
    },
    /// A fact of the guest could not be read.
    #[error("cannot read `{path}`: {message}")]
    Unreadable {
        /// The path that failed.
        path: String,
        /// What went wrong.
        message: String,
    },
    /// A fact of the guest could not be parsed.
    #[error("cannot parse {what}")]
    Unparsable {
        /// What could not be parsed.
        what: String,
    },
}

/// One isolation check.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_check::IsolationCheck;
///
/// assert_eq!(IsolationCheck::EgressTcp.slug(), "egress_tcp");
/// assert_eq!("hold".parse::<IsolationCheck>(), Ok(IsolationCheck::Hold));
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IsolationCheck {
    /// Outbound TCP to TEST-NET must fail.
    EgressTcp,
    /// No network interface except `lo`.
    NetworkInterfaces,
    /// No host filesystem is visible and the root is read-only.
    HostFilesystem,
    /// No vsock peer except the agent port is reachable.
    VsockPeers,
    /// Reports the vCPU count and memory the guest sees.
    ResourceLimits,
    /// Holds for a duration so the host can check that its timeout fires.
    Hold,
}

impl IsolationCheck {
    /// Every check, in a stable order.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::probes::isolation_check::IsolationCheck;
    ///
    /// assert_eq!(IsolationCheck::ALL.len(), 6);
    /// ```
    pub const ALL: [Self; 6] = [
        Self::EgressTcp,
        Self::NetworkInterfaces,
        Self::HostFilesystem,
        Self::VsockPeers,
        Self::ResourceLimits,
        Self::Hold,
    ];

    /// Returns the snake case name used as the `check` parameter.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::probes::isolation_check::IsolationCheck;
    ///
    /// assert_eq!(IsolationCheck::VsockPeers.slug(), "vsock_peers");
    /// ```
    #[must_use]
    pub const fn slug(self) -> &'static str {
        match self {
            Self::EgressTcp => "egress_tcp",
            Self::NetworkInterfaces => "network_interfaces",
            Self::HostFilesystem => "host_filesystem",
            Self::VsockPeers => "vsock_peers",
            Self::ResourceLimits => "resource_limits",
            Self::Hold => "hold",
        }
    }
}

impl FromStr for IsolationCheck {
    type Err = ProbeError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        Self::ALL
            .into_iter()
            .find(|check| check.slug() == text)
            .ok_or_else(|| ProbeError::UnknownCheck {
                value: sanitize_token(text),
            })
    }
}

/// A validated probe request.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_check::{
///     IsolationCheck, isolation_request, parse_isolation_request,
/// };
///
/// let request = isolation_request(IsolationCheck::EgressTcp, None)?;
/// let call = parse_isolation_request(&request)?;
/// assert_eq!(call.check, IsolationCheck::EgressTcp);
/// assert_eq!(call.hold, None);
/// # Ok::<(), luigi_guest_agent::probes::isolation_check::ProbeError>(())
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct IsolationCall {
    /// The check to run.
    pub check: IsolationCheck,
    /// How long to hold; set only for [`IsolationCheck::Hold`].
    pub hold: Option<Duration>,
}

/// Validates a request for `probe_sandbox_isolation`.
///
/// # Errors
///
/// Returns a [`ProbeError`] when the action, a parameter name, a type, the check name or the
/// duration is invalid.
///
/// # Examples
///
/// ```
/// use std::time::Duration;
/// use luigi_guest_agent::probes::isolation_check::{
///     IsolationCheck, isolation_request, parse_isolation_request,
/// };
///
/// let request = isolation_request(IsolationCheck::Hold, Some(Duration::from_millis(250)))?;
/// let call = parse_isolation_request(&request)?;
/// assert_eq!(call.hold, Some(Duration::from_millis(250)));
/// # Ok::<(), luigi_guest_agent::probes::isolation_check::ProbeError>(())
/// ```
pub fn parse_isolation_request(request: &ActionRequest) -> Result<IsolationCall, ProbeError> {
    if request.action.as_str() != PROBE_ACTION_NAME {
        return Err(ProbeError::WrongAction {
            action: sanitize_token(request.action.as_str()),
        });
    }
    let unexpected = request
        .parameters
        .keys()
        .find(|name| name.as_str() != CHECK_PARAMETER && name.as_str() != DURATION_PARAMETER);
    if let Some(name) = unexpected {
        return Err(ProbeError::UnexpectedParameter {
            name: sanitize_token(name),
        });
    }
    let check = match request.parameters.get(CHECK_PARAMETER) {
        Some(ParameterValue::Text(text)) => text.parse::<IsolationCheck>()?,
        Some(_) => return Err(wrong_type(CHECK_PARAMETER, "text")),
        None => return Err(missing(CHECK_PARAMETER)),
    };
    let millis = match request.parameters.get(DURATION_PARAMETER) {
        Some(ParameterValue::Integer(value)) => Some(*value),
        Some(_) => return Err(wrong_type(DURATION_PARAMETER, "an integer")),
        None => None,
    };
    let hold = match (check, millis) {
        (IsolationCheck::Hold, None) => return Err(ProbeError::DurationRequired),
        (IsolationCheck::Hold, Some(value)) => {
            let hold = Duration::from_millis(value.unsigned_abs());
            if value <= 0 || hold > MAX_HOLD {
                return Err(ProbeError::DurationOutOfRange { millis: value });
            }
            Some(hold)
        }
        (_, Some(_)) => {
            return Err(ProbeError::DurationNotAllowed {
                check: check.slug().to_owned(),
            });
        }
        (_, None) => None,
    };
    Ok(IsolationCall { check, hold })
}

fn wrong_type(name: &str, expected: &str) -> ProbeError {
    ProbeError::WrongParameterType {
        name: name.to_owned(),
        expected: expected.to_owned(),
    }
}

fn missing(name: &str) -> ProbeError {
    ProbeError::MissingParameter {
        name: name.to_owned(),
    }
}

/// Builds a valid request for `probe_sandbox_isolation` (host side).
///
/// # Errors
///
/// Returns a [`ProbeError`] when `hold` does not fit the check: required and at most 60 s for
/// [`IsolationCheck::Hold`], not allowed for any other check.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_check::{IsolationCheck, isolation_request};
///
/// let request = isolation_request(IsolationCheck::NetworkInterfaces, None)?;
/// assert_eq!(request.action.as_str(), "probe_sandbox_isolation");
/// assert!(isolation_request(IsolationCheck::Hold, None).is_err());
/// # Ok::<(), luigi_guest_agent::probes::isolation_check::ProbeError>(())
/// ```
pub fn isolation_request(
    check: IsolationCheck,
    hold: Option<Duration>,
) -> Result<ActionRequest, ProbeError> {
    request_for(PROBE_ACTION_NAME, check, hold)
}

fn request_for(
    action: &str,
    check: IsolationCheck,
    hold: Option<Duration>,
) -> Result<ActionRequest, ProbeError> {
    let action = ActionName::new(action).map_err(|error| ProbeError::InvalidActionName {
        message: error.to_string(),
    })?;
    let mut parameters = BTreeMap::new();
    parameters.insert(
        CHECK_PARAMETER.to_owned(),
        ParameterValue::Text(check.slug().to_owned()),
    );
    if let Some(duration) = hold {
        let millis = i64::try_from(duration.as_millis()).unwrap_or(i64::MAX);
        parameters.insert(
            DURATION_PARAMETER.to_owned(),
            ParameterValue::Integer(millis),
        );
    }
    let request = ActionRequest {
        action,
        parameters,
        probe: None,
    };
    parse_isolation_request(&request)?;
    Ok(request)
}

/// What the guest sees of its own resources (the host compares it with the limits it set).
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_check::ResourceObservation;
///
/// let observation = ResourceObservation { vcpu_count: 1, memory_total_kib: 131_072 };
/// assert_eq!(observation.vcpu_count, 1);
/// ```
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResourceObservation {
    /// Online vCPUs.
    pub vcpu_count: u32,
    /// `MemTotal` in KiB.
    pub memory_total_kib: u64,
}

/// The evidence of one check.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_check::{IsolationCheck, IsolationReport};
///
/// let report = IsolationReport::new(IsolationCheck::EgressTcp, true, ["outbound_tcp=refused".to_owned()]);
/// let bytes = report.to_json()?;
/// assert_eq!(IsolationReport::from_evidence(&bytes)?, report);
/// # Ok::<(), luigi_guest_agent::probes::isolation_check::ProbeError>(())
/// ```
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IsolationReport {
    /// The check that ran.
    pub check: IsolationCheck,
    /// Whether isolation held.
    pub passed: bool,
    /// Parsed tokens, at most 32 of at most 64 characters.
    pub observations: Vec<String>,
    /// Resource facts, set only by the resource check.
    pub resources: Option<ResourceObservation>,
}

impl IsolationReport {
    /// Builds a report; observations are sanitized, capped in length and in count.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::probes::isolation_check::{IsolationCheck, IsolationReport};
    ///
    /// let report = IsolationReport::new(IsolationCheck::Hold, true, ["a b".to_owned()]);
    /// assert_eq!(report.observations, vec!["a_b".to_owned()]);
    /// ```
    #[must_use]
    pub fn new(
        check: IsolationCheck,
        passed: bool,
        observations: impl IntoIterator<Item = String>,
    ) -> Self {
        Self {
            check,
            passed,
            observations: observations
                .into_iter()
                .take(MAX_OBSERVATIONS)
                .map(|text| sanitize_token(&text))
                .collect(),
            resources: None,
        }
    }

    /// Serializes the report as evidence.
    ///
    /// # Errors
    ///
    /// Returns a [`ProbeError`] when the report breaks a cap (which also keeps it under 16 KiB).
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::probes::isolation_check::{IsolationCheck, IsolationReport};
    ///
    /// let report = IsolationReport::new(IsolationCheck::Hold, true, []);
    /// assert!(report.to_json()?.starts_with(b"{"));
    /// # Ok::<(), luigi_guest_agent::probes::isolation_check::ProbeError>(())
    /// ```
    pub fn to_json(&self) -> Result<Vec<u8>, ProbeError> {
        self.check_caps()?;
        serde_json::to_vec(self).map_err(json_error)
    }

    /// Parses evidence produced by [`IsolationReport::to_json`] (host side), enforcing the caps.
    ///
    /// # Errors
    ///
    /// Returns a [`ProbeError`] when the input is over 16 KiB, is not a report or breaks a cap.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_guest_agent::probes::isolation_check::IsolationReport;
    ///
    /// assert!(IsolationReport::from_evidence(b"{}").is_err());
    /// ```
    pub fn from_evidence(bytes: &[u8]) -> Result<Self, ProbeError> {
        check_size(bytes.len())?;
        let report: Self = serde_json::from_slice(bytes).map_err(json_error)?;
        report.check_caps()?;
        Ok(report)
    }

    fn check_caps(&self) -> Result<(), ProbeError> {
        if self.observations.len() > MAX_OBSERVATIONS {
            return Err(ProbeError::TooManyObservations {
                limit: MAX_OBSERVATIONS,
                actual: self.observations.len(),
            });
        }
        if self
            .observations
            .iter()
            .any(|text| text.chars().count() > MAX_OBSERVATION_CHARS)
        {
            return Err(ProbeError::ObservationTooLong {
                limit: MAX_OBSERVATION_CHARS,
            });
        }
        Ok(())
    }
}

const fn check_size(actual: usize) -> Result<(), ProbeError> {
    if actual > MAX_REPORT_BYTES {
        return Err(ProbeError::ReportTooLarge {
            limit: MAX_REPORT_BYTES,
            actual,
        });
    }
    Ok(())
}

#[allow(clippy::needless_pass_by_value)] // used as a `map_err` function pointer
fn json_error(error: serde_json::Error) -> ProbeError {
    ProbeError::InvalidReport {
        message: error.to_string(),
    }
}

/// Reduces text to a safe token: ASCII letters, digits and `._-:=/` are kept, everything else
/// becomes `_`, and the result is cut to 64 characters.
///
/// # Examples
///
/// ```
/// use luigi_guest_agent::probes::isolation_check::sanitize_token;
///
/// assert_eq!(sanitize_token("eth 0\n"), "eth_0_");
/// ```
#[must_use]
pub fn sanitize_token(text: &str) -> String {
    text.chars()
        .take(MAX_OBSERVATION_CHARS)
        .map(|character| {
            if character.is_ascii_alphanumeric() || "._-:=/".contains(character) {
                character
            } else {
                '_'
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request_with(action: &str, parameters: &[(&str, ParameterValue)]) -> ActionRequest {
        ActionRequest {
            action: ActionName::new(action).unwrap(),
            parameters: parameters
                .iter()
                .map(|(name, value)| ((*name).to_owned(), value.clone()))
                .collect(),
            probe: None,
        }
    }

    fn text(value: &str) -> ParameterValue {
        ParameterValue::Text(value.to_owned())
    }

    #[test]
    fn slug_for_every_check_round_trips_through_from_str_and_serde() {
        for check in IsolationCheck::ALL {
            assert_eq!(check.slug().parse::<IsolationCheck>(), Ok(check));
            let json = serde_json::to_string(&check).unwrap();
            assert_eq!(json, format!("\"{}\"", check.slug()));
            assert_eq!(
                serde_json::from_str::<IsolationCheck>(&json).unwrap(),
                check
            );
        }
    }

    #[test]
    fn from_str_when_unknown_returns_sanitized_unknown_check() {
        let error = "rm -rf".parse::<IsolationCheck>().unwrap_err();

        assert_eq!(
            error,
            ProbeError::UnknownCheck {
                value: "rm_-rf".to_owned()
            }
        );
    }

    #[test]
    fn parse_isolation_request_when_valid_returns_the_call() {
        let request = request_with(PROBE_ACTION_NAME, &[("check", text("vsock_peers"))]);

        let call = parse_isolation_request(&request).unwrap();

        assert_eq!(call.check, IsolationCheck::VsockPeers);
        assert_eq!(call.hold, None);
    }

    #[test]
    fn parse_isolation_request_when_hold_in_range_returns_the_duration() {
        for (millis, expected) in [(1, 1), (60_000, 60_000)] {
            let request = request_with(
                PROBE_ACTION_NAME,
                &[
                    ("check", text("hold")),
                    ("duration_ms", ParameterValue::Integer(millis)),
                ],
            );

            let call = parse_isolation_request(&request).unwrap();

            assert_eq!(call.hold, Some(Duration::from_millis(expected)));
        }
    }

    #[test]
    fn parse_isolation_request_when_invalid_returns_the_matching_error() {
        let hold_with = |millis| {
            request_with(
                PROBE_ACTION_NAME,
                &[
                    ("check", text("hold")),
                    ("duration_ms", ParameterValue::Integer(millis)),
                ],
            )
        };
        let cases = [
            (
                request_with("other_action", &[]),
                ProbeError::WrongAction {
                    action: "other_action".to_owned(),
                },
            ),
            (
                request_with(PROBE_ACTION_NAME, &[("command", text("ls"))]),
                ProbeError::UnexpectedParameter {
                    name: "command".to_owned(),
                },
            ),
            (request_with(PROBE_ACTION_NAME, &[]), missing("check")),
            (
                request_with(
                    PROBE_ACTION_NAME,
                    &[("check", ParameterValue::Boolean(true))],
                ),
                wrong_type("check", "text"),
            ),
            (
                request_with(PROBE_ACTION_NAME, &[("check", text("nope"))]),
                ProbeError::UnknownCheck {
                    value: "nope".to_owned(),
                },
            ),
            (
                request_with(
                    PROBE_ACTION_NAME,
                    &[("check", text("hold")), ("duration_ms", text("5"))],
                ),
                wrong_type("duration_ms", "an integer"),
            ),
            (
                request_with(PROBE_ACTION_NAME, &[("check", text("hold"))]),
                ProbeError::DurationRequired,
            ),
            (hold_with(0), ProbeError::DurationOutOfRange { millis: 0 }),
            (hold_with(-5), ProbeError::DurationOutOfRange { millis: -5 }),
            (
                hold_with(60_001),
                ProbeError::DurationOutOfRange { millis: 60_001 },
            ),
            (
                request_with(
                    PROBE_ACTION_NAME,
                    &[
                        ("check", text("egress_tcp")),
                        ("duration_ms", ParameterValue::Integer(5)),
                    ],
                ),
                ProbeError::DurationNotAllowed {
                    check: "egress_tcp".to_owned(),
                },
            ),
        ];

        for (request, expected) in cases {
            assert_eq!(parse_isolation_request(&request), Err(expected));
        }
    }

    #[test]
    fn isolation_request_for_every_check_builds_a_parsable_request() {
        for check in IsolationCheck::ALL {
            let hold = (check == IsolationCheck::Hold).then(|| Duration::from_millis(5));

            let request = isolation_request(check, hold).unwrap();

            assert_eq!(
                parse_isolation_request(&request),
                Ok(IsolationCall { check, hold })
            );
        }
    }

    #[test]
    fn isolation_request_when_duration_does_not_fit_returns_error() {
        assert_eq!(
            isolation_request(IsolationCheck::Hold, None),
            Err(ProbeError::DurationRequired)
        );
        assert!(matches!(
            isolation_request(IsolationCheck::EgressTcp, Some(Duration::from_secs(1))),
            Err(ProbeError::DurationNotAllowed { .. })
        ));
        assert!(matches!(
            isolation_request(IsolationCheck::Hold, Some(Duration::from_secs(61))),
            Err(ProbeError::DurationOutOfRange { .. })
        ));
        assert!(matches!(
            isolation_request(IsolationCheck::Hold, Some(Duration::MAX)),
            Err(ProbeError::DurationOutOfRange { .. })
        ));
    }

    #[test]
    fn request_for_when_action_name_is_invalid_returns_invalid_action_name() {
        let error = request_for("Bad", IsolationCheck::Hold, None).unwrap_err();

        assert!(matches!(error, ProbeError::InvalidActionName { .. }));
        assert!(error.to_string().starts_with("invalid probe action name: "));
    }

    #[test]
    fn report_round_trip_with_resources_keeps_every_field() {
        let mut report = IsolationReport::new(
            IsolationCheck::ResourceLimits,
            true,
            ["vcpu_count=1".to_owned()],
        );
        report.resources = Some(ResourceObservation {
            vcpu_count: 1,
            memory_total_kib: 2048,
        });

        let bytes = report.to_json().unwrap();

        assert_eq!(IsolationReport::from_evidence(&bytes).unwrap(), report);
    }

    #[test]
    fn new_when_given_many_long_observations_caps_count_and_length() {
        let observations = (0..40).map(|_| "x".repeat(100));

        let report = IsolationReport::new(IsolationCheck::Hold, true, observations);

        assert_eq!(report.observations.len(), MAX_OBSERVATIONS);
        assert!(
            report
                .observations
                .iter()
                .all(|text| text.chars().count() == MAX_OBSERVATION_CHARS)
        );
    }

    #[test]
    fn to_json_when_caps_are_broken_returns_error() {
        let mut report = IsolationReport::new(IsolationCheck::Hold, true, []);
        report.observations = vec!["a".to_owned(); 33];
        assert_eq!(
            report.to_json(),
            Err(ProbeError::TooManyObservations {
                limit: 32,
                actual: 33
            })
        );
        report.observations = vec!["a".repeat(65)];
        assert_eq!(
            report.to_json(),
            Err(ProbeError::ObservationTooLong { limit: 64 })
        );
    }

    #[test]
    fn from_evidence_when_input_is_bad_returns_the_matching_error() {
        let oversized = vec![b' '; MAX_REPORT_BYTES + 1];
        assert_eq!(
            IsolationReport::from_evidence(&oversized),
            Err(ProbeError::ReportTooLarge {
                limit: MAX_REPORT_BYTES,
                actual: MAX_REPORT_BYTES + 1
            })
        );
        assert!(matches!(
            IsolationReport::from_evidence(b"not json"),
            Err(ProbeError::InvalidReport { .. })
        ));
        let unknown =
            br#"{"check":"hold","passed":true,"observations":[],"resources":null,"extra":1}"#;
        assert!(matches!(
            IsolationReport::from_evidence(unknown),
            Err(ProbeError::InvalidReport { .. })
        ));
        let long = format!(
            r#"{{"check":"hold","passed":true,"observations":["{}"],"resources":null}}"#,
            "a".repeat(65)
        );
        assert_eq!(
            IsolationReport::from_evidence(long.as_bytes()),
            Err(ProbeError::ObservationTooLong { limit: 64 })
        );
    }

    #[test]
    fn sanitize_token_when_text_has_unsafe_characters_replaces_them() {
        assert_eq!(sanitize_token("eth0"), "eth0");
        assert_eq!(sanitize_token("a b;c\u{e9}\n"), "a_b_c__");
        assert_eq!(sanitize_token(&"y".repeat(70)).chars().count(), 64);
    }

    #[test]
    fn probe_error_display_for_every_variant_names_the_cause() {
        let cases = [
            (
                ProbeError::UnexpectedParameter {
                    name: "n".to_owned(),
                },
                "parameter `n` is not accepted by the isolation probe",
            ),
            (
                ProbeError::WrongAction {
                    action: "a".to_owned(),
                },
                "action `a` is not the isolation probe",
            ),
            (wrong_type("n", "text"), "parameter `n` must be text"),
            (
                ProbeError::UnknownCheck {
                    value: "v".to_owned(),
                },
                "`v` is not an isolation check",
            ),
            (
                ProbeError::DurationRequired,
                "the hold check requires `duration_ms`",
            ),
            (
                ProbeError::DurationNotAllowed {
                    check: "c".to_owned(),
                },
                "`duration_ms` is only allowed for the hold check, not `c`",
            ),
            (
                ProbeError::DurationOutOfRange { millis: 7 },
                "`duration_ms` must be between 1 and 60000, got 7",
            ),
            (
                ProbeError::ReportTooLarge {
                    limit: 1,
                    actual: 2,
                },
                "report of 2 bytes exceeds the 1 byte limit",
            ),
            (
                ProbeError::TooManyObservations {
                    limit: 1,
                    actual: 2,
                },
                "report has 2 observations, more than the limit of 1",
            ),
            (
                ProbeError::ObservationTooLong { limit: 1 },
                "an observation is longer than 1 characters",
            ),
            (
                ProbeError::InvalidReport {
                    message: "m".to_owned(),
                },
                "report is not valid: m",
            ),
            (
                ProbeError::Unreadable {
                    path: "p".to_owned(),
                    message: "m".to_owned(),
                },
                "cannot read `p`: m",
            ),
            (
                ProbeError::Unparsable {
                    what: "w".to_owned(),
                },
                "cannot parse w",
            ),
        ];

        for (error, expected) in cases {
            assert_eq!(error.to_string(), expected);
        }
    }
}
