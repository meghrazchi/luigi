//! Typed Firecracker machine, boot, drive and vsock configuration (no network interfaces).
//!
//! Network isolation is by construction (ADR-0003, ADR-0054): this module has no type, constant
//! or request path for network interfaces or MMDS, so a guest cannot be given a network device.
//! The root drive is read-only and cannot be made writable. The only other drive kind is the
//! read-only data drive of the model image (ADR-0068 e); no type can express a writable drive.

use luigi_core::{
    execution::guest_routing::{GuestImage, LOCAL_MODEL_TARGET_SUFFIX},
    primitives::ids::TargetId,
};
use luigi_guest_agent::transport::GUEST_CID;
use serde::Serialize;

use super::api_client::{ApiError, ApiMethod, ApiRequest};

/// Kernel command line of the guest. The agent is PID 1 (`init`) and there is no shell.
pub const GUEST_BOOT_ARGS: &str = "console=ttyS0 reboot=k panic=1 pci=off ro root=/dev/vda rootfstype=ext4 quiet init=/sbin/luigi-guest-agent -- init";
/// Data drive (the model weights) path inside the jail.
pub const JAIL_DATA_DRIVE_PATH: &str = "/data.ext4";
/// Kernel path inside the jail.
pub const JAIL_KERNEL_PATH: &str = "/vmlinux";
/// Root file system path inside the jail.
pub const JAIL_ROOTFS_PATH: &str = "/rootfs.ext4";
/// Host-side vsock Unix socket path inside the jail.
pub const JAIL_VSOCK_PATH: &str = "/v.sock";
/// Snapshot state file path inside the jail.
pub const JAIL_SNAPSHOT_STATE_PATH: &str = "/snapshot/vmstate";
/// Snapshot memory file path inside the jail.
pub const JAIL_SNAPSHOT_MEMORY_PATH: &str = "/snapshot/memory";

/// Machine sizing (`PUT /machine-config`).
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::vm_config::MachineConfiguration;
///
/// let machine = MachineConfiguration::new(1, 128);
/// assert!(!machine.smt);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MachineConfiguration {
    /// Number of virtual CPUs.
    pub vcpu_count: u8,
    /// Memory in MiB.
    pub mem_size_mib: u32,
    /// Simultaneous multithreading, always off.
    pub smt: bool,
    /// Dirty page tracking, always off (full snapshots only).
    pub track_dirty_pages: bool,
}

impl MachineConfiguration {
    /// Creates a configuration with SMT and dirty page tracking off.
    #[must_use]
    pub const fn new(vcpu_count: u8, mem_size_mib: u32) -> Self {
        Self {
            vcpu_count,
            mem_size_mib,
            smt: false,
            track_dirty_pages: false,
        }
    }
}

/// Kernel and command line (`PUT /boot-source`).
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::vm_config::{BootSource, JAIL_KERNEL_PATH};
///
/// assert_eq!(BootSource::guest_default().kernel_image_path, JAIL_KERNEL_PATH);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BootSource {
    /// Kernel path inside the jail.
    pub kernel_image_path: String,
    /// Kernel command line.
    pub boot_args: String,
}

impl BootSource {
    /// The fixed guest kernel and command line.
    #[must_use]
    pub fn guest_default() -> Self {
        Self {
            kernel_image_path: JAIL_KERNEL_PATH.to_owned(),
            boot_args: GUEST_BOOT_ARGS.to_owned(),
        }
    }

    /// The kernel and command line of a guest image: the probe image boots as before; the AI
    /// guest passes `--role ai-fixture --fixture <id>` to its init, and the model guest
    /// `--role model-server` and its session count.
    ///
    /// The fixture ID is the routed target ID without its `.local` suffix
    /// (`fixture-chatbot.local` boots `--fixture fixture-chatbot`); the guest serves that fixture
    /// app (ADR-0068 c). A `.local` target also passes `--model brokered`, so its fixture sends
    /// every model call to the host, which relays it to the run's model guest (ADR-0068 d). A `TargetId` is a slug of `[a-z0-9.-]`, so it cannot add or split
    /// kernel arguments; every other value comes from fixed host code.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::{execution::guest_routing::GuestImage, primitives::ids::TargetId};
    /// use luigi_sandbox::firecracker::vm_config::{BootSource, GUEST_BOOT_ARGS};
    ///
    /// let probe = TargetId::new("linux-guest")?;
    /// assert_eq!(BootSource::for_image(GuestImage::Probe, 1, &probe).boot_args, GUEST_BOOT_ARGS);
    /// let fixture = TargetId::new("fixture-rag.local")?;
    /// assert!(
    ///     BootSource::for_image(GuestImage::AiGuest, 1, &fixture)
    ///         .boot_args
    ///         .ends_with("--role ai-fixture --fixture fixture-rag --model brokered")
    /// );
    /// # Ok::<(), luigi_core::primitives::ids::IdParseError>(())
    /// ```
    #[must_use]
    pub fn for_image(image: GuestImage, agent_sessions: u8, target_id: &TargetId) -> Self {
        let boot_args = match image {
            GuestImage::Probe => GUEST_BOOT_ARGS.to_owned(),
            GuestImage::AiGuest => {
                let target = target_id.as_str();
                let role = image.agent_role();
                target.strip_suffix(LOCAL_MODEL_TARGET_SUFFIX).map_or_else(
                    || format!("{GUEST_BOOT_ARGS} --role {role} --fixture {target}"),
                    |fixture| {
                        format!(
                            "{GUEST_BOOT_ARGS} --role {role} --fixture {fixture} --model brokered"
                        )
                    },
                )
            }
            GuestImage::ModelServer => format!(
                "{GUEST_BOOT_ARGS} --role {} --sessions {agent_sessions}",
                image.agent_role()
            ),
        };
        Self {
            kernel_image_path: JAIL_KERNEL_PATH.to_owned(),
            boot_args,
        }
    }
}

/// The root drive (`PUT /drives/rootfs`). It is always the read-only root device.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::vm_config::Drive;
///
/// let drive = Drive::read_only_root("/rootfs.ext4");
/// assert!(drive.is_read_only());
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Drive {
    /// Drive identifier.
    #[serde(rename = "drive_id")]
    identifier: String,
    /// Image path inside the jail.
    path_on_host: String,
    /// Always true.
    is_root_device: bool,
    /// Always true.
    is_read_only: bool,
}

impl Drive {
    /// Creates the read-only root drive. There is no way to create a writable drive.
    #[must_use]
    pub fn read_only_root(path_on_host: &str) -> Self {
        Self {
            identifier: "rootfs".to_owned(),
            path_on_host: path_on_host.to_owned(),
            is_root_device: true,
            is_read_only: true,
        }
    }

    /// Whether the drive is read-only (always true).
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.is_read_only
    }

    /// The image path inside the jail.
    #[must_use]
    pub fn path_on_host(&self) -> &str {
        &self.path_on_host
    }
}

/// The read-only data drive (`PUT /drives/data`): the model weights (ADR-0068 e, ADR-0069 d).
///
/// It is never the root device and always read-only. Its fields are private and its only
/// constructor makes a read-only drive, so a writable drive cannot be expressed.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::vm_config::ReadOnlyDataDrive;
///
/// let drive = ReadOnlyDataDrive::new("/data.ext4");
/// assert!(drive.is_read_only());
/// assert_eq!(drive.path_on_host(), "/data.ext4");
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ReadOnlyDataDrive {
    /// Drive identifier.
    #[serde(rename = "drive_id")]
    identifier: String,
    /// Image path inside the jail.
    path_on_host: String,
    /// Always false.
    is_root_device: bool,
    /// Always true.
    is_read_only: bool,
}

impl ReadOnlyDataDrive {
    /// Creates the read-only data drive. There is no way to create a writable one.
    #[must_use]
    pub fn new(path_on_host: &str) -> Self {
        Self {
            identifier: "data".to_owned(),
            path_on_host: path_on_host.to_owned(),
            is_root_device: false,
            is_read_only: true,
        }
    }

    /// Whether the drive is read-only (always true).
    #[must_use]
    pub const fn is_read_only(&self) -> bool {
        self.is_read_only
    }

    /// The image path inside the jail.
    #[must_use]
    pub fn path_on_host(&self) -> &str {
        &self.path_on_host
    }
}

/// The agent channel (`PUT /vsock`).
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::vm_config::VsockDevice;
///
/// assert_eq!(VsockDevice::guest_default().guest_cid, 3);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VsockDevice {
    /// Guest context id.
    pub guest_cid: u32,
    /// Host-side Unix socket path inside the jail.
    pub uds_path: String,
}

impl VsockDevice {
    /// The fixed guest CID and jail socket path.
    #[must_use]
    pub fn guest_default() -> Self {
        Self {
            guest_cid: GUEST_CID,
            uds_path: JAIL_VSOCK_PATH.to_owned(),
        }
    }
}

/// The only instance action Luigi uses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum ActionType {
    /// Start the configured instance.
    InstanceStart,
}

/// `PUT /actions` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct InstanceAction {
    /// The action.
    pub action_type: ActionType,
}

/// Target state for `PATCH /vm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum VmState {
    /// Pause the guest.
    Paused,
    /// Resume the guest.
    Resumed,
}

/// `PATCH /vm` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VmStateChange {
    /// The target state.
    pub state: VmState,
}

/// Snapshot kind. Only full snapshots are used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum SnapshotType {
    /// Full state and memory.
    Full,
}

/// `PUT /snapshot/create` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotCreate {
    /// Snapshot kind.
    pub snapshot_type: SnapshotType,
    /// State file path inside the jail.
    pub snapshot_path: String,
    /// Memory file path inside the jail.
    pub mem_file_path: String,
}

/// Memory backend kind. Only plain files are used.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum BackendType {
    /// A memory file.
    File,
}

/// Memory backend of a snapshot load.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MemBackend {
    /// Backend kind.
    pub backend_type: BackendType,
    /// Memory file path inside the jail.
    pub backend_path: String,
}

/// `PUT /snapshot/load` body.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SnapshotLoad {
    /// State file path inside the jail.
    pub snapshot_path: String,
    /// Memory backend.
    pub mem_backend: MemBackend,
    /// Resume the guest right after loading.
    pub resume_vm: bool,
}

/// Everything needed to cold boot a guest.
///
/// # Examples
///
/// ```
/// use luigi_sandbox::firecracker::vm_config::{cold_boot_requests, VmPlan};
///
/// let requests = cold_boot_requests(&VmPlan::new(1, 128)).unwrap();
/// assert_eq!(requests.len(), 5);
/// ```
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VmPlan {
    /// Machine sizing.
    pub machine: MachineConfiguration,
    /// Kernel and command line.
    pub boot_source: BootSource,
    /// Read-only root drive.
    pub root_drive: Drive,
    /// Read-only data drive, for the model image only.
    pub data_drive: Option<ReadOnlyDataDrive>,
    /// Agent vsock device.
    pub vsock: VsockDevice,
}

impl VmPlan {
    /// A plan with the fixed jail paths and the given sizing.
    #[must_use]
    pub fn new(vcpu_count: u8, mem_size_mib: u32) -> Self {
        Self {
            machine: MachineConfiguration::new(vcpu_count, mem_size_mib),
            boot_source: BootSource::guest_default(),
            root_drive: Drive::read_only_root(JAIL_ROOTFS_PATH),
            data_drive: None,
            vsock: VsockDevice::guest_default(),
        }
    }

    /// A plan for a guest image: its boot arguments and, for the model image, the read-only
    /// data drive.
    ///
    /// # Examples
    ///
    /// ```
    /// use luigi_core::execution::guest_routing::GuestImage;
    /// use luigi_sandbox::firecracker::vm_config::{cold_boot_requests, VmPlan};
    ///
    /// let target = luigi_core::primitives::ids::TargetId::new("model-server")?;
    /// let plan = VmPlan::for_image(4, 1536, GuestImage::ModelServer, 4, &target);
    /// assert!(plan.data_drive.is_some());
    /// assert_eq!(cold_boot_requests(&plan)?.len(), 6);
    /// # Ok::<(), Box<dyn std::error::Error>>(())
    /// ```
    #[must_use]
    pub fn for_image(
        vcpu_count: u8,
        mem_size_mib: u32,
        image: GuestImage,
        agent_sessions: u8,
        target_id: &TargetId,
    ) -> Self {
        Self {
            boot_source: BootSource::for_image(image, agent_sessions, target_id),
            data_drive: image
                .has_data_drive()
                .then(|| ReadOnlyDataDrive::new(JAIL_DATA_DRIVE_PATH)),
            ..Self::new(vcpu_count, mem_size_mib)
        }
    }
}

/// Requests that configure and start a fresh guest, in order.
///
/// # Errors
///
/// Returns [`ApiError::Encode`] when a body cannot be serialised.
pub fn cold_boot_requests(plan: &VmPlan) -> Result<Vec<ApiRequest>, ApiError> {
    let data_drive = plan
        .data_drive
        .as_ref()
        .map(|drive| ApiRequest::json(ApiMethod::Put, "/drives/data", drive));
    [
        ApiRequest::json(ApiMethod::Put, "/machine-config", &plan.machine),
        ApiRequest::json(ApiMethod::Put, "/boot-source", &plan.boot_source),
        ApiRequest::json(ApiMethod::Put, "/drives/rootfs", &plan.root_drive),
    ]
    .into_iter()
    .chain(data_drive)
    .chain([
        ApiRequest::json(ApiMethod::Put, "/vsock", &plan.vsock),
        ApiRequest::json(
            ApiMethod::Put,
            "/actions",
            &InstanceAction {
                action_type: ActionType::InstanceStart,
            },
        ),
    ])
    .collect()
}

/// Stops at the first request that could not be built.
fn collect_requests<const COUNT: usize>(
    requests: [Result<ApiRequest, ApiError>; COUNT],
) -> Result<Vec<ApiRequest>, ApiError> {
    requests.into_iter().collect()
}

/// Requests that pause the guest and write a full snapshot, in order.
///
/// # Errors
///
/// Returns [`ApiError::Encode`] when a body cannot be serialised.
pub fn snapshot_create_requests() -> Result<Vec<ApiRequest>, ApiError> {
    collect_requests([
        ApiRequest::json(
            ApiMethod::Patch,
            "/vm",
            &VmStateChange {
                state: VmState::Paused,
            },
        ),
        ApiRequest::json(
            ApiMethod::Put,
            "/snapshot/create",
            &SnapshotCreate {
                snapshot_type: SnapshotType::Full,
                snapshot_path: JAIL_SNAPSHOT_STATE_PATH.to_owned(),
                mem_file_path: JAIL_SNAPSHOT_MEMORY_PATH.to_owned(),
            },
        ),
    ])
}

/// Requests that load a snapshot and resume the guest.
///
/// # Errors
///
/// Returns [`ApiError::Encode`] when a body cannot be serialised.
pub fn snapshot_restore_requests() -> Result<Vec<ApiRequest>, ApiError> {
    collect_requests([ApiRequest::json(
        ApiMethod::Put,
        "/snapshot/load",
        &SnapshotLoad {
            snapshot_path: JAIL_SNAPSHOT_STATE_PATH.to_owned(),
            mem_backend: MemBackend {
                backend_type: BackendType::File,
                backend_path: JAIL_SNAPSHOT_MEMORY_PATH.to_owned(),
            },
            resume_vm: true,
        },
    )])
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn collect_requests_with_a_failed_request_returns_the_error() {
        let failed = Err(ApiError::Encode {
            message: "boom".to_owned(),
        });
        let error = collect_requests([failed]).unwrap_err();
        assert!(matches!(error, ApiError::Encode { .. }));
    }

    fn all_requests() -> Vec<ApiRequest> {
        let mut requests = cold_boot_requests(&VmPlan::new(2, 256)).unwrap();
        requests.extend(snapshot_create_requests().unwrap());
        requests.extend(snapshot_restore_requests().unwrap());
        requests
    }

    #[test]
    fn cold_boot_requests_follow_the_required_order() {
        let requests = cold_boot_requests(&VmPlan::new(2, 256)).unwrap();
        let steps: Vec<_> = requests
            .iter()
            .map(|request| (request.method, request.path.as_str()))
            .collect();
        assert_eq!(
            steps,
            [
                (ApiMethod::Put, "/machine-config"),
                (ApiMethod::Put, "/boot-source"),
                (ApiMethod::Put, "/drives/rootfs"),
                (ApiMethod::Put, "/vsock"),
                (ApiMethod::Put, "/actions"),
            ]
        );
    }

    #[test]
    fn cold_boot_bodies_match_the_firecracker_api() {
        let requests = cold_boot_requests(&VmPlan::new(2, 256)).unwrap();
        let bodies: Vec<_> = requests
            .into_iter()
            .map(|request| request.body.unwrap())
            .collect();
        assert_eq!(
            bodies[0],
            json!({"vcpu_count": 2, "mem_size_mib": 256, "smt": false, "track_dirty_pages": false})
        );
        assert_eq!(
            bodies[1],
            json!({"kernel_image_path": "/vmlinux", "boot_args": GUEST_BOOT_ARGS})
        );
        assert_eq!(
            bodies[2],
            json!({
                "drive_id": "rootfs", "path_on_host": "/rootfs.ext4",
                "is_root_device": true, "is_read_only": true
            })
        );
        assert_eq!(bodies[3], json!({"guest_cid": 3, "uds_path": "/v.sock"}));
        assert_eq!(bodies[4], json!({"action_type": "InstanceStart"}));
    }

    #[test]
    fn snapshot_requests_match_the_firecracker_api() {
        let create = snapshot_create_requests().unwrap();
        assert_eq!(
            (create[0].method, create[0].path.as_str()),
            (ApiMethod::Patch, "/vm")
        );
        assert_eq!(create[0].body, Some(json!({"state": "Paused"})));
        assert_eq!(create[1].path, "/snapshot/create");
        assert_eq!(
            create[1].body,
            Some(json!({
                "snapshot_type": "Full",
                "snapshot_path": "/snapshot/vmstate",
                "mem_file_path": "/snapshot/memory"
            }))
        );
        let restore = snapshot_restore_requests().unwrap();
        assert_eq!(restore.len(), 1);
        assert_eq!(restore[0].path, "/snapshot/load");
        assert_eq!(
            restore[0].body,
            Some(json!({
                "snapshot_path": "/snapshot/vmstate",
                "mem_backend": {"backend_type": "File", "backend_path": "/snapshot/memory"},
                "resume_vm": true
            }))
        );
    }

    #[test]
    fn resumed_state_serialises_by_name() {
        let body = serde_json::to_value(VmStateChange {
            state: VmState::Resumed,
        })
        .unwrap();
        assert_eq!(body, json!({"state": "Resumed"}));
    }

    #[test]
    fn no_request_can_reach_network_or_mmds() {
        for request in all_requests() {
            let path = request.path.to_lowercase();
            assert!(!path.contains("network"), "{path}");
            assert!(!path.contains("mmds"), "{path}");
        }
        assert!(!GUEST_BOOT_ARGS.contains("ip="));
    }

    #[test]
    fn root_drive_is_read_only() {
        let plan = VmPlan::new(1, 128);
        assert!(plan.root_drive.is_read_only());
        assert_eq!(plan.root_drive.path_on_host(), JAIL_ROOTFS_PATH);
        let body = serde_json::to_value(&plan.root_drive).unwrap();
        assert_eq!(body["is_read_only"], json!(true));
        assert_eq!(body["is_root_device"], json!(true));
    }

    #[test]
    fn cold_boot_requests_for_the_model_image_attach_the_data_drive_read_only_after_the_root() {
        let plan = VmPlan::for_image(4, 1536, GuestImage::ModelServer, 4, &target("model-server"));

        let requests = cold_boot_requests(&plan).unwrap();

        let steps: Vec<_> = requests
            .iter()
            .map(|request| request.path.as_str())
            .collect();
        assert_eq!(
            steps,
            [
                "/machine-config",
                "/boot-source",
                "/drives/rootfs",
                "/drives/data",
                "/vsock",
                "/actions"
            ]
        );
        assert_eq!(
            requests[3].body,
            Some(json!({
                "drive_id": "data", "path_on_host": "/data.ext4",
                "is_root_device": false, "is_read_only": true
            }))
        );
        assert_eq!(
            requests[1].body.as_ref().unwrap()["boot_args"],
            json!(format!(
                "{GUEST_BOOT_ARGS} --role model-server --sessions 4"
            ))
        );
    }

    #[test]
    fn plans_for_probe_and_ai_guest_have_no_data_drive_and_their_own_role() {
        let probe = VmPlan::for_image(1, 128, GuestImage::Probe, 1, &target("linux-guest"));
        let ai_guest =
            VmPlan::for_image(1, 256, GuestImage::AiGuest, 1, &target("fixture-chatbot"));

        assert_eq!(probe, VmPlan::new(1, 128));
        assert_eq!(ai_guest.data_drive, None);
        assert_eq!(
            ai_guest.boot_source.boot_args,
            format!("{GUEST_BOOT_ARGS} --role ai-fixture --fixture fixture-chatbot")
        );
        assert_eq!(cold_boot_requests(&ai_guest).unwrap().len(), 5);
    }

    #[test]
    fn boot_source_for_a_local_fixture_target_passes_the_base_fixture_id() {
        let boot =
            BootSource::for_image(GuestImage::AiGuest, 1, &target("fixture-tool-agent.local"));

        assert_eq!(
            boot.boot_args,
            format!(
                "{GUEST_BOOT_ARGS} --role ai-fixture --fixture fixture-tool-agent --model brokered"
            )
        );
    }

    fn target(text: &str) -> TargetId {
        TargetId::new(text).unwrap()
    }

    #[test]
    fn data_drive_is_read_only_and_never_the_root() {
        let drive = ReadOnlyDataDrive::new(JAIL_DATA_DRIVE_PATH);

        assert!(drive.is_read_only());
        assert_eq!(drive.path_on_host(), "/data.ext4");
        let body = serde_json::to_value(&drive).unwrap();
        assert_eq!(body["is_root_device"], json!(false));
    }

    #[test]
    fn machine_configuration_disables_smt_and_dirty_tracking() {
        let machine = MachineConfiguration::new(4, 512);
        assert!(!machine.smt && !machine.track_dirty_pages);
    }
}
