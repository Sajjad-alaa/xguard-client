//! The service's side of the hardware device key.
//!
//! The service never signs a message a caller built. It signs:
//! - registration proofs and rotation proofs it builds itself, for the instance it registers
//!   ([`HwKeyService::register`]);
//! - continuous posture reports, in its own monitor loop, over facts it collected;
//! - posture connect and MFA start messages it builds over facts it collected and a nonce Core
//!   issued ([`HwKeyService::sign_start`]). The caller passes only the instance, location,
//!   purpose and nonce.
//!
//! The service evaluates only probe configs Core delivered to the service itself
//! ([`ServerProbes`]): the location configs it polls from the pinned Edge URL when the app
//! registers the instance or starts a monitor, and the configs Core sends with posture
//! challenges. A probe config in a `SignDeviceStart` request is only cross-checked and never
//! evaluated, so a local caller cannot use the service (running as SYSTEM / root) to test
//! registry values or file paths of its choosing.
//!
//! Instances become known to the service only through its own registration with Core
//! ([`InstanceRegistry`], a root-owned `0600` file next to the keys): the proxy URL and device
//! key of an instance are pinned there, and monitor and signing requests are checked against
//! that record instead of trusting the caller.
//!
//! Callers are checked from the socket's peer credentials (`SO_PEERCRED`, Linux): root, or a
//! member of the `xguard` group whose running executable matches the release manifest (when the
//! build has one). This is defense in depth on top of the socket's `0660 root:xguard` mode; it
//! does not stop code running as the same user from injecting into a genuine XGuard process.

use std::{
    collections::HashMap,
    fs,
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};

use serde::{Deserialize, Serialize};
use tonic::Status;
#[cfg(unix)]
use tracing::debug;
use tracing::{info, warn};
use url::Url;
use xguard_client_core::posture::{
    hwkey::{
        backing_as_str, is_server_nonce,
        register::{self, RegisterOutcome},
        sign_start, HwKeySigner, PlatformHwKeyStore, StartPurpose,
    },
    monitor::{facts_digest, FactsSource},
    posture_endpoint, probe_store,
};
use xguard_client_proto::xguard::{
    client::v1::{
        HardwareKeyRotation, RegisterHardwareKeyRequest, RegisterHardwareKeyResponse,
        RegisterHardwareKeyState, SignDeviceStartRequest, SignDeviceStartResponse,
    },
    client_types::{
        ClientTrafficPolicy, DevicePostureFacts, HardwareKeyBacking, PostureProbeConfig,
    },
};

/// Instances one service registers at most.
const MAX_INSTANCES: usize = 64;
/// Locations kept per instance in [`ServerProbes`].
const MAX_LOCATIONS_PER_INSTANCE: usize = 256;
/// A poll of the instance's configuration younger than this is reused.
const SERVER_PROBES_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(30);
const MAX_TOKEN_LEN: usize = 256;
const MAX_PUBKEY_LEN: usize = 128;
const MAX_PROBE_ENTRIES: usize = 512;
const REGISTRY_FILE: &str = "instances.json";

/// What the service registered with Core for one instance.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegisteredInstance {
    pub proxy_url: String,
    pub device_pubkey: String,
    pub fingerprint: String,
    pub backing: String,
    /// The account that registered the instance (see [`Peer::owner`]); it alone (and
    /// administrators) may change the instance's service locations. `None` for records made
    /// before owners were recorded; the next unprivileged caller that registers claims it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
}

/// Whether `peer` may use a registered instance: its owner, an administrator, anyone for an
/// instance without a recorded owner, or everyone without peer enforcement.
#[must_use]
pub fn may_use_instance(policy: &PeerPolicy, peer: Option<&Peer>, owner: Option<&str>) -> bool {
    owner.is_none() || may_act_on(policy, peer, owner)
}

/// Probe configs Core delivered for each location (keyed by Core's location id), per
/// registered instance. In memory: refilled from Edge after a restart.
#[derive(Default)]
pub struct ServerProbes {
    entries: Mutex<HashMap<String, InstanceProbes>>,
}

#[derive(Default)]
struct InstanceProbes {
    polled_at: Option<std::time::Instant>,
    locations: HashMap<i64, PostureProbeConfig>,
    /// The device's locations as Core configured them (from the last poll).
    configs: HashMap<i64, crate::service_locations::store::ServerLocation>,
    /// The instance's traffic policy forces all traffic through the tunnels.
    force_all_traffic: bool,
}

/// One poll of an instance's configuration, as the service keeps it.
#[derive(Default)]
pub struct PolledInstance {
    pub probes: HashMap<i64, PostureProbeConfig>,
    pub configs: HashMap<i64, crate::service_locations::store::ServerLocation>,
    pub force_all_traffic: bool,
}

impl ServerProbes {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, InstanceProbes>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// The probe set Core configured for a location, if the service has received it.
    #[must_use]
    pub fn get(&self, instance_id: &str, location_id: i64) -> Option<PostureProbeConfig> {
        self.lock()
            .get(instance_id)
            .and_then(|entry| entry.locations.get(&location_id))
            .cloned()
    }

    /// Records the config Core sent with a posture challenge for one location.
    pub fn record_location(
        &self,
        instance_id: &str,
        location_id: i64,
        probes: &PostureProbeConfig,
    ) {
        let Ok(probes) = validate_probes(probes) else {
            warn!("Ignored an oversized probe config from Core for location {location_id}");
            return;
        };
        let mut entries = self.lock();
        if !entries.contains_key(instance_id) && entries.len() >= MAX_INSTANCES {
            return;
        }
        let entry = entries.entry(instance_id.to_owned()).or_default();
        if entry.locations.contains_key(&location_id)
            || entry.locations.len() < MAX_LOCATIONS_PER_INSTANCE
        {
            entry.locations.insert(location_id, probes);
        }
    }

    /// Replaces an instance's configs with a fresh poll of its configuration.
    pub fn replace_instance(&self, instance_id: &str, polled: PolledInstance) {
        let mut entries = self.lock();
        if !entries.contains_key(instance_id) && entries.len() >= MAX_INSTANCES {
            return;
        }
        entries.insert(
            instance_id.to_owned(),
            InstanceProbes {
                polled_at: Some(std::time::Instant::now()),
                locations: polled.probes,
                configs: polled.configs,
                force_all_traffic: polled.force_all_traffic,
            },
        );
    }

    /// The locations Core configured for the device and whether all traffic is forced, from
    /// the last poll (`None` before the first one).
    #[must_use]
    pub fn server_locations(
        &self,
        instance_id: &str,
    ) -> Option<(
        HashMap<i64, crate::service_locations::store::ServerLocation>,
        bool,
    )> {
        self.lock()
            .get(instance_id)
            .filter(|entry| entry.polled_at.is_some())
            .map(|entry| (entry.configs.clone(), entry.force_all_traffic))
    }

    fn polled_recently(&self, instance_id: &str) -> bool {
        self.lock()
            .get(instance_id)
            .and_then(|entry| entry.polled_at)
            .is_some_and(|at| at.elapsed() < SERVER_PROBES_MAX_AGE)
    }
}

/// The service's own record of the instances it registered its key with.
pub struct InstanceRegistry {
    path: PathBuf,
    entries: Mutex<HashMap<String, RegisteredInstance>>,
}

impl InstanceRegistry {
    /// Loads the registry from `dir` (empty when missing or unreadable).
    #[must_use]
    pub fn open(dir: &Path) -> Self {
        let path = dir.join(REGISTRY_FILE);
        let entries = match fs::read(&path) {
            Ok(raw) => serde_json::from_slice(&raw).unwrap_or_else(|err| {
                warn!(
                    "Ignoring the unreadable hardware key registry {}: {err}",
                    path.display()
                );
                HashMap::new()
            }),
            Err(_) => HashMap::new(),
        };
        Self {
            path,
            entries: Mutex::new(entries),
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, RegisteredInstance>> {
        self.entries
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    #[must_use]
    pub fn get(&self, instance_id: &str) -> Option<RegisteredInstance> {
        self.lock().get(instance_id).cloned()
    }

    /// Records (or replaces) the registration of `instance_id` and saves the file.
    pub fn record(&self, instance_id: &str, entry: RegisteredInstance) -> Result<(), String> {
        let mut entries = self.lock();
        if !entries.contains_key(instance_id) && entries.len() >= MAX_INSTANCES {
            return Err("too many registered instances".into());
        }
        entries.insert(instance_id.to_owned(), entry);
        let raw = serde_json::to_vec(&*entries).map_err(|err| err.to_string())?;
        drop(entries);
        write_private(&self.path, &raw).map_err(|err| err.to_string())
    }
}

fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700))?;
        }
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
    }
    fs::rename(&tmp, path)
}

/// The process on the other end of the socket or named pipe.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Peer {
    pub uid: u32,
    pub gid: u32,
    pub pid: Option<i32>,
    pub is_admin: bool,
    /// Stable identity of the caller's account, recorded as the owner of what it creates:
    /// `uid:<n>` on Unix, the user SID (`S-1-5-21-...`) on Windows.
    pub owner: String,
    /// The caller belongs to the user at the machine's console: Windows: its session is the
    /// active console session; Linux: its uid is the active user of `seat0` (true when logind
    /// reports no active user, for example on a headless machine).
    pub console: bool,
    /// Windows: the caller's executable (`QueryFullProcessImageNameW`).
    pub image_path: Option<String>,
}

impl Peer {
    /// Whether the connected peer holds privileged administrator / root credentials.
    #[must_use]
    pub const fn is_privileged(&self) -> bool {
        #[cfg(unix)]
        {
            self.uid == 0
        }
        #[cfg(not(unix))]
        {
            self.is_admin
        }
    }

    /// The peer of a request on the service's local socket or named pipe.
    #[cfg(unix)]
    pub fn of<T>(request: &tonic::Request<T>) -> Option<Self> {
        #[cfg(test)]
        if let Some(peer) = request.extensions().get::<Self>() {
            return Some(peer.clone());
        }
        let info = request
            .extensions()
            .get::<tonic::transport::server::UdsConnectInfo>()?;
        let cred = info.peer_cred?;
        #[cfg(target_os = "linux")]
        let console = linux_console_uid().is_none_or(|uid| uid == cred.uid());
        #[cfg(not(target_os = "linux"))]
        let console = true;
        Some(Self {
            uid: cred.uid(),
            gid: cred.gid(),
            pid: cred.pid(),
            is_admin: cred.uid() == 0,
            owner: format!("uid:{}", cred.uid()),
            console,
            image_path: None,
        })
    }

    #[cfg(windows)]
    pub fn of<T>(request: &tonic::Request<T>) -> Option<Self> {
        let info = request
            .extensions()
            .get::<Option<crate::named_pipe::WindowsPeerInfo>>()
            .cloned()
            .flatten()?;
        Some(Self {
            uid: if info.is_admin { 0 } else { 1000 },
            gid: 0,
            pid: i32::try_from(info.pid).ok(),
            is_admin: info.is_admin,
            owner: info.sid,
            console: info.console,
            image_path: info.image_path,
        })
    }

    #[cfg(not(any(unix, windows)))]
    pub fn of<T>(_request: &tonic::Request<T>) -> Option<Self> {
        None
    }
}

/// The uid of the user active on `seat0`, from systemd-logind's runtime state.
#[cfg(target_os = "linux")]
fn linux_console_uid() -> Option<u32> {
    let state = fs::read_to_string("/run/systemd/seats/seat0").ok()?;
    parse_seat_active_uid(&state)
}

/// `ACTIVE_UID=<n>` from a logind seat state file.
#[must_use]
pub fn parse_seat_active_uid(state: &str) -> Option<u32> {
    state
        .lines()
        .find_map(|line| line.trim().strip_prefix("ACTIVE_UID="))
        .and_then(|uid| uid.trim().parse().ok())
}

/// Who may act on something another caller created.
///
/// Without peer enforcement (unit tests) everyone may. Otherwise the owner recorded at creation
/// and administrators (root, LocalSystem, elevated Administrators) may; an object without a
/// recorded owner (created before owners were recorded) only administrators.
#[must_use]
pub fn may_act_on(policy: &PeerPolicy, peer: Option<&Peer>, owner: Option<&str>) -> bool {
    if matches!(policy, PeerPolicy::Trusted) {
        return true;
    }
    let Some(peer) = peer else {
        return false;
    };
    peer.is_privileged() || owner.is_some_and(|owner| owner == peer.owner)
}

/// Machine-wide network changes (a tunnel that captures the default route, or one that
/// changes the system's DNS servers) are allowed only to administrators and to the user at
/// the console. Another interactive user (a second RDP or fast-user-switching session) can
/// still bring up split tunnels without DNS.
#[must_use]
pub fn may_change_machine_network(policy: &PeerPolicy, peer: Option<&Peer>) -> bool {
    match policy {
        PeerPolicy::Trusted => true,
        PeerPolicy::Enforce { .. } => peer.is_some_and(|peer| peer.is_privileged() || peer.console),
    }
}

/// Windows: the caller's executable must be an `.exe` directly in the service's install
/// folder (writable only by administrators). Paths are compared case-insensitively after
/// stripping `\\?\`.
#[must_use]
pub fn caller_image_in_install_dir(image: &str, install_dir: &str) -> bool {
    let image = xguard_client_core::connection::pipe_server::normalize_windows_path(image);
    let dir = xguard_client_core::connection::pipe_server::normalize_windows_path(install_dir);
    let dir = dir.trim_end_matches('\\');
    let Some((parent, file)) = image.rsplit_once('\\') else {
        return false;
    };
    !dir.is_empty()
        && !image.starts_with("\\\\")
        && parent == dir
        && file.len() > 4
        && file.ends_with(".exe")
        && !file.contains(':')
}

/// How callers are checked.
#[derive(Clone, Debug)]
pub enum PeerPolicy {
    /// Unit tests calling the RPCs directly (no socket, no peer).
    Trusted,
    /// The real socket (Linux): root, or a member of the group whose executable matches the
    /// manifest (when there is one).
    Enforce { group_gid: Option<u32> },
}

/// Facts about the caller's process, for the posture facts of a signed start.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PeerIntegrity {
    /// The running executable matches the release manifest (`None`: no manifest or unknown).
    pub executable_ok: Option<bool>,
    /// A debugger is attached to the caller (`None`: unknown).
    pub traced: Option<bool>,
}

#[cfg(target_os = "linux")]
fn proc_status_field(pid: i32, field: &str) -> Option<String> {
    let status = fs::read_to_string(format!("/proc/{pid}/status")).ok()?;
    status
        .lines()
        .find_map(|line| line.strip_prefix(field).map(|rest| rest.trim().to_owned()))
}

/// Whether the peer belongs to `gid` (primary or supplementary group).
#[cfg(target_os = "linux")]
fn peer_in_group(peer: &Peer, gid: u32) -> bool {
    if peer.gid == gid {
        return true;
    }
    peer.pid
        .and_then(|pid| proc_status_field(pid, "Groups:"))
        .is_some_and(|groups| {
            groups
                .split_whitespace()
                .filter_map(|g| g.parse::<u32>().ok())
                .any(|g| g == gid)
        })
}

#[cfg(all(unix, not(target_os = "linux")))]
fn peer_in_group(peer: &Peer, gid: u32) -> bool {
    peer.gid == gid
}

/// The caller's running executable and debugger state (Linux: `/proc/<pid>/exe`, which is the
/// file the process runs even if it was replaced or deleted on disk, and `TracerPid`).
#[must_use]
pub fn peer_integrity(peer: Option<&Peer>, manifest: &[(String, String)]) -> PeerIntegrity {
    #[cfg(target_os = "linux")]
    {
        let Some(pid) = peer.and_then(|p| p.pid) else {
            return PeerIntegrity::default();
        };
        let traced = proc_status_field(pid, "TracerPid:")
            .and_then(|v| v.parse::<u32>().ok())
            .map(|tracer| tracer != 0);
        let executable_ok = if manifest.is_empty() {
            None
        } else {
            crate::integrity::sha256_of_running_exe(pid)
                .map(|hash| manifest.iter().any(|(_, expected)| *expected == hash))
        };
        PeerIntegrity {
            executable_ok,
            traced,
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        let _ = (peer, manifest);
        PeerIntegrity::default()
    }
}

/// Checks the caller of a sensitive RPC. Returns the peer for later checks.
pub fn authorize_peer(
    policy: &PeerPolicy,
    peer: Option<Peer>,
    manifest: &[(String, String)],
    rpc: &str,
) -> Result<Option<Peer>, Status> {
    let PeerPolicy::Enforce { group_gid } = policy else {
        return Ok(peer);
    };
    let Some(peer) = peer else {
        warn!("Refused {rpc}: the caller's credentials are unknown");
        return Err(Status::permission_denied("caller not allowed"));
    };
    if peer.is_privileged() {
        return Ok(Some(peer));
    }
    #[cfg(unix)]
    {
        if let Some(gid) = group_gid {
            if !peer_in_group(&peer, *gid) {
                warn!(
                    "Refused {rpc} from uid {} (pid {:?}): not in the XGuard group",
                    peer.uid, peer.pid
                );
                return Err(Status::permission_denied("caller not allowed"));
            }
        }
        if !manifest.is_empty() {
            let integrity = peer_integrity(Some(&peer), manifest);
            if integrity.executable_ok != Some(true) {
                warn!(
                    "Refused {rpc} from uid {} (pid {:?}): the caller is not an XGuard client \
                     binary from this release",
                    peer.uid, peer.pid
                );
                return Err(Status::permission_denied("caller not allowed"));
            }
        } else {
            debug!(
                "{rpc} from uid {} (pid {:?}); development build, executable not checked",
                peer.uid, peer.pid
            );
        }
    }
    #[cfg(windows)]
    {
        let _ = group_gid;
        let install_dir = std::env::current_exe()
            .ok()
            .and_then(|exe| exe.parent().map(|dir| dir.to_string_lossy().into_owned()))
            .unwrap_or_default();
        let image = peer.image_path.as_deref().unwrap_or_default();
        if !caller_image_in_install_dir(image, &install_dir) {
            warn!(
                "Refused {rpc} from pid {:?}: {image} is not an XGuard executable in {install_dir}",
                peer.pid
            );
            return Err(Status::permission_denied("caller not allowed"));
        }
        if !manifest.is_empty() {
            let ok = crate::integrity::sha256_of_file(std::path::Path::new(image))
                .is_some_and(|hash| manifest.iter().any(|(_, expected)| *expected == hash));
            if !ok {
                warn!(
                    "Refused {rpc} from pid {:?}: {image} does not match this release",
                    peer.pid
                );
                return Err(Status::permission_denied("caller not allowed"));
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (group_gid, manifest);
    }
    Ok(Some(peer))
}

/// Checks that the caller of an administrative RPC holds elevated privileges (root / SYSTEM /
/// elevated Administrator) when peer enforcement is active.
pub fn authorize_admin(
    policy: &PeerPolicy,
    peer: Option<Peer>,
    manifest: &[(String, String)],
    rpc: &str,
) -> Result<Option<Peer>, Status> {
    let peer = authorize_peer(policy, peer, manifest, rpc)?;
    if matches!(policy, PeerPolicy::Enforce { .. })
        && !peer.as_ref().is_some_and(Peer::is_privileged)
    {
        warn!("Refused {rpc}: administrator privileges required");
        return Err(Status::permission_denied(
            "administrator privileges required",
        ));
    }
    Ok(peer)
}

fn invalid(message: &str) -> Status {
    Status::invalid_argument(message.to_owned())
}

fn validate_instance(instance_id: &str) -> Result<(), Status> {
    if instance_id.is_empty()
        || instance_id.len() > 64
        || !instance_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    {
        return Err(invalid("invalid instance ID"));
    }
    Ok(())
}

fn validate_probes(probes: &PostureProbeConfig) -> Result<PostureProbeConfig, Status> {
    if probes.forbidden_processes.len() > MAX_PROBE_ENTRIES
        || probes.trusted_root_sha256.len() > MAX_PROBE_ENTRIES
        || probes.custom_checks.len() > 100
        || probes.catalog_products.len() > 64
    {
        return Err(invalid("posture probe config too large"));
    }
    for check in &probes.custom_checks {
        let expected = xguard_client_core::posture::custom_checks::canonical_probe_id(check);
        if !check.id.is_empty() && check.id != expected {
            return Err(invalid("custom check ID does not match probe definition"));
        }
    }
    Ok(probe_store::sanitize(probes))
}

/// Merges the caller's process integrity into facts the service collected: a modified or
/// unknown caller binary fails `client_integrity_ok`, a traced caller sets `debugger_attached`.
#[must_use]
pub fn apply_peer_integrity(
    mut facts: DevicePostureFacts,
    integrity: PeerIntegrity,
) -> DevicePostureFacts {
    if integrity.executable_ok == Some(false) {
        facts.client_integrity_ok = Some(false);
    }
    facts.debugger_attached = match (facts.debugger_attached, integrity.traced) {
        (Some(true), _) | (_, Some(true)) => Some(true),
        (own, None) => own,
        (None, Some(false)) => None,
        (Some(false), Some(false)) => Some(false),
    };
    facts
}

/// Registration, signing and the instance registry of the service.
pub struct HwKeyService {
    pub(crate) store: Arc<PlatformHwKeyStore>,
    pub(crate) registry: Arc<InstanceRegistry>,
    /// Probe configs Core delivered, the only ones the service evaluates.
    pub(crate) server_probes: Arc<ServerProbes>,
    /// One registration at a time (no duplicate registrations racing each other).
    register_lock: tokio::sync::Mutex<()>,
}

impl HwKeyService {
    #[must_use]
    pub fn new(
        store: Arc<PlatformHwKeyStore>,
        registry: Arc<InstanceRegistry>,
        server_probes: Arc<ServerProbes>,
    ) -> Self {
        Self {
            store,
            registry,
            server_probes,
            register_lock: tokio::sync::Mutex::new(()),
        }
    }

    /// Polls the configuration of a registered instance from its pinned Edge URL (with the
    /// device's polling token) and keeps each location's probe config. A poll younger than
    /// [`SERVER_PROBES_MAX_AGE`] is reused; on failure the previous configs stay.
    pub async fn refresh_server_probes(
        &self,
        instance_id: &str,
        token: &str,
    ) -> Result<(), String> {
        let entry = self
            .registry
            .get(instance_id)
            .ok_or("the instance is not registered with the service")?;
        if token.is_empty() || token.len() > MAX_TOKEN_LEN {
            return Err("invalid device token".into());
        }
        if self.server_probes.polled_recently(instance_id) {
            return Ok(());
        }
        let poll = xguard_client_core::config_sync::fetch_config(&entry.proxy_url, token, None)
            .await
            .map_err(|err| err.to_string())?;
        let xguard_client_core::config_sync::PollOutcome::Changed(config) = poll.outcome else {
            return Err("Edge answered a full poll with not-modified".into());
        };
        let mut polled = PolledInstance {
            force_all_traffic: config.instance.as_ref().is_some_and(|instance| {
                instance.client_traffic_policy == Some(ClientTrafficPolicy::ForceAllTraffic as i32)
            }),
            ..PolledInstance::default()
        };
        for location in config.configs.iter().take(MAX_LOCATIONS_PER_INSTANCE) {
            let probes = location.posture_probes.clone().unwrap_or_default();
            let probes = validate_probes(&probes).map_err(|status| status.message().to_owned())?;
            polled.probes.insert(location.network_id, probes);
            polled.configs.insert(
                location.network_id,
                crate::service_locations::store::ServerLocation {
                    address: location.assigned_ip.clone(),
                    pubkey: location.pubkey.clone(),
                    endpoint: location.endpoint.clone(),
                    allowed_ips: location.allowed_ips.clone(),
                    dns: location.dns.clone(),
                    service_location_mode: location.service_location_mode,
                },
            );
        }
        info!(
            "Fetched the configuration of {} location(s) for instance {instance_id}",
            polled.configs.len()
        );
        self.server_probes.replace_instance(instance_id, polled);
        Ok(())
    }

    /// Registers the service's key for an instance with Core (or confirms it, or completes a
    /// rotation signed by an old key) and pins the instance's proxy URL and device key.
    pub async fn register(
        &self,
        request: RegisterHardwareKeyRequest,
        policy: &PeerPolicy,
        caller: Option<&Peer>,
    ) -> Result<RegisterHardwareKeyResponse, Status> {
        validate_instance(&request.instance_id)?;
        if request.device_pubkey.is_empty() || request.device_pubkey.len() > MAX_PUBKEY_LEN {
            return Err(invalid("invalid device key"));
        }
        if request.token.is_empty() || request.token.len() > MAX_TOKEN_LEN {
            return Err(invalid("invalid device token"));
        }
        let proxy_url = Url::parse(&request.proxy_url).map_err(|_| invalid("invalid proxy URL"))?;
        posture_endpoint(&proxy_url, "key/challenge").map_err(|err| invalid(&err.to_string()))?;
        if let Some(rotation) = &request.rotation {
            if !is_server_nonce(&rotation.nonce)
                || rotation.old_key_signature.is_empty()
                || rotation.old_key_signature.len() > 256
            {
                return Err(invalid("invalid key rotation"));
            }
        }

        let _guard = self.register_lock.lock().await;
        let key = self
            .store
            .get_key(&request.instance_id)
            .await
            .map_err(|err| Status::internal(err.to_string()))?;
        // Administrators register without becoming the owner (they may act on any instance).
        let caller_owner = caller
            .filter(|peer| !peer.is_privileged())
            .map(|peer| peer.owner.clone());
        let mut pinned = RegisteredInstance {
            proxy_url: proxy_url.to_string(),
            device_pubkey: request.device_pubkey.clone(),
            fingerprint: key.fingerprint.clone(),
            backing: backing_as_str(key.backing).to_owned(),
            owner: caller_owner.clone(),
        };
        if let Some(existing) = self.registry.get(&request.instance_id) {
            if !may_use_instance(policy, caller, existing.owner.as_deref()) {
                warn!(
                    "Refused registering instance {} for another user",
                    request.instance_id
                );
                return Err(Status::permission_denied(
                    "the instance is registered by another user",
                ));
            }
            pinned.owner = existing.owner.clone().or(caller_owner);
            if existing.proxy_url != pinned.proxy_url
                || existing.device_pubkey != pinned.device_pubkey
            {
                warn!(
                    "Refused re-pinning instance {} to another proxy URL or device key",
                    request.instance_id
                );
                return Err(Status::failed_precondition(
                    "the instance is already registered with another proxy URL or device key",
                ));
            }
            if request.rotation.is_none() && existing == pinned {
                return Ok(registered(&key.fingerprint, key.backing));
            }
            let unowned_pinned = RegisteredInstance {
                owner: None,
                ..pinned.clone()
            };
            if request.rotation.is_none()
                && existing.owner.is_none()
                && pinned.owner.is_some()
                && unowned_pinned == existing
            {
                // A record from before owners were kept: the caller claims it.
                self.registry
                    .record(&request.instance_id, pinned)
                    .map_err(Status::resource_exhausted)?;
                return Ok(registered(&key.fingerprint, key.backing));
            }
        }

        let outcome = match request.rotation {
            Some(HardwareKeyRotation {
                nonce,
                old_key_signature,
            }) => {
                register::rotate_to(
                    &proxy_url,
                    &request.device_pubkey,
                    &request.token,
                    &request.instance_id,
                    &*self.store,
                    &nonce,
                    old_key_signature,
                )
                .await
            }
            None => {
                register::register_or_confirm(
                    &proxy_url,
                    &request.device_pubkey,
                    &request.token,
                    &request.instance_id,
                    &*self.store,
                )
                .await
            }
        };
        Ok(match outcome {
            RegisterOutcome::Registered {
                fingerprint,
                backing,
            } => {
                if let Err(err) = self.registry.record(&request.instance_id, pinned) {
                    warn!("Failed to record the hardware key registration: {err}");
                    return Err(Status::resource_exhausted(err));
                }
                info!(
                    "Hardware key {fingerprint} registered for instance {}",
                    request.instance_id
                );
                registered(&fingerprint, backing)
            }
            RegisterOutcome::Conflict(message) => {
                response(RegisterHardwareKeyState::Conflict, message)
            }
            RegisterOutcome::Unsupported(message) => {
                response(RegisterHardwareKeyState::Unsupported, message)
            }
            RegisterOutcome::Deferred(message) => {
                response(RegisterHardwareKeyState::Deferred, message)
            }
        })
    }

    /// The registered instance a monitor or signing request refers to; the proxy URL and device
    /// key, when given, must match the record.
    pub fn known_instance(
        &self,
        instance_id: &str,
        proxy_url: Option<&Url>,
        device_pubkey: Option<&str>,
    ) -> Result<RegisteredInstance, Status> {
        let entry = self.registry.get(instance_id).ok_or_else(|| {
            Status::failed_precondition(
                "the instance is not registered with the XGuard service; register its \
                 hardware key first",
            )
        })?;
        if proxy_url.is_some_and(|url| url.as_str() != entry.proxy_url)
            || device_pubkey.is_some_and(|key| key != entry.device_pubkey)
        {
            warn!("Refused a request for instance {instance_id} with another proxy URL or key");
            return Err(Status::failed_precondition(
                "the proxy URL or device key differs from the instance the service registered",
            ));
        }
        Ok(entry)
    }

    /// The probe set to evaluate for a signed start: the one Core delivered for the location.
    /// The request's probe config is only validated and cross-checked by custom-check id.
    fn probes_for_start(
        &self,
        request: &SignDeviceStartRequest,
    ) -> Result<PostureProbeConfig, Status> {
        let requested = request.probes.as_ref().map(validate_probes).transpose()?;
        let stored = self
            .server_probes
            .get(&request.instance_id, request.location_id)
            .ok_or_else(|| {
                Status::failed_precondition(
                    "the service has no posture configuration from XGuard for this location yet; \
                     register the instance (or connect again) so the service can fetch it",
                )
            })?;
        if let Some(requested) = requested {
            let id = xguard_client_core::posture::custom_checks::canonical_probe_id;
            let known: std::collections::HashSet<String> =
                stored.custom_checks.iter().map(id).collect();
            let unknown = requested
                .custom_checks
                .iter()
                .filter(|check| !known.contains(&id(check)))
                .count();
            if unknown > 0 {
                warn!(
                    "SignDeviceStart for location {} listed {unknown} custom check(s) Core did not \
                     configure; they are not evaluated",
                    request.location_id
                );
            }
        }
        Ok(stored)
    }

    /// Collects the facts (when asked) and signs a posture connect or MFA start over Core's
    /// nonce, for a registered instance.
    pub async fn sign_start(
        &self,
        request: SignDeviceStartRequest,
        facts_source: &dyn FactsSource,
        integrity: PeerIntegrity,
    ) -> Result<SignDeviceStartResponse, Status> {
        validate_instance(&request.instance_id)?;
        let purpose = StartPurpose::from_proto(request.purpose)
            .ok_or_else(|| invalid("only posture connect and MFA start can be signed"))?;
        if !is_server_nonce(&request.nonce) {
            return Err(invalid("the nonce must be the one Core issued"));
        }
        if request.location_id <= 0 {
            return Err(invalid("invalid location ID"));
        }
        let entry = self.known_instance(&request.instance_id, None, None)?;
        let mut facts = if request.collect_facts {
            let probes = self.probes_for_start(&request)?;
            Some(apply_peer_integrity(
                facts_source.collect(probes).await,
                integrity,
            ))
        } else {
            None
        };
        if let Some(ref mut collected) = facts {
            for res in &mut collected.custom_check_results {
                res.matched_detail = None;
            }
        }
        let digest = facts.as_ref().map(facts_digest).unwrap_or_default();
        let signature = sign_start(
            &*self.store,
            &request.instance_id,
            purpose,
            request.location_id,
            &entry.device_pubkey,
            &request.nonce,
            &digest,
        )
        .await
        .map_err(|err| Status::internal(err.to_string()))?;
        Ok(SignDeviceStartResponse {
            facts,
            hardware_signature: Some(signature),
        })
    }
}

fn registered(fingerprint: &str, backing: HardwareKeyBacking) -> RegisterHardwareKeyResponse {
    RegisterHardwareKeyResponse {
        state: RegisterHardwareKeyState::Registered as i32,
        fingerprint: fingerprint.to_owned(),
        backing: backing as i32,
        message: String::new(),
    }
}

fn response(state: RegisterHardwareKeyState, message: String) -> RegisterHardwareKeyResponse {
    RegisterHardwareKeyResponse {
        state: state as i32,
        message,
        ..Default::default()
    }
}
