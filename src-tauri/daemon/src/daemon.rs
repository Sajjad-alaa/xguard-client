#[cfg(all(unix, not(target_os = "macos")))]
use std::os::unix::fs::PermissionsExt;
use std::{
    collections::HashMap,
    future::Future,
    pin::Pin,
    sync::{Arc, Mutex, RwLock},
    time::{Duration, SystemTime},
};
#[cfg(unix)]
use std::{fs, path::Path};

#[cfg(target_os = "linux")]
use nix::unistd::{chown, Group};
#[cfg(unix)]
use tokio::net::UnixListener;
#[cfg(target_os = "linux")]
use tokio::{
    signal::unix::{signal, SignalKind},
    sync::oneshot,
};
use tokio::{sync::mpsc, task::JoinHandle, time::interval};
#[cfg(unix)]
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{
    codegen::tokio_stream::{wrappers::ReceiverStream, Stream},
    transport::Server,
    Code, Response, Status,
};
use tracing::{debug, error, info, info_span, warn, Instrument};
use xguard_client_common::dns_borrow;
use xguard_client_proto::{
    conversions::normalize_allowed_ips,
    xguard::client::v1::{
        desktop_daemon_service_server::{DesktopDaemonService, DesktopDaemonServiceServer},
        ClientIntegrityResponse, CreateInterfaceRequest, DeleteServiceLocationsRequest,
        GetHardwareKeyRequest, HardwareKeyInfo, InterfaceData, ListInterfacesResponse,
        ListPostureMonitorsResponse, ManagedInterfaceData, PostureMonitorRequest,
        ReadInterfaceDataRequest, RegisterHardwareKeyRequest, RegisterHardwareKeyResponse,
        RegisterHardwareKeyState, RemoveInterfaceRequest, SaveServiceLocationsRequest,
        SignDeviceStartRequest, SignDeviceStartResponse, StopPostureMonitorRequest,
    },
};
#[cfg(not(target_os = "macos"))]
use xguard_wireguard_rs::Kernel;
#[cfg(target_os = "macos")]
use xguard_wireguard_rs::Userspace;
use xguard_wireguard_rs::{
    error::WireguardInterfaceError, InterfaceConfiguration, WGApi, WireguardInterfaceApi,
};

#[cfg(windows)]
use crate::named_pipe::{get_named_pipe_server_stream, PIPE_NAME};
#[cfg(any(windows, target_os = "linux"))]
use crate::service_locations::{
    run_reconciler,
    store::{validate_dns, validate_instance_id, Store, StoreError, StoredInstance},
    wake_reconciler, ServiceLocationManager,
};
use url::Url;
use xguard_client_core::posture::{
    hwkey::{HwKeyError, PlatformHwKeyStore},
    monitor::{FactsSource, MonitorOptions, MonitorTarget, Monitors},
};
use xguard_client_proto::xguard::client_types::{
    DevicePostureFacts, HardwareKeyAttestation, PostureProbeConfig,
};

use crate::{
    config::Config,
    hwkey_service::{
        authorize_peer, may_act_on, may_change_machine_network, may_use_instance, peer_integrity,
        HwKeyService, InstanceRegistry, Peer, PeerPolicy, ServerProbes,
    },
    VERSION,
};

/// Starts the service-location reconciler; returns the manager the RPCs use.
#[cfg(any(windows, target_os = "linux"))]
fn start_service_locations() -> (
    Arc<tokio::sync::Mutex<ServiceLocationManager>>,
    JoinHandle<()>,
) {
    let store = Store::new(Store::default_dir());
    info!(
        "Service locations are stored in {}",
        Store::default_dir().display()
    );
    let manager = Arc::new(tokio::sync::Mutex::new(ServiceLocationManager::new(store)));
    let handle = tokio::spawn(run_reconciler(Arc::clone(&manager)));
    (manager, handle)
}

#[cfg(not(any(windows, target_os = "linux")))]
const SERVICE_LOCATIONS_UNSUPPORTED: &str = "Service locations are not supported on this system";

#[cfg(unix)]
pub(super) const DAEMON_SOCKET_PATH: &str = "/var/run/xguard.socket";

#[cfg(target_os = "linux")]
pub(super) const DAEMON_SOCKET_GROUP: &str = "xguard";

#[derive(Debug, thiserror::Error)]
pub enum DaemonError {
    #[error(transparent)]
    WireguardError(#[from] WireguardInterfaceError),
    #[error("Unexpected error: {0}")]
    Unexpected(String),
    #[error(transparent)]
    TransportError(#[from] tonic::transport::Error),
    #[cfg(windows)]
    #[error(transparent)]
    WindowsServiceError(#[from] windows_service::Error),
    #[cfg(windows)]
    #[error(transparent)]
    LogSetupError(#[from] crate::utils::LoggingSetupError),
}

type IfName = String;
#[cfg(not(target_os = "macos"))]
pub(crate) type WG = WGApi<Kernel>;
#[cfg(target_os = "macos")]
pub(crate) type WG = WGApi<Userspace>;

/// Collects posture facts inside the privileged daemon without calling its own gRPC endpoint.
struct DaemonFacts;

impl FactsSource for DaemonFacts {
    fn collect(
        &self,
        probes: PostureProbeConfig,
    ) -> Pin<Box<dyn Future<Output = DevicePostureFacts> + Send + '_>> {
        Box::pin(xguard_client_core::posture::monitor::cached_collect(
            probes,
            |p| async move {
                let (binaries_intact, mismatched) =
                    tokio::task::spawn_blocking(crate::integrity::verify_installed)
                        .await
                        .unwrap_or_else(|err| {
                            warn!("Client integrity check failed: {err}");
                            (None, Vec::new())
                        });
                if binaries_intact == Some(false) {
                    warn!(
                        "XGuard client files do not match the release manifest: {}",
                        mismatched.join(", ")
                    );
                }
                let service_debugger = crate::integrity::service_traced();
                xguard_client_core::posture::collect_with_integrity(
                    &p,
                    Some((binaries_intact, service_debugger)),
                )
                .await
            },
        ))
    }
}

/// Who created each interface or monitor (`None`: created without a known peer, for example
/// in unit tests). See [`may_act_on`].
type Owners<K> = Mutex<HashMap<K, Option<String>>>;

fn owner_of<K: std::hash::Hash + Eq>(owners: &Owners<K>, key: &K) -> Option<Option<String>> {
    owners
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .get(key)
        .cloned()
}

fn set_owner<K: std::hash::Hash + Eq>(owners: &Owners<K>, key: K, owner: Option<String>) {
    owners
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .insert(key, owner);
}

fn remove_owner<K: std::hash::Hash + Eq>(owners: &Owners<K>, key: &K) {
    owners
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .remove(key);
}

/// Whether a tunnel routes (at least) half of the IPv4 space or 1/16 of the IPv6 space. This
/// covers `0.0.0.0/0` and `::/0` and the split-default variants (`0.0.0.0/1` +
/// `128.0.0.0/1`, four `/2`s, ...), which capture the machine's traffic just the same.
pub(crate) fn captures_default_route(config: &InterfaceConfiguration) -> bool {
    use std::net::IpAddr;
    let mut v4: u64 = 0;
    let mut v6: u128 = 0;
    let mut seen = std::collections::HashSet::new();
    for mask in config.peers.iter().flat_map(|peer| &peer.allowed_ips) {
        if !seen.insert((mask.address, mask.cidr)) {
            continue;
        }
        match mask.address {
            IpAddr::V4(_) => {
                let host_bits = 32u32.saturating_sub(u32::from(mask.cidr.min(32)));
                v4 = v4.saturating_add(1u64 << host_bits);
            }
            IpAddr::V6(_) => {
                let host_bits = 128u32.saturating_sub(u32::from(mask.cidr.min(128)));
                v6 = v6.saturating_add(if host_bits >= 128 {
                    u128::MAX
                } else {
                    1u128 << host_bits
                });
            }
        }
    }
    v4 >= 1u64 << 31 || v6 >= 1u128 << 124
}

pub(crate) struct DaemonService {
    // Map of running `WGApi`s; key is interface name.
    wgapis: Arc<RwLock<HashMap<IfName, WG>>>,
    /// The account that created each interface.
    interface_owners: Owners<IfName>,
    /// The account that started each posture monitor.
    monitor_owners: Owners<(String, i64)>,
    stats_period: Duration,
    stat_tasks: Arc<Mutex<HashMap<IfName, JoinHandle<()>>>>,
    /// Service-location tunnels, kept apart from the app's tunnels.
    #[cfg(any(windows, target_os = "linux"))]
    service_locations: Option<Arc<tokio::sync::Mutex<ServiceLocationManager>>>,
    /// Continuous device posture: one scan loop per connected posture-checked location.
    posture: Arc<Monitors>,
    /// Hardware-bound P-256 device identity store.
    hwkey: Arc<PlatformHwKeyStore>,
    /// Registration, signing and the record of registered instances.
    keys: Arc<HwKeyService>,
    /// How callers of the sensitive RPCs are checked.
    peer_policy: PeerPolicy,
    /// The release manifest (empty in development builds).
    manifest: Arc<Vec<(String, String)>>,
}

impl Default for DaemonService {
    fn default() -> Self {
        Self::with_key_dir(
            Duration::default(),
            xguard_client_core::posture::hwkey::daemon_key_dir(),
        )
    }
}

impl DaemonService {
    #[must_use]
    pub fn new(config: &Config) -> Self {
        Self::with_key_dir(
            Duration::from_secs(config.stats_period),
            xguard_client_core::posture::hwkey::daemon_key_dir(),
        )
    }

    /// A service whose keys and instance record live in `dir`.
    #[must_use]
    pub(crate) fn with_key_dir(stats_period: Duration, dir: std::path::PathBuf) -> Self {
        let hwkey = Arc::new(PlatformHwKeyStore::open_in(dir.clone()));
        let registry = Arc::new(InstanceRegistry::open(&dir));
        let server_probes = Arc::new(ServerProbes::default());
        let sink_probes = Arc::clone(&server_probes);
        Self {
            wgapis: Arc::new(RwLock::new(HashMap::new())),
            interface_owners: Mutex::new(HashMap::new()),
            monitor_owners: Mutex::new(HashMap::new()),
            stats_period,
            stat_tasks: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(any(windows, target_os = "linux"))]
            service_locations: None,
            posture: Arc::new(
                Monitors::new_with_signer(
                    Arc::new(DaemonFacts),
                    MonitorOptions::default(),
                    Some(hwkey.clone()),
                )
                .with_probe_sink(Arc::new(move |instance, location, probes| {
                    sink_probes.record_location(instance, location, probes);
                })),
            ),
            keys: Arc::new(HwKeyService::new(
                Arc::clone(&hwkey),
                registry,
                server_probes,
            )),
            hwkey,
            peer_policy: PeerPolicy::Trusted,
            manifest: Arc::new(crate::integrity::manifest()),
        }
    }

    /// Checks the callers of the sensitive RPCs against the socket's peer credentials.
    #[must_use]
    pub(crate) fn with_peer_policy(mut self, policy: PeerPolicy) -> Self {
        self.peer_policy = policy;
        self
    }

    fn authorize<T>(&self, request: &tonic::Request<T>, rpc: &str) -> Result<Option<Peer>, Status> {
        authorize_peer(&self.peer_policy, Peer::of(request), &self.manifest, rpc)
    }

    /// The caller may act on an interface or monitor owned by `owner`.
    fn check_owner(
        &self,
        peer: Option<&Peer>,
        owner: Option<&str>,
        rpc: &str,
    ) -> Result<(), Status> {
        if may_act_on(&self.peer_policy, peer, owner) {
            return Ok(());
        }
        warn!(
            "Refused {rpc} from {:?}: owned by another user",
            peer.map(|peer| peer.owner.as_str())
        );
        Err(Status::permission_denied(
            "this belongs to another user; only its owner or an administrator may change it",
        ))
    }

    /// The caller may use a registered instance (see [`may_use_instance`]); unknown instances
    /// are left to the RPC's own checks.
    fn check_instance_owner(
        &self,
        instance_id: &str,
        peer: Option<&Peer>,
        rpc: &str,
    ) -> Result<(), Status> {
        let Some(entry) = self.keys.registry.get(instance_id) else {
            return Ok(());
        };
        if may_use_instance(&self.peer_policy, peer, entry.owner.as_deref()) {
            return Ok(());
        }
        warn!("Refused {rpc} for instance {instance_id}: registered by another user");
        Err(Status::permission_denied(
            "the instance is registered by another user",
        ))
    }

    /// Non-administrators see only what they own.
    fn sees(&self, peer: Option<&Peer>, owner: Option<&str>) -> bool {
        may_act_on(&self.peer_policy, peer, owner)
    }

    /// Administrators, or every caller when peers are not enforced (unit tests).
    fn is_admin_caller(&self, peer: Option<&Peer>) -> bool {
        matches!(self.peer_policy, PeerPolicy::Trusted) || peer.is_some_and(Peer::is_privileged)
    }

    /// Service locations from an unprivileged caller: only for an instance the service
    /// registered and the caller owns, and only exactly what Core configured, which the service
    /// polls from the pinned Edge URL itself with the request's device token.
    #[cfg(any(windows, target_os = "linux"))]
    async fn check_service_locations_from_user(
        &self,
        request: &SaveServiceLocationsRequest,
        instance: &StoredInstance,
        peer: Option<&Peer>,
    ) -> Result<(), Status> {
        let proxy_url = Url::parse(&request.proxy_url)
            .map_err(|_| Status::invalid_argument("invalid proxy URL"))?;
        let entry = self.keys.known_instance(
            &instance.instance_id,
            Some(&proxy_url),
            Some(&request.device_pubkey),
        )?;
        if entry.owner.as_deref() != peer.map(|peer| peer.owner.as_str()) {
            // Unowned records are claimed through RegisterHardwareKey first.
            warn!(
                "Refused service locations for instance {}: not registered by the caller",
                instance.instance_id
            );
            return Err(Status::permission_denied(
                "the instance is not registered by this user",
            ));
        }
        let token = request
            .token
            .as_deref()
            .filter(|token| !token.is_empty())
            .ok_or_else(|| Status::invalid_argument("the device token is required"))?;
        if let Err(err) = self
            .keys
            .refresh_server_probes(&instance.instance_id, token)
            .await
        {
            warn!("Could not fetch the configuration to check service locations: {err}");
        }
        let (server, force_all) = self
            .keys
            .server_probes
            .server_locations(&instance.instance_id)
            .ok_or_else(|| {
                Status::unavailable("the service could not fetch the configuration from XGuard")
            })?;
        instance
            .check_against_server(&server, force_all)
            .map_err(|err| {
                warn!(
                    "Refused service locations for instance {}: {err}",
                    instance.instance_id
                );
                Status::permission_denied(format!(
                    "service locations differ from the server's configuration: {err}"
                ))
            })
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[must_use]
    pub(crate) fn with_service_locations(
        mut self,
        manager: Arc<tokio::sync::Mutex<ServiceLocationManager>>,
    ) -> Self {
        self.service_locations = Some(manager);
        self
    }
}

#[cfg(any(target_os = "linux", windows))]
impl DaemonService {
    fn stop_stat_tasks(&self) {
        match self.stat_tasks.lock() {
            Ok(mut tasks) => {
                for (_, handle) in tasks.drain() {
                    handle.abort();
                }
            }
            Err(err) => error!("Failed to lock statistics tasks during shutdown: {err}"),
        }
    }

    fn remove_interfaces(&self) {
        match self.wgapis.write() {
            Ok(mut wgapis) =>
            {
                #[allow(unused_mut)]
                for (ifname, mut wgapi) in wgapis.drain() {
                    match wgapi.remove_interface() {
                        Ok(()) => info!("Removed WireGuard interface {ifname} during shutdown"),
                        Err(err) => error!(
                            "Failed to remove WireGuard interface {ifname} during shutdown: {err}"
                        ),
                    }
                }
            }
            Err(err) => error!("Failed to lock WireGuard interfaces during shutdown: {err}"),
        }
    }
}

/// Helper function used to perform required configuration steps for a new interface.
///
/// This allows us to roll back interface creation if some configuration step fails.
fn configure_new_interface(
    ifname: &str,
    request: &CreateInterfaceRequest,
    wgapi: &mut WG,
    interface_config: &mut InterfaceConfiguration,
) -> Result<(), Status> {
    configure_interface(ifname, &request.dns, wgapi, interface_config)
}

pub(crate) fn validate_interface_name(name: &str) -> Result<(), Status> {
    if name.is_empty() || name.len() > 15 || !name.is_ascii() {
        return Err(Status::new(
            Code::InvalidArgument,
            "Invalid interface name: must be 1..=15 ASCII characters",
        ));
    }
    if name.starts_with('-')
        || !name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(Status::new(
            Code::InvalidArgument,
            "Invalid interface name: disallowed character or leading '-'",
        ));
    }
    if name.to_ascii_lowercase().starts_with("xgs") {
        return Err(Status::new(
            Code::InvalidArgument,
            "Interface name uses reserved 'xgs' prefix",
        ));
    }
    Ok(())
}

/// Configures a freshly created interface: addresses, peers, routing and DNS. Shared by
/// app-requested tunnels and service locations.
pub(crate) fn configure_interface(
    ifname: &str,
    dns: &Option<String>,
    wgapi: &mut WG,
    interface_config: &mut InterfaceConfiguration,
) -> Result<(), Status> {
    normalize_allowed_ips(interface_config);

    // The WireGuard DNS config value can be a list of IP addresses and domain names, which will
    // be used as DNS servers and search domains respectively.
    debug!("Preparing DNS configuration for interface {ifname}");
    let (dns, search_domains) = dns_borrow(dns);
    debug!(
        "DNS configuration for interface {ifname}: DNS: {dns:?}, Search domains: \
        {search_domains:?}"
    );

    let configure_interface_result = wgapi.configure_interface(interface_config);

    configure_interface_result.map_err(|err| {
        let msg = format!("Failed to configure WireGuard interface {ifname}: {err}");
        error!("{msg}");
        Status::new(Code::Internal, msg)
    })?;

    #[cfg(not(windows))]
    {
        debug!("Configuring interface {ifname} routing");
        wgapi
            .configure_peer_routing(&interface_config.peers)
            .map_err(|err| {
                let msg =
                    format!("Failed to configure routing for WireGuard interface {ifname}: {err}");
                error!("{msg}");
                Status::new(Code::Internal, msg)
            })?;
    }
    if dns.is_empty() {
        debug!(
            "No DNS configuration provided for interface {ifname}, skipping DNS \
                configuration"
        );
    } else {
        debug!(
            "The following DNS servers will be set: {dns:?}, search domains: \
                {search_domains:?}"
        );
        if let Err(err) = wgapi.configure_dns(&dns, &search_domains) {
            #[cfg(not(windows))]
            for peer in &interface_config.peers {
                if let Some(endpoint) = peer.endpoint {
                    let _ = wgapi.remove_endpoint_routing(&endpoint.to_string());
                }
            }
            let msg = format!("Failed to configure DNS for WireGuard interface {ifname}: {err}");
            error!("{msg}");
            return Err(Status::new(Code::Internal, msg));
        }
    }

    Ok(())
}

type InterfaceDataStream = Pin<Box<dyn Stream<Item = Result<InterfaceData, Status>> + Send>>;

pub(crate) fn setup_wgapi(ifname: &str) -> Result<WG, Status> {
    let wgapi = WG::new(ifname).map_err(|err| {
        let msg = format!("Failed to setup WireGuard API for interface {ifname}: {err}");
        error!("{msg}");
        Status::new(Code::Internal, msg)
    })?;

    Ok(wgapi)
}

#[tonic::async_trait]
impl DesktopDaemonService for DaemonService {
    type ReadInterfaceDataStream = InterfaceDataStream;

    #[cfg(any(windows, target_os = "linux"))]
    async fn save_service_locations(
        &self,
        request: tonic::Request<SaveServiceLocationsRequest>,
    ) -> Result<Response<()>, Status> {
        let peer = self.authorize(&request, "SaveServiceLocations")?;
        let request = request.into_inner();
        let instance = StoredInstance::from_request(&request).map_err(|err| {
            warn!("Refused service locations from the app: {err}");
            Status::invalid_argument(err.to_string())
        })?;
        if !self.is_admin_caller(peer.as_ref()) {
            self.check_service_locations_from_user(&request, &instance, peer.as_ref())
                .await?;
        }
        let Some(manager) = &self.service_locations else {
            return Err(Status::unavailable("service locations are not running"));
        };
        let changed = manager.lock().await.save(&instance).map_err(|err| {
            error!("Failed to store service locations: {err}");
            match err {
                StoreError::Io(_) => Status::internal("failed to store service locations"),
                other => Status::invalid_argument(other.to_string()),
            }
        })?;
        if changed {
            info!(
                "Stored {} service location(s) for instance {}",
                instance.locations.len(),
                instance.instance_id
            );
            wake_reconciler();
        }
        Ok(Response::new(()))
    }

    #[cfg(any(windows, target_os = "linux"))]
    async fn delete_service_locations(
        &self,
        request: tonic::Request<DeleteServiceLocationsRequest>,
    ) -> Result<Response<()>, Status> {
        let peer = self.authorize(&request, "DeleteServiceLocations")?;
        let instance_id = validate_instance_id(&request.into_inner().instance_id)
            .map_err(|err| Status::invalid_argument(err.to_string()))?;
        // The owner may always remove its instance's service locations (and so stop stale
        // always-on tunnels); records from before owners were kept, by any authorized caller.
        self.check_instance_owner(&instance_id, peer.as_ref(), "DeleteServiceLocations")?;
        let Some(manager) = &self.service_locations else {
            return Ok(Response::new(()));
        };
        let removed = manager
            .lock()
            .await
            .store()
            .delete(&instance_id)
            .map_err(|err| {
                error!("Failed to delete service locations: {err}");
                Status::internal("failed to delete service locations")
            })?;
        if removed {
            info!("Removed the service locations of instance {instance_id}");
            wake_reconciler();
        }
        Ok(Response::new(()))
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    async fn save_service_locations(
        &self,
        _request: tonic::Request<SaveServiceLocationsRequest>,
    ) -> Result<Response<()>, Status> {
        Err(Status::unimplemented(SERVICE_LOCATIONS_UNSUPPORTED))
    }

    #[cfg(not(any(windows, target_os = "linux")))]
    async fn delete_service_locations(
        &self,
        _request: tonic::Request<DeleteServiceLocationsRequest>,
    ) -> Result<Response<()>, Status> {
        Ok(Response::new(()))
    }

    async fn create_interface(
        &self,
        request: tonic::Request<CreateInterfaceRequest>,
    ) -> Result<Response<()>, Status> {
        let peer = self.authorize(&request, "CreateInterface")?;
        debug!("Received a request to create a new interface");
        let request = request.into_inner();
        let mut config: InterfaceConfiguration = request
            .config
            .clone()
            .ok_or(Status::new(
                Code::InvalidArgument,
                "Missing interface config in request",
            ))?
            .try_into()
            .inspect_err(|err| error!("Invalid interface config in request: {err}"))?;
        let ifname = config.name.clone();
        validate_interface_name(&ifname)?;
        if let Some(dns) = request.dns.as_deref() {
            validate_dns(dns).map_err(|err| Status::new(Code::InvalidArgument, err.to_string()))?;
        }
        if let Some(mtu) = config.mtu {
            if !(576..=9200).contains(&mtu) {
                return Err(Status::new(
                    Code::InvalidArgument,
                    format!("Invalid MTU {mtu}: expected 576..=9200"),
                ));
            }
        }

        // Machine-wide changes: a full tunnel or system DNS servers. Only administrators and the
        // user at the console may make them (another logged-in user could otherwise redirect the
        // console user's traffic or DNS).
        let mut normalized = config.clone();
        normalize_allowed_ips(&mut normalized);
        let full_tunnel = captures_default_route(&normalized);
        let sets_dns = request
            .dns
            .as_deref()
            .is_some_and(|dns| !dns.trim().is_empty());
        if (full_tunnel || sets_dns)
            && !may_change_machine_network(&self.peer_policy, peer.as_ref())
        {
            warn!(
                "Refused CreateInterface {ifname} from {:?}: full tunnel ({full_tunnel}) or DNS \
                 ({sets_dns}) outside the console session",
                peer.as_ref().map(|peer| peer.owner.as_str())
            );
            return Err(Status::permission_denied(
                "only an administrator or the user at the console may create a tunnel that routes \
                 all traffic or changes DNS",
            ));
        }

        let _span = info_span!("create_interface", interface_name = &ifname).entered();
        // Setup WireGuard API.
        let Ok(mut wgapis_map) = self.wgapis.write() else {
            error!("Failed to acquire read-write lock for WGApis");
            return Err(Status::new(Code::Internal, "read-write lock error"));
        };
        if wgapis_map.contains_key(&ifname) {
            return Err(Status::new(
                Code::AlreadyExists,
                format!("WireGuard interface {ifname} already exists"),
            ));
        }
        let mut wgapi = setup_wgapi(&ifname)?;

        // create new interface
        debug!("Creating new interface {ifname}");
        wgapi.create_interface().map_err(|err| {
            let msg = format!("Failed to create WireGuard interface {ifname}: {err}");
            error!("{msg}");
            Status::new(Code::Internal, msg)
        })?;
        info!("Done creating a new interface {ifname}");

        // attempt to configure new interface
        // remove interface if configuration fails to avoid duplicate interfaces
        match configure_new_interface(&ifname, &request, &mut wgapi, &mut config) {
            Ok(()) => info!("Finished configuring new interface {ifname}"),
            Err(err) => {
                error!("Failed to configure interface {ifname}. Error: {err}");

                debug!("Removing newly created interface {ifname} due to configuration failure");
                wgapi.remove_interface().map_err(|err| {
                    let msg = format!("Failed to remove WireGuard interface {ifname}: {err}");
                    error!("{msg}");
                    Status::new(Code::Internal, msg)
                })?;

                return Err(err);
            }
        }
        wgapis_map.insert(ifname.clone(), wgapi);
        set_owner(
            &self.interface_owners,
            ifname.clone(),
            peer.map(|peer| peer.owner),
        );

        debug!("Finished creating a new interface {ifname}");
        Ok(Response::new(()))
    }

    async fn remove_interface(
        &self,
        request: tonic::Request<RemoveInterfaceRequest>,
    ) -> Result<Response<()>, Status> {
        let peer = self.authorize(&request, "RemoveInterface")?;
        debug!("Received a request to remove an interface");
        let request = request.into_inner();
        let ifname = request.interface_name;
        let _span = info_span!("remove_interface", interface_name = &ifname).entered();
        debug!("Removing interface {ifname}");
        let owner = owner_of(&self.interface_owners, &ifname).flatten();
        self.check_owner(peer.as_ref(), owner.as_deref(), "RemoveInterface")?;

        // The session on this interface ended: stop its posture monitor (quarantined devices
        // keep reporting to lift the quarantine).
        self.posture.interface_removed(&ifname);

        // Stop stats task.
        if let Ok(mut tasks) = self.stat_tasks.lock() {
            if let Some(handle) = tasks.remove(&ifname) {
                info!("Stopping statistics collector task for interface {ifname}");
                handle.abort();
            }
        }

        // `WGApi::remove_interface`` takes `&mut self` under Windows.
        #[allow(unused_mut)]
        let mut wgapi = {
            let Ok(mut wgapis_map) = self.wgapis.write() else {
                error!("Failed to acquire read-write lock for WGApis");
                return Err(Status::new(Code::Internal, "read-write lock error"));
            };
            let Some(wgapi) = wgapis_map.remove(&ifname) else {
                error!("Unknown interface {ifname}");
                return Err(Status::new(Code::Internal, "unknown interface"));
            };
            wgapi
        };
        remove_owner(&self.interface_owners, &ifname);

        #[cfg(not(windows))]
        {
            debug!("Cleaning up interface {ifname} routing");
            // Ignore error as this should not be considered fatal,
            // e.g. endpoint might fail to resolve DNS name.
            if let Err(err) = wgapi.remove_endpoint_routing(&request.endpoint) {
                error!(
                    "Failed to remove routing for endpoint {}: {err}",
                    request.endpoint
                );
            }
        }

        wgapi.remove_interface().map_err(|err| {
            let msg = format!("Failed to remove WireGuard interface {ifname}: {err}");
            error!("{msg}");
            Status::new(Code::Internal, msg)
        })?;

        debug!("Finished removing interface {ifname}");
        Ok(Response::new(()))
    }

    async fn read_interface_data(
        &self,
        request: tonic::Request<ReadInterfaceDataRequest>,
    ) -> Result<Response<Self::ReadInterfaceDataStream>, Status> {
        let peer = self.authorize(&request, "ReadInterfaceData")?;
        let request = request.into_inner();
        let ifname = request.interface_name.clone();
        let owner = owner_of(&self.interface_owners, &ifname).flatten();
        self.check_owner(peer.as_ref(), owner.as_deref(), "ReadInterfaceData")?;
        debug!(
            "Received a request to start a new network usage stats data stream for interface \
            {ifname}"
        );
        let span = info_span!("read_interface_data", interface_name = &ifname);

        let wgapis = Arc::clone(&self.wgapis);
        let mut interval = interval(self.stats_period);
        let (tx, rx) = mpsc::channel(64);

        span.in_scope(|| {
            info!("Spawning statistics collector task for interface {ifname}");
        });
        let handle = tokio::spawn(
            async move {
                // Helper map to track if peer data is actually changing to avoid sending duplicate
                // stats.
                let mut peer_map = HashMap::new();

                loop {
                    // Loop delay
                    interval.tick().await;
                    debug!(
                    "Gathering network usage statistics for client's network activity on {ifname}");
                    let result = {
                        let Ok(wgapis_map) = wgapis.read() else {
                            error!("Failed to acquire read-write lock for WGApis");
                            break;
                        };
                        let Some(wgapi) = wgapis_map.get(&ifname) else {
                            error!("Unknown interface {ifname}");
                            break;
                        };
                        wgapi.read_interface_data()
                    };
                    match result {
                        Ok(mut host) => {
                            let peers = &mut host.peers;
                            for peer in peers.values_mut() {
                                peer.preshared_key = None;
                            }
                            debug!(
                                "Found {} peers configured on WireGuard interface",
                                peers.len()
                            );
                            // Filter out never connected peers.
                            peers.retain(|_, peer| {
                                // Last handshake time-stamp must exist.
                                if let Some(last_hs) = peer.last_handshake {
                                    // ...and not be UNIX epoch.
                                    if last_hs != SystemTime::UNIX_EPOCH
                                        && match peer_map.get(&peer.public_key) {
                                            Some(last_peer) => last_peer != peer,
                                            None => true,
                                        }
                                    {
                                        debug!(
                                            "Peer {} statistics changed; keeping it.",
                                            peer.public_key
                                        );
                                        peer_map.insert(peer.public_key.clone(), peer.clone());
                                        return true;
                                    }
                                }
                                debug!(
                                    "Peer {} statistics didn't change; ignoring it.",
                                    peer.public_key
                                );
                                false
                            });
                            if let Err(err) = tx.send(Ok(host.into())).await {
                                error!(
                                    "Couldn't send network usage stats update for {ifname}: {err}"
                                );
                                break;
                            }
                        }
                        Err(err) => {
                            error!(
                                "Failed to retrieve network usage stats for interface {ifname}: \
                                {err}"
                            );
                            break;
                        }
                    }
                    debug!("Network activity statistics for interface {ifname} sent to the client");
                }
                debug!(
                    "The client has disconnected from the network usage statistics data stream \
                for interface {ifname}, stopping the statistics data collection task."
                );
            }
            .instrument(span),
        );
        if let Ok(mut tasks) = self.stat_tasks.lock() {
            tasks.insert(request.interface_name, handle);
        }

        let output_stream = ReceiverStream::new(rx);
        Ok(Response::new(
            Box::pin(output_stream) as Self::ReadInterfaceDataStream
        ))
    }

    async fn verify_client_integrity(
        &self,
        request: tonic::Request<()>,
    ) -> Result<Response<ClientIntegrityResponse>, Status> {
        self.authorize(&request, "VerifyClientIntegrity")?;
        debug!("Received VerifyClientIntegrity request");
        let (binaries_intact, mismatched) =
            tokio::task::spawn_blocking(crate::integrity::verify_installed)
                .await
                .map_err(|err| Status::internal(format!("integrity check failed: {err}")))?;
        if binaries_intact == Some(false) {
            warn!("XGuard client files do not match the release manifest: {mismatched:?}");
        }
        Ok(Response::new(ClientIntegrityResponse {
            binaries_intact,
            mismatched,
            service_debugger_attached: crate::integrity::service_traced(),
        }))
    }

    async fn list_interfaces(
        &self,
        request: tonic::Request<()>,
    ) -> Result<Response<ListInterfacesResponse>, Status> {
        let peer = self.authorize(&request, "ListInterfaces")?;
        debug!("Received ListInterfaces request");

        // Collect interface names under a brief lock; non-administrators see their own.
        let ifnames = {
            let Ok(wgapis_map) = self.wgapis.read() else {
                error!("Failed to acquire read lock for WGApis");
                return Err(Status::new(Code::Internal, "read lock error"));
            };
            wgapis_map.keys().cloned().collect::<Vec<_>>()
        };
        let ifnames: Vec<_> = ifnames
            .into_iter()
            .filter(|ifname| {
                let owner = owner_of(&self.interface_owners, ifname).flatten();
                self.sees(peer.as_ref(), owner.as_deref())
            })
            .collect();

        // Read each interface's data, acquiring and releasing the lock per interface
        // so that write operations (create/remove) can interleave.
        let mut interfaces = Vec::with_capacity(ifnames.len());
        for ifname in &ifnames {
            let data = {
                let Ok(wgapis_map) = self.wgapis.read() else {
                    error!("Failed to acquire read lock for WGApis");
                    return Err(Status::new(Code::Internal, "read lock error"));
                };
                if let Some(wgapi) = wgapis_map.get(ifname) {
                    match wgapi.read_interface_data() {
                        Ok(mut host) => {
                            for peer in host.peers.values_mut() {
                                peer.preshared_key = None;
                            }
                            debug!("ListInterfaces: returning data for {ifname}");
                            Some(host.into())
                        }
                        Err(err) => {
                            error!("ListInterfaces: failed to read data for {ifname}: {err}");
                            None
                        }
                    }
                } else {
                    debug!("ListInterfaces: interface {ifname} removed since snapshot");
                    None
                }
            };
            interfaces.push(ManagedInterfaceData {
                interface_name: ifname.clone(),
                data,
            });
        }
        debug!(
            "ListInterfaces: returning {} managed interface(s)",
            interfaces.len()
        );
        Ok(Response::new(ListInterfacesResponse { interfaces }))
    }

    async fn start_posture_monitor(
        &self,
        request: tonic::Request<PostureMonitorRequest>,
    ) -> Result<Response<()>, Status> {
        let peer = self.authorize(&request, "StartPostureMonitor")?;
        let target = posture_target(request.into_inner())?;
        let key = (target.instance_id.clone(), target.location_id);
        // Replacing a running monitor stops it: only its owner (or an administrator) may.
        if let Some(owner) = owner_of(&self.monitor_owners, &key) {
            self.check_owner(peer.as_ref(), owner.as_deref(), "StartPostureMonitor")?;
        }
        // Only instances the service registered itself, at the URL and with the device key it
        // registered; an unknown instance is registered first (with Core's confirmation).
        if self
            .keys
            .known_instance(
                &target.instance_id,
                Some(&target.proxy_url),
                Some(&target.pubkey),
            )
            .is_err()
        {
            let response = self
                .keys
                .register(
                    RegisterHardwareKeyRequest {
                        instance_id: target.instance_id.clone(),
                        proxy_url: target.proxy_url.to_string(),
                        device_pubkey: target.pubkey.clone(),
                        token: target.token.clone(),
                        rotation: None,
                    },
                    &self.peer_policy,
                    peer.as_ref(),
                )
                .await?;
            if response.state != RegisterHardwareKeyState::Registered as i32 {
                warn!(
                    "Refused a posture monitor for an instance the service could not register: {}",
                    response.message
                );
                return Err(Status::failed_precondition(format!(
                    "the instance is not registered with the XGuard service: {}",
                    response.message
                )));
            }
            self.keys.known_instance(
                &target.instance_id,
                Some(&target.proxy_url),
                Some(&target.pubkey),
            )?;
        }
        self.check_instance_owner(&target.instance_id, peer.as_ref(), "StartPostureMonitor")?;
        // Evaluate only what Core configured for this location: the config the service polled
        // from the pinned Edge URL or received with a challenge, never the caller's.
        let mut target = target;
        if self
            .keys
            .server_probes
            .get(&target.instance_id, target.location_id)
            .is_none()
        {
            if let Err(err) = self
                .keys
                .refresh_server_probes(&target.instance_id, &target.token)
                .await
            {
                debug!("Could not fetch the posture configuration from Edge: {err}");
            }
        }
        // Without a stored config the monitor starts empty; Core sends the location's probes
        // with the first challenge, before the first scan.
        target.probes = self
            .keys
            .server_probes
            .get(&target.instance_id, target.location_id)
            .unwrap_or_default();
        let location = target.location_name.clone();
        self.posture.start(target).map_err(|err| {
            warn!("Refused a posture monitor request from the app: {err}");
            Status::invalid_argument(err)
        })?;
        {
            let running: std::collections::HashSet<(String, i64)> = self
                .posture
                .list()
                .into_iter()
                .map(|status| (status.instance_id, status.location_id))
                .collect();
            let mut owners = self
                .monitor_owners
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            owners.retain(|key, _| running.contains(key));
            owners.insert(key, peer.map(|peer| peer.owner));
        }
        info!("Started continuous posture monitoring for location {location}");
        Ok(Response::new(()))
    }

    async fn stop_posture_monitor(
        &self,
        request: tonic::Request<StopPostureMonitorRequest>,
    ) -> Result<Response<()>, Status> {
        let peer = self.authorize(&request, "StopPostureMonitor")?;
        let request = request.into_inner();
        let key = (request.instance_id.clone(), request.location_id);
        match owner_of(&self.monitor_owners, &key) {
            Some(owner) => {
                self.check_owner(peer.as_ref(), owner.as_deref(), "StopPostureMonitor")?;
            }
            // A running monitor without a recorded owner: only an administrator may stop it.
            None if self
                .posture
                .list()
                .iter()
                .any(|status| status.instance_id == key.0 && status.location_id == key.1) =>
            {
                self.check_owner(peer.as_ref(), None, "StopPostureMonitor")?;
            }
            None => {}
        }
        remove_owner(&self.monitor_owners, &key);
        if self.posture.stop(&request.instance_id, request.location_id) {
            info!(
                "Stopped continuous posture monitoring for location {}",
                request.location_id
            );
        }
        Ok(Response::new(()))
    }

    async fn list_posture_monitors(
        &self,
        request: tonic::Request<()>,
    ) -> Result<Response<ListPostureMonitorsResponse>, Status> {
        let peer = self.authorize(&request, "ListPostureMonitors")?;
        let monitors = self
            .posture
            .list()
            .into_iter()
            .filter(|status| {
                let key = (status.instance_id.clone(), status.location_id);
                let owner = owner_of(&self.monitor_owners, &key).flatten();
                self.sees(peer.as_ref(), owner.as_deref())
            })
            .collect();
        Ok(Response::new(ListPostureMonitorsResponse { monitors }))
    }

    async fn get_hardware_key(
        &self,
        request: tonic::Request<GetHardwareKeyRequest>,
    ) -> Result<Response<HardwareKeyInfo>, Status> {
        self.authorize(&request, "GetHardwareKey")?;
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        let instance_id = request.into_inner().instance_id;
        let hwkey = Arc::clone(&self.hwkey);
        let key = tokio::task::spawn_blocking(move || hwkey.get_key_sync(&instance_id))
            .await
            .map_err(|err| Status::internal(format!("hwkey worker failed: {err}")))?
            .map_err(map_hwkey_status)?;
        Ok(Response::new(HardwareKeyInfo {
            public_key_spki_b64: BASE64.encode(&key.spki_der),
            fingerprint: key.fingerprint,
            backing: key.backing as i32,
            attestation: key.attestation.map(|att| HardwareKeyAttestation {
                format: att.format,
                certificate_chain_b64: att.certificate_chain_b64,
                attestation_object_b64: att.attestation_object_b64,
            }),
        }))
    }

    async fn register_hardware_key(
        &self,
        request: tonic::Request<RegisterHardwareKeyRequest>,
    ) -> Result<Response<RegisterHardwareKeyResponse>, Status> {
        let peer = self.authorize(&request, "RegisterHardwareKey")?;
        let request = request.into_inner();
        let (instance_id, token) = (request.instance_id.clone(), request.token.clone());
        let response = self
            .keys
            .register(request, &self.peer_policy, peer.as_ref())
            .await?;
        if response.state == RegisterHardwareKeyState::Registered as i32 {
            // The app registers before every signed start: fetch the location probe configs
            // the service will evaluate (reused for 30 seconds).
            if let Err(err) = self.keys.refresh_server_probes(&instance_id, &token).await {
                warn!("Could not fetch the posture configuration of instance {instance_id}: {err}");
            }
        }
        Ok(Response::new(response))
    }

    async fn sign_device_start(
        &self,
        request: tonic::Request<SignDeviceStartRequest>,
    ) -> Result<Response<SignDeviceStartResponse>, Status> {
        let peer = self.authorize(&request, "SignDeviceStart")?;
        self.check_instance_owner(
            &request.get_ref().instance_id,
            peer.as_ref(),
            "SignDeviceStart",
        )?;
        let manifest = Arc::clone(&self.manifest);
        let integrity =
            tokio::task::spawn_blocking(move || peer_integrity(peer.as_ref(), &manifest))
                .await
                .unwrap_or_default();
        self.keys
            .sign_start(request.into_inner(), &DaemonFacts, integrity)
            .await
            .map(Response::new)
    }
}

fn map_hwkey_status(err: HwKeyError) -> Status {
    match err {
        HwKeyError::InvalidInstanceId | HwKeyError::DisallowedPayload => {
            Status::invalid_argument(err.to_string())
        }
        other => Status::internal(other.to_string()),
    }
}

/// Converts and validates a monitor request from the app. The token is never logged.
fn posture_target(request: PostureMonitorRequest) -> Result<MonitorTarget, Status> {
    let proxy_url = Url::parse(&request.proxy_url)
        .map_err(|_| Status::invalid_argument("invalid proxy URL"))?;
    let mut target = MonitorTarget {
        instance_id: request.instance_id,
        location_id: request.location_id,
        location_name: request.location_name,
        proxy_url,
        pubkey: request.device_pubkey,
        token: request.token,
        interface_name: request.interface_name,
        probes: request.probes.unwrap_or_default(),
    };
    target.validate().map_err(Status::invalid_argument)?;
    target.probes = xguard_client_core::posture::probe_store::sanitize(&target.probes);
    Ok(target)
}

#[cfg(unix)]
pub async fn run_server(config: Config) -> anyhow::Result<()> {
    debug!("Starting XGuard interface management daemon");

    #[cfg(target_os = "linux")]
    let mut interrupt = signal(SignalKind::interrupt())?;
    #[cfg(target_os = "linux")]
    let mut terminate = signal(SignalKind::terminate())?;

    // Remove existing socket if it exists
    if Path::new(DAEMON_SOCKET_PATH).exists() {
        debug!("Removing existing socket file at {DAEMON_SOCKET_PATH}");
        fs::remove_file(DAEMON_SOCKET_PATH)?;
    }

    debug!("Binding socket file at {DAEMON_SOCKET_PATH}");
    let uds = UnixListener::bind(DAEMON_SOCKET_PATH)?;

    #[cfg(target_os = "linux")]
    {
        // change owner group for socket file
        // get the group ID by name
        let group = Group::from_name(DAEMON_SOCKET_GROUP)?.ok_or_else(|| {
            error!("Group '{DAEMON_SOCKET_GROUP}' not found");
            crate::Error::Internal(format!("Group '{DAEMON_SOCKET_GROUP}' not found"))
        })?;

        // change ownership - keep current user, change group
        debug!(
            "Changing owner group of socket file at {DAEMON_SOCKET_PATH} to group \
            {DAEMON_SOCKET_GROUP}"
        );
        chown(DAEMON_SOCKET_PATH, None, Some(group.gid))?;

        // Set socket permissions to allow client access
        // 0o660 allows read/write for owner and group only
        debug!("Setting permissions for socket file at {DAEMON_SOCKET_PATH} to 0x660");
        fs::set_permissions(DAEMON_SOCKET_PATH, fs::Permissions::from_mode(0o660))?;
    }

    #[cfg(target_os = "linux")]
    let (service_locations, reconciler) = start_service_locations();
    #[cfg(target_os = "linux")]
    let daemon_service = Arc::new(
        DaemonService::new(&config)
            .with_service_locations(Arc::clone(&service_locations))
            .with_peer_policy(PeerPolicy::Enforce {
                group_gid: Group::from_name(DAEMON_SOCKET_GROUP)
                    .ok()
                    .flatten()
                    .map(|group| group.gid.as_raw()),
            }),
    );
    #[cfg(not(target_os = "linux"))]
    let daemon_service = Arc::new(DaemonService::new(&config));

    let uds_stream = UnixListenerStream::new(uds);

    info!("XGuard daemon version {VERSION} started, listening on socket {DAEMON_SOCKET_PATH}",);
    debug!("XGuard daemon configuration: {config:?}");

    let server = Server::builder()
        .trace_fn(|_| tracing::info_span!("xguard_client_service"))
        .add_service(DesktopDaemonServiceServer::from_arc(Arc::clone(
            &daemon_service,
        )));

    #[cfg(target_os = "linux")]
    {
        enum ShutdownReason {
            Signal,
            Server(Result<(), tonic::transport::Error>),
        }

        let (shutdown_tx, shutdown_rx) = oneshot::channel();
        let server = server.serve_with_incoming_shutdown(uds_stream, async {
            let _ = shutdown_rx.await;
        });
        tokio::pin!(server);

        let reason = tokio::select! {
            _ = interrupt.recv() => {
                info!("Received SIGINT, stopping XGuard daemon");
                ShutdownReason::Signal
            }
            _ = terminate.recv() => {
                info!("Received SIGTERM, stopping XGuard daemon");
                ShutdownReason::Signal
            }
            result = &mut server => ShutdownReason::Server(result),
        };

        // close statistics streams so they do not hold up graceful server shutdown
        daemon_service.stop_stat_tasks();
        let result = match reason {
            ShutdownReason::Server(result) => result,
            _ => {
                let _ = shutdown_tx.send(());
                server.await
            }
        };
        daemon_service.remove_interfaces();
        reconciler.abort();
        let _ = reconciler.await;
        service_locations.lock().await.shut_down();

        result?;
    }

    #[cfg(not(target_os = "linux"))]
    server.serve_with_incoming(uds_stream).await?;

    Ok(())
}

#[cfg(windows)]
pub(crate) async fn run_server(
    config: Config,
    shutdown_rx: tokio::sync::oneshot::Receiver<()>,
) -> anyhow::Result<()> {
    debug!("Starting XGuard interface management daemon");

    let stream = get_named_pipe_server_stream();
    let (service_locations, reconciler) = start_service_locations();
    let daemon_service = Arc::new(
        DaemonService::new(&config)
            .with_service_locations(Arc::clone(&service_locations))
            .with_peer_policy(PeerPolicy::Enforce { group_gid: None }),
    );

    info!("XGuard daemon version {VERSION} started, listening on named pipe {PIPE_NAME}");
    debug!("XGuard daemon configuration: {config:?}");

    let server_result = Server::builder()
        .trace_fn(|_| tracing::info_span!("xguard_client_service"))
        .add_service(DesktopDaemonServiceServer::from_arc(Arc::clone(
            &daemon_service,
        )))
        .serve_with_incoming_shutdown(stream, async {
            let _ = shutdown_rx.await;
        })
        .await;

    daemon_service.stop_stat_tasks();
    daemon_service.remove_interfaces();
    reconciler.abort();
    let _ = reconciler.await;
    service_locations.lock().await.shut_down();

    server_result?;
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    fn posture_request(proxy_url: &str) -> PostureMonitorRequest {
        PostureMonitorRequest {
            instance_id: INSTANCE.into(),
            location_id: 3,
            location_name: "Office".into(),
            proxy_url: proxy_url.into(),
            device_pubkey: "device-public-key".into(),
            token: "polling-token".into(),
            interface_name: "xg0".into(),
            probes: None,
        }
    }

    #[tokio::test]
    async fn test_posture_monitor_rpcs() {
        let dir = tempfile::tempdir().unwrap();
        let service = DaemonService::with_key_dir(Duration::default(), dir.path().to_path_buf());
        pin(&service, "http://127.0.0.1:9");
        // Only HTTPS (or HTTP to loopback), and a token.
        let mut oversized_probes = posture_request("https://edge.example.com");
        oversized_probes.probes = Some(PostureProbeConfig {
            forbidden_processes: (0..513).map(|i| format!("p{i}")).collect(),
            trusted_root_sha256: vec![],
            ..Default::default()
        });
        for request in [
            posture_request("http://edge.example.com"),
            posture_request("not a url"),
            PostureMonitorRequest {
                token: String::new(),
                ..posture_request("https://edge.example.com")
            },
            oversized_probes,
        ] {
            let status = service
                .start_posture_monitor(tonic::Request::new(request))
                .await
                .unwrap_err();
            assert_eq!(status.code(), Code::InvalidArgument);
        }
        // Port 9 on loopback: nothing listens, the monitor keeps retrying.
        service
            .start_posture_monitor(tonic::Request::new(posture_request("http://127.0.0.1:9")))
            .await
            .unwrap();
        let list = service
            .list_posture_monitors(tonic::Request::new(()))
            .await
            .unwrap()
            .into_inner()
            .monitors;
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].location_id, 3);
        assert_eq!(list[0].location_name, "Office");
        // The token never leaves the service.
        assert!(!format!("{list:?}").contains("polling-token"));
        // Removing the interface stops the monitor.
        service.posture.interface_removed("xg0");
        assert!(service
            .list_posture_monitors(tonic::Request::new(()))
            .await
            .unwrap()
            .into_inner()
            .monitors
            .is_empty());
        service
            .start_posture_monitor(tonic::Request::new(posture_request("http://127.0.0.1:9")))
            .await
            .unwrap();
        service
            .stop_posture_monitor(tonic::Request::new(StopPostureMonitorRequest {
                instance_id: "0b0c3a52-3c27-4d4e-9a0c-3a8b7f1e2d11".into(),
                location_id: 3,
            }))
            .await
            .unwrap();
        assert!(service.posture.list().is_empty());
    }

    #[tokio::test]
    async fn test_stopping_stat_tasks_closes_streams() {
        let service = DaemonService::default();
        let mut receivers = Vec::new();
        for ifname in ["wg0", "wg1"] {
            let (tx, rx) = mpsc::channel::<()>(1);
            let handle = tokio::spawn(async move {
                tx.closed().await;
            });
            service
                .stat_tasks
                .lock()
                .unwrap()
                .insert(ifname.to_string(), handle);
            receivers.push(rx);
        }

        service.stop_stat_tasks();

        assert!(service.stat_tasks.lock().unwrap().is_empty());
        for mut rx in receivers {
            assert_eq!(
                tokio::time::timeout(Duration::from_secs(1), rx.recv())
                    .await
                    .expect("statistics stream remained open"),
                None
            );
        }
    }

    #[test]
    fn test_validate_interface_name() {
        assert!(validate_interface_name("wg0").is_ok());
        assert!(validate_interface_name("xguard_main-1").is_ok());
        assert!(validate_interface_name("").is_err());
        assert!(validate_interface_name("-wg0").is_err());
        assert!(validate_interface_name("xgs0").is_err());
        assert!(validate_interface_name("XGS_test").is_err());
        assert!(validate_interface_name("too_long_ifname12").is_err());
        assert!(validate_interface_name("wg 0").is_err());
    }

    const INSTANCE: &str = "0b0c3a52-3c27-4d4e-9a0c-3a8b7f1e2d11";

    fn pin(service: &DaemonService, proxy_url: &str) -> String {
        let key = service.hwkey.get_key_sync(INSTANCE).unwrap();
        service
            .keys
            .registry
            .record(
                INSTANCE,
                crate::hwkey_service::RegisteredInstance {
                    proxy_url: Url::parse(proxy_url).unwrap().to_string(),
                    device_pubkey: "device-public-key".into(),
                    fingerprint: key.fingerprint.clone(),
                    backing: "software".into(),
                    owner: None,
                },
            )
            .unwrap();
        key.fingerprint
    }

    struct FakeFacts;
    impl FactsSource for FakeFacts {
        fn collect(
            &self,
            probes: PostureProbeConfig,
        ) -> Pin<Box<dyn Future<Output = DevicePostureFacts> + Send + '_>> {
            Box::pin(async move {
                DevicePostureFacts {
                    client_version: "2.2.0".into(),
                    disk_encrypted: Some(true),
                    debugger_attached: Some(false),
                    process_watchlist_digest: Some(probes.forbidden_processes.join(",")),
                    ..Default::default()
                }
            })
        }
    }

    fn verify(spki: &[u8], message: &[u8], signature_b64: &str) {
        use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
        let der = BASE64.decode(signature_b64).unwrap();
        ring::signature::UnparsedPublicKey::new(
            &ring::signature::ECDSA_P256_SHA256_ASN1,
            &spki[26..],
        )
        .verify(message, &der)
        .expect("signature over the service-built message");
    }

    #[tokio::test]
    async fn sign_device_start_refuses_arbitrary_payloads() {
        use xguard_client_proto::xguard::client_types::HardwareKeySignaturePurpose as Purpose;
        let dir = tempfile::tempdir().unwrap();
        let service = DaemonService::with_key_dir(Duration::default(), dir.path().to_path_buf());
        let request = |purpose: Purpose, nonce: &str, location_id| SignDeviceStartRequest {
            instance_id: INSTANCE.into(),
            location_id,
            purpose: purpose as i32,
            nonce: nonce.into(),
            collect_facts: false,
            probes: None,
        };
        let nonce = "a".repeat(64);
        // Unknown instance: nothing is signed.
        let err = service
            .sign_device_start(tonic::Request::new(request(Purpose::MfaStart, &nonce, 3)))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::FailedPrecondition);
        pin(&service, "https://edge.example.com");
        // Only connect / MFA start, only a Core nonce, only a real location. There is no way to
        // pass a message, a timestamp or facts.
        for bad in [
            request(Purpose::KeyRotate, &nonce, 3),
            request(Purpose::Unspecified, &nonce, 3),
            request(
                Purpose::MfaStart,
                "xguard-posture-report-v1\n1\npk\nnonce\n1\ndig",
                3,
            ),
            request(Purpose::MfaStart, "client-chosen-nonce-1234567890", 3),
            request(Purpose::MfaStart, &"A".repeat(64), 3),
            request(Purpose::MfaStart, &nonce, 0),
        ] {
            let err = service
                .sign_device_start(tonic::Request::new(bad))
                .await
                .unwrap_err();
            assert_eq!(err.code(), Code::InvalidArgument);
        }
        // Without facts: an MFA start over an empty digest, with the registered device key.
        let response = service
            .sign_device_start(tonic::Request::new(request(Purpose::MfaStart, &nonce, 3)))
            .await
            .unwrap()
            .into_inner();
        assert!(response.facts.is_none());
        let sig = response.hardware_signature.unwrap();
        assert_eq!(sig.nonce, nonce);
        assert_eq!(sig.timestamp, 0);
        let key = service.hwkey.get_key_sync(INSTANCE).unwrap();
        verify(
            &key.spki_der,
            &xguard_client_core::posture::hwkey::mfa_start_message(
                3,
                "device-public-key",
                &nonce,
                "",
            ),
            &sig.signature,
        );
        // The old generic RPC is gone from the service definition entirely; the key store still
        // refuses anything that is not a canonical message.
        assert!(matches!(
            service.hwkey.sign_sync(INSTANCE, b"evil-oracle-message\n"),
            Err(HwKeyError::DisallowedPayload)
        ));
    }

    #[tokio::test]
    async fn sign_start_signs_the_facts_the_service_collected() {
        use xguard_client_proto::xguard::client_types::HardwareKeySignaturePurpose as Purpose;
        let dir = tempfile::tempdir().unwrap();
        let service = DaemonService::with_key_dir(Duration::default(), dir.path().to_path_buf());
        pin(&service, "https://edge.example.com");
        // The config Core delivered for location 4 (with a challenge).
        service.keys.server_probes.record_location(
            INSTANCE,
            4,
            &PostureProbeConfig {
                forbidden_processes: vec!["NGROK".into()],
                ..Default::default()
            },
        );
        let nonce = "b".repeat(64);
        let response = service
            .keys
            .sign_start(
                SignDeviceStartRequest {
                    instance_id: INSTANCE.into(),
                    location_id: 4,
                    purpose: Purpose::PostureConnect as i32,
                    nonce: nonce.clone(),
                    collect_facts: true,
                    // The caller's config is never evaluated.
                    probes: Some(PostureProbeConfig {
                        forbidden_processes: vec!["caller-chosen".into()],
                        trusted_root_sha256: vec![],
                        ..Default::default()
                    }),
                },
                &FakeFacts,
                crate::hwkey_service::PeerIntegrity {
                    executable_ok: Some(false),
                    traced: Some(true),
                },
            )
            .await
            .unwrap();
        let facts = response.facts.unwrap();
        // Probe inputs are sanitized; a modified or traced caller shows in the facts.
        assert_eq!(facts.process_watchlist_digest.as_deref(), Some("ngrok"));
        assert_eq!(facts.client_integrity_ok, Some(false));
        assert_eq!(facts.debugger_attached, Some(true));
        let key = service.hwkey.get_key_sync(INSTANCE).unwrap();
        verify(
            &key.spki_der,
            &xguard_client_core::posture::hwkey::connect_message(
                4,
                "device-public-key",
                &nonce,
                &xguard_client_core::posture::monitor::facts_digest(&facts),
            ),
            &response.hardware_signature.unwrap().signature,
        );
    }

    /// Attack: a local caller passes its own probe config (a registry value or a file path it
    /// cannot read) to SignDeviceStart and learns the result from the facts the service
    /// collected as SYSTEM / root. The service evaluates only Core's config for the location.
    #[tokio::test]
    async fn sign_device_start_evaluates_only_server_delivered_probes() {
        use wiremock::{
            matchers::{body_partial_json, method, path},
            Mock, MockServer, ResponseTemplate,
        };
        use xguard_client_proto::xguard::client_types::{
            DeviceConfig, DeviceConfigResponse, HardwareKeySignaturePurpose as Purpose,
            PostureCustomCheck, PostureCustomCheckKind,
        };
        let dir = tempfile::tempdir().unwrap();
        let service = DaemonService::with_key_dir(Duration::default(), dir.path().to_path_buf());
        let edge = MockServer::start().await;
        pin(&service, &edge.uri());
        let secret_probe = PostureCustomCheck {
            kind: PostureCustomCheckKind::FileExists as i32,
            path: Some("/root/.ssh/id_ed25519".into()),
            ..Default::default()
        };
        let request = || SignDeviceStartRequest {
            instance_id: INSTANCE.into(),
            location_id: 4,
            purpose: Purpose::PostureConnect as i32,
            nonce: "e".repeat(64),
            collect_facts: true,
            probes: Some(PostureProbeConfig {
                forbidden_processes: vec!["attacker".into()],
                custom_checks: vec![secret_probe.clone()],
                ..Default::default()
            }),
        };
        // Nothing from Core yet: nothing is collected for the caller.
        let err = service
            .sign_device_start(tonic::Request::new(request()))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::FailedPrecondition);

        // The service polls the instance's configuration from the pinned Edge URL itself.
        let config = DeviceConfigResponse {
            configs: vec![
                DeviceConfig {
                    network_id: 4,
                    posture_probes: Some(PostureProbeConfig {
                        forbidden_processes: vec!["frpc".into()],
                        ..Default::default()
                    }),
                    ..Default::default()
                },
                DeviceConfig {
                    network_id: 5,
                    ..Default::default()
                },
            ],
            ..Default::default()
        };
        Mock::given(method("POST"))
            .and(path("/api/v1/poll"))
            .and(body_partial_json(
                serde_json::json!({"token": "polling-token"}),
            ))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "device_config": config })),
            )
            .expect(1)
            .mount(&edge)
            .await;
        service
            .keys
            .refresh_server_probes(INSTANCE, "polling-token")
            .await
            .unwrap();
        // A second refresh within 30 seconds reuses the poll (the mock expects one call).
        service
            .keys
            .refresh_server_probes(INSTANCE, "polling-token")
            .await
            .unwrap();
        assert_eq!(
            service.keys.server_probes.get(INSTANCE, 5),
            Some(PostureProbeConfig::default())
        );

        let response = service
            .keys
            .sign_start(request(), &FakeFacts, Default::default())
            .await
            .unwrap();
        let facts = response.facts.unwrap();
        // Core's watchlist was evaluated, the caller's never.
        assert_eq!(facts.process_watchlist_digest.as_deref(), Some("frpc"));
        assert!(facts.custom_check_results.is_empty());
        assert!(response.hardware_signature.is_some());
        // An unregistered instance is never polled.
        assert!(service
            .keys
            .refresh_server_probes("11111111-2222-3333-4444-555555555555", "t")
            .await
            .is_err());
    }

    #[tokio::test]
    async fn register_hardware_key_registers_and_pins_the_instance() {
        use wiremock::{
            matchers::{body_partial_json, method, path},
            Mock, MockServer, ResponseTemplate,
        };
        let dir = tempfile::tempdir().unwrap();
        let service = DaemonService::with_key_dir(Duration::default(), dir.path().to_path_buf());
        let key = service.hwkey.get_key_sync(INSTANCE).unwrap();
        let edge = MockServer::start().await;
        Mock::given(method("POST"))
            .and(path("/api/v1/posture/key/challenge"))
            .and(body_partial_json(
                serde_json::json!({"pubkey": "device-public-key"}),
            ))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "nonce": "c".repeat(64), "expires_in_secs": 300,
            })))
            .expect(1)
            .mount(&edge)
            .await;
        Mock::given(method("POST"))
            .and(path("/api/v1/posture/key/register"))
            .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
                "fingerprint": key.fingerprint, "backing": key.backing as i32,
                "attestation_status": 1,
            })))
            .expect(1)
            .mount(&edge)
            .await;
        let request = RegisterHardwareKeyRequest {
            instance_id: INSTANCE.into(),
            proxy_url: edge.uri(),
            device_pubkey: "device-public-key".into(),
            token: "polling-token".into(),
            rotation: None,
        };
        for _ in 0..2 {
            // The second time the service's own record answers, without asking Core.
            let response = service
                .register_hardware_key(tonic::Request::new(request.clone()))
                .await
                .unwrap()
                .into_inner();
            assert_eq!(response.state, RegisterHardwareKeyState::Registered as i32);
            assert_eq!(response.fingerprint, key.fingerprint);
        }
        // The proof was built by the service over Core's nonce.
        let register = edge
            .received_requests()
            .await
            .unwrap()
            .into_iter()
            .find(|r| r.url.path().ends_with("key/register"))
            .unwrap();
        let body: serde_json::Value = serde_json::from_slice(&register.body).unwrap();
        verify(
            &key.spki_der,
            &xguard_client_core::posture::hwkey::register_message(
                "device-public-key",
                &"c".repeat(64),
                key.backing,
                &key.fingerprint,
            ),
            body["proof_signature"].as_str().unwrap(),
        );
        // Persisted (0600) and reloaded.
        let reopened = InstanceRegistry::open(dir.path());
        assert_eq!(
            reopened.get(INSTANCE).unwrap().proxy_url,
            Url::parse(&edge.uri()).unwrap().to_string()
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(dir.path().join("instances.json"))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        // Invalid requests are refused before any network use.
        for bad in [
            RegisterHardwareKeyRequest {
                proxy_url: "http://edge.example.com".into(),
                ..request.clone()
            },
            RegisterHardwareKeyRequest {
                token: String::new(),
                ..request.clone()
            },
            RegisterHardwareKeyRequest {
                instance_id: "../../etc".into(),
                ..request.clone()
            },
            RegisterHardwareKeyRequest {
                rotation: Some(
                    xguard_client_proto::xguard::client::v1::HardwareKeyRotation {
                        nonce: "short".into(),
                        old_key_signature: "sig".into(),
                    },
                ),
                ..request.clone()
            },
        ] {
            let err = service
                .register_hardware_key(tonic::Request::new(bad))
                .await
                .unwrap_err();
            assert_eq!(err.code(), Code::InvalidArgument);
        }
        // A monitor for the pinned instance starts; for another URL (which the service cannot
        // register: nothing listens there) it is refused. Also refuse silent re-pinning of an
        // already-registered instance to a different proxy URL or device key.
        let repin_err = service
            .register_hardware_key(tonic::Request::new(RegisterHardwareKeyRequest {
                proxy_url: "https://evil.example.com".into(),
                ..request.clone()
            }))
            .await
            .unwrap_err();
        assert_eq!(repin_err.code(), Code::FailedPrecondition);

        let monitor = |proxy_url: &str| PostureMonitorRequest {
            proxy_url: proxy_url.into(),
            ..posture_request(proxy_url)
        };
        service
            .start_posture_monitor(tonic::Request::new(monitor(&edge.uri())))
            .await
            .unwrap();
        let err = service
            .start_posture_monitor(tonic::Request::new(monitor("http://127.0.0.1:9")))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::FailedPrecondition);
        service.posture.stop_all();
    }

    #[test]
    fn peer_policy_checks_group_and_running_executable() {
        use crate::hwkey_service::{authorize_admin, authorize_peer};
        let own_pid = i32::try_from(std::process::id()).unwrap();
        let enforce = PeerPolicy::Enforce {
            group_gid: Some(4242),
        };
        let peer = |uid, gid, pid| Some(test_peer(uid, gid, pid));
        // Tests calling the RPCs directly have no peer.
        assert!(authorize_peer(&PeerPolicy::Trusted, None, &[], "Rpc").is_ok());
        // The real socket always has one.
        assert!(authorize_peer(&enforce, None, &[], "Rpc").is_err());
        // Root is allowed.
        assert!(authorize_peer(&enforce, peer(0, 0, None), &[], "Rpc").is_ok());
        // Admin policy requires root / elevated admin.
        assert!(authorize_admin(&enforce, peer(0, 0, None), &[], "AdminRpc").is_ok());
        assert!(authorize_admin(&enforce, peer(1000, 4242, None), &[], "AdminRpc").is_err());
        // Not in the group.
        assert!(authorize_peer(&enforce, peer(1000, 1000, None), &[], "Rpc").is_err());
        // In the group, development build (no manifest).
        assert!(authorize_peer(&enforce, peer(1000, 4242, None), &[], "Rpc").is_ok());
        // Release build: the caller's running executable must be in the manifest.
        let own_hash = crate::integrity::sha256_of_running_exe(own_pid).unwrap();
        let manifest = vec![("xguard-client".to_string(), own_hash)];
        assert!(
            authorize_peer(&enforce, peer(1000, 4242, Some(own_pid)), &manifest, "Rpc").is_ok()
        );
        let other = vec![("xguard-client".to_string(), "0".repeat(64))];
        assert!(authorize_peer(&enforce, peer(1000, 4242, Some(own_pid)), &other, "Rpc").is_err());
        assert!(authorize_peer(&enforce, peer(1000, 4242, None), &other, "Rpc").is_err());
        // The integrity facts of the caller: this test process is not traced.
        let integrity = peer_integrity(peer(1000, 4242, Some(own_pid)).as_ref(), &other);
        assert_eq!(integrity.executable_ok, Some(false));
        assert_eq!(integrity.traced, Some(false));
    }

    fn test_peer(uid: u32, gid: u32, pid: Option<i32>) -> Peer {
        Peer {
            uid,
            gid,
            pid,
            is_admin: uid == 0,
            owner: format!("uid:{uid}"),
            console: true,
            image_path: None,
        }
    }

    fn as_peer<T>(message: T, peer: &Peer) -> tonic::Request<T> {
        let mut request = tonic::Request::new(message);
        request.extensions_mut().insert(peer.clone());
        request
    }

    #[test]
    fn full_tunnel_detection_covers_split_default_routes() {
        use std::str::FromStr;
        use xguard_wireguard_rs::{key::Key, net::IpAddrMask, peer::Peer as WgPeer};
        let config = |ips: &[&str]| {
            let mut peer =
                WgPeer::new(Key::from_str("MRdvQKmpX4TqHHv6TQ0sRvZ+i6Y+2nGh8w1Aun6Z9zA=").unwrap());
            peer.allowed_ips = ips
                .iter()
                .map(|ip| IpAddrMask::from_str(ip).unwrap())
                .collect();
            InterfaceConfiguration {
                name: "wg0".into(),
                prvkey: String::new(),
                addresses: vec![],
                port: 0,
                peers: vec![peer],
                mtu: None,
                fwmark: None,
            }
        };
        for full in [
            &["0.0.0.0/0"][..],
            &["::/0"],
            &["0.0.0.0/1", "128.0.0.0/1"],
            &["0.0.0.0/2", "64.0.0.0/2", "128.0.0.0/2", "192.0.0.0/2"],
            &["10.0.0.0/8", "0.0.0.0/1"],
            &["2000::/3"],
            &["2000::/4", "3000::/4"],
        ] {
            assert!(captures_default_route(&config(full)), "{full:?}");
        }
        for split in [
            &["10.0.0.0/8"][..],
            &["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"],
            &["fd00::/8"],
            &["0.0.0.0/2"],
            // The same network listed twice is counted once.
            &["0.0.0.0/2", "0.0.0.0/2"],
        ] {
            assert!(!captures_default_route(&config(split)), "{split:?}");
        }
    }

    #[test]
    fn ownership_and_console_rules() {
        use crate::hwkey_service::{may_act_on, may_change_machine_network};
        let enforce = PeerPolicy::Enforce {
            group_gid: Some(4242),
        };
        let alice = test_peer(1000, 4242, None);
        let mut bob = test_peer(1001, 4242, None);
        let root = test_peer(0, 0, None);
        assert!(may_act_on(&enforce, Some(&alice), Some("uid:1000")));
        assert!(!may_act_on(&enforce, Some(&bob), Some("uid:1000")));
        assert!(may_act_on(&enforce, Some(&root), Some("uid:1000")));
        // Nothing recorded (created before owners were recorded): administrators only.
        assert!(!may_act_on(&enforce, Some(&alice), None));
        assert!(may_act_on(&enforce, Some(&root), None));
        assert!(!may_act_on(&enforce, None, Some("uid:1000")));
        assert!(may_act_on(&PeerPolicy::Trusted, None, None));

        assert!(may_change_machine_network(&enforce, Some(&alice)));
        bob.console = false;
        assert!(!may_change_machine_network(&enforce, Some(&bob)));
        assert!(may_change_machine_network(&enforce, Some(&root)));
        assert!(!may_change_machine_network(&enforce, None));

        assert_eq!(
            crate::hwkey_service::parse_seat_active_uid("# logind\nACTIVE=c2\nACTIVE_UID=1000\n"),
            Some(1000)
        );
        assert_eq!(
            crate::hwkey_service::parse_seat_active_uid("ACTIVE=\n"),
            None
        );
    }

    #[test]
    fn windows_caller_image_must_be_in_the_install_folder() {
        use crate::hwkey_service::caller_image_in_install_dir;
        let dir = r"C:\Program Files\XGuard";
        assert!(caller_image_in_install_dir(
            r"C:\Program Files\XGuard\xguard-client.exe",
            dir
        ));
        assert!(caller_image_in_install_dir(
            r"\\?\c:\program files\xguard\XGUARD-CLI.EXE",
            r"C:\Program Files\XGuard\"
        ));
        for bad in [
            r"C:\Users\mallory\xguard-client.exe",
            r"C:\Program Files\XGuard\sub\xguard-client.exe",
            r"C:\Program Files\XGuardEvil\xguard-client.exe",
            r"\\attacker\share\Program Files\XGuard\xguard-client.exe",
            r"C:\Program Files\XGuard\xguard-client.dll",
            r"C:\Program Files\XGuard\.exe",
            "",
        ] {
            assert!(!caller_image_in_install_dir(bad, dir), "accepted {bad:?}");
        }
        assert!(!caller_image_in_install_dir(
            r"C:\Program Files\XGuard\xguard-client.exe",
            ""
        ));
    }

    /// Attack: a second interactive user removes the console user's tunnel, stops their
    /// posture monitor, reads their monitors and brings up a full tunnel with their own DNS.
    #[tokio::test]
    async fn other_users_cannot_touch_interfaces_or_monitors_they_do_not_own() {
        let dir = tempfile::tempdir().unwrap();
        let service = DaemonService::with_key_dir(Duration::default(), dir.path().to_path_buf())
            .with_peer_policy(PeerPolicy::Enforce {
                group_gid: Some(4242),
            });
        pin(&service, "http://127.0.0.1:9");
        let alice = test_peer(1000, 4242, None);
        let mut mallory = test_peer(1001, 4242, None);
        mallory.console = false;
        let root = test_peer(0, 0, None);

        // Alice's tunnel (recorded as created by her).
        set_owner(
            &service.interface_owners,
            "wg0".into(),
            Some(alice.owner.clone()),
        );
        let remove = || RemoveInterfaceRequest {
            interface_name: "wg0".into(),
            endpoint: String::new(),
        };
        let err = service
            .remove_interface(as_peer(remove(), &mallory))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);
        let err = service
            .read_interface_data(as_peer(
                ReadInterfaceDataRequest {
                    interface_name: "wg0".into(),
                },
                &mallory,
            ))
            .await
            .err()
            .unwrap();
        assert_eq!(err.code(), Code::PermissionDenied);
        // The owner and root get past the ownership check (the interface itself is not real).
        for peer in [&alice, &root] {
            let err = service
                .remove_interface(as_peer(remove(), peer))
                .await
                .unwrap_err();
            assert_ne!(err.code(), Code::PermissionDenied);
            set_owner(
                &service.interface_owners,
                "wg0".into(),
                Some(alice.owner.clone()),
            );
        }

        // Full tunnel or DNS from outside the console session: refused before anything changes.
        let wg_config = |allowed: &str| xguard_client_proto::xguard::client::v1::InterfaceConfig {
            name: "wg7".into(),
            prvkey: "GAA2X3DW0WakGVx+DsGjhDpTgg50s1MlmrLf24Psrlg=".into(),
            address: "10.6.0.2/32".into(),
            port: 0,
            peers: vec![xguard_client_proto::xguard::client::v1::Peer {
                public_key: <xguard_wireguard_rs::key::Key as std::str::FromStr>::from_str(
                    "MRdvQKmpX4TqHHv6TQ0sRvZ+i6Y+2nGh8w1Aun6Z9zA=",
                )
                .unwrap()
                .to_lower_hex(),
                allowed_ips: vec![allowed.into()],
                ..Default::default()
            }],
            ..Default::default()
        };
        for (allowed, dns) in [
            ("0.0.0.0/0", None),
            ("0.0.0.0/1", None),
            ("10.6.0.0/24", Some("10.6.0.1".to_string())),
        ] {
            let err = service
                .create_interface(as_peer(
                    CreateInterfaceRequest {
                        config: Some(wg_config(allowed)),
                        dns,
                        ..Default::default()
                    },
                    &mallory,
                ))
                .await
                .unwrap_err();
            assert_eq!(err.code(), Code::PermissionDenied, "{allowed}");
        }

        // Alice's posture monitor.
        let mut request = posture_request("http://127.0.0.1:9");
        request.interface_name = String::new();
        service
            .start_posture_monitor(as_peer(request.clone(), &alice))
            .await
            .unwrap();
        let stop = || StopPostureMonitorRequest {
            instance_id: INSTANCE.into(),
            location_id: 3,
        };
        let err = service
            .stop_posture_monitor(as_peer(stop(), &mallory))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);
        // Replacing it would stop it too.
        let err = service
            .start_posture_monitor(as_peer(request.clone(), &mallory))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);
        let list = |peer: &Peer| {
            let request = as_peer((), peer);
            let service = &service;
            async move {
                service
                    .list_posture_monitors(request)
                    .await
                    .unwrap()
                    .into_inner()
                    .monitors
                    .len()
            }
        };
        assert_eq!(list(&mallory).await, 0);
        assert_eq!(list(&alice).await, 1);
        assert_eq!(list(&root).await, 1);
        service
            .stop_posture_monitor(as_peer(stop(), &alice))
            .await
            .unwrap();
        assert!(service.posture.list().is_empty());
        service.posture.stop_all();
    }

    /// Regression and attack: the GUI (an unprivileged member of the XGuard group) must be able
    /// to save and delete the service locations of the instance it registered, but neither
    /// another user nor the GUI itself may plant tunnels Core did not configure (a full tunnel
    /// or its own DNS) as always-on tunnels of the SYSTEM service.
    #[tokio::test]
    async fn service_location_writes_are_owner_checked_and_match_the_server() {
        use wiremock::{
            matchers::{method, path},
            Mock, MockServer, ResponseTemplate,
        };
        use xguard_client_proto::xguard::{
            client::v1::{ServiceLocation, ServiceLocationMode as DaemonMode},
            client_types::{
                DeviceConfig, DeviceConfigResponse, InstanceInfo, ServiceLocationMode as CoreMode,
            },
        };
        const SERVER_KEY: &str = "MRdvQKmpX4TqHHv6TQ0sRvZ+i6Y+2nGh8w1Aun6Z9zA=";
        const DEVICE_KEY: &str = "GAA2X3DW0WakGVx+DsGjhDpTgg50s1MlmrLf24Psrlg=";

        let dir = tempfile::tempdir().unwrap();
        let store = crate::service_locations::store::Store::new(dir.path().join("sl"));
        let manager = Arc::new(tokio::sync::Mutex::new(ServiceLocationManager::new(store)));
        let service = DaemonService::with_key_dir(Duration::default(), dir.path().join("keys"))
            .with_service_locations(Arc::clone(&manager))
            .with_peer_policy(PeerPolicy::Enforce {
                group_gid: Some(4242),
            });
        let edge = MockServer::start().await;
        let config = DeviceConfigResponse {
            instance: Some(InstanceInfo::default()),
            configs: vec![DeviceConfig {
                network_id: 7,
                network_name: "DC".into(),
                assigned_ip: "10.7.0.2/32".into(),
                pubkey: SERVER_KEY.into(),
                endpoint: "vpn.example.com:51820".into(),
                allowed_ips: "10.7.0.0/24".into(),
                dns: Some("10.7.0.1".into()),
                service_location_mode: Some(CoreMode::Alwayson as i32),
                ..Default::default()
            }],
            ..Default::default()
        };
        Mock::given(method("POST"))
            .and(path("/api/v1/poll"))
            .respond_with(
                ResponseTemplate::new(200)
                    .set_body_json(serde_json::json!({ "device_config": config })),
            )
            .mount(&edge)
            .await;
        let key = service.hwkey.get_key_sync(INSTANCE).unwrap();
        let alice = test_peer(1000, 4242, None);
        let mallory = test_peer(1001, 4242, None);
        let root = test_peer(0, 0, None);
        service
            .keys
            .registry
            .record(
                INSTANCE,
                crate::hwkey_service::RegisteredInstance {
                    proxy_url: Url::parse(&edge.uri()).unwrap().to_string(),
                    device_pubkey: "device-public-key".into(),
                    fingerprint: key.fingerprint,
                    backing: "software".into(),
                    owner: Some(alice.owner.clone()),
                },
            )
            .unwrap();

        let location = ServiceLocation {
            name: "DC".into(),
            address: "10.7.0.2/32".into(),
            pubkey: SERVER_KEY.into(),
            endpoint: "vpn.example.com:51820".into(),
            allowed_ips: "10.7.0.0/24".into(),
            keepalive_interval: 25,
            dns: "10.7.0.1".into(),
            mode: DaemonMode::AlwaysOn as i32,
            core_location_id: 7,
            posture_check_required: false,
            mtu: None,
        };
        let save = |location: ServiceLocation| SaveServiceLocationsRequest {
            service_locations: vec![location],
            instance_id: INSTANCE.into(),
            private_key: DEVICE_KEY.into(),
            proxy_url: edge.uri(),
            device_pubkey: "device-public-key".into(),
            token: Some("polling-token".into()),
        };
        let stored = || manager.try_lock().unwrap().store().load_all().len();

        // The owner saves exactly what Core configured.
        service
            .save_service_locations(as_peer(save(location.clone()), &alice))
            .await
            .unwrap();
        assert_eq!(stored(), 1);

        // Another user may neither overwrite nor delete them.
        let err = service
            .save_service_locations(as_peer(save(location.clone()), &mallory))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);
        let delete = || DeleteServiceLocationsRequest {
            instance_id: INSTANCE.into(),
        };
        let err = service
            .delete_service_locations(as_peer(delete(), &mallory))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);
        assert_eq!(stored(), 1);

        // Nothing Core did not configure: a full tunnel, other DNS, other routes, an unknown
        // location or another mode.
        for (field, tampered) in [
            (
                "full tunnel",
                ServiceLocation {
                    allowed_ips: "0.0.0.0/0, ::/0".into(),
                    ..location.clone()
                },
            ),
            (
                "dns",
                ServiceLocation {
                    dns: "203.0.113.53".into(),
                    ..location.clone()
                },
            ),
            (
                "routes",
                ServiceLocation {
                    allowed_ips: "10.7.0.0/24, 192.168.0.0/16".into(),
                    ..location.clone()
                },
            ),
            (
                "location",
                ServiceLocation {
                    core_location_id: 8,
                    ..location.clone()
                },
            ),
            (
                "mode",
                ServiceLocation {
                    mode: DaemonMode::PreLogon as i32,
                    ..location.clone()
                },
            ),
            (
                "endpoint",
                ServiceLocation {
                    endpoint: "evil.example.com:51820".into(),
                    ..location.clone()
                },
            ),
        ] {
            let err = service
                .save_service_locations(as_peer(save(tampered), &alice))
                .await
                .unwrap_err();
            assert_eq!(err.code(), Code::PermissionDenied, "{field}");
        }
        // The token is needed to fetch the configuration.
        let mut tokenless = save(location.clone());
        tokenless.token = None;
        let err = service
            .save_service_locations(as_peer(tokenless, &alice))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);

        // Administrators are trusted as before.
        service
            .save_service_locations(as_peer(
                save(ServiceLocation {
                    allowed_ips: "0.0.0.0/0".into(),
                    ..location.clone()
                }),
                &root,
            ))
            .await
            .unwrap();

        // The owner can always delete (stale always-on tunnels go away).
        service
            .delete_service_locations(as_peer(delete(), &alice))
            .await
            .unwrap();
        assert_eq!(stored(), 0);
    }

    #[test]
    fn force_all_traffic_policy_allows_default_routes_for_service_locations() {
        use crate::service_locations::store::{ServerLocation, StoredInstance};
        use xguard_client_proto::xguard::client::v1::{
            ServiceLocation, ServiceLocationMode as DaemonMode,
        };
        let request = |allowed: &str| SaveServiceLocationsRequest {
            service_locations: vec![ServiceLocation {
                name: "DC".into(),
                address: "10.7.0.2".into(),
                pubkey: "MRdvQKmpX4TqHHv6TQ0sRvZ+i6Y+2nGh8w1Aun6Z9zA=".into(),
                endpoint: "vpn.example.com:51820".into(),
                allowed_ips: allowed.into(),
                mode: DaemonMode::PreLogon as i32,
                core_location_id: 7,
                ..Default::default()
            }],
            instance_id: INSTANCE.into(),
            private_key: "GAA2X3DW0WakGVx+DsGjhDpTgg50s1MlmrLf24Psrlg=".into(),
            ..Default::default()
        };
        let server = HashMap::from([(
            7,
            ServerLocation {
                address: "10.7.0.2/32".into(),
                pubkey: "MRdvQKmpX4TqHHv6TQ0sRvZ+i6Y+2nGh8w1Aun6Z9zA=".into(),
                endpoint: "vpn.example.com:51820".into(),
                allowed_ips: "10.7.0.0/24".into(),
                dns: None,
                service_location_mode: Some(2),
            },
        )]);
        let full = StoredInstance::from_request(&request("0.0.0.0/0, ::/0")).unwrap();
        assert!(full.check_against_server(&server, false).is_err());
        assert!(full.check_against_server(&server, true).is_ok());
        // Order and spacing do not matter; a different split route does.
        let split = StoredInstance::from_request(&request(" 10.7.0.0/24 ")).unwrap();
        assert!(split.check_against_server(&server, false).is_ok());
        let wider = StoredInstance::from_request(&request("10.0.0.0/8")).unwrap();
        assert!(wider.check_against_server(&server, true).is_err());
    }

    #[tokio::test]
    async fn sensitive_rpcs_reject_unauthorized_callers_under_enforced_policy() {
        use xguard_client_proto::xguard::client_types::{
            HardwareKeySignaturePurpose as Purpose, PostureCustomCheck, PostureCustomCheckKind,
        };
        let dir = tempfile::tempdir().unwrap();
        let service = DaemonService::with_key_dir(Duration::default(), dir.path().to_path_buf())
            .with_peer_policy(PeerPolicy::Enforce {
                group_gid: Some(4242),
            });

        let err = service
            .save_service_locations(tonic::Request::new(SaveServiceLocationsRequest::default()))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);

        let err = service
            .delete_service_locations(tonic::Request::new(DeleteServiceLocationsRequest {
                instance_id: INSTANCE.into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);

        let err = service
            .create_interface(tonic::Request::new(CreateInterfaceRequest::default()))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);

        let err = service
            .remove_interface(tonic::Request::new(RemoveInterfaceRequest {
                interface_name: "wg0".into(),
                endpoint: String::new(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);

        let err = service
            .stop_posture_monitor(tonic::Request::new(StopPostureMonitorRequest {
                instance_id: INSTANCE.into(),
                location_id: 1,
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);

        let err = service
            .get_hardware_key(tonic::Request::new(GetHardwareKeyRequest {
                instance_id: INSTANCE.into(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);

        // The read RPCs are authorized too.
        let err = service
            .verify_client_integrity(tonic::Request::new(()))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);
        let err = service
            .list_interfaces(tonic::Request::new(()))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);
        let err = service
            .list_posture_monitors(tonic::Request::new(()))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);
        // A caller outside the XGuard group is refused as well.
        let outsider = test_peer(1002, 1002, None);
        let err = service
            .list_interfaces(as_peer((), &outsider))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::PermissionDenied);

        // Spoofed custom check IDs must also be rejected during SignDeviceStart.
        let trusted = DaemonService::with_key_dir(Duration::default(), dir.path().to_path_buf());
        pin(&trusted, "https://edge.example.com");
        let err = trusted
            .sign_device_start(tonic::Request::new(SignDeviceStartRequest {
                instance_id: INSTANCE.into(),
                location_id: 4,
                purpose: Purpose::PostureConnect as i32,
                nonce: "d".repeat(64),
                collect_facts: true,
                probes: Some(PostureProbeConfig {
                    custom_checks: vec![PostureCustomCheck {
                        id: "cc_0000000000000000".into(),
                        kind: PostureCustomCheckKind::FileExists as i32,
                        path: Some("/usr/bin/true".into()),
                        ..Default::default()
                    }],
                    ..Default::default()
                }),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
    }
}
