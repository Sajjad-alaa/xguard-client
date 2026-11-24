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
use nix::unistd::{Group, chown};
#[cfg(unix)]
use tokio::net::UnixListener;
#[cfg(target_os = "linux")]
use tokio::{
    signal::unix::{SignalKind, signal},
    sync::oneshot,
};
use tokio::{sync::mpsc, task::JoinHandle, time::interval};
#[cfg(unix)]
use tokio_stream::wrappers::UnixListenerStream;
use tonic::{
    Code, Response, Status,
    codegen::tokio_stream::{Stream, wrappers::ReceiverStream},
    transport::Server,
};
use tracing::{Instrument, debug, error, info, info_span, warn};
use xguard_client_common::dns_borrow;
use xguard_client_proto::{
    conversions::normalize_allowed_ips,
    xguard::client::v1::{
        ClientIntegrityResponse, CreateInterfaceRequest, DeleteServiceLocationsRequest,
        GetHardwareKeyRequest, HardwareKeyInfo, InterfaceData, ListInterfacesResponse,
        ListPostureMonitorsResponse, ManagedInterfaceData, PostureMonitorRequest,
        ReadInterfaceDataRequest, RemoveInterfaceRequest, SaveServiceLocationsRequest,
        SignWithHardwareKeyRequest, SignWithHardwareKeyResponse, StopPostureMonitorRequest,
        desktop_daemon_service_server::{DesktopDaemonService, DesktopDaemonServiceServer},
    },
};
#[cfg(not(target_os = "macos"))]
use xguard_wireguard_rs::Kernel;
#[cfg(target_os = "macos")]
use xguard_wireguard_rs::Userspace;
use xguard_wireguard_rs::{
    InterfaceConfiguration, WGApi, WireguardInterfaceApi, error::WireguardInterfaceError,
};

#[cfg(windows)]
use crate::named_pipe::{PIPE_NAME, get_named_pipe_server_stream};
#[cfg(any(windows, target_os = "linux"))]
use crate::service_locations::{
    ServiceLocationManager, run_reconciler,
    store::{Store, StoreError, StoredInstance, validate_dns, validate_instance_id},
    wake_reconciler,
};
use url::Url;
use xguard_client_core::posture::{
    hwkey::{HwKeyError, PlatformHwKeyStore},
    monitor::{FactsSource, MonitorOptions, MonitorTarget, Monitors},
};
use xguard_client_proto::xguard::client_types::{
    DevicePostureFacts, HardwareKeyAttestation, PostureProbeConfig,
};

use crate::{VERSION, config::Config};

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

pub(crate) struct DaemonService {
    // Map of running `WGApi`s; key is interface name.
    wgapis: Arc<RwLock<HashMap<IfName, WG>>>,
    stats_period: Duration,
    stat_tasks: Arc<Mutex<HashMap<IfName, JoinHandle<()>>>>,
    /// Service-location tunnels, kept apart from the app's tunnels.
    #[cfg(any(windows, target_os = "linux"))]
    service_locations: Option<Arc<tokio::sync::Mutex<ServiceLocationManager>>>,
    /// Continuous device posture: one scan loop per connected posture-checked location.
    posture: Arc<Monitors>,
    /// Hardware-bound P-256 device identity store.
    hwkey: Arc<PlatformHwKeyStore>,
}

impl Default for DaemonService {
    fn default() -> Self {
        let hwkey = Arc::new(PlatformHwKeyStore::open_daemon());
        Self {
            wgapis: Arc::new(RwLock::new(HashMap::new())),
            stats_period: Duration::default(),
            stat_tasks: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(any(windows, target_os = "linux"))]
            service_locations: None,
            posture: Arc::new(Monitors::new_with_signer(
                Arc::new(DaemonFacts),
                MonitorOptions::default(),
                Some(hwkey.clone()),
            )),
            hwkey,
        }
    }
}

impl DaemonService {
    #[must_use]
    pub fn new(config: &Config) -> Self {
        let hwkey = Arc::new(PlatformHwKeyStore::open_daemon());
        Self {
            wgapis: Arc::new(RwLock::new(HashMap::new())),
            stats_period: Duration::from_secs(config.stats_period),
            stat_tasks: Arc::new(Mutex::new(HashMap::new())),
            #[cfg(any(windows, target_os = "linux"))]
            service_locations: None,
            posture: Arc::new(Monitors::new_with_signer(
                Arc::new(DaemonFacts),
                MonitorOptions::default(),
                Some(hwkey.clone()),
            )),
            hwkey,
        }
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
        let request = request.into_inner();
        let instance = StoredInstance::from_request(&request).map_err(|err| {
            warn!("Refused service locations from the app: {err}");
            Status::invalid_argument(err.to_string())
        })?;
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
        let instance_id = validate_instance_id(&request.into_inner().instance_id)
            .map_err(|err| Status::invalid_argument(err.to_string()))?;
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

        debug!("Finished creating a new interface {ifname}");
        Ok(Response::new(()))
    }

    async fn remove_interface(
        &self,
        request: tonic::Request<RemoveInterfaceRequest>,
    ) -> Result<Response<()>, Status> {
        debug!("Received a request to remove an interface");
        let request = request.into_inner();
        let ifname = request.interface_name;
        let _span = info_span!("remove_interface", interface_name = &ifname).entered();
        debug!("Removing interface {ifname}");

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
        let request = request.into_inner();
        let ifname = request.interface_name.clone();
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
        _request: tonic::Request<()>,
    ) -> Result<Response<ClientIntegrityResponse>, Status> {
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
        _request: tonic::Request<()>,
    ) -> Result<Response<ListInterfacesResponse>, Status> {
        debug!("Received ListInterfaces request");

        // Collect interface names under a brief lock.
        let ifnames = {
            let Ok(wgapis_map) = self.wgapis.read() else {
                error!("Failed to acquire read lock for WGApis");
                return Err(Status::new(Code::Internal, "read lock error"));
            };
            wgapis_map.keys().cloned().collect::<Vec<_>>()
        };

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
        let target = posture_target(request.into_inner())?;
        let location = target.location_name.clone();
        self.posture.start(target).map_err(|err| {
            warn!("Refused a posture monitor request from the app: {err}");
            Status::invalid_argument(err)
        })?;
        info!("Started continuous posture monitoring for location {location}");
        Ok(Response::new(()))
    }

    async fn stop_posture_monitor(
        &self,
        request: tonic::Request<StopPostureMonitorRequest>,
    ) -> Result<Response<()>, Status> {
        let request = request.into_inner();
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
        _request: tonic::Request<()>,
    ) -> Result<Response<ListPostureMonitorsResponse>, Status> {
        Ok(Response::new(ListPostureMonitorsResponse {
            monitors: self.posture.list(),
        }))
    }

    async fn get_hardware_key(
        &self,
        request: tonic::Request<GetHardwareKeyRequest>,
    ) -> Result<Response<HardwareKeyInfo>, Status> {
        use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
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

    async fn sign_with_hardware_key(
        &self,
        request: tonic::Request<SignWithHardwareKeyRequest>,
    ) -> Result<Response<SignWithHardwareKeyResponse>, Status> {
        let req = request.into_inner();
        let hwkey = Arc::clone(&self.hwkey);
        let sig = tokio::task::spawn_blocking(move || {
            hwkey.sign_sync(&req.instance_id, &req.payload)
        })
        .await
        .map_err(|err| Status::internal(format!("hwkey worker failed: {err}")))?
        .map_err(map_hwkey_status)?;
        Ok(Response::new(SignWithHardwareKeyResponse {
            signature: sig.signature,
            fingerprint: sig.fingerprint,
        }))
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
        DaemonService::new(&config).with_service_locations(Arc::clone(&service_locations)),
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
        DaemonService::new(&config).with_service_locations(Arc::clone(&service_locations)),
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
            instance_id: "0b0c3a52-3c27-4d4e-9a0c-3a8b7f1e2d11".into(),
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
        let service = DaemonService::default();
        // Only HTTPS (or HTTP to loopback), and a token.
        let mut oversized_probes = posture_request("https://edge.example.com");
        oversized_probes.probes = Some(PostureProbeConfig {
            forbidden_processes: (0..513).map(|i| format!("p{i}")).collect(),
            trusted_root_sha256: vec![],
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
        assert!(
            service
                .list_posture_monitors(tonic::Request::new(()))
                .await
                .unwrap()
                .into_inner()
                .monitors
                .is_empty()
        );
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

    #[tokio::test]
    async fn hardware_key_rpcs_sign_allowed_and_refuse_arbitrary_payload() {
        let dir = tempfile::tempdir().unwrap();
        let service = DaemonService {
            hwkey: Arc::new(PlatformHwKeyStore::open_in(dir.path().to_path_buf())),
            ..DaemonService::default()
        };
        let info = service
            .get_hardware_key(tonic::Request::new(GetHardwareKeyRequest {
                instance_id: "inst-daemon-test".into(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(info.fingerprint.len(), 64);
        assert!(!info.public_key_spki_b64.is_empty());

        let sig = service
            .sign_with_hardware_key(tonic::Request::new(SignWithHardwareKeyRequest {
                instance_id: "inst-daemon-test".into(),
                payload: b"xguard-posture-report-v1\n1\npk\nnonce\n1\ndig".to_vec(),
            }))
            .await
            .unwrap()
            .into_inner();
        assert_eq!(sig.fingerprint, info.fingerprint);
        assert!(!sig.signature.is_empty());

        let err = service
            .sign_with_hardware_key(tonic::Request::new(SignWithHardwareKeyRequest {
                instance_id: "inst-daemon-test".into(),
                payload: b"evil-oracle-message\n".to_vec(),
            }))
            .await
            .unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
    }
}
