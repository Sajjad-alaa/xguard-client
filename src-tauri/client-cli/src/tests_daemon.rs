use std::{
    collections::HashMap,
    env::set_var,
    fs::remove_file,
    os::unix::net::UnixStream,
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    thread::sleep,
    time::Duration,
};

use tempfile::{TempDir, tempdir};
use tokio::{net::UnixListener, sync::mpsc, task::JoinHandle};
use tokio_stream::wrappers::{ReceiverStream, UnixListenerStream};
use tonic::{Request, Response, Status, transport::Server};
use xguard_client_proto::xguard::{
    client::v1::{
        CreateInterfaceRequest, DeleteServiceLocationsRequest, InterfaceData,
        ListPostureMonitorsResponse, ManagedInterfaceData, Peer, PostureMonitorRequest,
        ReadInterfaceDataRequest, RegisterHardwareKeyRequest, RegisterHardwareKeyResponse,
        RegisterHardwareKeyState, RemoveInterfaceRequest, SaveServiceLocationsRequest,
        SignDeviceStartRequest, SignDeviceStartResponse, StopPostureMonitorRequest,
        desktop_daemon_service_server::{DesktopDaemonService, DesktopDaemonServiceServer},
    },
    client_types::{
        DevicePostureFacts, HardwareKeyBacking, HardwareKeySignature, HardwareKeySignaturePurpose,
    },
};
use xguard_core::{
    ConnectionType,
    connection::active_state::active_state,
    database::{
        DbPool,
        models::{
            NoId,
            instance::{ClientTrafficPolicy, Instance, OpenIdProviderKind},
            location::{Location, LocationMfaMode, ServiceLocationMode},
        },
    },
    mfa_contract::MfaContract,
    proto::client::v1::ListInterfacesResponse,
};

const READY_POLL_INTERVAL: Duration = Duration::from_millis(10);
const READY_POLL_ATTEMPTS: u32 = 50;

type StreamItem = Result<InterfaceData, Status>;

#[derive(Clone, Default)]
pub(crate) struct MockDaemonState {
    pub(crate) interfaces: Arc<Mutex<HashMap<String, InterfaceData>>>,
    pub(crate) create_count: Arc<AtomicUsize>,
    pub(crate) remove_count: Arc<AtomicUsize>,
    pub(crate) register_requests: Arc<Mutex<Vec<RegisterHardwareKeyRequest>>>,
    pub(crate) sign_requests: Arc<Mutex<Vec<SignDeviceStartRequest>>>,
}

struct MockDaemon {
    state: MockDaemonState,
}

#[tonic::async_trait]
impl DesktopDaemonService for MockDaemon {
    type ReadInterfaceDataStream = ReceiverStream<StreamItem>;

    async fn create_interface(
        &self,
        _req: Request<CreateInterfaceRequest>,
    ) -> Result<Response<()>, Status> {
        self.state.create_count.fetch_add(1, Ordering::SeqCst);
        Ok(Response::new(()))
    }

    async fn remove_interface(
        &self,
        req: Request<RemoveInterfaceRequest>,
    ) -> Result<Response<()>, Status> {
        self.state.remove_count.fetch_add(1, Ordering::SeqCst);
        self.state
            .interfaces
            .lock()
            .unwrap()
            .remove(&req.into_inner().interface_name);
        Ok(Response::new(()))
    }

    async fn read_interface_data(
        &self,
        req: Request<ReadInterfaceDataRequest>,
    ) -> Result<Response<Self::ReadInterfaceDataStream>, Status> {
        let name = req.into_inner().interface_name;
        let data = self.state.interfaces.lock().unwrap().get(&name).cloned();
        let (tx, rx) = mpsc::channel(1);
        if let Some(d) = data {
            let _ = tx.send(Ok(d)).await;
        }
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn save_service_locations(
        &self,
        _req: Request<SaveServiceLocationsRequest>,
    ) -> Result<Response<()>, Status> {
        Err(Status::unimplemented("not mocked"))
    }

    async fn delete_service_locations(
        &self,
        _req: Request<DeleteServiceLocationsRequest>,
    ) -> Result<Response<()>, Status> {
        Err(Status::unimplemented("not mocked"))
    }

    async fn start_posture_monitor(
        &self,
        _req: Request<PostureMonitorRequest>,
    ) -> Result<Response<()>, Status> {
        Ok(Response::new(()))
    }

    async fn stop_posture_monitor(
        &self,
        _req: Request<StopPostureMonitorRequest>,
    ) -> Result<Response<()>, Status> {
        Ok(Response::new(()))
    }

    async fn list_posture_monitors(
        &self,
        _req: Request<()>,
    ) -> Result<Response<ListPostureMonitorsResponse>, Status> {
        Ok(Response::new(ListPostureMonitorsResponse::default()))
    }

    async fn get_hardware_key(
        &self,
        _req: Request<xguard_client_proto::xguard::client::v1::GetHardwareKeyRequest>,
    ) -> Result<Response<xguard_client_proto::xguard::client::v1::HardwareKeyInfo>, Status> {
        Err(Status::unimplemented("not mocked"))
    }

    async fn register_hardware_key(
        &self,
        req: Request<RegisterHardwareKeyRequest>,
    ) -> Result<Response<RegisterHardwareKeyResponse>, Status> {
        self.state
            .register_requests
            .lock()
            .unwrap()
            .push(req.into_inner());
        Ok(Response::new(RegisterHardwareKeyResponse {
            state: RegisterHardwareKeyState::Registered as i32,
            fingerprint: "f".repeat(64),
            backing: HardwareKeyBacking::Tpm as i32,
            message: String::new(),
        }))
    }

    async fn sign_device_start(
        &self,
        req: Request<SignDeviceStartRequest>,
    ) -> Result<Response<SignDeviceStartResponse>, Status> {
        let req = req.into_inner();
        let nonce = req.nonce.clone();
        let collect = req.collect_facts;
        self.state.sign_requests.lock().unwrap().push(req);
        Ok(Response::new(SignDeviceStartResponse {
            facts: collect.then(|| DevicePostureFacts {
                client_version: "service-collected".into(),
                ..Default::default()
            }),
            hardware_signature: Some(HardwareKeySignature {
                key_fingerprint: "f".repeat(64),
                timestamp: 0,
                nonce,
                signature: "service-signature".into(),
            }),
        }))
    }

    async fn verify_client_integrity(
        &self,
        _req: Request<()>,
    ) -> Result<Response<xguard_client_proto::xguard::client::v1::ClientIntegrityResponse>, Status>
    {
        Ok(Response::new(Default::default()))
    }

    async fn list_interfaces(
        &self,
        _req: Request<()>,
    ) -> Result<Response<ListInterfacesResponse>, Status> {
        let interfaces = self
            .state
            .interfaces
            .lock()
            .unwrap()
            .iter()
            .map(|(ifname, data)| ManagedInterfaceData {
                interface_name: ifname.clone(),
                data: Some(data.clone()),
            })
            .collect::<Vec<_>>();
        Ok(Response::new(ListInterfacesResponse { interfaces }))
    }
}

static DAEMON_TEST_LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct MockServerGuard<'a> {
    state: MockDaemonState,
    handle: JoinHandle<()>,
    _dir: TempDir,
    _lock: tokio::sync::MutexGuard<'a, ()>,
}

impl Drop for MockServerGuard<'_> {
    fn drop(&mut self) {
        self.handle.abort();
    }
}

/// Spawn a mock daemon on a temp Unix socket. Serializes callers because `DAEMON_CLIENT` and
/// `XGUARD_DAEMON_SOCKET` are process-global.
async fn spawn_mock<'a>() -> MockServerGuard<'a> {
    let lock = DAEMON_TEST_LOCK.lock().await;
    let state = MockDaemonState::default();
    let daemon = MockDaemon {
        state: state.clone(),
    };
    let dir = tempdir().unwrap();
    let socket_path = dir.path().join("xguard.sock");
    let _ = remove_file(&socket_path);
    let uds = UnixListener::bind(&socket_path).unwrap();
    let handle = tokio::spawn(async move {
        let incoming = UnixListenerStream::new(uds);
        Server::builder()
            .add_service(DesktopDaemonServiceServer::new(daemon))
            .serve_with_incoming(incoming)
            .await
            .ok();
    });
    set_var("XGUARD_DAEMON_SOCKET", socket_path.to_str().unwrap());
    // Poll until the socket accepts connections instead of sleeping a fixed amount.
    for _ in 0..READY_POLL_ATTEMPTS {
        if UnixStream::connect(&socket_path).is_ok() {
            break;
        }
        sleep(READY_POLL_INTERVAL);
    }
    MockServerGuard {
        state,
        handle,
        _dir: dir,
        _lock: lock,
    }
}

#[sqlx::test(migrations = "../migrations")]
async fn test_active_state_lists_interfaces(pool: DbPool) {
    let instance = Instance {
        id: NoId,
        name: "acme".into(),
        uuid: "uuid-1".into(),
        url: "https://core.example".into(),
        proxy_url: "https://proxy.example".into(),
        username: "alice".into(),
        token: None,
        client_traffic_policy: ClientTrafficPolicy::None,
        enterprise_enabled: false,
        disable_tunnels: false,
        openid_display_name: None,
        openid_provider_kind: OpenIdProviderKind::Custom,
        mfa_configured_methods: None,
        mfa_contract: MfaContract::Legacy,
        mfa_capabilities: None,
        smtp_configured: None,
        openid_available: None,
    }
    .save(&pool)
    .await
    .unwrap();
    let location = Location {
        id: NoId,
        instance_id: instance.id,
        network_id: 1,
        name: "office".into(),
        address: "10.0.0.2/24".into(),
        pubkey: "pk-loc".into(),
        endpoint: "1.2.3.4:51820".into(),
        allowed_ips: "0.0.0.0/0".into(),
        dns: None,
        route_all_traffic: false,
        keepalive_interval: 25,
        location_mfa_mode: LocationMfaMode::Disabled,
        service_location_mode: ServiceLocationMode::Disabled,
        mfa_method: None,
        posture_check_required: false,
        mfa_steps: Default::default(),
        mfa_step_plan: Default::default(),
        client_mtu: None,
    }
    .save(&pool)
    .await
    .unwrap();

    let mock = spawn_mock().await;
    let state = &mock.state;

    let hex_pubkey = "abba";
    let b64_pubkey = "q7o=";
    sqlx::query("UPDATE location SET pubkey = $1 WHERE id = $2")
        .bind(b64_pubkey)
        .bind(location.id)
        .execute(&pool)
        .await
        .unwrap();

    state.interfaces.lock().unwrap().insert(
        "wg0".into(),
        InterfaceData {
            listen_port: 51820,
            peers: vec![Peer {
                public_key: hex_pubkey.into(),
                preshared_key: None,
                protocol_version: Some(1),
                endpoint: Some("1.2.3.4:51820".into()),
                last_handshake: Some(1700000000),
                tx_bytes: 1000,
                rx_bytes: 2000,
                persistent_keepalive_interval: Some(0),
                allowed_ips: vec!["0.0.0.0/0".into()],
            }],
        },
    );

    let connections = active_state(&pool).await.unwrap();
    assert_eq!(connections.len(), 1, "expected 1 active connection");
    assert_eq!(connections[0].name, "office");
    assert_eq!(connections[0].interface_name, "wg0");
    assert_eq!(connections[0].connection_type, ConnectionType::Location);
}

/// MFA start and posture connect signatures come from the service's `SignDeviceStart`, over
/// the nonce Core issued; the app signs nothing and sends the facts the service collected.
#[sqlx::test(migrations = "../migrations")]
async fn test_start_signing_goes_through_the_service(pool: DbPool) {
    use wiremock::{
        Mock, MockServer, ResponseTemplate,
        matchers::{body_partial_json, method, path},
    };
    let edge = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/posture/key/sign-challenge"))
        .and(body_partial_json(serde_json::json!({
            "pubkey": "wg-pub", "token": "polling-token", "location_id": 7,
            "purpose": HardwareKeySignaturePurpose::MfaStart as i32,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(serde_json::json!({
            "nonce": "e".repeat(64), "expires_in_secs": 120,
        })))
        .expect(1)
        .mount(&edge)
        .await;
    let instance = Instance {
        id: NoId,
        name: "acme".into(),
        uuid: "0b0c3a52-3c27-4d4e-9a0c-3a8b7f1e2d11".into(),
        url: "https://core.example".into(),
        proxy_url: edge.uri(),
        username: "alice".into(),
        token: Some("polling-token".into()),
        client_traffic_policy: ClientTrafficPolicy::None,
        enterprise_enabled: false,
        disable_tunnels: false,
        openid_display_name: None,
        openid_provider_kind: OpenIdProviderKind::Custom,
        mfa_configured_methods: None,
        mfa_contract: MfaContract::Legacy,
        mfa_capabilities: None,
        smtp_configured: None,
        openid_available: None,
    }
    .save(&pool)
    .await
    .unwrap();
    let location = Location {
        id: NoId,
        instance_id: instance.id,
        network_id: 7,
        name: "office".into(),
        address: "10.0.0.2/24".into(),
        pubkey: "pk-loc".into(),
        endpoint: "1.2.3.4:51820".into(),
        allowed_ips: "0.0.0.0/0".into(),
        dns: None,
        route_all_traffic: false,
        keepalive_interval: 25,
        location_mfa_mode: LocationMfaMode::Internal,
        service_location_mode: ServiceLocationMode::Disabled,
        mfa_method: None,
        posture_check_required: true,
        mfa_steps: Default::default(),
        mfa_step_plan: Default::default(),
        client_mtu: None,
    }
    .save(&pool)
    .await
    .unwrap();
    let mock = spawn_mock().await;
    let state = &mock.state;

    let signed = xguard_core::posture::hwkey::client::signed_start(
        &pool,
        &instance,
        &location,
        "wg-pub",
        xguard_core::posture::hwkey::StartPurpose::MfaStart,
        true,
    )
    .await
    .unwrap();
    assert_eq!(signed.facts.unwrap().client_version, "service-collected");
    let signature = signed.signature.unwrap();
    assert_eq!(signature.signature, "service-signature");
    assert_eq!(signature.nonce, "e".repeat(64));

    let registered = state.register_requests.lock().unwrap().clone();
    assert_eq!(registered.len(), 1);
    assert_eq!(registered[0].instance_id, instance.uuid);
    assert_eq!(registered[0].proxy_url, edge.uri());
    assert_eq!(registered[0].device_pubkey, "wg-pub");
    let signs = state.sign_requests.lock().unwrap().clone();
    assert_eq!(signs.len(), 1);
    assert_eq!(signs[0].instance_id, instance.uuid);
    assert_eq!(signs[0].location_id, 7);
    assert_eq!(signs[0].purpose, HardwareKeySignaturePurpose::MfaStart as i32);
    assert_eq!(signs[0].nonce, "e".repeat(64));
    assert!(signs[0].collect_facts);
}
