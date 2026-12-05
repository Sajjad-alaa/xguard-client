//! The scan loop against a mock Edge (wiremock) that speaks the real JSON API.

use std::{collections::VecDeque, sync::Mutex as StdMutex};

use serde_json::{json, Value};
use wiremock::{matchers::path_regex, Mock, MockServer, Request, Respond, ResponseTemplate};
use xguard_client_proto::xguard::client_types::PostureOs;

use super::*;

/// Answers each request with the next scripted response and records what was sent.
struct Script {
    responses: StdMutex<VecDeque<ResponseTemplate>>,
    requests: Arc<StdMutex<Vec<(String, Value)>>>,
}

impl Respond for Script {
    fn respond(&self, request: &Request) -> ResponseTemplate {
        let body: Value = serde_json::from_slice(&request.body).unwrap_or_default();
        self.requests
            .lock()
            .unwrap()
            .push((request.url.path().to_owned(), body));
        self.responses
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| ResponseTemplate::new(500))
    }
}

/// Facts that change when told to.
struct FakeFacts(StdMutex<DevicePostureFacts>);

impl FakeFacts {
    fn new() -> Arc<Self> {
        Arc::new(Self(StdMutex::new(DevicePostureFacts {
            os: PostureOs::Linux as i32,
            client_version: "2.4.0".into(),
            disk_encrypted: Some(true),
            facts_revision: 2,
            ..Default::default()
        })))
    }

    fn set_disk_encrypted(&self, value: bool) {
        self.0.lock().unwrap().disk_encrypted = Some(value);
    }
}

impl FactsSource for FakeFacts {
    fn collect(
        &self,
        _probes: PostureProbeConfig,
    ) -> Pin<Box<dyn Future<Output = DevicePostureFacts> + Send + '_>> {
        Box::pin(async {
            let mut facts = self.0.lock().unwrap().clone();
            facts.collected_at = Utc::now().timestamp();
            facts
        })
    }
}

fn challenge(nonce: &str, last_sequence: u64) -> Value {
    json!({
        "nonce": nonce, "interval_secs": 1, "jitter_percent": 0,
        "full_report_period_secs": 900, "full_report_required": last_sequence == 0,
        "expires_in_secs": 2, "last_sequence": last_sequence,
    })
}

fn report(status: PostureReportStatus, digest: &str, next: Option<Value>) -> Value {
    json!({
        "status": status as i32, "failed_checks": [], "action": 2, "digest": digest,
        "next": next, "session_ended": false, "quarantined": false,
    })
}

fn ok(body: Value) -> ResponseTemplate {
    ResponseTemplate::new(200).set_body_json(body)
}

async fn edge(
    responses: Vec<ResponseTemplate>,
) -> (MockServer, Arc<StdMutex<Vec<(String, Value)>>>) {
    let server = MockServer::start().await;
    let requests = Arc::new(StdMutex::new(Vec::new()));
    Mock::given(path_regex("^/api/v1/posture/(challenge|report)$"))
        .respond_with(Script {
            responses: StdMutex::new(responses.into()),
            requests: Arc::clone(&requests),
        })
        .mount(&server)
        .await;
    (server, requests)
}

fn target(server: &MockServer) -> MonitorTarget {
    MonitorTarget {
        instance_id: "0b0c3a52-3c27-4d4e-9a0c-3a8b7f1e2d11".into(),
        location_id: 3,
        location_name: "Office".into(),
        proxy_url: Url::parse(&server.uri()).unwrap(),
        pubkey: "device-public-key".into(),
        token: "polling-token".into(),
        interface_name: "xg0".into(),
        probes: PostureProbeConfig::default(),
    }
}

fn options() -> MonitorOptions {
    MonitorOptions {
        retry_delay: Duration::from_millis(50),
    }
}

async fn run(server: &MockServer, facts: Arc<dyn FactsSource>) -> PostureMonitorStatus {
    let (tx, rx) = watch::channel(PostureMonitorStatus::default());
    tokio::time::timeout(
        Duration::from_secs(20),
        run_monitor(
            target(server),
            facts,
            tx,
            CancellationToken::new(),
            options(),
        ),
    )
    .await
    .expect("the monitor ends");
    let status = rx.borrow().clone();
    status
}

#[test]
fn digest_matches_core() {
    // The same value Core computes (`posture::continuous::digest` tests in xguard-core).
    assert_eq!(
        facts_digest(&DevicePostureFacts::default()),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );
    let facts = DevicePostureFacts {
        os: PostureOs::Linux as i32,
        os_version: Some("24.04".into()),
        client_version: "2.4.0".into(),
        disk_encrypted: Some(true),
        collected_at: 1_790_000_000,
        facts_revision: 2,
        ..Default::default()
    };
    let mut later = facts.clone();
    later.collected_at += 600;
    assert_eq!(facts_digest(&facts), facts_digest(&later));
    assert_eq!(facts_digest(&facts), CROSS_CHECK_DIGEST);
}

/// Digest of the facts in [`digest_matches_core`], as Core computes it.
const CROSS_CHECK_DIGEST: &str = "863ce04224378872d845f02747c5a19444eafef67867883ff945f6c967dd1738";

#[test]
fn jitter_stays_within_bounds() {
    let interval = Duration::from_secs(300);
    for _ in 0..200 {
        let wait = jittered(interval, 10);
        assert!(
            wait >= Duration::from_secs(270) && wait <= Duration::from_secs(330),
            "{wait:?}"
        );
    }
    assert_eq!(jittered(interval, 0), interval);
}

#[tokio::test]
async fn reports_digest_full_and_stops_when_disconnected() {
    let facts = FakeFacts::new();
    let digest = facts_digest(&facts.collect(PostureProbeConfig::default()).await);
    let (server, requests) = edge(vec![
        ok(challenge(&"a".repeat(64), 4)),
        // Full report (nothing held yet).
        ok(report(
            PostureReportStatus::Compliant,
            &digest,
            Some(challenge(&"b".repeat(64), 5)),
        )),
        // Unchanged facts: digest only.
        ok(report(
            PostureReportStatus::Compliant,
            &digest,
            Some(challenge(&"c".repeat(64), 6)),
        )),
        // Core wants full facts: sent at once.
        ok(report(
            PostureReportStatus::FullReportRequired,
            "",
            Some(challenge(&"d".repeat(64), 7)),
        )),
        ok(json!({
            "status": PostureReportStatus::NonCompliant as i32,
            "failed_checks": ["disk encryption is required"], "action": 2, "digest": digest,
            "next": null, "session_ended": true, "quarantined": false,
        })),
    ])
    .await;
    let status = run(&server, facts).await;
    assert_eq!(status.state, PostureMonitorState::NonCompliant as i32);
    assert_eq!(status.failed_checks, ["disk encryption is required"]);
    assert!(
        status.message.contains("disconnected"),
        "{}",
        status.message
    );

    let requests = requests.lock().unwrap().clone();
    let paths: Vec<&str> = requests.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/api/v1/posture/challenge",
            "/api/v1/posture/report",
            "/api/v1/posture/report",
            "/api/v1/posture/report",
            "/api/v1/posture/report",
        ]
    );
    let challenge_body = &requests[0].1;
    assert_eq!(challenge_body["token"], "polling-token");
    assert_eq!(challenge_body["pubkey"], "device-public-key");
    assert_eq!(challenge_body["location_id"], 3);
    let reports: Vec<&Value> = requests[1..].iter().map(|(_, body)| body).collect();
    // Nonces answered in order, sequence continuing after Core's last one.
    for (report, (nonce, sequence)) in reports.iter().zip([("a", 5), ("b", 6), ("c", 7), ("d", 8)])
    {
        assert_eq!(report["nonce"], nonce.repeat(64));
        assert_eq!(report["sequence"], sequence);
        assert_eq!(report["token"], "polling-token");
        assert_eq!(report["client_version"], PKG_VERSION);
    }
    assert!(reports[0]["facts"].is_object());
    assert_eq!(reports[0]["digest"], "");
    assert!(reports[1]["facts"].is_null());
    assert_eq!(reports[1]["digest"], digest);
    assert!(reports[2]["facts"].is_null());
    assert!(
        reports[3]["facts"].is_object(),
        "full facts after FULL_REPORT_REQUIRED"
    );
}

#[tokio::test]
async fn changed_facts_are_sent_in_full() {
    let facts = FakeFacts::new();
    let digest = facts_digest(&facts.collect(PostureProbeConfig::default()).await);
    let (server, requests) = edge(vec![
        ok(challenge(&"a".repeat(64), 0)),
        ok(report(
            PostureReportStatus::Compliant,
            &digest,
            Some(challenge(&"b".repeat(64), 1)),
        )),
        ok(json!({
            "status": PostureReportStatus::Compliant as i32, "failed_checks": [], "action": 1,
            "digest": "", "next": null, "session_ended": true, "quarantined": false,
        })),
    ])
    .await;
    let source = Arc::clone(&facts);
    let watcher = tokio::spawn(async move {
        // After the first report, the device changes.
        tokio::time::sleep(Duration::from_millis(1500)).await;
        source.set_disk_encrypted(false);
    });
    let status = run(&server, facts).await;
    watcher.await.unwrap();
    assert_eq!(status.state, PostureMonitorState::Stopped as i32);
    let requests = requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 3);
    assert_eq!(requests[2].1["facts"]["disk_encrypted"], false);
}

#[tokio::test]
async fn invalid_nonce_asks_for_a_new_challenge() {
    let facts = FakeFacts::new();
    let (server, requests) = edge(vec![
        ok(challenge(&"a".repeat(64), 0)),
        ResponseTemplate::new(428).set_body_json(json!({
            "error": "Posture report refused: expired nonce", "code": "posture_nonce_invalid",
        })),
        // Core restarted and lost the sequence? No: it tells the client where to continue.
        ok(challenge(&"b".repeat(64), 9)),
        ok(json!({
            "status": PostureReportStatus::Compliant as i32, "failed_checks": [], "action": 2,
            "digest": "", "next": null, "session_ended": true, "quarantined": false,
        })),
    ])
    .await;
    run(&server, facts).await;
    let requests = requests.lock().unwrap().clone();
    let paths: Vec<&str> = requests.iter().map(|(path, _)| path.as_str()).collect();
    assert_eq!(
        paths,
        [
            "/api/v1/posture/challenge",
            "/api/v1/posture/report",
            "/api/v1/posture/challenge",
            "/api/v1/posture/report",
        ]
    );
    assert_eq!(requests[1].1["sequence"], 1);
    assert_eq!(requests[3].1["sequence"], 10);
    assert_eq!(requests[3].1["nonce"], "b".repeat(64));
}

#[tokio::test]
async fn unreachable_edge_is_retried_and_refusal_stops() {
    let facts = FakeFacts::new();
    let (server, requests) = edge(vec![
        ResponseTemplate::new(502),
        ok(challenge(&"a".repeat(64), 0)),
        // The report did not get through: retried with the same nonce.
        ResponseTemplate::new(503),
        ResponseTemplate::new(401).set_body_json(json!({"error": "unauthorized", "code": null})),
    ])
    .await;
    let status = run(&server, facts).await;
    assert_eq!(status.state, PostureMonitorState::Stopped as i32);
    assert_eq!(status.message, "unauthorized");
    let requests = requests.lock().unwrap().clone();
    assert_eq!(requests.len(), 4);
    assert_eq!(requests[2].1["nonce"], requests[3].1["nonce"]);
    assert!(requests[3].1["sequence"].as_u64() > requests[2].1["sequence"].as_u64());
}

#[tokio::test]
async fn quarantined_device_keeps_reporting_until_lifted() {
    let facts = FakeFacts::new();
    let (server, requests) = edge(vec![
        ok(challenge(&"a".repeat(64), 0)),
        ok(json!({
            "status": PostureReportStatus::NonCompliant as i32,
            "failed_checks": ["firewall is required"], "action": 3, "digest": "d".repeat(64),
            "next": challenge(&"b".repeat(64), 1), "session_ended": true, "quarantined": true,
        })),
        ok(json!({
            "status": PostureReportStatus::Compliant as i32, "failed_checks": [], "action": 3,
            "digest": "e".repeat(64), "next": null, "session_ended": true, "quarantined": false,
        })),
    ])
    .await;
    let (tx, mut rx) = watch::channel(PostureMonitorStatus::default());
    let monitor = tokio::spawn(run_monitor(
        target(&server),
        facts,
        tx,
        CancellationToken::new(),
        options(),
    ));
    rx.wait_for(|s| s.state == PostureMonitorState::Quarantined as i32)
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), monitor)
        .await
        .unwrap()
        .unwrap();
    let status = rx.borrow().clone();
    assert_eq!(status.state, PostureMonitorState::Stopped as i32);
    assert!(status.message.contains("connect again"));
    assert_eq!(requests.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn monitors_start_list_and_stop() {
    let (server, _requests) = edge(vec![ok(challenge(&"a".repeat(64), 0))]).await;
    let monitors = Monitors::new(FakeFacts::new(), options());
    // Only HTTPS, or HTTP to loopback.
    let mut insecure = target(&server);
    insecure.proxy_url = Url::parse("http://edge.example.com").unwrap();
    assert!(monitors.start(insecure).is_err());
    let mut bad_token = target(&server);
    bad_token.token = String::new();
    assert!(monitors.start(bad_token).is_err());

    monitors.start(target(&server)).unwrap();
    let list = monitors.list();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].location_id, 3);
    assert_eq!(list[0].location_name, "Office");
    // Replacing keeps one monitor per location.
    monitors.start(target(&server)).unwrap();
    assert_eq!(monitors.list().len(), 1);
    let mut other = target(&server);
    other.location_id = 4;
    other.interface_name = "xg1".into();
    monitors.start(other).unwrap();
    assert_eq!(monitors.list().len(), 2);
    // Removing an interface stops its monitor only.
    monitors.interface_removed("xg0");
    let list = monitors.list();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].location_id, 4);
    assert!(monitors.stop(&list[0].instance_id, 4));
    assert!(!monitors.stop(&list[0].instance_id, 4));
    assert!(monitors.list().is_empty());
    // Bounded.
    for location_id in 1..=i64::try_from(MAX_MONITORS).unwrap() {
        let mut many = target(&server);
        many.location_id = location_id;
        monitors.start(many).unwrap();
    }
    let mut one_more = target(&server);
    one_more.location_id = 1000;
    assert!(monitors.start(one_more).is_err());
    monitors.stop_all();
    assert!(monitors.list().is_empty());
}

#[test]
fn target_validate_rejects_oversized_probes() {
    let base = MonitorTarget {
        instance_id: "0b0c3a52-3c27-4d4e-9a0c-3a8b7f1e2d11".into(),
        location_id: 3,
        location_name: "Office".into(),
        proxy_url: Url::parse("https://edge.example.com").unwrap(),
        pubkey: "device-public-key".into(),
        token: "polling-token".into(),
        interface_name: "xg0".into(),
        probes: PostureProbeConfig::default(),
    };
    assert!(base.validate().is_ok());

    let mut too_many_procs = base.clone();
    too_many_procs.probes.forbidden_processes = (0..513).map(|i| format!("p{i}")).collect();
    assert!(too_many_procs.validate().is_err());

    let mut too_many_roots = base.clone();
    too_many_roots.probes.trusted_root_sha256 = (0..513).map(|_| "a".repeat(64)).collect();
    assert!(too_many_roots.validate().is_err());

    let mut long_entry = base;
    long_entry.probes.forbidden_processes = vec!["x".repeat(129)];
    assert!(long_entry.validate().is_err());
}

#[tokio::test]
async fn cached_collect_keys_by_normalized_probes() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    let calls = AtomicUsize::new(0);
    let a = PostureProbeConfig {
        forbidden_processes: vec!["Ngrok".into(), "teamviewer".into()],
        trusted_root_sha256: vec!["AB".repeat(32)],
        ..Default::default()
    };
    let a_equiv = PostureProbeConfig {
        forbidden_processes: vec!["teamviewer".into(), "ngrok".into(), "ngrok".into()],
        trusted_root_sha256: vec!["ab".repeat(32)],
        ..Default::default()
    };
    let b = PostureProbeConfig {
        forbidden_processes: vec!["anydesk".into()],
        trusted_root_sha256: vec![],
        ..Default::default()
    };

    let f1 = cached_collect(a, |p| {
        calls.fetch_add(1, Ordering::SeqCst);
        async move {
            DevicePostureFacts {
                trusted_roots_present: p.trusted_root_sha256,
                process_watchlist_digest: Some(p.forbidden_processes.join(",")),
                ..Default::default()
            }
        }
    })
    .await;
    // Normalized-equivalent config hits the cache.
    let f2 = cached_collect(a_equiv, |p| {
        calls.fetch_add(1, Ordering::SeqCst);
        async move {
            DevicePostureFacts {
                trusted_roots_present: p.trusted_root_sha256,
                process_watchlist_digest: Some(p.forbidden_processes.join(",")),
                ..Default::default()
            }
        }
    })
    .await;
    assert_eq!(f1.trusted_roots_present, f2.trusted_roots_present);
    assert_eq!(f1.process_watchlist_digest, f2.process_watchlist_digest);
    assert_eq!(calls.load(Ordering::SeqCst), 1);

    // Distinct probe config does not cross-contaminate cached facts.
    let f3 = cached_collect(b, |p| {
        calls.fetch_add(1, Ordering::SeqCst);
        async move {
            DevicePostureFacts {
                trusted_roots_present: p.trusted_root_sha256,
                process_watchlist_digest: Some(p.forbidden_processes.join(",")),
                ..Default::default()
            }
        }
    })
    .await;
    assert_eq!(f3.process_watchlist_digest.as_deref(), Some("anydesk"));
    assert_eq!(calls.load(Ordering::SeqCst), 2);
}

#[test]
fn digest_detects_enterprise_probe_changes() {
    let base = DevicePostureFacts {
        os: PostureOs::Linux as i32,
        client_version: "2.4.0".into(),
        client_integrity_ok: Some(true),
        ..Default::default()
    };
    let mut tampered = base.clone();
    tampered.client_integrity_ok = Some(false);
    assert_ne!(facts_digest(&base), facts_digest(&tampered));

    let mut root_present = base.clone();
    root_present.trust_store_checked = Some(true);
    root_present.trusted_roots_present = vec!["ab".repeat(32)];
    assert_ne!(facts_digest(&base), facts_digest(&root_present));
}

#[tokio::test]
async fn run_monitor_with_signer_signs_reports() {
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
    use ring::signature::{UnparsedPublicKey, ECDSA_P256_SHA256_ASN1};

    use super::super::hwkey::{report_message, HwKeySigner, PlatformHwKeyStore};

    let dir = tempfile::tempdir().unwrap();
    let signer = Arc::new(PlatformHwKeyStore::open_in(dir.path().to_path_buf()));
    let nonce = "a".repeat(64);
    let (server, requests) = edge(vec![
        ok(challenge(&nonce, 0)),
        ok(json!({
            "status": PostureReportStatus::Compliant as i32,
            "failed_checks": [],
            "action": 1,
            "digest": "d".repeat(64),
            "next": null,
            "session_ended": true,
            "quarantined": false,
        })),
    ])
    .await;

    let tgt = target(&server);
    let key = signer.get_key(&tgt.instance_id).await.unwrap();
    let (tx, _rx) = watch::channel(PostureMonitorStatus::default());
    let facts = FakeFacts::new();
    let expected_digest = facts_digest(&facts.0.lock().unwrap());

    tokio::time::timeout(
        Duration::from_secs(10),
        run_monitor_with_signer(
            tgt.clone(),
            facts,
            tx,
            CancellationToken::new(),
            options(),
            Some(signer),
        ),
    )
    .await
    .unwrap();

    let seen = requests.lock().unwrap();
    assert_eq!(seen.len(), 2);
    let (ep, body) = &seen[1];
    assert_eq!(ep, "/api/v1/posture/report");
    let fp = body["hardware_key_fingerprint"].as_str().unwrap();
    let sig_b64 = body["hardware_key_signature"].as_str().unwrap();
    assert_eq!(fp, key.fingerprint);
    let sig_der = BASE64.decode(sig_b64).unwrap();
    let msg = report_message(tgt.location_id, &tgt.pubkey, &nonce, 1, &expected_digest);
    UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &key.spki_der[26..])
        .verify(&msg, &sig_der)
        .expect("signed report must verify");
}

#[tokio::test]
async fn cached_collect_separates_custom_checks_and_monitor_applies_challenge_probes() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use xguard_client_proto::xguard::client_types::{
        PostureCheckOutcome, PostureCustomCheck, PostureCustomCheckKind, PostureCustomCheckResult,
    };

    let check_a = PostureCustomCheck {
        id: "cc_1111111111111111".into(),
        kind: PostureCustomCheckKind::FileExists as i32,
        path: Some("/tmp/a".into()),
        ..Default::default()
    };
    let check_b = PostureCustomCheck {
        id: "cc_2222222222222222".into(),
        kind: PostureCustomCheckKind::FileExists as i32,
        path: Some("/tmp/b".into()),
        ..Default::default()
    };
    let p1 = PostureProbeConfig {
        custom_checks: vec![check_a.clone()],
        ..Default::default()
    };
    let p2 = PostureProbeConfig {
        custom_checks: vec![check_b.clone()],
        ..Default::default()
    };

    let calls = AtomicUsize::new(0);
    let _ = cached_collect(p1.clone(), |p| {
        calls.fetch_add(1, Ordering::SeqCst);
        async move {
            DevicePostureFacts {
                custom_check_results: p
                    .custom_checks
                    .into_iter()
                    .map(|c| PostureCustomCheckResult {
                        id: c.id,
                        outcome: PostureCheckOutcome::True as i32,
                        matched_detail: c.path,
                    })
                    .collect(),
                ..Default::default()
            }
        }
    })
    .await;
    let r2 = cached_collect(p2, |p| {
        calls.fetch_add(1, Ordering::SeqCst);
        async move {
            DevicePostureFacts {
                custom_check_results: p
                    .custom_checks
                    .into_iter()
                    .map(|c| PostureCustomCheckResult {
                        id: c.id,
                        outcome: PostureCheckOutcome::True as i32,
                        matched_detail: c.path,
                    })
                    .collect(),
                ..Default::default()
            }
        }
    })
    .await;
    assert_eq!(calls.load(Ordering::SeqCst), 2);
    assert_eq!(r2.custom_check_results[0].id, "cc_2222222222222222");

    struct ProbeRecordingFacts(StdMutex<Vec<PostureProbeConfig>>);
    impl FactsSource for ProbeRecordingFacts {
        fn collect(
            &self,
            probes: PostureProbeConfig,
        ) -> Pin<Box<dyn Future<Output = DevicePostureFacts> + Send + '_>> {
            self.0.lock().unwrap().push(probes);
            Box::pin(async {
                DevicePostureFacts {
                    os: PostureOs::Linux as i32,
                    client_version: "2.4.0".into(),
                    disk_encrypted: Some(true),
                    facts_revision: 4,
                    ..Default::default()
                }
            })
        }
    }

    let nonce = "a".repeat(64);
    let next_nonce = "b".repeat(64);
    let ch = json!({
        "nonce": nonce, "interval_secs": 1, "jitter_percent": 0,
        "full_report_period_secs": 900, "full_report_required": true,
        "expires_in_secs": 10, "last_sequence": 0,
        "probes": {
            "forbidden_processes": ["frpc"],
            "trusted_root_sha256": [],
            "custom_checks": [check_a],
            "catalog_products": [],
            "collect_windows_av_status": false,
        }
    });
    let next_ch = json!({
        "nonce": next_nonce, "interval_secs": 1, "jitter_percent": 0,
        "full_report_period_secs": 900, "full_report_required": false,
        "expires_in_secs": 10, "last_sequence": 1,
        "probes": {
            "forbidden_processes": ["ngrok"],
            "trusted_root_sha256": [],
            "custom_checks": [check_b],
            "catalog_products": [],
            "collect_windows_av_status": true,
        }
    });
    let (server, _) = edge(vec![
        ok(ch),
        ok(report(
            PostureReportStatus::Compliant,
            &"d".repeat(64),
            Some(next_ch),
        )),
        ok(json!({
            "status": PostureReportStatus::Compliant as i32,
            "failed_checks": [],
            "action": 2,
            "digest": "e".repeat(64),
            "next": null,
            "session_ended": true,
            "quarantined": false,
        })),
    ])
    .await;

    let seen_probes = Arc::new(ProbeRecordingFacts(StdMutex::new(Vec::new())));
    let (tx, _rx) = watch::channel(PostureMonitorStatus::default());
    // The service keeps every probe config Core sends as the location's only probe set.
    type Delivered = Vec<(String, i64, Vec<String>)>;
    let delivered: Arc<StdMutex<Delivered>> = Arc::default();
    let sink_record = Arc::clone(&delivered);
    let sink: super::ProbeSink = Arc::new(move |instance, location, probes| {
        sink_record.lock().unwrap().push((
            instance.to_owned(),
            location,
            probes.forbidden_processes.clone(),
        ));
    });
    let monitored = target(&server);
    let (instance, location) = (monitored.instance_id.clone(), monitored.location_id);
    tokio::time::timeout(
        Duration::from_secs(10),
        super::run_monitor_with_sink(
            monitored,
            seen_probes.clone(),
            tx,
            CancellationToken::new(),
            options(),
            None,
            Some(sink),
        ),
    )
    .await
    .unwrap();
    assert_eq!(
        *delivered.lock().unwrap(),
        [
            (instance.clone(), location, vec!["frpc".to_owned()]),
            (instance, location, vec!["ngrok".to_owned()]),
        ]
    );

    let recorded = seen_probes.0.lock().unwrap();
    assert_eq!(recorded.len(), 2);
    assert_eq!(recorded[0].forbidden_processes, ["frpc"]);
    assert_eq!(recorded[0].custom_checks[0].id, "cc_1111111111111111");
    assert_eq!(recorded[1].forbidden_processes, ["ngrok"]);
    assert_eq!(recorded[1].custom_checks[0].id, "cc_2222222222222222");
    assert!(recorded[1].collect_windows_av_status);
}
