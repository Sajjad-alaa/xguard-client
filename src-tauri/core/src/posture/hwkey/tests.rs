use std::sync::{Arc, Mutex};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use ring::{
    rand::SystemRandom,
    signature::{
        EcdsaKeyPair, KeyPair, UnparsedPublicKey, ECDSA_P256_SHA256_ASN1,
        ECDSA_P256_SHA256_FIXED_SIGNING,
    },
};
use serde_json::json;
use wiremock::{
    matchers::{body_partial_json, method, path},
    Mock, MockServer, ResponseTemplate,
};

use super::{
    connect_message, encode_der_ecdsa_sig, encode_p256_spki, is_server_nonce,
    linux_tpm::{LinuxTpmKeyStore, TpmTransport},
    mfa_start_message,
    register::{
        register_hardware_key, register_or_confirm, request_sign_challenge, RegisterOutcome,
    },
    register_message, report_message, rotate_message, sign_start,
    software::SoftwareKeyStore,
    spki_fingerprint, store, validate_signing_payload, HwKeyError, HwKeySigner, StartPurpose,
    P256_SPKI_HEADER,
};
use xguard_client_proto::xguard::client_types::{HardwareKeyBacking, HardwareKeySignaturePurpose};

fn nonce(c: char) -> String {
    c.to_string().repeat(64)
}

#[test]
fn spki_and_software_roundtrip_verifies_with_ring() {
    let dir = tempfile::tempdir().unwrap();
    let store = SoftwareKeyStore::new(dir.path().to_path_buf());
    let key = store.get_key("inst-uuid-1").unwrap();
    assert_eq!(key.spki_der.len(), 91);
    assert_eq!(&key.spki_der[..26], &P256_SPKI_HEADER);
    assert_eq!(key.spki_der[26], 0x04);
    assert_eq!(key.fingerprint.len(), 64);
    assert_eq!(spki_fingerprint(&key.spki_der), key.fingerprint);

    let msg = report_message(7, "wg-pub", "nonce-123", 4, "digest-abc");
    let (sig_der, fp) = store.sign("inst-uuid-1", &msg).unwrap();
    assert_eq!(fp, key.fingerprint);

    let pk = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &key.spki_der[26..]);
    pk.verify(&msg, &sig_der)
        .expect("ring signature must verify");
}

#[test]
fn signing_prefix_allowlist_and_canonical_messages() {
    for good in [
        register_message(
            "pk",
            "n",
            xguard_client_proto::xguard::client_types::HardwareKeyBacking::Tpm,
            "fp",
        ),
        report_message(1, "pk", "n", 2, "d"),
        connect_message(1, "pk", "n", "d"),
        mfa_start_message(1, "pk", "n", ""),
        rotate_message("pk", "n", "old", "new", HardwareKeyBacking::Tpm),
    ] {
        validate_signing_payload(&good).expect("allowed prefix must pass");
    }

    assert_eq!(
        String::from_utf8(report_message(3, "wg", "nn", 9, "dig")).unwrap(),
        "xguard-posture-report-v1\n3\nwg\nnn\n9\ndig"
    );
    assert_eq!(
        String::from_utf8(mfa_start_message(5, "wg", "nn", "")).unwrap(),
        "xguard-mfa-start-v2\n5\nwg\nnn\n"
    );
    assert_eq!(
        String::from_utf8(connect_message(5, "wg", "nn", "dig")).unwrap(),
        "xguard-posture-connect-v2\n5\nwg\nnn\ndig"
    );
    assert_eq!(
        String::from_utf8(rotate_message(
            "wg",
            "nn",
            "a",
            "b",
            HardwareKeyBacking::Tpm
        ))
        .unwrap(),
        "xguard-hwkey-rotate-v1\nwg\nnn\na\nb\ntpm"
    );
    // The old client-timestamp messages are no longer signed.
    for old in [
        b"xguard-posture-connect-v1\n1\npk\n100\nn\nd".as_slice(),
        b"xguard-mfa-start-v1\n1\npk\n100\nn\n".as_slice(),
    ] {
        assert!(matches!(
            validate_signing_payload(old),
            Err(HwKeyError::DisallowedPayload)
        ));
    }
    assert!(is_server_nonce(&nonce('a')));
    assert!(!is_server_nonce(&nonce('A')));
    assert!(!is_server_nonce("abc"));

    assert!(matches!(
        validate_signing_payload(b"arbitrary-oracle-payload\n"),
        Err(HwKeyError::DisallowedPayload)
    ));
    assert!(matches!(
        validate_signing_payload(b"xguard-posture-report-v1"),
        Err(HwKeyError::DisallowedPayload)
    ));
    let mut oversized = b"xguard-posture-report-v1\n".to_vec();
    oversized.resize(5000, b'a');
    assert!(matches!(
        validate_signing_payload(&oversized),
        Err(HwKeyError::DisallowedPayload)
    ));
}

struct MockTpmTransport {
    kp: EcdsaKeyPair,
    seen_commands: Mutex<Vec<u32>>,
}

impl MockTpmTransport {
    fn new() -> Self {
        let rng = SystemRandom::new();
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &rng).unwrap();
        let kp = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref(), &rng)
            .unwrap();
        Self {
            kp,
            seen_commands: Mutex::new(Vec::new()),
        }
    }

    fn tpm2b_public(&self) -> Vec<u8> {
        let pub_bytes = self.kp.public_key().as_ref(); // 0x04 || x(32) || y(32)
        let mut tpmt = Vec::new();
        tpmt.extend_from_slice(&0x0023u16.to_be_bytes()); // ECC
        tpmt.extend_from_slice(&0x000Bu16.to_be_bytes()); // SHA256
        tpmt.extend_from_slice(&0x0004_0072u32.to_be_bytes()); // attrs
        tpmt.extend_from_slice(&0u16.to_be_bytes()); // authPolicy
        tpmt.extend_from_slice(&0x0010u16.to_be_bytes()); // NULL sym
        tpmt.extend_from_slice(&0x0018u16.to_be_bytes()); // ECDSA
        tpmt.extend_from_slice(&0x000Bu16.to_be_bytes()); // SHA256
        tpmt.extend_from_slice(&0x0003u16.to_be_bytes()); // P256
        tpmt.extend_from_slice(&0x0010u16.to_be_bytes()); // NULL KDF
        tpmt.extend_from_slice(&32u16.to_be_bytes());
        tpmt.extend_from_slice(&pub_bytes[1..33]);
        tpmt.extend_from_slice(&32u16.to_be_bytes());
        tpmt.extend_from_slice(&pub_bytes[33..65]);
        let mut out = Vec::new();
        out.extend_from_slice(&(tpmt.len() as u16).to_be_bytes());
        out.extend_from_slice(&tpmt);
        out
    }
}

impl TpmTransport for MockTpmTransport {
    fn transmit(&self, command: &[u8]) -> Result<Vec<u8>, HwKeyError> {
        let cc = u32::from_be_bytes(command[6..10].try_into().unwrap());
        self.seen_commands.lock().unwrap().push(cc);
        let mut rsp = Vec::new();
        match cc {
            0x0000_0131 | 0x0000_0157 => {
                // CreatePrimary / Load -> objectHandle 0x80000001
                rsp.extend_from_slice(&0x8002u16.to_be_bytes());
                rsp.extend_from_slice(&14u32.to_be_bytes());
                rsp.extend_from_slice(&0u32.to_be_bytes());
                rsp.extend_from_slice(&0x8000_0001u32.to_be_bytes());
            }
            0x0000_0153 => {
                // Create -> paramSize + outPrivate + outPublic
                let pub_blob = self.tpm2b_public();
                let mut params = Vec::new();
                params.extend_from_slice(&4u16.to_be_bytes());
                params.extend_from_slice(b"priv");
                params.extend_from_slice(&pub_blob);
                let total = 14 + params.len() as u32;
                rsp.extend_from_slice(&0x8002u16.to_be_bytes());
                rsp.extend_from_slice(&total.to_be_bytes());
                rsp.extend_from_slice(&0u32.to_be_bytes());
                rsp.extend_from_slice(&(params.len() as u32).to_be_bytes());
                rsp.extend_from_slice(&params);
            }
            0x0000_015D => {
                // Sign: extract payload digest? Sign over mock payload is in real test; wait —
                // `kp.sign` hashes its input! So in MockTpmTransport we verify TPM wire framing by
                // emitting fixed-format TPMT_SIGNATURE from raw SHA-256? Wait: ring `EcdsaKeyPair`
                // hashes message internally, so if we know the message we can pass it, OR check DER!
                let mut params = Vec::new();
                params.extend_from_slice(&0x0018u16.to_be_bytes()); // ECDSA
                params.extend_from_slice(&0x000Bu16.to_be_bytes()); // SHA256
                let r = [0x81u8; 32]; // high-bit set tests DER integer zero-padding
                let s = [0x01u8; 32];
                params.extend_from_slice(&32u16.to_be_bytes());
                params.extend_from_slice(&r);
                params.extend_from_slice(&32u16.to_be_bytes());
                params.extend_from_slice(&s);
                let total = 14 + params.len() as u32;
                rsp.extend_from_slice(&0x8002u16.to_be_bytes());
                rsp.extend_from_slice(&total.to_be_bytes());
                rsp.extend_from_slice(&0u32.to_be_bytes());
                rsp.extend_from_slice(&(params.len() as u32).to_be_bytes());
                rsp.extend_from_slice(&params);
            }
            0x0000_0165 => {
                // FlushContext
                rsp.extend_from_slice(&0x8001u16.to_be_bytes());
                rsp.extend_from_slice(&10u32.to_be_bytes());
                rsp.extend_from_slice(&0u32.to_be_bytes());
            }
            other => panic!("unexpected TPM CC 0x{other:08x}"),
        }
        Ok(rsp)
    }
}

#[test]
fn tpm_wire_flow_extracts_spki_and_encodes_der_sig() {
    let dir = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTpmTransport::new());
    struct SharedMock(Arc<MockTpmTransport>);
    impl TpmTransport for SharedMock {
        fn transmit(&self, command: &[u8]) -> Result<Vec<u8>, HwKeyError> {
            self.0.transmit(command)
        }
    }

    let expected_spki = encode_p256_spki(mock.kp.public_key().as_ref()).unwrap();
    let store = LinuxTpmKeyStore::with_transport(
        dir.path().to_path_buf(),
        Box::new(SharedMock(Arc::clone(&mock))),
    );
    let key = store.get_key("inst-tpm-1").unwrap();
    assert_eq!(key.spki_der, expected_spki);
    assert_eq!(
        key.backing,
        xguard_client_proto::xguard::client_types::HardwareKeyBacking::Tpm
    );

    let msg = report_message(1, "pk", "nonce", 1, "dig");
    let (der, fp) = store.sign("inst-tpm-1", &msg).unwrap();
    assert_eq!(fp, spki_fingerprint(&expected_spki));
    assert_eq!(der, encode_der_ecdsa_sig(&[0x81u8; 32], &[0x01u8; 32]));
    // High bit set in `r` must prepend a 0x00 byte -> length 33.
    assert_eq!(der[0], 0x30);
    assert_eq!(der[2], 0x02);
    assert_eq!(der[3], 33);
    assert_eq!(der[4], 0x00);

    let seen = mock.seen_commands.lock().unwrap().clone();
    assert_eq!(
        seen,
        vec![
            0x0000_0131, // CreatePrimary
            0x0000_0153, // Create
            0x0000_0165, // FlushContext(primary)
            0x0000_0131, // CreatePrimary
            0x0000_0157, // Load
            0x0000_015D, // Sign
            0x0000_0165, // FlushContext(key)
            0x0000_0165, // FlushContext(primary)
        ]
    );
}

#[test]
fn tpm_and_software_key_stores_enforce_max_instances_and_validate_ids() {
    let tpm_dir = tempfile::tempdir().unwrap();
    let mock = Arc::new(MockTpmTransport::new());
    struct SharedMock(Arc<MockTpmTransport>);
    impl TpmTransport for SharedMock {
        fn transmit(&self, command: &[u8]) -> Result<Vec<u8>, HwKeyError> {
            self.0.transmit(command)
        }
    }
    let tpm_store =
        LinuxTpmKeyStore::with_transport(tpm_dir.path().to_path_buf(), Box::new(SharedMock(mock)));
    for i in 0..64 {
        tpm_store.get_key(&format!("tpm-cap-{i:02}")).unwrap();
    }
    assert!(matches!(
        tpm_store.get_key("tpm-cap-64"),
        Err(HwKeyError::Storage(_))
    ));
    assert!(matches!(
        tpm_store.get_key("../escape"),
        Err(HwKeyError::InvalidInstanceId)
    ));
    // Already-created keys still load cleanly at the cap.
    assert!(tpm_store.get_key("tpm-cap-00").is_ok());

    let sw_dir = tempfile::tempdir().unwrap();
    let sw_store = SoftwareKeyStore::new(sw_dir.path().to_path_buf());
    for i in 0..64 {
        sw_store.get_key(&format!("sw-cap-{i:02}")).unwrap();
    }
    assert!(matches!(
        sw_store.get_key("sw-cap-64"),
        Err(HwKeyError::Storage(_))
    ));
}

#[tokio::test]
async fn challenge_register_and_sqlite_persistence_roundtrip() {
    let dir = tempfile::tempdir().unwrap();
    let signer = super::PlatformHwKeyStore::open_in(dir.path().to_path_buf());
    // Force software path in an isolated directory via SoftwareKeyStore? On Linux without TPM
    // open_in uses software automatically; with or without TPM open_in returns a valid P-256 key.
    let key = signer.get_key("inst-uuid-reg").await.unwrap();

    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/posture/key/challenge"))
        .and(body_partial_json(
            json!({"pubkey": "wg-pub", "token": "tok-1"}),
        ))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "nonce": nonce('a'),
            "expires_in_secs": 300
        })))
        .expect(1)
        .mount(&server)
        .await;

    Mock::given(method("POST"))
        .and(path("/api/v1/posture/key/register"))
        .and(body_partial_json(json!({
            "pubkey": "wg-pub",
            "token": "tok-1",
            "nonce": nonce('a'),
            "public_key_spki_b64": BASE64.encode(&key.spki_der),
            "backing": key.backing as i32,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "fingerprint": key.fingerprint,
            "backing": key.backing as i32,
            "attestation_status": 1
        })))
        .expect(1)
        .mount(&server)
        .await;

    let url = reqwest::Url::parse(&server.uri()).unwrap();
    let resp = register_hardware_key(&url, "wg-pub", "tok-1", "inst-uuid-reg", &signer)
        .await
        .unwrap();
    assert_eq!(resp.fingerprint, key.fingerprint);

    let db_pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
    sqlx::query("CREATE TABLE instance (id INTEGER PRIMARY KEY, name TEXT)")
        .execute(&db_pool)
        .await
        .unwrap();
    sqlx::query("INSERT INTO instance (id, name) VALUES (1, 'test')")
        .execute(&db_pool)
        .await
        .unwrap();
    sqlx::query(include_str!(
        "../../../../migrations/20261126090000_add_instance_hardware_key.sql"
    ))
    .execute(&db_pool)
    .await
    .unwrap();
    store::save(&db_pool, 1, &key.fingerprint, "software")
        .await
        .unwrap();
    let loaded = store::load(&db_pool, 1).await.unwrap();
    assert_eq!(loaded.fingerprint, key.fingerprint);
    store::delete(&db_pool, 1).await.unwrap();
    assert!(store::load(&db_pool, 1).await.is_none());
}

#[tokio::test]
async fn sign_start_signs_only_core_nonces_over_the_v2_message() {
    let dir = tempfile::tempdir().unwrap();
    let signer = super::PlatformHwKeyStore::open_in(dir.path().to_path_buf());
    let key = signer.get_key("inst").await.unwrap();
    // A client-chosen nonce (anything but 64 lowercase hex) is refused.
    for bad in ["client-nonce-12345678", &nonce('A'), ""] {
        assert!(matches!(
            sign_start(&signer, "inst", StartPurpose::MfaStart, 3, "wg", bad, "").await,
            Err(HwKeyError::DisallowedPayload)
        ));
    }
    for purpose in [StartPurpose::MfaStart, StartPurpose::PostureConnect] {
        let sig = sign_start(&signer, "inst", purpose, 3, "wg", &nonce('b'), "dig")
            .await
            .unwrap();
        assert_eq!(sig.nonce, nonce('b'));
        assert_eq!(sig.timestamp, 0);
        assert_eq!(sig.key_fingerprint, key.fingerprint);
        let der = BASE64.decode(&sig.signature).unwrap();
        let pk = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &key.spki_der[26..]);
        pk.verify(&purpose.message(3, "wg", &nonce('b'), "dig"), &der)
            .expect("signature over the canonical v2 message");
    }
    assert_eq!(
        StartPurpose::from_proto(HardwareKeySignaturePurpose::MfaStart as i32),
        Some(StartPurpose::MfaStart)
    );
    assert_eq!(
        StartPurpose::from_proto(HardwareKeySignaturePurpose::KeyRotate as i32),
        None
    );
    assert_eq!(StartPurpose::from_proto(99), None);
}

#[tokio::test]
async fn register_or_confirm_proves_possession_when_already_registered() {
    let dir = tempfile::tempdir().unwrap();
    let signer = super::PlatformHwKeyStore::open_in(dir.path().to_path_buf());
    let key = signer.get_key("inst").await.unwrap();
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/posture/key/challenge"))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "error": "device already has a registered hardware key",
            "code": "device_key_already_registered",
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/posture/key/sign-challenge"))
        .and(body_partial_json(json!({
            "pubkey": "wg", "token": "tok", "location_id": 0,
            "purpose": HardwareKeySignaturePurpose::KeyRotate as i32,
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "nonce": nonce('c'), "expires_in_secs": 120,
        })))
        .mount(&server)
        .await;
    // Core verifies the rotation to the same key and answers with the registered key.
    Mock::given(method("POST"))
        .and(path("/api/v1/posture/key/rotate"))
        .and(body_partial_json(json!({
            "nonce": nonce('c'),
            "public_key_spki_b64": BASE64.encode(&key.spki_der),
        })))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "fingerprint": key.fingerprint,
            "backing": key.backing as i32,
            "attestation_status": 1,
        })))
        .expect(1)
        .mount(&server)
        .await;
    let url = reqwest::Url::parse(&server.uri()).unwrap();
    assert_eq!(
        register_or_confirm(&url, "wg", "tok", "inst", &signer).await,
        RegisterOutcome::Registered {
            fingerprint: key.fingerprint.clone(),
            backing: key.backing,
        }
    );
    let rotate = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.url.path().ends_with("key/rotate"))
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&rotate.body).unwrap();
    // Both signatures are by this key: over the rotation to itself, and the registration proof.
    let pk = UnparsedPublicKey::new(&ECDSA_P256_SHA256_ASN1, &key.spki_der[26..]);
    let old_sig = BASE64
        .decode(body["old_key_signature"].as_str().unwrap())
        .unwrap();
    pk.verify(
        &rotate_message(
            "wg",
            &nonce('c'),
            &key.fingerprint,
            &key.fingerprint,
            key.backing,
        ),
        &old_sig,
    )
    .unwrap();
    let proof = BASE64
        .decode(body["proof_signature"].as_str().unwrap())
        .unwrap();
    pk.verify(
        &register_message("wg", &nonce('c'), key.backing, &key.fingerprint),
        &proof,
    )
    .unwrap();
}

#[tokio::test]
async fn register_or_confirm_reports_conflicts_revocation_and_old_servers() {
    let dir = tempfile::tempdir().unwrap();
    let signer = super::PlatformHwKeyStore::open_in(dir.path().to_path_buf());
    // Another key registered: the possession proof is refused.
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/posture/key/challenge"))
        .respond_with(ResponseTemplate::new(409).set_body_json(json!({
            "error": "already", "code": "device_key_already_registered",
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/posture/key/sign-challenge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "nonce": nonce('d'), "expires_in_secs": 120,
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/posture/key/rotate"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": "Hardware key signature invalid: old key: signature verification failed",
            "code": "posture_signature_invalid",
        })))
        .mount(&server)
        .await;
    let url = reqwest::Url::parse(&server.uri()).unwrap();
    assert!(matches!(
        register_or_confirm(&url, "wg", "tok", "inst", &signer).await,
        RegisterOutcome::Conflict(_)
    ));

    let revoked = MockServer::start().await;
    Mock::given(method("POST"))
        .respond_with(ResponseTemplate::new(403).set_body_json(json!({
            "error": "revoked", "code": "device_revoked",
        })))
        .mount(&revoked)
        .await;
    let url = reqwest::Url::parse(&revoked.uri()).unwrap();
    assert!(matches!(
        register_or_confirm(&url, "wg", "tok", "inst", &signer).await,
        RegisterOutcome::Conflict(_)
    ));

    let old = MockServer::start().await;
    let url = reqwest::Url::parse(&old.uri()).unwrap();
    assert!(matches!(
        register_or_confirm(&url, "wg", "tok", "inst", &signer).await,
        RegisterOutcome::Unsupported(_)
    ));

    // A sign challenge answer that is not a Core nonce is refused.
    let bad = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/posture/key/sign-challenge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "nonce": "short", "expires_in_secs": 120,
        })))
        .mount(&bad)
        .await;
    let url = reqwest::Url::parse(&bad.uri()).unwrap();
    assert!(
        request_sign_challenge(&url, "wg", "tok", 1, HardwareKeySignaturePurpose::MfaStart)
            .await
            .is_err()
    );
}

/// Linux and Windows: the app has no key of its own. With the service unreachable nothing is
/// registered, nothing is signed, and no user-level key appears.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn no_user_level_fallback_when_the_service_is_unreachable() {
    use crate::database::models::{
        instance::{ClientTrafficPolicy, Instance, OpenIdProviderKind},
        NoId,
    };
    let dir = tempfile::tempdir().unwrap();
    // SAFETY: test-only override of the service socket, read when the channel connects.
    unsafe {
        std::env::set_var(
            "XGUARD_DAEMON_SOCKET",
            dir.path().join("no-service.sock").to_str().unwrap(),
        );
    }
    let pool = sqlx::SqlitePool::connect("sqlite::memory:").await.unwrap();
    sqlx::migrate!("../migrations").run(&pool).await.unwrap();
    let instance = Instance {
        id: NoId,
        name: "acme".into(),
        uuid: "uuid-no-fallback".into(),
        url: "https://core.example".into(),
        proxy_url: "https://proxy.example".into(),
        username: "alice".into(),
        token: Some("polling-token".into()),
        client_traffic_policy: ClientTrafficPolicy::None,
        enterprise_enabled: false,
        disable_tunnels: false,
        openid_display_name: None,
        openid_provider_kind: OpenIdProviderKind::Custom,
        mfa_configured_methods: None,
        mfa_contract: crate::mfa_contract::MfaContract::Legacy,
        mfa_capabilities: None,
        smtp_configured: None,
        openid_available: None,
    }
    .save(&pool)
    .await
    .unwrap();
    let before = super::legacy_user_key_dir().map(|d| {
        std::fs::read_dir(d.join("software"))
            .map(Iterator::count)
            .unwrap_or(0)
    });
    assert!(!super::client::ensure_registered(&pool, &instance, "wg").await);
    let after = super::legacy_user_key_dir().map(|d| {
        std::fs::read_dir(d.join("software"))
            .map(Iterator::count)
            .unwrap_or(0)
    });
    assert_eq!(before, after);
    assert!(store::load(&pool, instance.id).await.is_none());
}
