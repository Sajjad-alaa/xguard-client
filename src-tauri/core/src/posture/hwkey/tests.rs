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
use sha2::{Digest, Sha256};
use wiremock::{
    matchers::{body_partial_json, method, path},
    Mock, MockServer, ResponseTemplate,
};

use super::{
    connect_message, encode_der_ecdsa_sig, encode_p256_spki, is_server_nonce,
    linux_tpm::{encode_tpm2_certify_cbor, LinuxTpmKeyStore, TpmTransport},
    mfa_start_message, p1363_p256_to_der, parse_bcrypt_ecc_p256_public_blob,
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
    ek_cert_der: Option<Vec<u8>>,
    certify_info: Vec<u8>,
    certify_sig: Vec<u8>,
    seen_qualifying_data: Mutex<Option<Vec<u8>>>,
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
            ek_cert_der: None,
            certify_info: vec![0xff, 0x54, 0x43, 0x47, 0x80, 0x17, 1, 2],
            certify_sig: vec![0x00, 0x18, 0x00, 0x0b, 0x00, 0x02, 1, 2],
            seen_qualifying_data: Mutex::new(None),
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
            0x0000_0169 => {
                // TPM2_NV_ReadPublic
                let nv_index = u32::from_be_bytes(command[10..14].try_into().unwrap());
                if let Some(der) = self.ek_cert_der.as_ref().filter(|_| nv_index == 0x01C0_000A) {
                    let mut nv_pub = Vec::new();
                    nv_pub.extend_from_slice(&nv_index.to_be_bytes());
                    nv_pub.extend_from_slice(&0x000Bu16.to_be_bytes()); // SHA256
                    nv_pub.extend_from_slice(&0u32.to_be_bytes()); // attrs
                    nv_pub.extend_from_slice(&0u16.to_be_bytes()); // authPolicy
                    nv_pub.extend_from_slice(&(der.len() as u16).to_be_bytes());
                    let total = 10 + 2 + nv_pub.len() as u32;
                    rsp.extend_from_slice(&0x8001u16.to_be_bytes());
                    rsp.extend_from_slice(&total.to_be_bytes());
                    rsp.extend_from_slice(&0u32.to_be_bytes());
                    rsp.extend_from_slice(&(nv_pub.len() as u16).to_be_bytes());
                    rsp.extend_from_slice(&nv_pub);
                } else {
                    rsp.extend_from_slice(&0x8001u16.to_be_bytes());
                    rsp.extend_from_slice(&10u32.to_be_bytes());
                    rsp.extend_from_slice(&0x0000_018Bu32.to_be_bytes()); // TPM_RC_HANDLE
                }
            }
            0x0000_014E => {
                // TPM2_NV_Read
                let size = u16::from_be_bytes(command[31..33].try_into().unwrap()) as usize;
                let offset = u16::from_be_bytes(command[33..35].try_into().unwrap()) as usize;
                let der = self.ek_cert_der.as_deref().unwrap_or(&[]);
                let start = offset.min(der.len());
                let end = (offset + size).min(der.len());
                let chunk = &der[start..end];
                let mut params = Vec::with_capacity(2 + chunk.len());
                params.extend_from_slice(&(chunk.len() as u16).to_be_bytes());
                params.extend_from_slice(chunk);
                let total = 14 + params.len() as u32;
                rsp.extend_from_slice(&0x8002u16.to_be_bytes());
                rsp.extend_from_slice(&total.to_be_bytes());
                rsp.extend_from_slice(&0u32.to_be_bytes());
                rsp.extend_from_slice(&(params.len() as u32).to_be_bytes());
                rsp.extend_from_slice(&params);
            }
            0x0000_0148 => {
                // TPM2_Certify: capture qualifyingData after 2x 9-byte PWAP sessions (offset 40)
                let qd_len = u16::from_be_bytes(command[40..42].try_into().unwrap()) as usize;
                let qd = command[42..42 + qd_len].to_vec();
                *self.seen_qualifying_data.lock().unwrap() = Some(qd);
                let mut params =
                    Vec::with_capacity(2 + self.certify_info.len() + self.certify_sig.len());
                params.extend_from_slice(&(self.certify_info.len() as u16).to_be_bytes());
                params.extend_from_slice(&self.certify_info);
                params.extend_from_slice(&self.certify_sig);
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

#[test]
fn tpm_get_attestation_falls_back_to_ek_cert_from_nv() {
    let dir = tempfile::tempdir().unwrap();
    let mut mock = MockTpmTransport::new();
    let mut ek_der = vec![0xab; 1100];
    ek_der[0] = 0x30;
    ek_der[1] = 0x82;
    mock.ek_cert_der = Some(ek_der.clone());
    let mock = Arc::new(mock);

    struct SharedMock(Arc<MockTpmTransport>);
    impl TpmTransport for SharedMock {
        fn transmit(&self, command: &[u8]) -> Result<Vec<u8>, HwKeyError> {
            self.0.transmit(command)
        }
    }

    let store = LinuxTpmKeyStore::with_transport(
        dir.path().to_path_buf(),
        Box::new(SharedMock(Arc::clone(&mock))),
    );
    let att = store
        .get_attestation("inst-ek-1", &nonce('a'))
        .unwrap()
        .expect("EK cert attestation should be returned");
    assert_eq!(att.format, "tpm_ek_cert");
    assert_eq!(att.certificate_chain_b64, vec![BASE64.encode(&ek_der)]);
    assert!(att.attestation_object_b64.is_none());

    let seen = mock.seen_commands.lock().unwrap().clone();
    assert_eq!(
        seen.iter().filter(|&&cc| cc == 0x0000_0169).count(),
        1,
        "TPM2_NV_ReadPublic should probe ECC EK index"
    );
    assert_eq!(
        seen.iter().filter(|&&cc| cc == 0x0000_014E).count(),
        2,
        "TPM2_NV_Read should fetch 1100-byte cert in two chunks"
    );
}

#[test]
fn tpm_get_attestation_uses_ak_config_tpm2_certify() {
    let dir = tempfile::tempdir().unwrap();
    let ak_cert_b64 = BASE64.encode(b"mock-ak-cert-der");
    std::fs::write(
        dir.path().join("ak.json"),
        serde_json::to_vec(&json!({
            "ak_handle": 0x8101_0001u32,
            "certificate_chain_b64": [ak_cert_b64],
        }))
        .unwrap(),
    )
    .unwrap();

    let mock = Arc::new(MockTpmTransport::new());
    struct SharedMock(Arc<MockTpmTransport>);
    impl TpmTransport for SharedMock {
        fn transmit(&self, command: &[u8]) -> Result<Vec<u8>, HwKeyError> {
            self.0.transmit(command)
        }
    }

    let store = LinuxTpmKeyStore::with_transport(
        dir.path().to_path_buf(),
        Box::new(SharedMock(Arc::clone(&mock))),
    );
    let att = store
        .get_attestation("inst-certify-1", "nonce-abc")
        .unwrap()
        .expect("tpm2_certify attestation should be returned");
    assert_eq!(att.format, "tpm2_certify");
    assert_eq!(att.certificate_chain_b64, vec![ak_cert_b64]);
    assert_eq!(
        mock.seen_qualifying_data.lock().unwrap().as_deref(),
        Some(&Sha256::digest(b"nonce-abc")[..])
    );

    let cbor = BASE64
        .decode(att.attestation_object_b64.as_deref().unwrap())
        .unwrap();
    assert_eq!(cbor[0], 0xa4);
    assert_eq!(
        cbor,
        encode_tpm2_certify_cbor(
            &mock.certify_info,
            &mock.certify_sig,
            &mock.tpm2b_public()[2..]
        )
    );
}

#[tokio::test]
async fn register_hardware_key_sends_challenge_bound_attestation() {
    use std::{future::Future, pin::Pin};
    use super::{HwKeyAttestationData, HwKeyPublic, HwKeySig};

    let dir = tempfile::tempdir().unwrap();
    let ak_cert_b64 = BASE64.encode(b"mock-ak-cert-der");
    std::fs::write(
        dir.path().join("ak.json"),
        serde_json::to_vec(&json!({
            "ak_handle": 0x8101_0001u32,
            "certificate_chain_b64": [ak_cert_b64],
        }))
        .unwrap(),
    )
    .unwrap();

    let mock = Arc::new(MockTpmTransport::new());
    struct SharedMock(Arc<MockTpmTransport>);
    impl TpmTransport for SharedMock {
        fn transmit(&self, command: &[u8]) -> Result<Vec<u8>, HwKeyError> {
            self.0.transmit(command)
        }
    }
    struct TestTpmSigner(LinuxTpmKeyStore);
    impl HwKeySigner for TestTpmSigner {
        fn get_key<'a>(
            &'a self,
            instance_id: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<HwKeyPublic, HwKeyError>> + Send + 'a>> {
            Box::pin(async move { self.0.get_key(instance_id) })
        }
        fn sign<'a>(
            &'a self,
            instance_id: &'a str,
            payload: &'a [u8],
        ) -> Pin<Box<dyn Future<Output = Result<HwKeySig, HwKeyError>> + Send + 'a>> {
            Box::pin(async move {
                let (der, fingerprint) = self.0.sign(instance_id, payload)?;
                Ok(HwKeySig {
                    signature: BASE64.encode(der),
                    fingerprint,
                })
            })
        }
        fn get_attestation<'a>(
            &'a self,
            instance_id: &'a str,
            challenge_nonce: &'a str,
        ) -> Pin<Box<dyn Future<Output = Result<Option<HwKeyAttestationData>, HwKeyError>> + Send + 'a>>
        {
            Box::pin(async move { self.0.get_attestation(instance_id, challenge_nonce) })
        }
    }

    let store = LinuxTpmKeyStore::with_transport(
        dir.path().to_path_buf(),
        Box::new(SharedMock(Arc::clone(&mock))),
    );
    let key = store.get_key("inst-reg-att").unwrap();
    let signer = TestTpmSigner(store);

    let challenge_nonce = nonce('e');
    let server = MockServer::start().await;
    Mock::given(method("POST"))
        .and(path("/api/v1/posture/key/challenge"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "nonce": challenge_nonce,
            "expires_in_secs": 120,
        })))
        .mount(&server)
        .await;
    Mock::given(method("POST"))
        .and(path("/api/v1/posture/key/register"))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({
            "fingerprint": key.fingerprint,
            "backing": HardwareKeyBacking::Tpm as i32,
            "attestation_status": 2,
        })))
        .expect(1)
        .mount(&server)
        .await;

    let url = reqwest::Url::parse(&server.uri()).unwrap();
    let resp = register_hardware_key(&url, "wg", "tok", "inst-reg-att", &signer)
        .await
        .unwrap();
    assert_eq!(resp.fingerprint, key.fingerprint);
    assert_eq!(
        mock.seen_qualifying_data.lock().unwrap().as_deref(),
        Some(&Sha256::digest(challenge_nonce.as_bytes())[..])
    );

    let reg = server
        .received_requests()
        .await
        .unwrap()
        .into_iter()
        .find(|r| r.url.path().ends_with("key/register"))
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(&reg.body).unwrap();
    assert_eq!(body["nonce"], json!(challenge_nonce));
    assert_eq!(body["attestation"]["format"], json!("tpm2_certify"));
    assert_eq!(
        body["attestation"]["certificate_chain_b64"],
        json!([ak_cert_b64])
    );
    let expected_cbor = encode_tpm2_certify_cbor(
        &mock.certify_info,
        &mock.certify_sig,
        &mock.tpm2b_public()[2..],
    );
    assert_eq!(
        body["attestation"]["attestation_object_b64"],
        json!(BASE64.encode(expected_cbor))
    );
}

#[test]
fn parse_bcrypt_ecc_p256_public_blob_valid_and_rejects_bad() {
    let mut blob = Vec::with_capacity(72);
    blob.extend_from_slice(&0x3153_4345u32.to_le_bytes()); // "ECS1"
    blob.extend_from_slice(&32u32.to_le_bytes());
    blob.extend_from_slice(&[0x11u8; 32]);
    blob.extend_from_slice(&[0x22u8; 32]);

    let mut point = [0u8; 65];
    point[0] = 0x04;
    point[1..33].copy_from_slice(&[0x11u8; 32]);
    point[33..65].copy_from_slice(&[0x22u8; 32]);
    assert_eq!(
        parse_bcrypt_ecc_p256_public_blob(&blob).unwrap(),
        encode_p256_spki(&point).unwrap()
    );

    assert!(matches!(
        parse_bcrypt_ecc_p256_public_blob(&blob[..71]),
        Err(HwKeyError::Crypto(_))
    ));
    let mut bad_magic = blob.clone();
    bad_magic[0..4].copy_from_slice(&0x3253_4345u32.to_le_bytes());
    assert!(matches!(
        parse_bcrypt_ecc_p256_public_blob(&bad_magic),
        Err(HwKeyError::Crypto(_))
    ));
    let mut bad_cb = blob;
    bad_cb[4..8].copy_from_slice(&48u32.to_le_bytes());
    assert!(matches!(
        parse_bcrypt_ecc_p256_public_blob(&bad_cb),
        Err(HwKeyError::Crypto(_))
    ));
}

#[test]
fn p1363_p256_to_der_encodes_and_validates_len() {
    let mut raw = [0u8; 64];
    raw[..32].fill(0x80);
    raw[32..64].fill(0x7f);
    let der = p1363_p256_to_der(&raw).unwrap();
    assert_eq!(der, encode_der_ecdsa_sig(&raw[..32], &raw[32..64]));
    assert_eq!(der[0], 0x30);
    assert_eq!(der[2], 0x02);
    assert_eq!(der[3], 33);
    assert_eq!(der[4], 0x00);

    let mut trimmed = [0u8; 64];
    trimmed[0] = 0x00;
    trimmed[1] = 0x00;
    trimmed[2] = 0x05;
    // All-zero `s` stays a single 0x00 byte.
    let trimmed_der = p1363_p256_to_der(&trimmed).unwrap();
    assert_eq!(
        trimmed_der,
        encode_der_ecdsa_sig(&trimmed[..32], &trimmed[32..64])
    );

    assert!(matches!(
        p1363_p256_to_der(&raw[..63]),
        Err(HwKeyError::Crypto(_))
    ));
    let too_long = [0u8; 65];
    assert!(matches!(
        p1363_p256_to_der(&too_long),
        Err(HwKeyError::Crypto(_))
    ));
}

/// Attack: a caller registers instance after instance until the TPM's key storage is full.
#[test]
fn windows_tpm_keys_are_capped() {
    let ours: Vec<String> = (0..super::MAX_TPM_KEYS)
        .map(|i| format!("{}{i:032x}", super::TPM_KEY_NAME_PREFIX))
        .collect();
    assert!(!super::may_create_tpm_key(&ours));
    assert!(super::may_create_tpm_key(&ours[1..]));
    // Other applications' keys do not count against XGuard's limit.
    let mut mixed: Vec<String> = ours[1..].to_vec();
    mixed.extend((0..100).map(|i| format!("Other-App-{i}")));
    assert!(super::may_create_tpm_key(&mixed));
}
