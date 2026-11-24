//! Hardware-bound ECDSA P-256 device identity (Wave B).
//!
//! Uses TPM 2.0 (`/dev/tpmrm0`) on Linux when available, or per-instance software P-256 keys
//! stored in `0600` files elsewhere. Every signature enforces a strict domain-separated payload
//! prefix allowlist (`ALLOWED_SIGNING_PREFIXES`).

pub mod daemon_signer;
pub mod linux_tpm;
#[cfg(target_os = "macos")]
pub mod macos_se;
pub mod register;
pub mod software;
pub mod store;
#[cfg(windows)]
pub mod windows_tpm;

#[cfg(test)]
mod tests;

use std::{future::Future, path::PathBuf, pin::Pin, sync::Arc};

use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64};
use chrono::Utc;
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use xguard_client_proto::xguard::client_types::{HardwareKeyBacking, HardwareKeySignature};

/// Standard X.509 SubjectPublicKeyInfo header for ECDSA P-256 (`secp256r1`), preceding the
/// 65-byte uncompressed SEC1 point (`0x04 || X(32) || Y(32)`).
pub const P256_SPKI_HEADER: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Maximum payload length accepted for signing by the daemon or platform store.
pub const MAX_SIGNING_PAYLOAD_LEN: usize = 4096;

/// Allowed canonical message prefixes; arbitrary signing oracle requests are rejected.
pub const ALLOWED_SIGNING_PREFIXES: [&[u8]; 4] = [
    b"xguard-hwkey-register-v1\n",
    b"xguard-posture-report-v1\n",
    b"xguard-posture-connect-v1\n",
    b"xguard-mfa-start-v1\n",
];

#[derive(Debug, thiserror::Error)]
pub enum HwKeyError {
    #[error("invalid instance identifier")]
    InvalidInstanceId,
    #[error("payload exceeds size limit or lacks an allowed XGuard signing prefix")]
    DisallowedPayload,
    #[error("hardware key storage error: {0}")]
    Storage(String),
    #[error("hardware key crypto error: {0}")]
    Crypto(String),
    #[error("TPM error: {0}")]
    Tpm(String),
    #[error("daemon hardware key error: {0}")]
    Daemon(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HwKeyAttestationData {
    pub format: String,
    pub certificate_chain_b64: Vec<String>,
    pub attestation_object_b64: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HwKeyPublic {
    pub spki_der: Vec<u8>,
    pub fingerprint: String,
    pub backing: HardwareKeyBacking,
    pub attestation: Option<HwKeyAttestationData>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HwKeySig {
    pub signature: String,
    pub fingerprint: String,
}

/// Validates an instance identifier before using it in key paths or daemon RPCs.
pub fn validate_instance_id(instance_id: &str) -> Result<(), HwKeyError> {
    if instance_id.is_empty()
        || instance_id.len() > 256
        || instance_id.bytes().any(|b| b.is_ascii_control())
    {
        return Err(HwKeyError::InvalidInstanceId);
    }
    Ok(())
}

/// Enforces the Wave B domain-separation prefix allowlist and payload bound.
pub fn validate_signing_payload(payload: &[u8]) -> Result<(), HwKeyError> {
    if payload.len() > MAX_SIGNING_PAYLOAD_LEN
        || !ALLOWED_SIGNING_PREFIXES
            .iter()
            .any(|prefix| payload.starts_with(prefix))
    {
        return Err(HwKeyError::DisallowedPayload);
    }
    Ok(())
}

/// Builds a canonical 91-byte P-256 SubjectPublicKeyInfo DER encoding from a 65-byte SEC1
/// uncompressed point (`0x04 || X(32) || Y(32)`).
pub fn encode_p256_spki(uncompressed_point: &[u8]) -> Result<Vec<u8>, HwKeyError> {
    if uncompressed_point.len() != 65 || uncompressed_point[0] != 0x04 {
        return Err(HwKeyError::Crypto(
            "expected 65-byte uncompressed SEC1 P-256 point".into(),
        ));
    }
    let mut spki = Vec::with_capacity(91);
    spki.extend_from_slice(&P256_SPKI_HEADER);
    spki.extend_from_slice(uncompressed_point);
    Ok(spki)
}

/// Returns the lowercase hex SHA-256 fingerprint of SPKI DER bytes.
#[must_use]
pub fn spki_fingerprint(spki_der: &[u8]) -> String {
    hex::encode(Sha256::digest(spki_der))
}

fn encode_der_uint(buf: &mut Vec<u8>, scalar: &[u8]) {
    let trimmed = scalar
        .iter()
        .position(|&b| b != 0)
        .map_or(&scalar[scalar.len().saturating_sub(1)..], |pos| {
            &scalar[pos..]
        });
    let trimmed = if trimmed.is_empty() { &[0u8][..] } else { trimmed };
    let needs_pad = (trimmed[0] & 0x80) != 0;
    let int_len = trimmed.len() + usize::from(needs_pad);
    buf.push(0x02);
    buf.push(u8::try_from(int_len).unwrap_or(0xff));
    if needs_pad {
        buf.push(0x00);
    }
    buf.extend_from_slice(trimmed);
}

/// Encodes raw ECDSA `(r, s)` scalar bytes into an ASN.1 DER `SEQUENCE { INTEGER r, INTEGER s }`.
#[must_use]
pub fn encode_der_ecdsa_sig(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut inner = Vec::with_capacity(r.len() + s.len() + 8);
    encode_der_uint(&mut inner, r);
    encode_der_uint(&mut inner, s);
    let mut der = Vec::with_capacity(2 + inner.len());
    der.push(0x30);
    der.push(u8::try_from(inner.len()).unwrap_or(0xff));
    der.extend_from_slice(&inner);
    der
}

/// Wire string name for a [`HardwareKeyBacking`].
#[must_use]
pub const fn backing_as_str(backing: HardwareKeyBacking) -> &'static str {
    match backing {
        HardwareKeyBacking::Tee => "tee",
        HardwareKeyBacking::Tpm => "tpm",
        HardwareKeyBacking::SecureEnclave => "secure_enclave",
        HardwareKeyBacking::Strongbox => "strongbox",
        HardwareKeyBacking::Software | HardwareKeyBacking::Unspecified => "software",
    }
}

/// Domain-separated canonical registration proof message (matches Core verbatim).
#[must_use]
pub fn register_message(
    device_pubkey: &str,
    nonce: &str,
    backing: HardwareKeyBacking,
    fingerprint: &str,
) -> Vec<u8> {
    format!(
        "xguard-hwkey-register-v1\n{device_pubkey}\n{nonce}\n{}\n{fingerprint}",
        backing_as_str(backing)
    )
    .into_bytes()
}

/// Domain-separated canonical continuous posture report message (matches Core verbatim).
#[must_use]
pub fn report_message(
    location_id: i64,
    device_pubkey: &str,
    nonce: &str,
    sequence: u64,
    effective_digest: &str,
) -> Vec<u8> {
    format!(
        "xguard-posture-report-v1\n{location_id}\n{device_pubkey}\n{nonce}\n{sequence}\n{effective_digest}"
    )
    .into_bytes()
}

/// Domain-separated canonical posture-only connect message (matches Core verbatim).
#[must_use]
pub fn connect_message(
    location_id: i64,
    device_pubkey: &str,
    timestamp: i64,
    nonce: &str,
    facts_digest: &str,
) -> Vec<u8> {
    format!(
        "xguard-posture-connect-v1\n{location_id}\n{device_pubkey}\n{timestamp}\n{nonce}\n{facts_digest}"
    )
    .into_bytes()
}

/// Domain-separated canonical MFA start message (`facts_digest` is empty when no posture).
#[must_use]
pub fn mfa_start_message(
    location_id: i64,
    device_pubkey: &str,
    timestamp: i64,
    nonce: &str,
    facts_digest: &str,
) -> Vec<u8> {
    format!(
        "xguard-mfa-start-v1\n{location_id}\n{device_pubkey}\n{timestamp}\n{nonce}\n{facts_digest}"
    )
    .into_bytes()
}

/// Generates a 64-character lowercase hex random nonce for connect / MFA replay protection.
pub fn random_nonce_hex() -> Result<String, HwKeyError> {
    let mut bytes = [0u8; 32];
    SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| HwKeyError::Crypto("OS CSPRNG failure".into()))?;
    Ok(hex::encode(bytes))
}

/// Abstract signer used by continuous monitor, posture connect, MFA start, and registration.
pub trait HwKeySigner: Send + Sync {
    fn get_key<'a>(
        &'a self,
        instance_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<HwKeyPublic, HwKeyError>> + Send + 'a>>;

    fn sign<'a>(
        &'a self,
        instance_id: &'a str,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<HwKeySig, HwKeyError>> + Send + 'a>>;
}

/// Signs a connect or MFA start payload and wraps it into [`HardwareKeySignature`].
pub async fn sign_timestamped<F>(
    signer: &dyn HwKeySigner,
    instance_uuid: &str,
    build_msg: F,
) -> Result<HardwareKeySignature, HwKeyError>
where
    F: FnOnce(i64, &str) -> Vec<u8>,
{
    let timestamp = Utc::now().timestamp();
    let nonce = random_nonce_hex()?;
    let payload = build_msg(timestamp, &nonce);
    let sig = signer.sign(instance_uuid, &payload).await?;
    Ok(HardwareKeySignature {
        key_fingerprint: sig.fingerprint,
        timestamp,
        nonce,
        signature: sig.signature,
    })
}

enum PlatformBackend {
    #[cfg(target_os = "linux")]
    Linux(linux_tpm::LinuxTpmKeyStore),
    #[cfg(windows)]
    Windows(windows_tpm::WindowsKeyStore),
    #[cfg(target_os = "macos")]
    Macos(macos_se::MacosKeyStore),
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    Software(software::SoftwareKeyStore),
}

/// Local platform hardware key store (runs inside the daemon on Linux/Windows and inside the
/// app/fallback elsewhere).
pub struct PlatformHwKeyStore {
    backend: Arc<PlatformBackend>,
}

impl PlatformHwKeyStore {
    #[must_use]
    pub fn open_daemon() -> Self {
        Self::open_in(default_daemon_dir())
    }

    #[must_use]
    pub fn open_user() -> Self {
        Self::open_in(default_user_dir())
    }

    #[must_use]
    pub fn open_in(dir: PathBuf) -> Self {
        #[cfg(target_os = "linux")]
        let backend = PlatformBackend::Linux(linux_tpm::LinuxTpmKeyStore::open(dir));
        #[cfg(windows)]
        let backend = PlatformBackend::Windows(windows_tpm::WindowsKeyStore::open(dir));
        #[cfg(target_os = "macos")]
        let backend = PlatformBackend::Macos(macos_se::MacosKeyStore::open(dir));
        #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
        let backend = PlatformBackend::Software(software::SoftwareKeyStore::new(dir));
        Self {
            backend: Arc::new(backend),
        }
    }

    /// Synchronous key lookup for daemon / test use.
    pub fn get_key_sync(&self, instance_id: &str) -> Result<HwKeyPublic, HwKeyError> {
        validate_instance_id(instance_id)?;
        match &*self.backend {
            #[cfg(target_os = "linux")]
            PlatformBackend::Linux(s) => s.get_key(instance_id),
            #[cfg(windows)]
            PlatformBackend::Windows(s) => s.get_key(instance_id),
            #[cfg(target_os = "macos")]
            PlatformBackend::Macos(s) => s.get_key(instance_id),
            #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
            PlatformBackend::Software(s) => s.get_key(instance_id),
        }
    }

    /// Synchronous signing for daemon / test use.
    pub fn sign_sync(&self, instance_id: &str, payload: &[u8]) -> Result<HwKeySig, HwKeyError> {
        validate_instance_id(instance_id)?;
        validate_signing_payload(payload)?;
        let (raw_der, fingerprint) = match &*self.backend {
            #[cfg(target_os = "linux")]
            PlatformBackend::Linux(s) => s.sign(instance_id, payload)?,
            #[cfg(windows)]
            PlatformBackend::Windows(s) => s.sign(instance_id, payload)?,
            #[cfg(target_os = "macos")]
            PlatformBackend::Macos(s) => s.sign(instance_id, payload)?,
            #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
            PlatformBackend::Software(s) => s.sign(instance_id, payload)?,
        };
        Ok(HwKeySig {
            signature: BASE64.encode(&raw_der),
            fingerprint,
        })
    }
}

impl HwKeySigner for PlatformHwKeyStore {
    fn get_key<'a>(
        &'a self,
        instance_id: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<HwKeyPublic, HwKeyError>> + Send + 'a>> {
        let backend = Arc::clone(&self.backend);
        let id = instance_id.to_owned();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                PlatformHwKeyStore { backend }.get_key_sync(&id)
            })
            .await
            .map_err(|err| HwKeyError::Crypto(format!("signing worker failed: {err}")))?
        })
    }

    fn sign<'a>(
        &'a self,
        instance_id: &'a str,
        payload: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<HwKeySig, HwKeyError>> + Send + 'a>> {
        let backend = Arc::clone(&self.backend);
        let id = instance_id.to_owned();
        let bytes = payload.to_vec();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                PlatformHwKeyStore { backend }.sign_sync(&id, &bytes)
            })
            .await
            .map_err(|err| HwKeyError::Crypto(format!("signing worker failed: {err}")))?
        })
    }
}

fn default_user_dir() -> PathBuf {
    crate::app_data_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("hwkeys")
}

fn default_daemon_dir() -> PathBuf {
    #[cfg(windows)]
    {
        std::env::var_os("LOCALAPPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| {
                PathBuf::from(r"C:\Windows\System32\config\systemprofile\AppData\Local")
            })
            .join("XGuard")
            .join("hwkeys")
    }
    #[cfg(target_os = "linux")]
    {
        PathBuf::from("/etc/xguard/hwkeys")
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    {
        default_user_dir()
    }
}
