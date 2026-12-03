//! Hardware-bound ECDSA P-256 device identity (Wave B).
//!
//! - Linux: TPM 2.0 (`/dev/tpmrm0`) when available, otherwise a software P-256 key in a `0600`
//!   file under `/etc/xguard/hwkeys`, held by the privileged service.
//! - Windows: TPM 2.0 via NCrypt Platform Crypto Provider (`MS_PLATFORM_CRYPTO_PROVIDER`) when
//!   available, otherwise a software P-256 key held by the service (reported honestly as `software`).
//! - macOS: Secure Enclave P-256 key in the Data Protection Keychain (`kSecAttrTokenIDSecureEnclave`)
//!   when available, otherwise a software P-256 key held by the app (reported honestly as `software`).
//!
//! On Linux and Windows only the service holds the key and it signs only messages it builds
//! itself: registration proofs ([`register`]), continuous reports (its monitor loop) and posture
//! connect / MFA start over a Core-issued nonce with facts it collected (`SignDeviceStart`).
//! There is no generic signing RPC and no user-level fallback key ([`client`]).

pub mod client;
pub mod linux_tpm;
#[cfg(target_os = "macos")]
pub mod macos_se;
pub mod register;
pub mod software;
pub mod store;
#[cfg(windows)]
pub mod windows_tpm;

/// Prefix of every Windows TPM (PCP) key XGuard creates.
pub const TPM_KEY_NAME_PREFIX: &str = "XGuard-HwKey-";

/// TPM keys XGuard creates at most (one per instance), as in the other stores, so a caller
/// cannot fill the TPM's key storage.
pub const MAX_TPM_KEYS: usize = 64;

/// Whether one more Windows TPM key may be created, given the names of the machine's PCP keys
/// (only XGuard's own keys count).
#[must_use]
pub fn may_create_tpm_key<S: AsRef<str>>(existing: &[S]) -> bool {
    existing
        .iter()
        .filter(|name| name.as_ref().starts_with(TPM_KEY_NAME_PREFIX))
        .count()
        < MAX_TPM_KEYS
}

#[cfg(test)]
mod tests;

use std::{future::Future, path::PathBuf, pin::Pin, sync::Arc};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use sha2::{Digest, Sha256};
use xguard_client_proto::xguard::client_types::{
    HardwareKeyBacking, HardwareKeySignature, HardwareKeySignaturePurpose,
};

/// Standard X.509 SubjectPublicKeyInfo header for ECDSA P-256 (`secp256r1`), preceding the
/// 65-byte uncompressed SEC1 point (`0x04 || X(32) || Y(32)`).
pub const P256_SPKI_HEADER: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a,
    0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// Maximum payload length accepted for signing by the daemon or platform store.
pub const MAX_SIGNING_PAYLOAD_LEN: usize = 4096;

/// Canonical message prefixes the key store signs (defense in depth: callers inside the service
/// build every message themselves).
pub const ALLOWED_SIGNING_PREFIXES: [&[u8]; 5] = [
    b"xguard-hwkey-register-v1\n",
    b"xguard-hwkey-rotate-v1\n",
    b"xguard-posture-report-v1\n",
    b"xguard-posture-connect-v2\n",
    b"xguard-mfa-start-v2\n",
];

/// Length of a Core-issued nonce (256 bits, lowercase hex).
pub const SERVER_NONCE_LEN: usize = 64;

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
        || instance_id.len() > 64
        || !instance_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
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
    let trimmed = if trimmed.is_empty() {
        &[0u8][..]
    } else {
        trimmed
    };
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

/// Parses a Windows `BCRYPT_ECCPUBLIC_BLOB` for ECDSA P-256 (`BCRYPT_ECDSA_PUBLIC_P256_MAGIC`)
/// into a canonical 91-byte SubjectPublicKeyInfo DER key.
pub fn parse_bcrypt_ecc_p256_public_blob(blob: &[u8]) -> Result<Vec<u8>, HwKeyError> {
    const BCRYPT_ECDSA_PUBLIC_P256_MAGIC: u32 = 0x3153_4345; // "ECS1"
    if blob.len() != 72 {
        return Err(HwKeyError::Crypto(format!(
            "unexpected BCRYPT_ECCPUBLIC_BLOB length {} (expected 72)",
            blob.len()
        )));
    }
    let magic = u32::from_le_bytes([blob[0], blob[1], blob[2], blob[3]]);
    let cb_key = u32::from_le_bytes([blob[4], blob[5], blob[6], blob[7]]);
    if magic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC || cb_key != 32 {
        return Err(HwKeyError::Crypto(format!(
            "unexpected BCRYPT_ECCKEY_BLOB header magic=0x{magic:08x} cbKey={cb_key}"
        )));
    }
    let mut uncompressed = [0u8; 65];
    uncompressed[0] = 0x04;
    uncompressed[1..33].copy_from_slice(&blob[8..40]);
    uncompressed[33..65].copy_from_slice(&blob[40..72]);
    encode_p256_spki(&uncompressed)
}

/// Converts a 64-byte IEEE P1363 `(r || s)` ECDSA P-256 signature (from Windows `NCryptSignHash`)
/// into canonical ASN.1 DER encoding.
pub fn p1363_p256_to_der(sig: &[u8]) -> Result<Vec<u8>, HwKeyError> {
    if sig.len() != 64 {
        return Err(HwKeyError::Crypto(format!(
            "expected 64-byte P1363 P-256 signature, got {} bytes",
            sig.len()
        )));
    }
    Ok(encode_der_ecdsa_sig(&sig[..32], &sig[32..64]))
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

/// Domain-separated canonical posture-only connect message over a Core-issued nonce (matches
/// Core verbatim).
#[must_use]
pub fn connect_message(
    location_id: i64,
    device_pubkey: &str,
    nonce: &str,
    facts_digest: &str,
) -> Vec<u8> {
    format!("xguard-posture-connect-v2\n{location_id}\n{device_pubkey}\n{nonce}\n{facts_digest}")
        .into_bytes()
}

/// Domain-separated canonical MFA start message over a Core-issued nonce (`facts_digest` is
/// empty when no posture; matches Core verbatim).
#[must_use]
pub fn mfa_start_message(
    location_id: i64,
    device_pubkey: &str,
    nonce: &str,
    facts_digest: &str,
) -> Vec<u8> {
    format!("xguard-mfa-start-v2\n{location_id}\n{device_pubkey}\n{nonce}\n{facts_digest}")
        .into_bytes()
}

/// Domain-separated key rotation message, signed by the old key (matches Core verbatim).
#[must_use]
pub fn rotate_message(
    device_pubkey: &str,
    nonce: &str,
    old_fingerprint: &str,
    new_fingerprint: &str,
    new_backing: HardwareKeyBacking,
) -> Vec<u8> {
    format!(
        "xguard-hwkey-rotate-v1\n{device_pubkey}\n{nonce}\n{old_fingerprint}\n{new_fingerprint}\n{}",
        backing_as_str(new_backing)
    )
    .into_bytes()
}

/// Whether `nonce` looks like a Core-issued nonce (64 lowercase hex characters).
#[must_use]
pub fn is_server_nonce(nonce: &str) -> bool {
    nonce.len() == SERVER_NONCE_LEN
        && nonce
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// What a signed start request is for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StartPurpose {
    PostureConnect,
    MfaStart,
}

impl StartPurpose {
    /// The canonical message for this purpose.
    #[must_use]
    pub fn message(
        self,
        location_id: i64,
        device_pubkey: &str,
        nonce: &str,
        digest: &str,
    ) -> Vec<u8> {
        match self {
            Self::PostureConnect => connect_message(location_id, device_pubkey, nonce, digest),
            Self::MfaStart => mfa_start_message(location_id, device_pubkey, nonce, digest),
        }
    }

    #[must_use]
    pub const fn proto(self) -> HardwareKeySignaturePurpose {
        match self {
            Self::PostureConnect => HardwareKeySignaturePurpose::PostureConnect,
            Self::MfaStart => HardwareKeySignaturePurpose::MfaStart,
        }
    }

    #[must_use]
    pub fn from_proto(raw: i32) -> Option<Self> {
        match HardwareKeySignaturePurpose::try_from(raw).ok()? {
            HardwareKeySignaturePurpose::PostureConnect => Some(Self::PostureConnect),
            HardwareKeySignaturePurpose::MfaStart => Some(Self::MfaStart),
            HardwareKeySignaturePurpose::KeyRotate | HardwareKeySignaturePurpose::Unspecified => {
                None
            }
        }
    }
}

/// Signs a connect or MFA start over a Core-issued `nonce` with `signer` (inside the service,
/// or the app's own key store on macOS).
pub async fn sign_start(
    signer: &dyn HwKeySigner,
    instance_uuid: &str,
    purpose: StartPurpose,
    location_id: i64,
    device_pubkey: &str,
    nonce: &str,
    facts_digest: &str,
) -> Result<HardwareKeySignature, HwKeyError> {
    if !is_server_nonce(nonce) {
        return Err(HwKeyError::DisallowedPayload);
    }
    let payload = purpose.message(location_id, device_pubkey, nonce, facts_digest);
    let sig = signer.sign(instance_uuid, &payload).await?;
    Ok(HardwareKeySignature {
        key_fingerprint: sig.fingerprint,
        timestamp: 0,
        nonce: nonce.to_owned(),
        signature: sig.signature,
    })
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

    /// Builds a fresh challenge-bound platform attestation (e.g., `TPM2_Certify` or TPM EK cert
    /// chain) for `instance_id` using Core's registration/rotation `challenge_nonce`.
    fn get_attestation<'a>(
        &'a self,
        _instance_id: &'a str,
        _challenge_nonce: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<HwKeyAttestationData>, HwKeyError>> + Send + 'a>>
    {
        Box::pin(async { Ok(None) })
    }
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

/// Local platform key store: inside the service on Linux and Windows, inside the app on macOS.
pub struct PlatformHwKeyStore {
    backend: Arc<PlatformBackend>,
}

impl PlatformHwKeyStore {
    #[must_use]
    pub fn open_daemon() -> Self {
        Self::open_in(default_daemon_dir())
    }

    /// The app's own key store. Only on platforms where the service does not hold the key
    /// (macOS): on Linux and Windows a user-level key would be exportable by the user and
    /// would not match the service's key, so there is none.
    #[cfg(not(any(target_os = "linux", windows)))]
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

    /// Synchronous challenge-bound attestation retrieval for daemon / test use.
    pub fn get_attestation_sync(
        &self,
        instance_id: &str,
        challenge_nonce: &str,
    ) -> Result<Option<HwKeyAttestationData>, HwKeyError> {
        validate_instance_id(instance_id)?;
        match &*self.backend {
            #[cfg(target_os = "linux")]
            PlatformBackend::Linux(s) => s.get_attestation(instance_id, challenge_nonce),
            #[cfg(windows)]
            PlatformBackend::Windows(s) => s.get_attestation(instance_id, challenge_nonce),
            #[cfg(target_os = "macos")]
            PlatformBackend::Macos(s) => s.get_attestation(instance_id, challenge_nonce),
            #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
            PlatformBackend::Software(_) => Ok(None),
        }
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
            tokio::task::spawn_blocking(move || PlatformHwKeyStore { backend }.get_key_sync(&id))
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

    fn get_attestation<'a>(
        &'a self,
        instance_id: &'a str,
        challenge_nonce: &'a str,
    ) -> Pin<Box<dyn Future<Output = Result<Option<HwKeyAttestationData>, HwKeyError>> + Send + 'a>>
    {
        let backend = Arc::clone(&self.backend);
        let id = instance_id.to_owned();
        let nonce = challenge_nonce.to_owned();
        Box::pin(async move {
            tokio::task::spawn_blocking(move || {
                PlatformHwKeyStore { backend }.get_attestation_sync(&id, &nonce)
            })
            .await
            .map_err(|err| HwKeyError::Crypto(format!("attestation worker failed: {err}")))?
        })
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
fn default_user_dir() -> PathBuf {
    crate::app_data_dir()
        .unwrap_or_else(std::env::temp_dir)
        .join("hwkeys")
}

/// Where the service keeps its keys and its record of registered instances.
#[must_use]
pub fn daemon_key_dir() -> PathBuf {
    default_daemon_dir()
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

/// Where a pre-2.2.1 app kept its user-level fallback keys (Linux and Windows). Only checked
/// for leftovers to warn about; never used for signing.
#[cfg(any(target_os = "linux", windows))]
#[must_use]
pub fn legacy_user_key_dir() -> Option<PathBuf> {
    crate::app_data_dir().map(|dir| dir.join("hwkeys"))
}
