//! Raw TPM 2.0 ECDSA P-256 hardware key support over `/dev/tpmrm0` (with an injectable
//! `TpmTransport` for unit testing and transparent software fallback when no TPM exists).

use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::Mutex,
};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use ring::digest;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use xguard_client_proto::xguard::client_types::HardwareKeyBacking;

use super::{
    encode_der_ecdsa_sig, encode_p256_spki,
    software::{ensure_private_dir, write_private_file, SoftwareKeyStore},
    spki_fingerprint, HwKeyAttestationData, HwKeyError, HwKeyPublic,
};

const TPM_DEVICE_PATH: &str = "/dev/tpmrm0";

const TPM_ST_NO_SESSIONS: u16 = 0x8001;
const TPM_ST_SESSIONS: u16 = 0x8002;
const TPM_ST_HASHCHECK: u16 = 0x8024;

const TPM_RC_SUCCESS: u32 = 0;

const TPM_CC_CREATE_PRIMARY: u32 = 0x0000_0131;
const TPM_CC_CERTIFY: u32 = 0x0000_0148;
const TPM_CC_NV_READ: u32 = 0x0000_014E;
const TPM_CC_CREATE: u32 = 0x0000_0153;
const TPM_CC_LOAD: u32 = 0x0000_0157;
const TPM_CC_SIGN: u32 = 0x0000_015D;
const TPM_CC_FLUSH_CONTEXT: u32 = 0x0000_0165;
const TPM_CC_NV_READ_PUBLIC: u32 = 0x0000_0169;

const TPM_RH_OWNER: u32 = 0x4000_0001;
const TPM_RH_NULL: u32 = 0x4000_0007;
const TPM_RS_PW: u32 = 0x4000_0009;
const TPM_NV_ECC_EK_CERT: u32 = 0x01C0_000A;
const TPM_NV_RSA_EK_CERT: u32 = 0x01C0_0002;
const NV_READ_CHUNK: usize = 1024;
const MAX_EK_CERT_BYTES: usize = 8192;

const TPM_ALG_SHA256: u16 = 0x000B;
const TPM_ALG_AES: u16 = 0x0006;
const TPM_ALG_CFB: u16 = 0x0043;
const TPM_ALG_NULL: u16 = 0x0010;
const TPM_ALG_ECDSA: u16 = 0x0018;
const TPM_ALG_ECC: u16 = 0x0023;
const TPM_ECC_NIST_P256: u16 = 0x0003;

// Object attributes: fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | [restricted | decrypt | sign]
const ATTR_FIXED_TPM: u32 = 1 << 1;
const ATTR_FIXED_PARENT: u32 = 1 << 4;
const ATTR_SENSITIVE_DATA_ORIGIN: u32 = 1 << 5;
const ATTR_USER_WITH_AUTH: u32 = 1 << 6;
const ATTR_RESTRICTED: u32 = 1 << 16;
const ATTR_DECRYPT: u32 = 1 << 17;
const ATTR_SIGN_ENCRYPT: u32 = 1 << 18;

const BLOB_MAGIC: &[u8; 4] = b"XGT2";

/// Synchronous byte-level transport to a TPM 2.0 resource manager or test double.
pub trait TpmTransport: Send + Sync {
    fn transmit(&self, command: &[u8]) -> Result<Vec<u8>, HwKeyError>;
}

/// Real Linux kernel TPM 2.0 resource manager (`/dev/tpmrm0`).
#[derive(Debug, Default)]
pub struct DevTpmRm0Transport;

impl DevTpmRm0Transport {
    #[must_use]
    pub fn available() -> bool {
        OpenOptions::new()
            .read(true)
            .write(true)
            .open(TPM_DEVICE_PATH)
            .is_ok()
    }
}

impl TpmTransport for DevTpmRm0Transport {
    fn transmit(&self, command: &[u8]) -> Result<Vec<u8>, HwKeyError> {
        let mut dev = OpenOptions::new()
            .read(true)
            .write(true)
            .open(TPM_DEVICE_PATH)
            .map_err(|err| HwKeyError::Tpm(format!("failed opening {TPM_DEVICE_PATH}: {err}")))?;
        dev.write_all(command)
            .map_err(|err| HwKeyError::Tpm(format!("failed writing TPM command: {err}")))?;
        let mut buf = [0u8; 4096];
        let n = dev
            .read(&mut buf)
            .map_err(|err| HwKeyError::Tpm(format!("failed reading TPM response: {err}")))?;
        if n < 10 {
            return Err(HwKeyError::Tpm("truncated TPM response header".into()));
        }
        Ok(buf[..n].to_vec())
    }
}

#[derive(Clone, Debug)]
struct SealedTpmKey {
    pub_blob: Vec<u8>,
    priv_blob: Vec<u8>,
    spki_der: Vec<u8>,
    fingerprint: String,
}

impl SealedTpmKey {
    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(
            4 + 4 + self.pub_blob.len() + 4 + self.priv_blob.len() + 4 + self.spki_der.len(),
        );
        out.extend_from_slice(BLOB_MAGIC);
        push_vec_u32(&mut out, &self.pub_blob);
        push_vec_u32(&mut out, &self.priv_blob);
        push_vec_u32(&mut out, &self.spki_der);
        out
    }

    fn decode(bytes: &[u8]) -> Result<Self, HwKeyError> {
        if bytes.len() < 16 || &bytes[..4] != BLOB_MAGIC {
            return Err(HwKeyError::Storage("corrupt TPM key blob header".into()));
        }
        let mut cur = &bytes[4..];
        let pub_blob = read_vec_u32(&mut cur)?;
        let priv_blob = read_vec_u32(&mut cur)?;
        let spki_der = read_vec_u32(&mut cur)?;
        if spki_der.len() != 91 {
            return Err(HwKeyError::Storage("invalid stored TPM SPKI length".into()));
        }
        let fingerprint = spki_fingerprint(&spki_der);
        Ok(Self {
            pub_blob,
            priv_blob,
            spki_der,
            fingerprint,
        })
    }
}

/// Manages TPM-sealed ECDSA P-256 keys per instance, with transparent software fallback if no
/// TPM device node is present.
pub struct LinuxTpmKeyStore {
    dir: PathBuf,
    transport: Box<dyn TpmTransport>,
    software: SoftwareKeyStore,
    tpm_lock: Mutex<()>,
    use_tpm: bool,
}

impl LinuxTpmKeyStore {
    #[must_use]
    pub fn open(dir: PathBuf) -> Self {
        let software = SoftwareKeyStore::new(dir.join("software"));
        let use_tpm = DevTpmRm0Transport::available();
        Self {
            dir,
            transport: Box::new(DevTpmRm0Transport),
            software,
            tpm_lock: Mutex::new(()),
            use_tpm,
        }
    }

    /// Test constructor injecting an arbitrary [`TpmTransport`].
    #[must_use]
    pub fn with_transport(dir: PathBuf, transport: Box<dyn TpmTransport>) -> Self {
        let software = SoftwareKeyStore::new(dir.join("software"));
        Self {
            dir,
            transport,
            software,
            tpm_lock: Mutex::new(()),
            use_tpm: true,
        }
    }

    fn blob_path(&self, instance_id: &str) -> PathBuf {
        let digest = hex::encode(Sha256::digest(instance_id.as_bytes()));
        self.dir.join(format!("{digest}.tpm2"))
    }

    fn count_stored_keys(&self) -> Result<usize, HwKeyError> {
        let entries = match fs::read_dir(&self.dir) {
            Ok(entries) => entries,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(err) => {
                return Err(HwKeyError::Storage(format!(
                    "failed listing TPM key directory: {err}"
                )));
            }
        };
        Ok(entries
            .filter_map(Result::ok)
            .filter(|entry| entry.path().extension().is_some_and(|ext| ext == "tpm2"))
            .count())
    }

    fn load_or_create_tpm_key(&self, instance_id: &str) -> Result<SealedTpmKey, HwKeyError> {
        const MAX_STORED_KEYS: usize = 64;

        super::validate_instance_id(instance_id)?;
        let path = self.blob_path(instance_id);
        if path.exists() {
            let bytes = fs::read(&path)
                .map_err(|err| HwKeyError::Storage(format!("failed reading TPM blob: {err}")))?;
            return SealedTpmKey::decode(&bytes);
        }

        let _guard = self.tpm_lock.lock().unwrap_or_else(|e| e.into_inner());
        if path.exists() {
            let bytes = fs::read(&path)
                .map_err(|err| HwKeyError::Storage(format!("failed reading TPM blob: {err}")))?;
            return SealedTpmKey::decode(&bytes);
        }
        if self.count_stored_keys()? >= MAX_STORED_KEYS {
            return Err(HwKeyError::Storage(
                "maximum number of stored hardware keys reached".into(),
            ));
        }

        let primary = create_primary(&*self.transport)?;
        let res = (|| {
            let (priv_blob, pub_blob) = create_signing_key(&*self.transport, primary)?;
            let spki_der = extract_p256_spki_from_tpm2b_public(&pub_blob)?;
            let fingerprint = spki_fingerprint(&spki_der);
            let sealed = SealedTpmKey {
                pub_blob,
                priv_blob,
                spki_der,
                fingerprint,
            };
            ensure_private_dir(&self.dir)?;
            write_private_file(&path, &sealed.encode())?;
            Ok(sealed)
        })();
        let _ = flush_context(&*self.transport, primary);
        res
    }

    pub fn get_key(&self, instance_id: &str) -> Result<HwKeyPublic, HwKeyError> {
        if !self.use_tpm {
            return self.software.get_key(instance_id);
        }
        let sealed = self.load_or_create_tpm_key(instance_id)?;
        Ok(HwKeyPublic {
            spki_der: sealed.spki_der,
            fingerprint: sealed.fingerprint,
            backing: HardwareKeyBacking::Tpm,
            attestation: None,
        })
    }

    pub fn sign(&self, instance_id: &str, payload: &[u8]) -> Result<(Vec<u8>, String), HwKeyError> {
        if !self.use_tpm {
            return self.software.sign(instance_id, payload);
        }
        let sealed = self.load_or_create_tpm_key(instance_id)?;
        let _guard = self.tpm_lock.lock().unwrap_or_else(|e| e.into_inner());
        let primary = create_primary(&*self.transport)?;
        let res = (|| {
            let key_handle = load_key(
                &*self.transport,
                primary,
                &sealed.priv_blob,
                &sealed.pub_blob,
            )?;
            let sig_res = tpm_sign_sha256(&*self.transport, key_handle, payload);
            let _ = flush_context(&*self.transport, key_handle);
            sig_res
        })();
        let _ = flush_context(&*self.transport, primary);
        let der_sig = res?;
        Ok((der_sig, sealed.fingerprint))
    }

    /// Generates a challenge-bound `tpm2_certify` attestation when an enterprise/local AK config
    /// (`<dir>/ak.json`) exists, or falls back to reading the hardware TPM EK certificate
    /// (`tpm_ek_cert`) from standard TPM NV indices.
    pub fn get_attestation(
        &self,
        instance_id: &str,
        challenge_nonce: &str,
    ) -> Result<Option<HwKeyAttestationData>, HwKeyError> {
        if !self.use_tpm {
            return Ok(None);
        }
        let sealed = self.load_or_create_tpm_key(instance_id)?;
        let _guard = self.tpm_lock.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(ak) = load_ak_config(&self.dir) {
            let primary = create_primary(&*self.transport)?;
            let res = (|| {
                let key_handle = load_key(
                    &*self.transport,
                    primary,
                    &sealed.priv_blob,
                    &sealed.pub_blob,
                )?;
                let qualifying_data = Sha256::digest(challenge_nonce.as_bytes());
                let certify_res = certify_key(
                    &*self.transport,
                    key_handle,
                    ak.ak_handle,
                    &qualifying_data[..],
                );
                let _ = flush_context(&*self.transport, key_handle);
                let (cert_info, sig) = certify_res?;
                if sealed.pub_blob.len() <= 2 {
                    return Err(HwKeyError::Tpm("truncated sealed TPM2B_PUBLIC".into()));
                }
                let pub_area = &sealed.pub_blob[2..];
                let cbor = encode_tpm2_certify_cbor(&cert_info, &sig, pub_area);
                Ok(HwKeyAttestationData {
                    format: "tpm2_certify".to_owned(),
                    certificate_chain_b64: ak.chain_b64,
                    attestation_object_b64: Some(BASE64.encode(cbor)),
                })
            })();
            let _ = flush_context(&*self.transport, primary);
            return res.map(Some);
        }
        Ok(read_ek_certificate(&*self.transport).map(|ek_der| HwKeyAttestationData {
            format: "tpm_ek_cert".to_owned(),
            certificate_chain_b64: vec![BASE64.encode(ek_der)],
            attestation_object_b64: None,
        }))
    }
}

#[derive(Debug, Deserialize)]
struct RawAkConfig {
    ak_handle: u32,
    certificate_chain_pem_path: Option<String>,
    #[serde(default)]
    certificate_chain_b64: Vec<String>,
}

struct AkConfig {
    ak_handle: u32,
    chain_b64: Vec<String>,
}

fn parse_pem_certs_b64(pem: &str) -> Vec<String> {
    let mut certs = Vec::new();
    let mut in_block = false;
    let mut current = String::new();
    for line in pem.lines() {
        let trimmed = line.trim();
        if trimmed == "-----BEGIN CERTIFICATE-----" {
            in_block = true;
            current.clear();
        } else if trimmed == "-----END CERTIFICATE-----" {
            if in_block && !current.is_empty() {
                certs.push(current.clone());
            }
            in_block = false;
        } else if in_block {
            current.push_str(trimmed);
        }
    }
    certs
}

fn load_ak_config(dir: &Path) -> Option<AkConfig> {
    let raw = fs::read(dir.join("ak.json")).ok()?;
    let cfg: RawAkConfig = serde_json::from_slice(&raw).ok()?;
    let mut chain = if let Some(path) = cfg.certificate_chain_pem_path {
        let pem = fs::read_to_string(path).ok()?;
        parse_pem_certs_b64(&pem)
    } else {
        Vec::new()
    };
    if chain.is_empty() {
        chain = cfg
            .certificate_chain_b64
            .into_iter()
            .filter(|s| !s.trim().is_empty())
            .collect();
    }
    if chain.is_empty() || cfg.ak_handle == 0 {
        return None;
    }
    Some(AkConfig {
        ak_handle: cfg.ak_handle,
        chain_b64: chain,
    })
}

fn push_pwap_entry(buf: &mut Vec<u8>) {
    // handle(4) + nonceSize(2) + sessionAttributes(1) + hmacSize(2) = 9 bytes
    push_u32(buf, TPM_RS_PW);
    push_u16(buf, 0);
    buf.push(0x01); // continueSession
    push_u16(buf, 0);
}

fn certify_key(
    transport: &dyn TpmTransport,
    object_handle: u32,
    sign_handle: u32,
    qualifying_data: &[u8],
) -> Result<(Vec<u8>, Vec<u8>), HwKeyError> {
    let mut body = Vec::new();
    push_u32(&mut body, object_handle);
    push_u32(&mut body, sign_handle);
    // Two PWAP auth sessions (9 bytes each = 18 bytes) for objectHandle + signHandle.
    push_u32(&mut body, 18);
    push_pwap_entry(&mut body);
    push_pwap_entry(&mut body);
    push_tpm2b(&mut body, qualifying_data)?;
    push_u16(&mut body, TPM_ALG_NULL); // inScheme (use AK's signing scheme)

    let rsp = transport.transmit(&build_cmd(TPM_ST_SESSIONS, TPM_CC_CERTIFY, &body))?;
    let (tag, mut cur) = parse_rsp(&rsp)?;
    if tag == TPM_ST_SESSIONS {
        let param_size = take_u32(&mut cur)? as usize;
        if cur.len() < param_size {
            return Err(HwKeyError::Tpm("truncated TPM2_Certify parameters".into()));
        }
        cur = &cur[..param_size];
    }
    let certify_info = take_tpm2b(&mut cur)?.to_vec();
    let signature = cur.to_vec();
    if certify_info.is_empty() || signature.is_empty() {
        return Err(HwKeyError::Tpm("TPM2_Certify returned empty proof".into()));
    }
    Ok((certify_info, signature))
}

fn nv_read_public_size(transport: &dyn TpmTransport, nv_index: u32) -> Result<usize, HwKeyError> {
    let mut body = Vec::with_capacity(4);
    push_u32(&mut body, nv_index);
    let rsp = transport.transmit(&build_cmd(TPM_ST_NO_SESSIONS, TPM_CC_NV_READ_PUBLIC, &body))?;
    let (_tag, mut cur) = parse_rsp(&rsp)?;
    let mut nv_pub = take_tpm2b(&mut cur)?;
    let _index = take_u32(&mut nv_pub)?;
    let _name_alg = take_u16(&mut nv_pub)?;
    let _attrs = take_u32(&mut nv_pub)?;
    let _auth_policy = take_tpm2b(&mut nv_pub)?;
    let data_size = usize::from(take_u16(&mut nv_pub)?);
    if data_size == 0 || data_size > MAX_EK_CERT_BYTES {
        return Err(HwKeyError::Tpm("TPM NV EK certificate size out of range".into()));
    }
    Ok(data_size)
}

fn nv_read_chunk(
    transport: &dyn TpmTransport,
    nv_index: u32,
    size: u16,
    offset: u16,
) -> Result<Vec<u8>, HwKeyError> {
    let mut body = Vec::new();
    push_u32(&mut body, TPM_RH_OWNER);
    push_u32(&mut body, nv_index);
    push_pwap_session(&mut body);
    push_u16(&mut body, size);
    push_u16(&mut body, offset);

    let rsp = transport.transmit(&build_cmd(TPM_ST_SESSIONS, TPM_CC_NV_READ, &body))?;
    let (tag, mut cur) = parse_rsp(&rsp)?;
    if tag == TPM_ST_SESSIONS {
        let _param_size = take_u32(&mut cur)?;
    }
    Ok(take_tpm2b(&mut cur)?.to_vec())
}

pub(crate) fn read_ek_certificate(transport: &dyn TpmTransport) -> Option<Vec<u8>> {
    for nv_index in [TPM_NV_ECC_EK_CERT, TPM_NV_RSA_EK_CERT] {
        let Ok(total_size) = nv_read_public_size(transport, nv_index) else {
            continue;
        };
        let mut out = Vec::with_capacity(total_size);
        let mut offset = 0usize;
        let mut ok = true;
        while offset < total_size {
            let chunk_len = (total_size - offset).min(NV_READ_CHUNK);
            let Ok(chunk) = nv_read_chunk(
                transport,
                nv_index,
                u16::try_from(chunk_len).unwrap_or(1024),
                u16::try_from(offset).unwrap_or(0),
            ) else {
                ok = false;
                break;
            };
            if chunk.is_empty() {
                ok = false;
                break;
            }
            out.extend_from_slice(&chunk);
            offset += chunk.len();
        }
        if ok && out.first() == Some(&0x30) {
            return Some(out);
        }
    }
    None
}

fn cbor_head(buf: &mut Vec<u8>, major: u8, len: usize) {
    let m = major << 5;
    match len {
        0..=23 => buf.push(m | (len as u8)),
        24..=0xff => {
            buf.push(m | 24);
            buf.push(len as u8);
        }
        0x100..=0xffff => {
            buf.push(m | 25);
            buf.extend_from_slice(&(len as u16).to_be_bytes());
        }
        _ => {
            buf.push(m | 26);
            buf.extend_from_slice(&(len as u32).to_be_bytes());
        }
    }
}

fn cbor_text(buf: &mut Vec<u8>, s: &str) {
    cbor_head(buf, 3, s.len());
    buf.extend_from_slice(s.as_bytes());
}

fn cbor_bytes(buf: &mut Vec<u8>, bytes: &[u8]) {
    cbor_head(buf, 2, bytes.len());
    buf.extend_from_slice(bytes);
}

/// Encodes the CBOR `tpm2_certify` attestation envelope expected by Core.
#[must_use]
pub fn encode_tpm2_certify_cbor(cert_info: &[u8], sig: &[u8], pub_area: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64 + cert_info.len() + sig.len() + pub_area.len());
    out.push(0xa4); // map(4)
    cbor_text(&mut out, "ver");
    cbor_text(&mut out, "2.0");
    cbor_text(&mut out, "certInfo");
    cbor_bytes(&mut out, cert_info);
    cbor_text(&mut out, "sig");
    cbor_bytes(&mut out, sig);
    cbor_text(&mut out, "pubArea");
    cbor_bytes(&mut out, pub_area);
    out
}

fn push_u16(buf: &mut Vec<u8>, v: u16) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn push_u32(buf: &mut Vec<u8>, v: u32) {
    buf.extend_from_slice(&v.to_be_bytes());
}

fn push_tpm2b(buf: &mut Vec<u8>, bytes: &[u8]) -> Result<(), HwKeyError> {
    let len = u16::try_from(bytes.len())
        .map_err(|_| HwKeyError::Tpm("TPM2B buffer exceeds u16 length".into()))?;
    push_u16(buf, len);
    buf.extend_from_slice(bytes);
    Ok(())
}

fn push_vec_u32(buf: &mut Vec<u8>, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    push_u32(buf, len);
    buf.extend_from_slice(bytes);
}

fn read_vec_u32(cur: &mut &[u8]) -> Result<Vec<u8>, HwKeyError> {
    if cur.len() < 4 {
        return Err(HwKeyError::Storage("truncated blob length".into()));
    }
    let len = u32::from_be_bytes(cur[..4].try_into().unwrap()) as usize;
    *cur = &cur[4..];
    if cur.len() < len {
        return Err(HwKeyError::Storage("truncated blob payload".into()));
    }
    let out = cur[..len].to_vec();
    *cur = &cur[len..];
    Ok(out)
}

fn take_u16(cur: &mut &[u8]) -> Result<u16, HwKeyError> {
    if cur.len() < 2 {
        return Err(HwKeyError::Tpm("unexpected EOF reading u16".into()));
    }
    let val = u16::from_be_bytes([cur[0], cur[1]]);
    *cur = &cur[2..];
    Ok(val)
}

fn take_u32(cur: &mut &[u8]) -> Result<u32, HwKeyError> {
    if cur.len() < 4 {
        return Err(HwKeyError::Tpm("unexpected EOF reading u32".into()));
    }
    let val = u32::from_be_bytes([cur[0], cur[1], cur[2], cur[3]]);
    *cur = &cur[4..];
    Ok(val)
}

fn take_tpm2b<'a>(cur: &mut &'a [u8]) -> Result<&'a [u8], HwKeyError> {
    let len = usize::from(take_u16(cur)?);
    if cur.len() < len {
        return Err(HwKeyError::Tpm("unexpected EOF reading TPM2B".into()));
    }
    let slice = &cur[..len];
    *cur = &cur[len..];
    Ok(slice)
}

fn push_pwap_session(buf: &mut Vec<u8>) {
    // authSize = 9: handle(4) + nonceSize(2) + sessionAttributes(1) + hmacSize(2)
    push_u32(buf, 9);
    push_u32(buf, TPM_RS_PW);
    push_u16(buf, 0);
    buf.push(0x01); // continueSession
    push_u16(buf, 0);
}

fn build_cmd(tag: u16, cc: u32, body: &[u8]) -> Vec<u8> {
    let total = 10 + body.len() as u32;
    let mut cmd = Vec::with_capacity(total as usize);
    push_u16(&mut cmd, tag);
    push_u32(&mut cmd, total);
    push_u32(&mut cmd, cc);
    cmd.extend_from_slice(body);
    cmd
}

fn parse_rsp(raw: &[u8]) -> Result<(u16, &[u8]), HwKeyError> {
    if raw.len() < 10 {
        return Err(HwKeyError::Tpm("TPM response shorter than 10 bytes".into()));
    }
    let mut cur = raw;
    let tag = take_u16(&mut cur)?;
    let size = take_u32(&mut cur)? as usize;
    let rc = take_u32(&mut cur)?;
    if rc != TPM_RC_SUCCESS {
        return Err(HwKeyError::Tpm(format!("TPM returned RC 0x{rc:08x}")));
    }
    if size > raw.len() || size < 10 {
        return Err(HwKeyError::Tpm("invalid TPM response length".into()));
    }
    Ok((tag, &raw[10..size]))
}

fn build_primary_public() -> Vec<u8> {
    let mut tpmt = Vec::new();
    push_u16(&mut tpmt, TPM_ALG_ECC);
    push_u16(&mut tpmt, TPM_ALG_SHA256);
    push_u32(
        &mut tpmt,
        ATTR_FIXED_TPM
            | ATTR_FIXED_PARENT
            | ATTR_SENSITIVE_DATA_ORIGIN
            | ATTR_USER_WITH_AUTH
            | ATTR_RESTRICTED
            | ATTR_DECRYPT,
    );
    push_u16(&mut tpmt, 0); // authPolicy empty
                            // TPMS_ECC_PARMS: AES-128-CFB symmetric, NULL scheme, NIST P-256 curve, NULL KDF
    push_u16(&mut tpmt, TPM_ALG_AES);
    push_u16(&mut tpmt, 128);
    push_u16(&mut tpmt, TPM_ALG_CFB);
    push_u16(&mut tpmt, TPM_ALG_NULL);
    push_u16(&mut tpmt, TPM_ECC_NIST_P256);
    push_u16(&mut tpmt, TPM_ALG_NULL);
    // unique: x(0), y(0)
    push_u16(&mut tpmt, 0);
    push_u16(&mut tpmt, 0);
    let mut wrapped = Vec::with_capacity(2 + tpmt.len());
    let _ = push_tpm2b(&mut wrapped, &tpmt);
    wrapped
}

fn build_signing_public() -> Vec<u8> {
    let mut tpmt = Vec::new();
    push_u16(&mut tpmt, TPM_ALG_ECC);
    push_u16(&mut tpmt, TPM_ALG_SHA256);
    push_u32(
        &mut tpmt,
        ATTR_FIXED_TPM
            | ATTR_FIXED_PARENT
            | ATTR_SENSITIVE_DATA_ORIGIN
            | ATTR_USER_WITH_AUTH
            | ATTR_SIGN_ENCRYPT,
    );
    push_u16(&mut tpmt, 0); // authPolicy empty
                            // TPMS_ECC_PARMS: NULL symmetric, ECDSA SHA-256 scheme, NIST P-256 curve, NULL KDF
    push_u16(&mut tpmt, TPM_ALG_NULL);
    push_u16(&mut tpmt, TPM_ALG_ECDSA);
    push_u16(&mut tpmt, TPM_ALG_SHA256);
    push_u16(&mut tpmt, TPM_ECC_NIST_P256);
    push_u16(&mut tpmt, TPM_ALG_NULL);
    push_u16(&mut tpmt, 0);
    push_u16(&mut tpmt, 0);
    let mut wrapped = Vec::with_capacity(2 + tpmt.len());
    let _ = push_tpm2b(&mut wrapped, &tpmt);
    wrapped
}

fn create_primary(transport: &dyn TpmTransport) -> Result<u32, HwKeyError> {
    let mut body = Vec::new();
    push_u32(&mut body, TPM_RH_OWNER);
    push_pwap_session(&mut body);
    // inSensitive: size=4, userAuth=0, data=0
    push_u16(&mut body, 4);
    push_u16(&mut body, 0);
    push_u16(&mut body, 0);
    body.extend_from_slice(&build_primary_public());
    push_u16(&mut body, 0); // outsideInfo
    push_u32(&mut body, 0); // creationPCR count=0
    let rsp = transport.transmit(&build_cmd(TPM_ST_SESSIONS, TPM_CC_CREATE_PRIMARY, &body))?;
    let (_tag, mut cur) = parse_rsp(&rsp)?;
    take_u32(&mut cur)
}

fn create_signing_key(
    transport: &dyn TpmTransport,
    parent: u32,
) -> Result<(Vec<u8>, Vec<u8>), HwKeyError> {
    let mut body = Vec::new();
    push_u32(&mut body, parent);
    push_pwap_session(&mut body);
    push_u16(&mut body, 4);
    push_u16(&mut body, 0);
    push_u16(&mut body, 0);
    body.extend_from_slice(&build_signing_public());
    push_u16(&mut body, 0); // outsideInfo
    push_u32(&mut body, 0); // creationPCR
    let rsp = transport.transmit(&build_cmd(TPM_ST_SESSIONS, TPM_CC_CREATE, &body))?;
    let (tag, mut cur) = parse_rsp(&rsp)?;
    if tag == TPM_ST_SESSIONS {
        let _param_size = take_u32(&mut cur)?;
    }
    let out_private = take_tpm2b(&mut cur)?.to_vec();
    let out_public = take_tpm2b(&mut cur)?.to_vec();
    let mut framed_priv = Vec::with_capacity(2 + out_private.len());
    push_tpm2b(&mut framed_priv, &out_private)?;
    let mut framed_pub = Vec::with_capacity(2 + out_public.len());
    push_tpm2b(&mut framed_pub, &out_public)?;
    Ok((framed_priv, framed_pub))
}

fn load_key(
    transport: &dyn TpmTransport,
    parent: u32,
    priv_blob: &[u8],
    pub_blob: &[u8],
) -> Result<u32, HwKeyError> {
    let mut body = Vec::new();
    push_u32(&mut body, parent);
    push_pwap_session(&mut body);
    body.extend_from_slice(priv_blob);
    body.extend_from_slice(pub_blob);
    let rsp = transport.transmit(&build_cmd(TPM_ST_SESSIONS, TPM_CC_LOAD, &body))?;
    let (_tag, mut cur) = parse_rsp(&rsp)?;
    take_u32(&mut cur)
}

fn tpm_sign_sha256(
    transport: &dyn TpmTransport,
    key_handle: u32,
    payload: &[u8],
) -> Result<Vec<u8>, HwKeyError> {
    let hash = digest::digest(&digest::SHA256, payload);
    let mut body = Vec::new();
    push_u32(&mut body, key_handle);
    push_pwap_session(&mut body);
    push_tpm2b(&mut body, hash.as_ref())?;
    push_u16(&mut body, TPM_ALG_ECDSA);
    push_u16(&mut body, TPM_ALG_SHA256);
    push_u16(&mut body, TPM_ST_HASHCHECK);
    push_u32(&mut body, TPM_RH_NULL);
    push_u16(&mut body, 0);

    let rsp = transport.transmit(&build_cmd(TPM_ST_SESSIONS, TPM_CC_SIGN, &body))?;
    let (tag, mut cur) = parse_rsp(&rsp)?;
    if tag == TPM_ST_SESSIONS {
        let _param_size = take_u32(&mut cur)?;
    }
    let sig_alg = take_u16(&mut cur)?;
    if sig_alg != TPM_ALG_ECDSA {
        return Err(HwKeyError::Tpm(format!(
            "unexpected TPM signature alg 0x{sig_alg:04x}"
        )));
    }
    let _hash_alg = take_u16(&mut cur)?;
    let r = take_tpm2b(&mut cur)?;
    let s = take_tpm2b(&mut cur)?;
    Ok(encode_der_ecdsa_sig(r, s))
}

fn flush_context(transport: &dyn TpmTransport, handle: u32) -> Result<(), HwKeyError> {
    let mut body = Vec::with_capacity(4);
    push_u32(&mut body, handle);
    let rsp = transport.transmit(&build_cmd(TPM_ST_NO_SESSIONS, TPM_CC_FLUSH_CONTEXT, &body))?;
    let _ = parse_rsp(&rsp)?;
    Ok(())
}

/// Parses a `TPM2B_PUBLIC` wire blob (2-byte size prefix + `TPMT_PUBLIC`) and builds the
/// canonical 91-byte P-256 SPKI DER public key.
pub fn extract_p256_spki_from_tpm2b_public(pub_blob: &[u8]) -> Result<Vec<u8>, HwKeyError> {
    let mut cur = pub_blob;
    let body = take_tpm2b(&mut cur)?;
    let mut p = body;
    let key_type = take_u16(&mut p)?;
    if key_type != TPM_ALG_ECC {
        return Err(HwKeyError::Tpm(format!(
            "expected TPM_ALG_ECC (0x0023), got 0x{key_type:04x}"
        )));
    }
    let _name_alg = take_u16(&mut p)?;
    let _attrs = take_u32(&mut p)?;
    let _auth_policy = take_tpm2b(&mut p)?;

    // symmetric TPMT_SYM_DEF_OBJECT
    let sym_alg = take_u16(&mut p)?;
    if sym_alg != TPM_ALG_NULL {
        let _key_bits = take_u16(&mut p)?;
        let _mode = take_u16(&mut p)?;
    }
    // scheme TPMT_ECC_SCHEME
    let scheme_alg = take_u16(&mut p)?;
    if scheme_alg != TPM_ALG_NULL {
        let _hash_alg = take_u16(&mut p)?;
    }
    let curve_id = take_u16(&mut p)?;
    if curve_id != TPM_ECC_NIST_P256 {
        return Err(HwKeyError::Tpm(format!(
            "expected NIST P-256 curve (0x0003), got 0x{curve_id:04x}"
        )));
    }
    let kdf_alg = take_u16(&mut p)?;
    if kdf_alg != TPM_ALG_NULL {
        let _kdf_hash = take_u16(&mut p)?;
    }
    let x = take_tpm2b(&mut p)?;
    let y = take_tpm2b(&mut p)?;
    if x.len() != 32 || y.len() != 32 {
        return Err(HwKeyError::Tpm(
            "TPM P-256 public point coordinates must be 32 bytes each".into(),
        ));
    }
    let mut uncompressed = [0u8; 65];
    uncompressed[0] = 0x04;
    uncompressed[1..33].copy_from_slice(x);
    uncompressed[33..65].copy_from_slice(y);
    encode_p256_spki(&uncompressed)
}
