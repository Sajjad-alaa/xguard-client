//! Windows hardware key store backed by the Windows NCrypt Platform CRYPTO Provider
//! (`MS_PLATFORM_CRYPTO_PROVIDER`, TPM 2.0), with transparent software fallback when no TPM 2.0
//! is available on the host.
//!
//! When TPM 2.0 is active:
//! - Generates/opens a non-exportable machine-scoped ECDSA P-256 signing key inside the TPM;
//! - Exports the canonical 91-byte P-256 SPKI DER public key via `BCRYPT_ECCPUBLIC_BLOB` and
//!   reports `HardwareKeyBacking::Tpm`;
//! - Signs SHA-256 digests in TPM hardware (`NCryptSignHash`) and converts IEEE P1363 `(r || s)`
//!   output to ASN.1 DER;
//! - Exports the TPM Endorsement Key (EK) certificate chain (`tpm_ek_cert`) from the PCP
//!   provider properties (`NCRYPT_PCP_ECC_EKCERT_PROPERTY` / `NCRYPT_PCP_EKCERT_PROPERTY`).
//!
//! When TPM 2.0 is unavailable, falls back to `SoftwareKeyStore` and reports
//! `HardwareKeyBacking::Software` honestly.

use std::path::PathBuf;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use sha2::{Digest, Sha256};
use windows_sys::Win32::{
    Foundation::{ERROR_SUCCESS, NTE_BAD_KEYSET, NTE_NOT_FOUND},
    Security::Cryptography::{
        BCRYPT_ECCPUBLIC_BLOB, BCRYPT_ECDSA_P256_ALGORITHM, MS_PLATFORM_CRYPTO_PROVIDER,
        NCryptCreatePersistedKey, NCryptExportKey, NCryptFinalizeKey, NCryptFreeObject,
        NCryptGetProperty, NCryptOpenKey, NCryptOpenStorageProvider, NCryptSetProperty,
        NCryptSignHash, NCRYPT_ALLOW_SIGNING_FLAG, NCRYPT_HANDLE, NCRYPT_KEY_HANDLE,
        NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_MACHINE_KEY_FLAG, NCRYPT_PCP_ECC_EKCERT_PROPERTY,
        NCRYPT_PCP_EKCERT_PROPERTY, NCRYPT_PCP_INTERMEDIATE_CA_EKCERT_PROPERTY,
        NCRYPT_PCP_RSA_EKCERT_PROPERTY, NCRYPT_PROV_HANDLE, NCRYPT_SILENT_FLAG,
    },
};
use xguard_client_proto::xguard::client_types::HardwareKeyBacking;

use super::{
    p1363_p256_to_der, parse_bcrypt_ecc_p256_public_blob, software::SoftwareKeyStore,
    spki_fingerprint, HwKeyAttestationData, HwKeyError, HwKeyPublic,
};

struct NCryptHandle(NCRYPT_HANDLE);

impl Drop for NCryptHandle {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                let _ = NCryptFreeObject(self.0);
            }
        }
    }
}

fn wide_null(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(Some(0)).collect()
}

fn key_name_for(instance_id: &str) -> String {
    let digest = hex::encode(Sha256::digest(instance_id.as_bytes()));
    format!("XGuard-HwKey-{}", &digest[..32])
}

fn open_pcp_provider() -> Result<NCryptHandle, i32> {
    let mut handle: NCRYPT_PROV_HANDLE = 0;
    let status = unsafe { NCryptOpenStorageProvider(&mut handle, MS_PLATFORM_CRYPTO_PROVIDER, 0) };
    if status != ERROR_SUCCESS as i32 || handle == 0 {
        return Err(status);
    }
    Ok(NCryptHandle(handle))
}

fn open_or_create_tpm_key(prov: NCRYPT_PROV_HANDLE, instance_id: &str) -> Result<NCryptHandle, i32> {
    let name = wide_null(&key_name_for(instance_id));
    let mut key: NCRYPT_KEY_HANDLE = 0;
    let open_flags = NCRYPT_MACHINE_KEY_FLAG | NCRYPT_SILENT_FLAG;
    let status = unsafe { NCryptOpenKey(prov, &mut key, name.as_ptr(), 0, open_flags) };
    if status == ERROR_SUCCESS as i32 && key != 0 {
        return Ok(NCryptHandle(key));
    }
    if status != NTE_BAD_KEYSET && status != NTE_NOT_FOUND {
        return Err(status);
    }

    let status = unsafe {
        NCryptCreatePersistedKey(
            prov,
            &mut key,
            BCRYPT_ECDSA_P256_ALGORITHM,
            name.as_ptr(),
            0,
            NCRYPT_MACHINE_KEY_FLAG,
        )
    };
    if status != ERROR_SUCCESS as i32 || key == 0 {
        return Err(status);
    }
    let guard = NCryptHandle(key);
    let usage = NCRYPT_ALLOW_SIGNING_FLAG.to_ne_bytes();
    let status = unsafe {
        NCryptSetProperty(
            guard.0,
            NCRYPT_KEY_USAGE_PROPERTY,
            usage.as_ptr(),
            usage.len() as u32,
            NCRYPT_SILENT_FLAG,
        )
    };
    if status != ERROR_SUCCESS as i32 {
        return Err(status);
    }
    let status = unsafe { NCryptFinalizeKey(guard.0, NCRYPT_SILENT_FLAG) };
    if status != ERROR_SUCCESS as i32 {
        return Err(status);
    }
    Ok(guard)
}

fn export_p256_spki(key: NCRYPT_KEY_HANDLE) -> Result<Vec<u8>, HwKeyError> {
    let mut len: u32 = 0;
    let status = unsafe {
        NCryptExportKey(
            key,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            std::ptr::null(),
            std::ptr::null_mut(),
            0,
            &mut len,
            NCRYPT_SILENT_FLAG,
        )
    };
    if status != ERROR_SUCCESS as i32 || len == 0 || len > 512 {
        return Err(HwKeyError::Tpm(format!(
            "NCryptExportKey size query failed (0x{:08x})",
            status as u32
        )));
    }
    let mut blob = vec![0u8; len as usize];
    let mut written: u32 = 0;
    let status = unsafe {
        NCryptExportKey(
            key,
            0,
            BCRYPT_ECCPUBLIC_BLOB,
            std::ptr::null(),
            blob.as_mut_ptr(),
            len,
            &mut written,
            NCRYPT_SILENT_FLAG,
        )
    };
    if status != ERROR_SUCCESS as i32 {
        return Err(HwKeyError::Tpm(format!(
            "NCryptExportKey failed (0x{:08x})",
            status as u32
        )));
    }
    blob.truncate(written as usize);
    parse_bcrypt_ecc_p256_public_blob(&blob)
}

fn read_ncrypt_property(handle: NCRYPT_HANDLE, prop: *const u16) -> Option<Vec<u8>> {
    let mut len: u32 = 0;
    let status = unsafe { NCryptGetProperty(handle, prop, std::ptr::null_mut(), 0, &mut len, 0) };
    if status != ERROR_SUCCESS as i32 || len == 0 || len > 16 * 1024 {
        return None;
    }
    let mut buf = vec![0u8; len as usize];
    let mut written: u32 = 0;
    let status =
        unsafe { NCryptGetProperty(handle, prop, buf.as_mut_ptr(), len, &mut written, 0) };
    if status != ERROR_SUCCESS as i32 || written == 0 {
        return None;
    }
    buf.truncate(written as usize);
    Some(buf)
}

fn read_ek_cert_chain(prov: NCRYPT_HANDLE) -> Option<Vec<String>> {
    let leaf = [
        NCRYPT_PCP_ECC_EKCERT_PROPERTY,
        NCRYPT_PCP_EKCERT_PROPERTY,
        NCRYPT_PCP_RSA_EKCERT_PROPERTY,
    ]
    .into_iter()
    .find_map(|prop| read_ncrypt_property(prov, prop))
    .filter(|der| der.first() == Some(&0x30))?;

    let mut chain = vec![BASE64.encode(leaf)];
    if let Some(inter) = read_ncrypt_property(prov, NCRYPT_PCP_INTERMEDIATE_CA_EKCERT_PROPERTY)
        .filter(|der| der.first() == Some(&0x30))
    {
        chain.push(BASE64.encode(inter));
    }
    Some(chain)
}

#[derive(Clone, Debug)]
pub struct WindowsKeyStore {
    software: SoftwareKeyStore,
}

impl WindowsKeyStore {
    #[must_use]
    pub fn open(dir: PathBuf) -> Self {
        Self {
            software: SoftwareKeyStore::new(dir.join("software")),
        }
    }

    pub fn get_key(&self, instance_id: &str) -> Result<HwKeyPublic, HwKeyError> {
        // Never overwrite an already persisted software key if one was enrolled before TPM.
        if self.software.existing_key(instance_id)?.is_some() {
            return self.software.get_key(instance_id);
        }
        match open_pcp_provider()
            .and_then(|prov| open_or_create_tpm_key(prov.0, instance_id))
            .map(|key| export_p256_spki(key.0))
        {
            Ok(Ok(spki_der)) => {
                let fingerprint = spki_fingerprint(&spki_der);
                Ok(HwKeyPublic {
                    spki_der,
                    fingerprint,
                    backing: HardwareKeyBacking::Tpm,
                    attestation: None,
                })
            }
            Ok(Err(err)) => {
                log::warn!("Windows TPM PCP key export unavailable ({err}); using software key");
                self.software.get_key(instance_id)
            }
            Err(status) => {
                log::warn!(
                    "Windows TPM PCP unavailable (0x{:08x}); using software key",
                    status as u32
                );
                self.software.get_key(instance_id)
            }
        }
    }

    pub fn sign(&self, instance_id: &str, payload: &[u8]) -> Result<(Vec<u8>, String), HwKeyError> {
        if self.software.existing_key(instance_id)?.is_some() {
            return self.software.sign(instance_id, payload);
        }
        let prov = open_pcp_provider().map_err(|status| {
            HwKeyError::Tpm(format!(
                "failed opening Windows Platform Crypto Provider (0x{:08x})",
                status as u32
            ))
        })?;
        let key = open_or_create_tpm_key(prov.0, instance_id).map_err(|status| {
            HwKeyError::Tpm(format!(
                "failed opening Windows TPM P-256 key (0x{:08x})",
                status as u32
            ))
        })?;
        let spki_der = export_p256_spki(key.0)?;
        let fingerprint = spki_fingerprint(&spki_der);
        let hash = Sha256::digest(payload);

        let mut sig_len: u32 = 0;
        let status = unsafe {
            NCryptSignHash(
                key.0,
                std::ptr::null(),
                hash.as_ptr(),
                hash.len() as u32,
                std::ptr::null_mut(),
                0,
                &mut sig_len,
                NCRYPT_SILENT_FLAG,
            )
        };
        if status != ERROR_SUCCESS as i32 || sig_len == 0 || sig_len > 256 {
            return Err(HwKeyError::Tpm(format!(
                "NCryptSignHash size query failed (0x{:08x})",
                status as u32
            )));
        }
        let mut p1363 = vec![0u8; sig_len as usize];
        let mut written: u32 = 0;
        let status = unsafe {
            NCryptSignHash(
                key.0,
                std::ptr::null(),
                hash.as_ptr(),
                hash.len() as u32,
                p1363.as_mut_ptr(),
                sig_len,
                &mut written,
                NCRYPT_SILENT_FLAG,
            )
        };
        if status != ERROR_SUCCESS as i32 {
            return Err(HwKeyError::Tpm(format!(
                "NCryptSignHash failed (0x{:08x})",
                status as u32
            )));
        }
        p1363.truncate(written as usize);
        let der_sig = p1363_p256_to_der(&p1363)?;
        Ok((der_sig, fingerprint))
    }

    pub fn get_attestation(
        &self,
        instance_id: &str,
        _challenge_nonce: &str,
    ) -> Result<Option<HwKeyAttestationData>, HwKeyError> {
        if self.software.existing_key(instance_id)?.is_some() {
            return Ok(None);
        }
        let Ok(prov) = open_pcp_provider() else {
            return Ok(None);
        };
        if open_or_create_tpm_key(prov.0, instance_id).is_err() {
            return Ok(None);
        }
        Ok(read_ek_cert_chain(prov.0).map(|chain| HwKeyAttestationData {
            format: "tpm_ek_cert".to_owned(),
            certificate_chain_b64: chain,
            attestation_object_b64: None,
        }))
    }
}
