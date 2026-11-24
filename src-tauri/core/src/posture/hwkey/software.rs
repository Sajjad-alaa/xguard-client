//! Software ECDSA P-256 key store (PKCS#8 DER in 0600 files). Reported as `software`.

use std::{
    fs,
    path::{Path, PathBuf},
};

use ring::{
    rand::SystemRandom,
    signature::{ECDSA_P256_SHA256_ASN1_SIGNING, EcdsaKeyPair, KeyPair},
};
use sha2::{Digest, Sha256};
use xguard_client_proto::xguard::client_types::HardwareKeyBacking;

use super::{HwKeyError, HwKeyPublic, encode_p256_spki, spki_fingerprint};

/// Per-instance software P-256 keypair persisted on disk (`0600` on Unix).
#[derive(Clone, Debug)]
pub struct SoftwareKeyStore {
    dir: PathBuf,
    rng: SystemRandom,
}

impl SoftwareKeyStore {
    #[must_use]
    pub fn new(dir: PathBuf) -> Self {
        Self {
            dir,
            rng: SystemRandom::new(),
        }
    }

    fn key_path(&self, instance_id: &str) -> PathBuf {
        let digest = hex::encode(Sha256::digest(instance_id.as_bytes()));
        self.dir.join(format!("{digest}.p8"))
    }

    fn load_or_create_keypair(&self, instance_id: &str) -> Result<EcdsaKeyPair, HwKeyError> {
        let path = self.key_path(instance_id);
        if path.exists() {
            let pkcs8 = fs::read(&path)
                .map_err(|err| HwKeyError::Storage(format!("failed reading key file: {err}")))?;
            return EcdsaKeyPair::from_pkcs8(
                &ECDSA_P256_SHA256_ASN1_SIGNING,
                &pkcs8,
                &self.rng,
            )
            .map_err(|_| HwKeyError::Crypto("invalid stored software P-256 keypair".into()));
        }

        ensure_private_dir(&self.dir)?;
        let pkcs8 = EcdsaKeyPair::generate_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, &self.rng)
            .map_err(|_| HwKeyError::Crypto("failed to generate P-256 keypair".into()))?;
        write_private_file(&path, pkcs8.as_ref())?;
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_ASN1_SIGNING, pkcs8.as_ref(), &self.rng)
            .map_err(|_| HwKeyError::Crypto("failed to parse generated P-256 keypair".into()))
    }

    pub fn get_key(&self, instance_id: &str) -> Result<HwKeyPublic, HwKeyError> {
        let kp = self.load_or_create_keypair(instance_id)?;
        let spki_der = encode_p256_spki(kp.public_key().as_ref())?;
        let fingerprint = spki_fingerprint(&spki_der);
        Ok(HwKeyPublic {
            spki_der,
            fingerprint,
            backing: HardwareKeyBacking::Software,
            attestation: None,
        })
    }

    /// The existing key of `instance_id`, without creating one (`None` when there is none).
    pub fn existing_key(&self, instance_id: &str) -> Result<Option<HwKeyPublic>, HwKeyError> {
        if !self.key_path(instance_id).is_file() {
            return Ok(None);
        }
        self.get_key(instance_id).map(Some)
    }

    /// Removes the key of `instance_id`, if any.
    pub fn delete(&self, instance_id: &str) -> Result<(), HwKeyError> {
        match fs::remove_file(self.key_path(instance_id)) {
            Ok(()) => Ok(()),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(HwKeyError::Storage(format!("failed removing key file: {err}"))),
        }
    }

    pub fn sign(&self, instance_id: &str, payload: &[u8]) -> Result<(Vec<u8>, String), HwKeyError> {
        let kp = self.load_or_create_keypair(instance_id)?;
        let spki_der = encode_p256_spki(kp.public_key().as_ref())?;
        let fingerprint = spki_fingerprint(&spki_der);
        let sig = kp
            .sign(&self.rng, payload)
            .map_err(|_| HwKeyError::Crypto("P-256 signing failed".into()))?;
        Ok((sig.as_ref().to_vec(), fingerprint))
    }
}

pub(crate) fn ensure_private_dir(dir: &Path) -> Result<(), HwKeyError> {
    if !dir.exists() {
        fs::create_dir_all(dir)
            .map_err(|err| HwKeyError::Storage(format!("failed creating key dir: {err}")))?;
    }
    #[cfg(unix)]
    crate::set_perms(dir);
    Ok(())
}

pub(crate) fn write_private_file(path: &Path, bytes: &[u8]) -> Result<(), HwKeyError> {
    if let Some(parent) = path.parent() {
        ensure_private_dir(parent)?;
    }
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, bytes)
        .map_err(|err| HwKeyError::Storage(format!("failed writing key file: {err}")))?;
    #[cfg(unix)]
    crate::set_perms(&tmp);
    fs::rename(&tmp, path)
        .map_err(|err| HwKeyError::Storage(format!("failed committing key file: {err}")))?;
    #[cfg(unix)]
    crate::set_perms(path);
    Ok(())
}
