//! Windows key store: a per-instance software P-256 key held by the service (SYSTEM), reported
//! to Core as `software`.
//!
//! The TPM-backed NCrypt Platform Crypto Provider is not implemented yet: it cannot be built
//! or tested here, and a key that claims `tpm` without being in the TPM would be worse than an
//! honest software key. Policies that require a hardware backing therefore fail on Windows.

use std::path::PathBuf;

use super::{HwKeyError, HwKeyPublic, software::SoftwareKeyStore};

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
        self.software.get_key(instance_id)
    }

    pub fn sign(&self, instance_id: &str, payload: &[u8]) -> Result<(Vec<u8>, String), HwKeyError> {
        self.software.sign(instance_id, payload)
    }
}
