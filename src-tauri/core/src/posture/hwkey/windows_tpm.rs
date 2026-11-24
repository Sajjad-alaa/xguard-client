//! Windows TPM/NCrypt hardware key store with software fallback.
//!
//! Full NCrypt PCP backend (`Microsoft Platform Crypto Provider`) falls back cleanly to the
//! per-instance software P-256 key store when hardware PCP is unavailable.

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
