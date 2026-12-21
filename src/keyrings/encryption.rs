//! Encryption keyring

use std::collections::BTreeMap;
use zeroize::Zeroize;

use crate::error::Error;
use placer_pack::crypto::Encryptor;
use placer_pack::keyuri::{self, ENCRYPTION_KEY_PREFIX};

/// Keyring of `Encryptor` values
pub struct EncryptionKeyring {
    /// Encryption keys
    pub keys: BTreeMap<String, String>,
}

impl EncryptionKeyring {
    /// Create a new encryption keyring
    pub fn new(keys: &BTreeMap<String, String>) -> Result<Self, Error> {
        let mut k = BTreeMap::new();

        for (label, encoded_key) in keys {
            if !encoded_key.starts_with(ENCRYPTION_KEY_PREFIX) {
                fail!(InvalidKey, "invalid encryption KeyURI for key: {}", label)
            }

            // Check the encoded key at startup, including its checksum and
            // length. Actual pack processing supplies the pack's UUID as salt.
            Encryptor::from_keyuri(encoded_key, &[0; 16])
                .map_err(|e| err!(InvalidKey, "invalid encryption key '{}': {}", label, e))?;

            if k.insert(keyuri::fingerprint(encoded_key), encoded_key.clone())
                .is_some()
            {
                fail!(InvalidKey, "duplicate encryption key: \"{}\"", label);
            }
        }

        Ok(EncryptionKeyring { keys: k })
    }

    /// Get an `Encryptor` from the keyring
    #[inline]
    pub fn get(&self, key: &str, salt: &[u8]) -> Result<Encryptor, Error> {
        match self.keys.get(key) {
            Some(k) => Encryptor::from_keyuri(k, salt)
                .map_err(|e| err!(InvalidKey, "invalid encryption key: {}", e)),
            None => fail!(InvalidKey, "unknown encryption key: \"{}\"", key),
        }
    }
}

impl Drop for EncryptionKeyring {
    fn drop(&mut self) {
        for key in self.keys.values_mut() {
            key.zeroize();
        }
    }
}
