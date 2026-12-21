//! Symmetric encryption functionality

use aes_siv::{KeyInit, siv::Aes256Siv};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use crate::error::Error;
use crate::keyuri::{self, ENCRYPTION_KEY_PREFIX, bech32k};

/// Size of an AES-256 key in bytes (which we expand to 2 * AES-256 keys with HKDF-SHA-256)
pub const ENCRYPTION_KEY_SIZE: usize = 32;

/// A symmetric encryptor (providing AES-256-SIV)
pub struct Encryptor {
    algorithm: Aes256Siv,
    fingerprint: String,
}

impl Encryptor {
    /// Create an encryptor from a secret key encoded as a KeyURI
    pub fn from_keyuri(secret_keyuri: &str, salt: &[u8]) -> Result<Self, Error> {
        let fingerprint = keyuri::fingerprint(secret_keyuri);
        let (prefix, decoded_key) = bech32k::decode(secret_keyuri)?;
        let decoded_key = Zeroizing::new(decoded_key);

        if prefix != ENCRYPTION_KEY_PREFIX {
            fail!(InvalidKey, "invalid encryption key prefix: {}", prefix);
        }

        if decoded_key.len() != ENCRYPTION_KEY_SIZE {
            fail!(
                InvalidKey,
                "bad length for {}: {} (expected {})",
                prefix,
                decoded_key.len(),
                ENCRYPTION_KEY_SIZE
            );
        }

        // Preserve the v0.1 derivation: HKDF-SHA-256 uses the pack UUID as
        // salt and the KeyURI prefix as info. AES-256-SIV needs 64 bytes,
        // consisting of a 32-byte authentication key and a 32-byte encryption
        // key (RFC 5297, section 2.1). Both temporary buffers erase on drop.
        let hkdf = Hkdf::<Sha256>::new(Some(salt), &decoded_key);
        let mut expanded_key = Zeroizing::new([0u8; ENCRYPTION_KEY_SIZE * 2]);
        hkdf.expand(ENCRYPTION_KEY_PREFIX.as_bytes(), expanded_key.as_mut())
            .map_err(|_| err!(Crypto, "couldn't expand encryption key"))?;
        let algorithm = Aes256Siv::new_from_slice(expanded_key.as_ref())
            .map_err(|_| err!(Crypto, "invalid expanded encryption key length"))?;

        Ok(Self {
            algorithm,
            fingerprint,
        })
    }

    /// Obtain SHA-256 KeyURI fingerprint
    pub fn fingerprint(&self) -> &str {
        &self.fingerprint
    }

    /// Encrypt the message using the underlying encryption algorithm (AES-256-SIV)
    pub fn seal<I, T>(&mut self, associated_data: I, plaintext: &[u8]) -> Result<Vec<u8>, Error>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<[u8]>,
    {
        self.algorithm
            .encrypt(associated_data, plaintext)
            .map_err(|e| err!(Crypto, "{}", e))
    }

    /// Decrypt the message using the underlying encryption algorithm (AES-256-SIV)
    pub fn open<I, T>(&mut self, associated_data: I, ciphertext: &[u8]) -> Result<Vec<u8>, Error>
    where
        I: IntoIterator<Item = T>,
        T: AsRef<[u8]>,
    {
        self.algorithm
            .decrypt(associated_data, ciphertext)
            .map_err(|e| err!(Crypto, "{}", e))
    }
}
