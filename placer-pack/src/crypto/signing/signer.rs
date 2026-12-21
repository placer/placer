//! Ed25519 signing through Signatory's software provider.

use crate::error::Error;
use signatory::{
    ed25519::{Signature, SigningKey},
    signature::Signer as _,
};

use super::PublicKey;

/// Pack signer (using Ed25519 digital signature algorithm)
pub struct Signer(SigningKey);

impl Signer {
    /// Software-backed signer based on ed25519-dalek
    pub fn from_bytes(seed: &[u8]) -> Result<Self, Error> {
        SigningKey::from_bytes(seed)
            .map(Self)
            .map_err(|e| err!(InvalidKey, "invalid signing key: {}", e))
    }

    /// Obtain public key for this signer
    pub fn public_key(&self) -> Result<PublicKey, Error> {
        Ok(self.0.verifying_key().into())
    }

    /// Sign a message
    pub fn sign(&self, msg: &[u8]) -> Result<Signature, Error> {
        self.0
            .try_sign(msg)
            .map_err(|e| err!(Crypto, "couldn't sign pack: {}", e))
    }
}

#[cfg(test)]
mod tests {
    use super::Signer;

    #[test]
    fn invalid_seed_length_returns_an_error() {
        assert!(Signer::from_bytes(&[0; 31]).is_err());
        assert!(Signer::from_bytes(&[0; 33]).is_err());
    }
}
