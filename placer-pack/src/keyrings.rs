//! Cryptographic keyrings

use std::fs::OpenOptions;
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use zeroize::Zeroizing;

mod config;
mod encryption;
mod signing;

pub use self::config::DEFAULT_KEY_LABEL;
use self::config::{Config, REQUIRED_FILE_PERMISSIONS};
use self::encryption::EncryptionKeyring;
use self::signing::SigningKeyring;
use crate::error::Error;

/// Cryptographic keyrings
pub struct Keyrings {
    /// Encryption keys
    pub encryption: EncryptionKeyring,

    /// Signing keys
    pub signing: SigningKeyring,
}

impl Keyrings {
    /// Generate a random set of keyrings
    pub fn generate_random(path: &Path) -> Result<(), Error> {
        Config::generate_random()?.save(path)
    }

    /// Load the keyring configuration from a file
    pub fn load(path: &Path) -> Result<Self, Error> {
        let config = Config::load(path)?;

        Ok(Self {
            encryption: EncryptionKeyring::new(&config.encryption)?,
            signing: SigningKeyring::new(&config.signing)?,
        })
    }

    /// Export verifier keys to the given file
    pub fn export_verify_keys(&self, output: &Path) -> Result<(), Error> {
        let mut config = Config {
            signing: Default::default(),
            encryption: self.encryption.keys.clone(),
        };

        for (label, signer) in &self.signing.keys {
            config
                .signing
                .insert(label.clone(), signer.public_key()?.to_keyuri());
        }

        // Let TOML escape key labels, including labels with spaces or dots.
        let encoded = Zeroizing::new(
            toml::to_string(&config)
                .map_err(|e| err!(Serialization, "couldn't encode verifier keyring: {}", e))?,
        );
        let mut file = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .mode(REQUIRED_FILE_PERMISSIONS)
            .open(output)
            .map_err(|e| {
                err!(
                    Io,
                    "couldn't open {} for writing: {}",
                    output.to_string_lossy(),
                    e
                )
            })?;
        file.set_permissions(std::fs::Permissions::from_mode(REQUIRED_FILE_PERMISSIONS))?;

        writeln!(
            &mut file,
            "# placer client keyring: contains pack signature verification keys"
        )?;
        writeln!(
            &mut file,
            "# Protect this file! It also contains pack decryption keys!\n"
        )?;

        file.write_all(encoded.as_bytes())?;

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::{Config, Keyrings, REQUIRED_FILE_PERMISSIONS};
    use crate::crypto::PublicKey;
    use std::{fs, os::unix::fs::PermissionsExt};

    #[test]
    fn keyring_export_quotes_labels_and_preserves_decryption_keys() {
        let directory = tempfile::tempdir().unwrap();
        let signing_path = directory.path().join("signing.toml");
        let verifier_path = directory.path().join("verifier.toml");
        let label = "production.default key";
        let mut config = Config::generate_random().unwrap();
        let signing_key = config.signing.remove("default").unwrap();
        config.signing.insert(label.to_owned(), signing_key);
        let encryption_key = config.encryption.remove("default").unwrap();
        config.encryption.insert(label.to_owned(), encryption_key);
        config.save(&signing_path).unwrap();

        let keyrings = Keyrings::load(&signing_path).unwrap();
        let expected_public_key = keyrings.signing.get(label).unwrap().public_key().unwrap();
        fs::write(&verifier_path, b"previous contents").unwrap();
        fs::set_permissions(&verifier_path, fs::Permissions::from_mode(0o644)).unwrap();
        keyrings.export_verify_keys(&verifier_path).unwrap();
        let verifier_config = Config::load(&verifier_path).unwrap();

        assert_eq!(verifier_config.encryption, config.encryption);
        assert_eq!(
            PublicKey::from_keyuri(&verifier_config.signing[label]).unwrap(),
            expected_public_key
        );
        assert_eq!(
            fs::metadata(&verifier_path).unwrap().permissions().mode() & 0o777,
            REQUIRED_FILE_PERMISSIONS
        );
    }

    #[test]
    fn replacing_a_signing_keyring_restores_private_permissions() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("signing.toml");
        fs::write(&path, b"previous contents").unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();

        Keyrings::generate_random(&path).unwrap();

        assert!(Keyrings::load(&path).is_ok());
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            REQUIRED_FILE_PERMISSIONS
        );
    }
}
