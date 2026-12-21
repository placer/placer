//! Create a placer pack from a set of input files

use chrono::{DateTime, Utc};
use prost::Message;
#[cfg(feature = "signer")]
use std::fs;
use std::fs::File as StdFile;
use std::io::Read;
use std::path::Path;
#[cfg(feature = "signer")]
use std::path::PathBuf;
use std::slice::Iter;
pub use uuid::Uuid;
use zeroize::Zeroizing;

#[cfg(feature = "signer")]
use crate::crypto::Signer;
use crate::crypto::{Encryptor, PublicKey};
use crate::error::Error;
pub use crate::protos::pack::File as PackFile;
use crate::protos::pack::Pack as PackProto;
use crate::protos::pack::Payload;
#[cfg(feature = "signer")]
use crate::protos::timestamp::Tai64n;

/// Maximum length of a pack in bytes
///
/// placer is presently optimized for small files. If we can nail the small
/// file use case, perhaps in the future we can consider how to deploy larger
/// files, but that's a "nice to have".
pub const MAX_PACK_SIZE: usize = 1_048_576;

/// Magic string which identifies a placer pack (v0)
pub const PACK_V0_MAGIC_STRING: &[u8] = b"placer-pack:v0.1";

/// Default Content-Type for all files in the pack
pub const DEFAULT_CONTENT_TYPE: &str = "application/octet-stream";

/// Maximum amount of clock skew (into the future) we allow on pack file timestamps (in seconds)
pub const MAX_PACK_TIMESTAMP_SKEW: i64 = 86_400; // 24h

/// Packs of files
pub struct Pack {
    /// UUID that uniquely identifies this pack (we hope!)
    pub uuid: Uuid,

    /// Date when this pack was produced
    pub date: DateTime<Utc>,

    /// Fingerprints of the keys used to sign the pack
    pub fingerprints: Option<Fingerprints>,

    /// Files in the pack
    pub files: Vec<PackFile>,
}

/// Fingerprints for the keys used to sign a pack
#[derive(Debug)]
pub struct Fingerprints {
    /// Signing public key fingerprint (in KeyURI format)
    pub signing_key: String,

    /// Encryption key fingerprint (in KeyURI format)
    pub encryption_key: String,
}

impl Pack {
    /// Create a new pack from the given files
    #[cfg(feature = "signer")]
    pub fn create(uuid: Uuid, base: &Path, input: &[PathBuf]) -> Result<Self, Error> {
        let mut files = vec![];
        let canonical_base = base.canonicalize()?;

        for filename in input {
            let path = canonical_base.join(filename).canonicalize()?;
            let relative_path = path
                .strip_prefix(&canonical_base)
                .map_err(|_| err!(Io, "input {} is outside the base directory", path.display()))?;
            let modified_at = fs::metadata(&path)
                .and_then(|meta| meta.modified())
                .map_err(|e| err!(Io, "couldn't stat {}: {}", path.to_string_lossy(), e))?;

            let mut file = StdFile::open(&path)
                .map_err(|e| err!(Io, "couldn't open {}: {}", path.to_string_lossy(), e))?;

            let mut body = vec![];
            file.by_ref()
                .take(MAX_PACK_SIZE as u64 + 1)
                .read_to_end(&mut body)?;
            check_pack_size(body.len())?;

            // All paths for files in the pack are absolute
            let absolute_path = PathBuf::from("/").join(relative_path);

            files.push(PackFile {
                filename: absolute_path.to_string_lossy().to_string(),
                content_type: DEFAULT_CONTENT_TYPE.to_owned(),
                modified_at: Some(modified_at.into()),
                body,
            });
        }

        Ok(Self {
            uuid,
            date: Utc::now(),
            fingerprints: None,
            files,
        })
    }

    /// Load an encrypted pack from a file
    pub fn load<F>(path: &Path, key_lookup: F) -> Result<Self, Error>
    where
        F: Fn(&Fingerprints, &Uuid) -> Option<(PublicKey, Encryptor)>,
    {
        let mut file = StdFile::open(path)
            .map_err(|e| err!(Io, "couldn't open {}: {}", path.to_string_lossy(), e))?;

        let mut data = vec![];
        file.by_ref()
            .take(MAX_PACK_SIZE as u64 + 1)
            .read_to_end(&mut data)?;

        Self::verify_and_decrypt(&data, key_lookup)
    }

    /// Parse an encrypted pack, first verifying its signature and then decrypting it
    pub fn verify_and_decrypt<F>(bytes: &[u8], key_lookup: F) -> Result<Self, Error>
    where
        F: Fn(&Fingerprints, &Uuid) -> Option<(PublicKey, Encryptor)>,
    {
        check_pack_size(bytes.len())?;

        if bytes.len() < PACK_V0_MAGIC_STRING.len() {
            fail!(
                Parse,
                "pack too short: expected at least {} bytes, got {}",
                PACK_V0_MAGIC_STRING.len(),
                bytes.len()
            );
        }

        if &bytes[..PACK_V0_MAGIC_STRING.len()] != PACK_V0_MAGIC_STRING {
            fail!(
                Parse,
                "pack does not start with magic string (\"{}\")",
                String::from_utf8(PACK_V0_MAGIC_STRING.to_vec()).unwrap()
            );
        }

        let proto = PackProto::decode(&bytes[PACK_V0_MAGIC_STRING.len()..])
            .map_err(|e| err!(Parse, "pack parsing error: {}", e))?;

        let uuid = Uuid::parse_str(&proto.uuid)
            .map_err(|e| err!(Parse, "invalid UUID: \"{}\" ({})", proto.uuid, e))?;

        let fingerprints = Fingerprints {
            signing_key: proto.signing_key_fingerprint.clone(),
            encryption_key: proto.encryption_key_fingerprint.clone(),
        };

        let (public_key, mut encryptor) = key_lookup(&fingerprints, &uuid)
            .ok_or_else(|| err!(InvalidKey, "key lookup failed"))?;

        let date_proto = proto
            .date
            .ok_or_else(|| err!(Parse, "date missing from pack file"))?;

        let date = date_proto
            .to_datetime_utc()
            .ok_or_else(|| err!(Parse, "couldn't parse date from pack file"))?;

        public_key.verify(&proto.ciphertext, &proto.signature)?;
        let plaintext = Zeroizing::new(
            encryptor
                .open(
                    [
                        &date_proto.value,
                        proto.encryption_key_fingerprint.as_bytes(),
                        proto.signing_key_fingerprint.as_bytes(),
                    ],
                    &proto.ciphertext,
                )
                .map_err(|_| err!(Crypto, "decryption failed"))?,
        );

        // Ensure pack has a timestamp in the past
        // If it does have a future timestamp, ensure it's within an acceptable skew threshold
        if date.signed_duration_since(Utc::now()).num_seconds() > MAX_PACK_TIMESTAMP_SKEW {
            fail!(
                Parse,
                "bogus future timestamp on pack: {}",
                date.format("%a %b %e %T %Y")
            );
        }

        let payload = Payload::decode(plaintext.as_slice())
            .map_err(|e| err!(Parse, "payload parsing error: {}", e))?;

        Ok(Self {
            uuid,
            date,
            fingerprints: Some(fingerprints),
            files: payload.files,
        })
    }

    /// Encrypt and sign a pack with the given encryptor/signer keys
    #[cfg(feature = "signer")]
    pub fn encrypt_and_sign(
        self,
        encryptor: &mut Encryptor,
        signer: &Signer,
    ) -> Result<Vec<u8>, Error> {
        let date = Tai64n::from(self.date);
        let uuid = self.uuid.to_string();
        let encryption_key_fingerprint = encryptor.fingerprint().to_owned();
        let signing_public_key = signer.public_key()?;
        let signing_key_fingerprint = signing_public_key.to_fingerprint();

        let plaintext = Zeroizing::new(self.serialize()?);
        let ciphertext = encryptor.seal(
            [
                &date.value,
                encryption_key_fingerprint.as_bytes(),
                signing_key_fingerprint.as_bytes(),
            ],
            &plaintext,
        )?;

        let signature = signer.sign(&ciphertext)?.to_bytes().to_vec();
        let mut output = Vec::from(PACK_V0_MAGIC_STRING);

        let proto = PackProto {
            uuid,
            date: Some(date),
            signing_key_fingerprint,
            encryption_key_fingerprint,
            signature,
            ciphertext,
        };

        proto
            .encode(&mut output)
            .map_err(|e| err!(Serialization, "couldn't encode pack: {}", e))?;

        check_pack_size(output.len())?;

        Ok(output)
    }

    /// Iterate over the files in this pack
    pub fn files(&self) -> Iter<'_, PackFile> {
        self.files.iter()
    }

    /// Serialize the payload of a pack
    #[cfg(feature = "signer")]
    fn serialize(self) -> Result<Vec<u8>, Error> {
        let payload = Payload { files: self.files };
        check_pack_size(payload.encoded_len())?;
        let output = payload.encode_to_vec();

        Ok(output)
    }
}

/// Apply the same byte limit to file input, decoded packs, and encoded output.
fn check_pack_size(length: usize) -> Result<(), Error> {
    if length > MAX_PACK_SIZE {
        fail!(
            Serialization,
            "pack too large: {}-bytes (max {})",
            length,
            MAX_PACK_SIZE
        );
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{MAX_PACK_SIZE, Pack};

    #[test]
    fn oversized_input_is_rejected_before_key_lookup() {
        let input = vec![0; MAX_PACK_SIZE + 1];
        let result = Pack::verify_and_decrypt(&input, |_, _| {
            panic!("oversized input should not reach key lookup")
        });
        assert!(result.is_err());
    }

    #[cfg(feature = "signer")]
    mod creation {
        use super::*;
        use crate::crypto::{Encryptor, Signer};
        use crate::keyuri::{ENCRYPTION_KEY_PREFIX, bech32k};
        use crate::pack::{DEFAULT_CONTENT_TYPE, PackFile};
        use chrono::{DateTime, Utc};
        use std::{fs, path::PathBuf};
        use uuid::Uuid;

        #[test]
        fn files_survive_create_encrypt_sign_and_read() {
            let directory = tempfile::tempdir().unwrap();
            fs::create_dir(directory.path().join("etc")).unwrap();
            fs::write(directory.path().join("etc/first.conf"), b"first\n").unwrap();
            fs::write(directory.path().join("etc/second.conf"), b"second\n").unwrap();

            let uuid = Uuid::from_bytes([3; 16]);
            let date = DateTime::<Utc>::from_timestamp(1_514_764_800, 123).unwrap();
            let mut pack = Pack::create(
                uuid,
                directory.path(),
                &[
                    PathBuf::from("etc/first.conf"),
                    PathBuf::from("etc/second.conf"),
                ],
            )
            .unwrap();
            pack.date = date;
            let expected_files = pack.files.clone();

            let signer = Signer::from_bytes(&[7; 32]).unwrap();
            let public_key = signer.public_key().unwrap();
            let key_uri = bech32k::encode(ENCRYPTION_KEY_PREFIX, &[42; 32]);
            let mut encryptor = Encryptor::from_keyuri(&key_uri, uuid.as_bytes()).unwrap();
            let encryption_fingerprint = encryptor.fingerprint().to_owned();
            let encoded = pack.encrypt_and_sign(&mut encryptor, &signer).unwrap();

            let decoded = Pack::verify_and_decrypt(&encoded, |fingerprints, pack_uuid| {
                assert_eq!(pack_uuid, &uuid);
                assert_eq!(fingerprints.signing_key, public_key.to_fingerprint());
                assert_eq!(fingerprints.encryption_key, encryption_fingerprint);
                Some((
                    public_key,
                    Encryptor::from_keyuri(&key_uri, pack_uuid.as_bytes()).unwrap(),
                ))
            })
            .unwrap();

            assert_eq!(decoded.uuid, uuid);
            assert_eq!(decoded.date, date);
            assert_eq!(decoded.files, expected_files);
            assert_eq!(decoded.files[0].filename, "/etc/first.conf");
            assert_eq!(decoded.files[0].body, b"first\n");
            assert_eq!(decoded.files[1].filename, "/etc/second.conf");
            assert_eq!(decoded.files[1].body, b"second\n");
        }

        #[test]
        fn encoded_size_includes_the_envelope() {
            let uuid = Uuid::from_bytes([3; 16]);
            let pack = Pack {
                uuid,
                date: Utc::now(),
                fingerprints: None,
                files: vec![PackFile {
                    filename: "/x".into(),
                    content_type: DEFAULT_CONTENT_TYPE.into(),
                    modified_at: None,
                    body: vec![0; MAX_PACK_SIZE - 64],
                }],
            };
            let signer = Signer::from_bytes(&[7; 32]).unwrap();
            let key_uri = bech32k::encode(ENCRYPTION_KEY_PREFIX, &[42; 32]);
            let mut encryptor = Encryptor::from_keyuri(&key_uri, uuid.as_bytes()).unwrap();

            assert!(pack.encrypt_and_sign(&mut encryptor, &signer).is_err());
        }

        #[test]
        fn input_outside_base_returns_an_error() {
            let directory = tempfile::tempdir().unwrap();
            let base = directory.path().join("base");
            fs::create_dir(&base).unwrap();
            fs::write(directory.path().join("outside"), b"outside\n").unwrap();

            assert!(Pack::create(Uuid::nil(), &base, &[PathBuf::from("../outside")]).is_err());
        }

        #[test]
        fn oversized_source_file_returns_an_error() {
            let directory = tempfile::tempdir().unwrap();
            let input = directory.path().join("large");
            fs::File::create(&input)
                .unwrap()
                .set_len(MAX_PACK_SIZE as u64 + 1)
                .unwrap();

            assert!(
                Pack::create(Uuid::nil(), directory.path(), &[PathBuf::from("large")]).is_err()
            );
        }
    }
}
