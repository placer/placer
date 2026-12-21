//! Protocol Buffers which describe the structure of placer's pack format.
//!
//! These small message definitions mirror `protos/pack.proto` and
//! `protos/timestamp.proto`. Keeping the derives here avoids requiring `protoc`
//! to build the reader or command-line tools. Field numbers and wire types are
//! part of the existing v0.1 format and must stay in sync with those schemas.

#![allow(dead_code)]

/// Encrypted + signed packs of files
pub mod pack {
    /// Encrypted and signed pack envelope.
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Pack {
        /// UUID identifying the pack and supplying the key-derivation salt.
        #[prost(string, tag = "1")]
        pub uuid: String,
        /// Date when the pack was generated.
        #[prost(message, optional, tag = "2")]
        pub date: Option<super::timestamp::Tai64n>,
        /// Signing public key fingerprint in KeyURI format.
        #[prost(string, tag = "3")]
        pub signing_key_fingerprint: String,
        /// Encryption key fingerprint in KeyURI format.
        #[prost(string, tag = "4")]
        pub encryption_key_fingerprint: String,
        /// Signature over the ciphertext.
        #[prost(bytes = "vec", tag = "5")]
        pub signature: Vec<u8>,
        /// Encrypted payload.
        #[prost(bytes = "vec", tag = "32")]
        pub ciphertext: Vec<u8>,
    }

    /// Files encoded inside a pack's encrypted payload.
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Payload {
        /// Files to be placed.
        #[prost(message, repeated, tag = "1")]
        pub files: Vec<File>,
    }

    /// A file and its metadata within a pack.
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct File {
        /// Absolute file name matched against the local placement configuration.
        #[prost(string, tag = "1")]
        pub filename: String,
        /// Content type of the file.
        #[prost(string, tag = "2")]
        pub content_type: String,
        /// Last modification time.
        #[prost(message, optional, tag = "3")]
        pub modified_at: Option<super::timestamp::Tai64n>,
        /// File contents.
        #[prost(bytes = "vec", tag = "4")]
        pub body: Vec<u8>,
    }
}

/// TAI64N timestamps
pub mod timestamp {
    use chrono::{DateTime, Utc};
    use std::time::{SystemTime, UNIX_EPOCH};
    use tai64::{Tai64, Tai64N};

    // Placer v0.1 used tai64 0.2's Unix conversion, which assigned the Unix
    // epoch an offset of 10 seconds. Current tai64 assigns 37 seconds instead.
    // Keep the original conversion so updating the dependency cannot shift
    // existing file and pack timestamps by 27 seconds.
    // See https://docs.rs/crate/tai64/0.2.3/source/src/lib.rs (UNIX_EPOCH_TAI64N).
    const LEGACY_UNIX_EPOCH: Tai64N = Tai64N(Tai64(10 + (1 << 62)), 0);

    /// A 12-byte, big-endian TAI64N timestamp.
    #[derive(Clone, PartialEq, prost::Message)]
    pub struct Tai64n {
        /// Eight bytes of TAI64 seconds followed by four bytes of nanoseconds.
        #[prost(bytes = "vec", tag = "1")]
        pub value: Vec<u8>,
    }

    impl From<SystemTime> for Tai64n {
        fn from(time: SystemTime) -> Self {
            let timestamp = match time.duration_since(UNIX_EPOCH) {
                Ok(duration) => LEGACY_UNIX_EPOCH + duration,
                Err(error) => LEGACY_UNIX_EPOCH - error.duration(),
            };
            Self {
                value: timestamp.to_bytes().to_vec(),
            }
        }
    }

    impl From<DateTime<Utc>> for Tai64n {
        fn from(time: DateTime<Utc>) -> Self {
            Self::from(SystemTime::from(time))
        }
    }

    impl Tai64n {
        /// Create a `Tai64n` proto representing the current time
        pub fn now() -> Self {
            Self::from(SystemTime::now())
        }

        /// Create a Tai64n proto from a `std::time::SystemTime`
        pub fn from_system_time(time: &SystemTime) -> Self {
            Self::from(*time)
        }

        /// Convert a proto into a `std::time::SystemTime`
        ///
        /// Returns `Some` if the proto parses successfully as a `SystemTime`,
        /// or `None` otherwise
        pub fn to_system_time(&self) -> Option<SystemTime> {
            let time = Tai64N::from_slice(&self.value).ok()?;
            match time.duration_since(&LEGACY_UNIX_EPOCH) {
                Ok(duration) => UNIX_EPOCH.checked_add(duration),
                Err(duration) => UNIX_EPOCH.checked_sub(duration),
            }
        }

        /// Create a Tai64n proto from a `chrono::DateTime<Utc>`
        pub fn from_datetime_utc(time: &DateTime<Utc>) -> Self {
            Self::from(*time)
        }

        /// Convert a proto into a `chrono::DateTime<Utc>`
        ///
        /// Returns `Some` if the proto parses successfully as a `DateTime`,
        /// or `None` otherwise
        pub fn to_datetime_utc(&self) -> Option<DateTime<Utc>> {
            let time = Tai64N::from_slice(&self.value).ok()?;
            let seconds = i128::from(time.0.0) - i128::from(LEGACY_UNIX_EPOCH.0.0);
            DateTime::from_timestamp(i64::try_from(seconds).ok()?, time.1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{pack, timestamp::Tai64n};
    use chrono::{DateTime, Utc};
    use prost::Message;
    use std::time::{Duration, UNIX_EPOCH};

    #[test]
    fn envelope_uses_existing_protobuf_wire_tags() {
        // Hand-encoded according to protos/pack.proto: string fields 1, 3,
        // and 4, message field 2, and byte fields 5 and 32. In particular,
        // field 32's length-delimited wire key is the varint 0x82, 0x02.
        let fixture = [
            0x0a, 0x01, b'u', 0x12, 0x05, 0x0a, 0x03, 1, 2, 3, 0x1a, 0x01, b's', 0x22, 0x01, b'e',
            0x2a, 0x01, 0xaa, 0x82, 0x02, 0x02, 0xbb, 0xcc,
        ];
        let envelope = pack::Pack {
            uuid: "u".into(),
            date: Some(Tai64n {
                value: vec![1, 2, 3],
            }),
            signing_key_fingerprint: "s".into(),
            encryption_key_fingerprint: "e".into(),
            signature: vec![0xaa],
            ciphertext: vec![0xbb, 0xcc],
        };

        assert_eq!(envelope.encode_to_vec(), fixture);
        assert_eq!(pack::Pack::decode(fixture.as_slice()).unwrap(), envelope);
    }

    #[test]
    fn payload_uses_existing_protobuf_wire_tags() {
        let fixture = [
            0x0a, 0x13, 0x0a, 0x02, b'/', b'x', 0x12, 0x01, b't', 0x1a, 0x05, 0x0a, 0x03, 1, 2, 3,
            0x22, 0x03, b'o', b'k', b'\n',
        ];
        let payload = pack::Payload {
            files: vec![pack::File {
                filename: "/x".into(),
                content_type: "t".into(),
                modified_at: Some(Tai64n {
                    value: vec![1, 2, 3],
                }),
                body: b"ok\n".to_vec(),
            }],
        };

        assert_eq!(payload.encode_to_vec(), fixture);
        assert_eq!(pack::Payload::decode(fixture.as_slice()).unwrap(), payload);
    }

    #[test]
    fn unix_epoch_keeps_the_v0_1_timestamp_offset() {
        let expected = [0x40, 0, 0, 0, 0, 0, 0, 10, 0, 0, 0, 0];
        let timestamp = Tai64n::from(UNIX_EPOCH);

        assert_eq!(timestamp.value, expected);
        assert_eq!(timestamp.to_system_time(), Some(UNIX_EPOCH));
        assert_eq!(
            timestamp.to_datetime_utc(),
            DateTime::<Utc>::from_timestamp(0, 0)
        );
        assert_eq!(
            Tai64n::from(DateTime::<Utc>::from_timestamp(0, 0).unwrap()).value,
            expected
        );
    }

    #[test]
    fn timestamps_before_the_unix_epoch_keep_nanoseconds() {
        let time = UNIX_EPOCH - Duration::from_nanos(1);
        let timestamp = Tai64n::from(time);

        assert_eq!(timestamp.to_system_time(), Some(time));
        assert_eq!(
            timestamp.to_datetime_utc(),
            DateTime::<Utc>::from_timestamp(-1, 999_999_999)
        );
    }

    #[test]
    fn timestamps_outside_chrono_range_return_none() {
        let timestamp = Tai64n { value: vec![0; 12] };
        assert_eq!(timestamp.to_datetime_utc(), None);
    }
}
