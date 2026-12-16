//! The 228-octet deposit payload (spec section 5).

use super::{Error, Result};

/// Plaintext length: 256 minus the 12-octet nonce and the 16-octet tag.
pub const PAYLOAD_LEN: usize = 228;
/// `suite || day || field_tag || flags || manifest_epoch || manifest_hash || value_len`.
pub const HEADER_LEN: usize = 48;
/// Largest `value`.
pub const MAX_VALUE_LEN: usize = PAYLOAD_LEN - HEADER_LEN;

/// ristretto255 static-static DH, HKDF-SHA-256, ChaCha20-Poly1305.
pub const SUITE_V1: u8 = 0x01;
/// Connection material, for example an XMTP address.
pub const FIELD_CONNECTION: u8 = 0x01;
/// Reserved for the ratchet's `kem_pub` (architecture section 5.6).
pub const FIELD_KEM_PUB: u8 = 0x02;
/// Reserved for the ratchet's `ct` (architecture section 5.6).
pub const FIELD_KEM_CT: u8 = 0x03;
/// Bit 0 of `flags`: "I have opened your envelope at this index".
pub const FLAG_ACK: u8 = 0x01;

/// A decoded payload. `value` is connection material and is never formatted.
#[derive(Clone, PartialEq, Eq)]
pub struct Payload {
    pub day: u32,
    pub field_tag: u8,
    pub ack: bool,
    pub manifest_epoch: u64,
    pub manifest_hash: [u8; 32],
    pub value: Vec<u8>,
}

impl core::fmt::Debug for Payload {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Payload")
            .field("day", &self.day)
            .field("field_tag", &self.field_tag)
            .field("ack", &self.ack)
            .field("manifest_epoch", &self.manifest_epoch)
            .finish_non_exhaustive()
    }
}

/// What a receiver gets from a plaintext it authenticated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Decoded {
    /// Suite `0x01` and field tag `0x01`.
    Payload(Payload),
    /// A field tag this version does not know. Skip the record, and count it as a failed open
    /// until a suite that uses the tag ships (architecture section 5.4).
    UnknownFieldTag,
    /// An unknown suite or `value_len > 180`. Count it as a failed open.
    Malformed,
}

impl Payload {
    /// Encodes with suite `0x01`, `ack` as the only flag bit and an all-zero extension area.
    pub fn encode(&self) -> Result<[u8; PAYLOAD_LEN]> {
        if self.field_tag == 0 {
            return Err(Error::InvalidFieldTag);
        }
        if self.value.len() > MAX_VALUE_LEN {
            return Err(Error::ValueTooLong);
        }
        let mut p = [0u8; PAYLOAD_LEN];
        p[0] = SUITE_V1;
        p[1..5].copy_from_slice(&self.day.to_be_bytes());
        p[5] = self.field_tag;
        p[6] = if self.ack { FLAG_ACK } else { 0 };
        p[7..15].copy_from_slice(&self.manifest_epoch.to_be_bytes());
        p[15..47].copy_from_slice(&self.manifest_hash);
        // MAX_VALUE_LEN is 180, so the length fits a u8.
        p[47] = self.value.len() as u8;
        p[HEADER_LEN..HEADER_LEN + self.value.len()].copy_from_slice(&self.value);
        Ok(p)
    }

    /// Decodes leniently: unknown flag bits and the extension area are ignored.
    pub fn decode(p: &[u8; PAYLOAD_LEN]) -> Decoded {
        let value_len = usize::from(p[47]);
        if p[0] != SUITE_V1 || value_len > MAX_VALUE_LEN {
            return Decoded::Malformed;
        }
        if p[5] != FIELD_CONNECTION {
            return Decoded::UnknownFieldTag;
        }
        let mut manifest_hash = [0u8; 32];
        manifest_hash.copy_from_slice(&p[15..47]);
        Decoded::Payload(Payload {
            day: u32::from_be_bytes([p[1], p[2], p[3], p[4]]),
            field_tag: p[5],
            ack: p[6] & FLAG_ACK != 0,
            manifest_epoch: u64::from_be_bytes(p[7..15].try_into().expect("8 octets")),
            manifest_hash,
            value: p[HEADER_LEN..HEADER_LEN + value_len].to_vec(),
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    pub(crate) fn sample(ack: bool) -> Payload {
        Payload {
            day: 20_417,
            field_tag: FIELD_CONNECTION,
            ack,
            manifest_epoch: 42,
            manifest_hash: [7u8; 32],
            value: b"xmtp".to_vec(),
        }
    }

    #[test]
    fn test_encode_rejects_tag_zero_and_long_value() {
        let mut p = sample(false);
        p.field_tag = 0;
        assert_eq!(p.encode().unwrap_err(), Error::InvalidFieldTag);
        let mut p = sample(false);
        p.value = vec![1; MAX_VALUE_LEN + 1];
        assert_eq!(p.encode().unwrap_err(), Error::ValueTooLong);
        p.value.pop();
        assert!(p.encode().is_ok());
    }

    #[test]
    fn test_decode_is_lenient_about_flags_and_extension_only() {
        let mut b = sample(false).encode().unwrap();
        b[6] = 0x80;
        b[PAYLOAD_LEN - 1] = 0xAA;
        assert_eq!(Payload::decode(&b), Decoded::Payload(sample(false)));
        b[6] = 0x81;
        assert_eq!(Payload::decode(&b), Decoded::Payload(sample(true)));
        b[5] = FIELD_KEM_PUB;
        assert_eq!(Payload::decode(&b), Decoded::UnknownFieldTag);
        b[5] = FIELD_CONNECTION;
        b[47] = (MAX_VALUE_LEN + 1) as u8;
        assert_eq!(Payload::decode(&b), Decoded::Malformed);
        b[47] = 4;
        b[0] = 0x02;
        assert_eq!(Payload::decode(&b), Decoded::Malformed);
    }

    #[test]
    fn test_debug_hides_value_and_hash() {
        let s = format!("{:?}", sample(true));
        assert!(!s.contains("xmtp") && !s.contains("value"));
    }

    proptest! {
        #[test]
        fn test_payload_round_trips(
            day: u32, ack: bool, epoch: u64, hash: [u8; 32],
            value in proptest::collection::vec(any::<u8>(), 0..=MAX_VALUE_LEN),
        ) {
            let p = Payload { day, field_tag: FIELD_CONNECTION, ack, manifest_epoch: epoch, manifest_hash: hash, value };
            prop_assert_eq!(Payload::decode(&p.encode().unwrap()), Decoded::Payload(p));
        }
    }
}
