//! Encrypted key-table derivations and record codec (spec section 3).

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::traits::IsIdentity;
use hkdf::Hkdf;
use sha2::Sha256;

use super::filter::mask;
use super::oprf::OprfOutput;
use super::{BUCKET_SLOTS, Error, Result, be_u64};

/// Plaintext: 32-octet public key and `u32` generation.
pub const PLAINTEXT_LEN: usize = 36;
/// Sealed record: plaintext plus the 16-octet Poly1305 tag.
pub const RECORD_LEN: usize = PLAINTEXT_LEN + 16;
/// Octets per encoded bucket.
pub const BUCKET_LEN: usize = BUCKET_SLOTS * RECORD_LEN;
/// Builder default: `2^14` buckets per partition, 2.44 MiB.
pub const DEFAULT_LOG2_PARTITION_BUCKETS: u8 = 14;

const RECORD_LABEL: &[u8] = b"nodle/mcd/l1/v1/record";

/// A discovery public key and its generation, as published. Never formatted: a discovery key next
/// to a request shows which contact the caller resolved (AGENTS.md "Never log"). This also covers
/// `Lookup::Resolved`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    pub pubkey: [u8; 32],
    pub generation: u32,
}

impl core::fmt::Debug for Entry {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Entry(..)")
    }
}

/// `(u64_be(out[16..24]) mod m, u64_be(out[24..32]) mod m)`.
pub fn slots(out: &OprfOutput, log2_m: u8) -> (u64, u64) {
    let m = mask(log2_m);
    (be_u64(&out.0[16..24]) & m, be_u64(&out.0[24..32]) & m)
}

/// `HKDF-SHA-256(salt = u64(epoch), ikm = out, info = label)`. The epoch salt is what makes the
/// fixed nonce below safe, as long as one epoch number is sealed by one snapshot. That fails for a
/// run that reuses the epoch of a failed run whose partitions were uploaded, and for a chain
/// restarted at epoch 1: a record that changed in between is sealed twice under one key.
pub fn record_key(out: &OprfOutput, epoch: u64) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(Some(&epoch.to_be_bytes()), &out.0);
    let mut k = [0u8; 32];
    // 32 octets is far below HKDF-SHA-256's 8160-octet limit.
    hk.expand(RECORD_LABEL, &mut k)
        .expect("32 is a valid HKDF output length");
    k
}

/// Canonical ristretto255 encoding and not the identity (architecture section 5.1, rule 3).
pub fn validate_pubkey(pubkey: &[u8; 32]) -> Result<()> {
    match CompressedRistretto(*pubkey).decompress() {
        Some(p) if !p.is_identity() => Ok(()),
        _ => Err(Error::InvalidPublicKey),
    }
}

// The all-zero nonce is deliberate, not a bug: `record_key` is unique per (user, epoch), so a key
// seals one plaintext as long as no epoch is built twice (see `record_key`). A stored
// nonce would add 12 octets per record.
const NONCE: [u8; 12] = [0u8; 12];

/// Seals one record. Rejects an invalid public key before encrypting.
pub fn seal(key: &[u8; 32], entry: &Entry) -> Result<[u8; RECORD_LEN]> {
    validate_pubkey(&entry.pubkey)?;
    let mut pt = [0u8; PLAINTEXT_LEN];
    pt[..32].copy_from_slice(&entry.pubkey);
    pt[32..].copy_from_slice(&entry.generation.to_be_bytes());
    let ct = ChaCha20Poly1305::new(&Key::from(*key))
        .encrypt(&Nonce::from(NONCE), pt.as_slice())
        .map_err(|_| Error::Malformed("record"))?;
    let mut r = [0u8; RECORD_LEN];
    r.copy_from_slice(&ct);
    Ok(r)
}

/// Opens one record. `None` for anything that does not authenticate, and for an authenticated
/// record whose key fails validation.
pub fn open(key: &[u8; 32], record: &[u8]) -> Option<Entry> {
    if record.len() != RECORD_LEN {
        return None;
    }
    let pt = ChaCha20Poly1305::new(&Key::from(*key))
        .decrypt(&Nonce::from(NONCE), record)
        .ok()?;
    let mut pubkey = [0u8; 32];
    pubkey.copy_from_slice(&pt[..32]);
    validate_pubkey(&pubkey).ok()?;
    let generation = u32::from_be_bytes([pt[32], pt[33], pt[34], pt[35]]);
    Some(Entry { pubkey, generation })
}

/// Trial-decrypts every record of an encoded bucket and returns the first that opens.
pub fn open_in_bucket(key: &[u8; 32], bucket: &[u8]) -> Option<Entry> {
    bucket.chunks_exact(RECORD_LEN).find_map(|r| open(key, r))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
    use curve25519_dalek::scalar::Scalar;
    use proptest::prelude::*;

    pub(crate) fn pubkey(n: u64) -> [u8; 32] {
        (RISTRETTO_BASEPOINT_POINT * Scalar::from(n))
            .compress()
            .to_bytes()
    }

    fn out(b: u8) -> OprfOutput {
        OprfOutput([b; 64])
    }

    #[test]
    fn test_validate_pubkey_rejects_identity_and_non_canonical() {
        assert!(validate_pubkey(&pubkey(5)).is_ok());
        assert_eq!(validate_pubkey(&[0u8; 32]), Err(Error::InvalidPublicKey));
        assert_eq!(validate_pubkey(&[0xFFu8; 32]), Err(Error::InvalidPublicKey));
    }

    #[test]
    fn test_entry_debug_hides_the_key() {
        let e = Entry {
            pubkey: pubkey(5),
            generation: 7,
        };
        assert_eq!(format!("{e:?}"), "Entry(..)");
        assert_eq!(
            format!("{:?}", crate::l1::reader::Lookup::Resolved(e)),
            "Resolved(Entry(..))"
        );
    }

    #[test]
    fn test_seal_rejects_identity_key() {
        let e = Entry {
            pubkey: [0u8; 32],
            generation: 0,
        };
        assert_eq!(seal(&[1u8; 32], &e), Err(Error::InvalidPublicKey));
    }

    #[test]
    fn test_record_fails_to_open_under_wrong_epoch_or_bit_flip() {
        let e = Entry {
            pubkey: pubkey(9),
            generation: 7,
        };
        let k = record_key(&out(3), 10);
        let r = seal(&k, &e).unwrap();
        assert_eq!(open(&k, &r), Some(e));
        assert_eq!(open(&record_key(&out(3), 11), &r), None);
        assert_eq!(open(&record_key(&out(4), 10), &r), None);
        for i in [0, 35, 36, 51] {
            let mut bad = r;
            bad[i] ^= 1;
            assert_eq!(open(&k, &bad), None);
        }
        assert_eq!(open(&k, &r[..51]), None);
    }

    #[test]
    fn test_authenticated_identity_key_does_not_resolve() {
        // A builder that skipped validation could seal the identity. Readers still refuse it.
        let k = [2u8; 32];
        let ct = ChaCha20Poly1305::new(&Key::from(k))
            .encrypt(&Nonce::from(NONCE), [0u8; PLAINTEXT_LEN].as_slice())
            .unwrap();
        assert_eq!(open(&k, &ct), None);
    }

    #[test]
    fn test_slots_slice_octets_16_to_32() {
        let mut o = [0u8; 64];
        o[23] = 5;
        o[31] = 6;
        o[16] = 0x80;
        assert_eq!(slots(&OprfOutput(o), 3), (5, 6));
    }

    proptest! {
        #[test]
        fn test_record_round_trip(n in 1u64.., generation in any::<u32>(), seed in any::<u8>(), epoch in any::<u64>()) {
            let e = Entry { pubkey: pubkey(n), generation };
            let k = record_key(&out(seed), epoch);
            let r = seal(&k, &e).unwrap();
            prop_assert_eq!(seal(&k, &e).unwrap(), r);
            let mut bucket = vec![0x5Au8; BUCKET_LEN];
            bucket[RECORD_LEN..2 * RECORD_LEN].copy_from_slice(&r);
            prop_assert_eq!(open_in_bucket(&k, &bucket), Some(e));
        }
    }
}
