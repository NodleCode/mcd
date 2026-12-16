//! Partial-key cuckoo filter derivations and bucket codec (spec section 2).

use sha2::{Digest, Sha256};

use super::oprf::OprfOutput;
use super::{BUCKET_SLOTS, Error, Result, be_u64};

/// Octets per tag.
pub const TAG_LEN: usize = 4;
/// Octets per encoded bucket.
pub const BUCKET_LEN: usize = BUCKET_SLOTS * TAG_LEN;
/// Builder default: `2^18` buckets per partition, 3 MiB.
pub const DEFAULT_LOG2_PARTITION_BUCKETS: u8 = 18;

const ALT_LABEL: &[u8] = b"nodle/mcd/l1/v1/alt";

/// A bucket's tags. 0 is an empty slot.
pub type Bucket = [u32; BUCKET_SLOTS];

/// `m - 1` for `m = 2^log2_m`.
pub fn mask(log2_m: u8) -> u64 {
    debug_assert!(log2_m <= 32);
    (1u64 << log2_m) - 1
}

/// `u32_be(out[8..12])`, with 0 replaced by 1 so no item reads as an empty slot.
pub fn tag(out: &OprfOutput) -> u32 {
    tag_from_bytes([out.0[8], out.0[9], out.0[10], out.0[11]])
}

fn tag_from_bytes(b: [u8; 4]) -> u32 {
    match u32::from_be_bytes(b) {
        0 => 1,
        t => t,
    }
}

/// `u64_be(out[0..8]) mod m`.
pub fn primary_bucket(out: &OprfOutput, log2_m: u8) -> u64 {
    be_u64(&out.0[0..8]) & mask(log2_m)
}

/// `i XOR (u64_be(SHA-256(label || u32(tag))[0..8]) mod m)`. An involution for a fixed tag.
pub fn alt_bucket(i: u64, tag: u32, log2_m: u8) -> u64 {
    let h = Sha256::new()
        .chain_update(ALT_LABEL)
        .chain_update(tag.to_be_bytes())
        .finalize();
    (i ^ be_u64(&h[0..8])) & mask(log2_m)
}

/// The two candidate buckets and the tag for an output.
pub fn locate(out: &OprfOutput, log2_m: u8) -> (u64, u64, u32) {
    let t = tag(out);
    let i1 = primary_bucket(out, log2_m);
    (i1, alt_bucket(i1, t, log2_m), t)
}

/// Canonical encoding: occupied tags ascending, then zero padding.
pub fn encode_bucket(bucket: &Bucket) -> [u8; BUCKET_LEN] {
    let mut tags = *bucket;
    tags.sort_unstable_by_key(|&t| (t == 0, t));
    let mut out = [0u8; BUCKET_LEN];
    for (chunk, t) in out.chunks_exact_mut(TAG_LEN).zip(tags) {
        chunk.copy_from_slice(&t.to_be_bytes());
    }
    out
}

/// Decodes a bucket in any slot order.
pub fn decode_bucket(bytes: &[u8]) -> Result<Bucket> {
    if bytes.len() != BUCKET_LEN {
        return Err(Error::Malformed("filter bucket"));
    }
    let mut b = [0u32; BUCKET_SLOTS];
    for (slot, chunk) in b.iter_mut().zip(bytes.chunks_exact(TAG_LEN)) {
        *slot = u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
    }
    Ok(b)
}

/// Whether `tag` is stored in an encoded bucket.
pub fn bucket_contains(bytes: &[u8], tag: u32) -> bool {
    bytes
        .chunks_exact(TAG_LEN)
        .any(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]) == tag)
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn out_with(prefix: &[u8]) -> OprfOutput {
        let mut o = [0xA5u8; 64];
        o[..prefix.len()].copy_from_slice(prefix);
        OprfOutput(o)
    }

    #[test]
    fn test_zero_tag_maps_to_one() {
        let out = out_with(&[0, 0, 0, 0, 0, 0, 0, 9, 0, 0, 0, 0]);
        assert_eq!(tag(&out), 1);
        assert_eq!(primary_bucket(&out, 3), 1);
    }

    #[test]
    fn test_log2_m_zero_has_one_bucket() {
        let out = out_with(&[0xFF; 12]);
        assert_eq!(locate(&out, 0), (0, 0, u32::MAX));
    }

    #[test]
    fn test_decode_rejects_wrong_length() {
        assert!(decode_bucket(&[0u8; 11]).is_err());
        assert!(decode_bucket(&[0u8; 13]).is_err());
    }

    #[test]
    fn test_encode_is_canonical() {
        assert_eq!(encode_bucket(&[0, 5, 2]), encode_bucket(&[2, 0, 5]));
        assert_eq!(
            encode_bucket(&[0, 5, 2]),
            [0, 0, 0, 2, 0, 0, 0, 5, 0, 0, 0, 0]
        );
    }

    proptest! {
        #[test]
        fn test_alt_is_an_involution(i in any::<u64>(), t in 1u32.., log2_m in 0u8..=32) {
            let i = i & mask(log2_m);
            let j = alt_bucket(i, t, log2_m);
            prop_assert!(j <= mask(log2_m));
            prop_assert_eq!(alt_bucket(j, t, log2_m), i);
        }

        #[test]
        fn test_bucket_round_trip(b in any::<[u32; 3]>()) {
            let enc = encode_bucket(&b);
            let dec = decode_bucket(&enc).unwrap();
            prop_assert_eq!(encode_bucket(&dec), enc);
            let mut x = b; x.sort_unstable();
            let mut y = dec; y.sort_unstable();
            prop_assert_eq!(x, y);
            for t in b.iter().filter(|&&t| t != 0) {
                prop_assert!(bucket_contains(&enc, *t));
            }
        }
    }
}
