//! Signed manifest codec (spec section 5).

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

use super::{BUCKET_SLOTS, Error, Result, filter, key_table};

const MAGIC: &[u8; 4] = b"MCDM";
const FORMAT_VERSION: u8 = 1;
const SIG_SUITE_ED25519: u8 = 1;
const SIG_LEN: usize = 64;
const SIGN_LABEL: &[u8] = b"nodle/mcd/l1/v1/manifest";

/// Which artifact a block describes, which fixes its slot length.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Filter,
    KeyTable,
}

impl Kind {
    pub fn slot_len(self) -> u16 {
        match self {
            Kind::Filter => filter::TAG_LEN as u16,
            Kind::KeyTable => key_table::RECORD_LEN as u16,
        }
    }

    pub fn bucket_len(self) -> usize {
        BUCKET_SLOTS * self.slot_len() as usize
    }
}

/// Shape and partition hashes of one artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArtifactBlock {
    pub log2_m: u8,
    pub log2_partition_buckets: u8,
    pub partition_hashes: Vec<[u8; 32]>,
}

impl ArtifactBlock {
    /// Octets per partition.
    pub fn partition_len(&self, kind: Kind) -> usize {
        (1usize << self.log2_partition_buckets) * kind.bucket_len()
    }

    fn check(&self) -> Result<()> {
        if self.log2_m > 32 || self.log2_partition_buckets > self.log2_m {
            return Err(Error::Malformed("artifact shape"));
        }
        let count = 1u64 << (self.log2_m - self.log2_partition_buckets);
        if self.partition_hashes.len() as u64 != count {
            return Err(Error::Malformed("partition count"));
        }
        Ok(())
    }
}

/// The manifest body. `log_root` is reserved: empty in phase 0, parsed and ignored by readers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Manifest {
    pub epoch: u64,
    pub prev_manifest_hash: [u8; 32],
    pub key_epoch: u32,
    pub oprf_public_key: [u8; 32],
    pub log_public_key: [u8; 32],
    pub log_root: Vec<u8>,
    pub api_endpoint: String,
    pub phone_metadata_version: String,
    pub filter: ArtifactBlock,
    pub key_table: ArtifactBlock,
}

fn put_bytes16(out: &mut Vec<u8>, b: &[u8]) -> Result<()> {
    let len = u16::try_from(b.len()).map_err(|_| Error::Malformed("field length"))?;
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(b);
    Ok(())
}

fn put_block(out: &mut Vec<u8>, block: &ArtifactBlock, kind: Kind) -> Result<()> {
    block.check()?;
    out.push(block.log2_m);
    out.push(BUCKET_SLOTS as u8);
    out.extend_from_slice(&kind.slot_len().to_be_bytes());
    out.push(block.log2_partition_buckets);
    out.extend_from_slice(&(block.partition_hashes.len() as u32).to_be_bytes());
    for h in &block.partition_hashes {
        out.extend_from_slice(h);
    }
    Ok(())
}

impl Manifest {
    /// Canonical body encoding.
    pub fn encode_body(&self) -> Result<Vec<u8>> {
        if self.filter.log2_m != self.key_table.log2_m {
            return Err(Error::Malformed("artifact sizes differ"));
        }
        let mut out = Vec::new();
        out.extend_from_slice(MAGIC);
        out.push(FORMAT_VERSION);
        out.push(SIG_SUITE_ED25519);
        out.extend_from_slice(&self.epoch.to_be_bytes());
        out.extend_from_slice(&self.prev_manifest_hash);
        out.extend_from_slice(&self.key_epoch.to_be_bytes());
        out.extend_from_slice(&self.oprf_public_key);
        out.extend_from_slice(&self.log_public_key);
        put_bytes16(&mut out, &self.log_root)?;
        put_bytes16(&mut out, self.api_endpoint.as_bytes())?;
        put_bytes16(&mut out, self.phone_metadata_version.as_bytes())?;
        put_block(&mut out, &self.filter, Kind::Filter)?;
        put_block(&mut out, &self.key_table, Kind::KeyTable)?;
        Ok(out)
    }

    /// `SHA-256(body)`: the next manifest's `prev_manifest_hash`.
    pub fn body_hash(&self) -> Result<[u8; 32]> {
        Ok(Sha256::digest(self.encode_body()?).into())
    }

    /// `body || Ed25519(label || body)`.
    pub fn sign(&self, key: &SigningKey) -> Result<Vec<u8>> {
        let mut out = self.encode_body()?;
        let sig = key.sign(&[SIGN_LABEL, &out].concat());
        out.extend_from_slice(&sig.to_bytes());
        Ok(out)
    }

    /// Parses a signed manifest and verifies it against the pinned key.
    pub fn verify(bytes: &[u8], pinned: &VerifyingKey) -> Result<Manifest> {
        let mut r = Reader { b: bytes, at: 0 };
        if r.take(4)? != MAGIC {
            return Err(Error::Unsupported("manifest magic"));
        }
        if r.u8()? != FORMAT_VERSION {
            return Err(Error::Unsupported("manifest version"));
        }
        if r.u8()? != SIG_SUITE_ED25519 {
            return Err(Error::Unsupported("signature suite"));
        }
        let epoch = r.u64()?;
        let prev_manifest_hash = r.arr()?;
        let key_epoch = r.u32()?;
        let oprf_public_key = r.arr()?;
        let log_public_key = r.arr()?;
        let log_root = r.bytes16()?.to_vec();
        let api_endpoint = r.string()?;
        let phone_metadata_version = r.string()?;
        let filter = r.block(Kind::Filter)?;
        let key_table = r.block(Kind::KeyTable)?;
        let body_len = r.at;
        let sig: [u8; SIG_LEN] = r.arr()?;
        if r.at != bytes.len() {
            return Err(Error::Malformed("trailing octets"));
        }
        let body = &bytes[..body_len];
        pinned
            .verify_strict(&[SIGN_LABEL, body].concat(), &Signature::from_bytes(&sig))
            .map_err(|_| Error::BadSignature)?;
        let m = Manifest {
            epoch,
            prev_manifest_hash,
            key_epoch,
            oprf_public_key,
            log_public_key,
            log_root,
            api_endpoint,
            phone_metadata_version,
            filter,
            key_table,
        };
        if m.filter.log2_m != m.key_table.log2_m {
            return Err(Error::Malformed("artifact sizes differ"));
        }
        Ok(m)
    }

    /// Checks that `self` directly succeeds `prev`: a higher epoch and a matching chain hash.
    pub fn check_successor_of(&self, prev: &Manifest) -> Result<()> {
        if self.epoch <= prev.epoch {
            return Err(Error::Malformed("epoch does not increase"));
        }
        if self.prev_manifest_hash != prev.body_hash()? {
            return Err(Error::Malformed("prev_manifest_hash"));
        }
        Ok(())
    }
}

struct Reader<'a> {
    b: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self
            .at
            .checked_add(n)
            .filter(|&e| e <= self.b.len())
            .ok_or(Error::Malformed("truncated manifest"))?;
        let s = &self.b[self.at..end];
        self.at = end;
        Ok(s)
    }

    fn arr<const N: usize>(&mut self) -> Result<[u8; N]> {
        let mut a = [0u8; N];
        a.copy_from_slice(self.take(N)?);
        Ok(a)
    }

    fn u8(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.arr()?))
    }

    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.arr()?))
    }

    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.arr()?))
    }

    fn bytes16(&mut self) -> Result<&'a [u8]> {
        let n = self.u16()? as usize;
        self.take(n)
    }

    fn string(&mut self) -> Result<String> {
        String::from_utf8(self.bytes16()?.to_vec()).map_err(|_| Error::Malformed("UTF-8"))
    }

    fn block(&mut self, kind: Kind) -> Result<ArtifactBlock> {
        let log2_m = self.u8()?;
        if self.u8()? as usize != BUCKET_SLOTS {
            return Err(Error::Unsupported("bucket size"));
        }
        if self.u16()? != kind.slot_len() {
            return Err(Error::Unsupported("slot length"));
        }
        let log2_partition_buckets = self.u8()?;
        let count = self.u32()? as usize;
        if log2_m > 32
            || log2_partition_buckets > log2_m
            || count as u64 != 1u64 << (log2_m - log2_partition_buckets)
        {
            return Err(Error::Malformed("partition count"));
        }
        // Bounded by the input length before allocating.
        if count > (self.b.len() - self.at) / 32 {
            return Err(Error::Malformed("truncated manifest"));
        }
        let partition_hashes = (0..count).map(|_| self.arr()).collect::<Result<Vec<_>>>()?;
        Ok(ArtifactBlock {
            log2_m,
            log2_partition_buckets,
            partition_hashes,
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use proptest::prelude::*;

    pub(crate) fn sample(log2_m: u8) -> Manifest {
        let block = |p: u8| ArtifactBlock {
            log2_m,
            log2_partition_buckets: p,
            partition_hashes: (0..1u32 << (log2_m - p)).map(|i| [i as u8; 32]).collect(),
        };
        Manifest {
            epoch: 1,
            prev_manifest_hash: [0u8; 32],
            key_epoch: 0,
            oprf_public_key: [1u8; 32],
            log_public_key: [2u8; 32],
            log_root: vec![],
            api_endpoint: "https://l1.example.test".into(),
            phone_metadata_version: "9.0.43".into(),
            filter: block(log2_m.min(2)),
            key_table: block(log2_m.min(1)),
        }
    }

    fn key() -> SigningKey {
        SigningKey::from_bytes(&[9u8; 32])
    }

    #[test]
    fn test_sign_verify_round_trip_and_reject_tampering() {
        let m = sample(3);
        let bytes = m.sign(&key()).unwrap();
        let vk = key().verifying_key();
        assert_eq!(Manifest::verify(&bytes, &vk).unwrap(), m);
        let other = SigningKey::from_bytes(&[8u8; 32]).verifying_key();
        assert_eq!(Manifest::verify(&bytes, &other), Err(Error::BadSignature));
        let mut flipped = bytes.clone();
        flipped[10] ^= 1;
        assert_eq!(Manifest::verify(&flipped, &vk), Err(Error::BadSignature));
        let mut trailing = bytes.clone();
        trailing.push(0);
        assert!(Manifest::verify(&trailing, &vk).is_err());
        assert!(Manifest::verify(&bytes[..bytes.len() - 1], &vk).is_err());
    }

    #[test]
    fn test_reject_unknown_magic_version_suite() {
        let vk = key().verifying_key();
        let bytes = sample(2).sign(&key()).unwrap();
        for (i, e) in [
            (0, Error::Unsupported("manifest magic")),
            (4, Error::Unsupported("manifest version")),
            (5, Error::Unsupported("signature suite")),
        ] {
            let mut b = bytes.clone();
            b[i] ^= 0x40;
            assert_eq!(Manifest::verify(&b, &vk), Err(e));
        }
    }

    #[test]
    fn test_encode_rejects_inconsistent_blocks() {
        let mut m = sample(3);
        m.filter.partition_hashes.pop();
        assert!(m.encode_body().is_err());
        let mut m = sample(3);
        m.key_table.log2_m = 4;
        assert!(m.encode_body().is_err());
        let mut m = sample(3);
        m.filter.log2_partition_buckets = 4;
        assert!(m.encode_body().is_err());
        let mut m = sample(3);
        m.api_endpoint = "x".repeat(70_000);
        assert!(m.encode_body().is_err());
        let mut m = sample(0);
        m.filter.log2_m = 33;
        m.filter.log2_partition_buckets = 33;
        m.key_table = m.filter.clone();
        assert!(m.encode_body().is_err());
    }

    /// `sample(0)` signed, with its filter block header replaced by `(log2_m, log2_p, count)`.
    fn with_filter_shape(log2_m: u8, log2_p: u8, count: u32) -> Vec<u8> {
        let body = sample(0).encode_body().unwrap();
        // Each block of sample(0) is a 9-octet header and one partition hash.
        let start = body.len() - 2 * (9 + 32);
        let mut b = body[..start].to_vec();
        b.extend_from_slice(&[log2_m, BUCKET_SLOTS as u8]);
        b.extend_from_slice(&Kind::Filter.slot_len().to_be_bytes());
        b.push(log2_p);
        b.extend_from_slice(&count.to_be_bytes());
        b.extend_from_slice(&body[start + 9..]);
        let sig = key().sign(&[SIGN_LABEL, &b].concat());
        b.extend_from_slice(&sig.to_bytes());
        b
    }

    #[test]
    fn test_verify_rejects_bad_block_shape_before_trusting_it() {
        let vk = key().verifying_key();
        let shape = Err(Error::Malformed("partition count"));
        assert_eq!(Manifest::verify(&with_filter_shape(33, 33, 1), &vk), shape);
        // log2_p above log2_m must be rejected before log2_m - log2_p is computed.
        assert_eq!(Manifest::verify(&with_filter_shape(3, 4, 1), &vk), shape);
        assert_eq!(Manifest::verify(&with_filter_shape(1, 0, 1), &vk), shape);
        // The shape is accepted, so the error comes from the later size comparison.
        assert_eq!(
            Manifest::verify(&with_filter_shape(32, 32, 1), &vk),
            Err(Error::Malformed("artifact sizes differ"))
        );
    }

    #[test]
    fn test_largest_shape_round_trips() {
        let block = ArtifactBlock {
            log2_m: 32,
            log2_partition_buckets: 32,
            partition_hashes: vec![[7u8; 32]],
        };
        let mut m = sample(0);
        m.filter = block.clone();
        m.key_table = block;
        let bytes = m.sign(&key()).unwrap();
        assert_eq!(Manifest::verify(&bytes, &key().verifying_key()).unwrap(), m);
    }

    #[test]
    fn test_chain_successor_rules() {
        let a = sample(2);
        let mut b = sample(2);
        b.epoch = 2;
        b.prev_manifest_hash = a.body_hash().unwrap();
        assert!(b.check_successor_of(&a).is_ok());
        let mut stale = b.clone();
        stale.epoch = 1;
        assert!(stale.check_successor_of(&a).is_err());
        let mut broken = b.clone();
        broken.prev_manifest_hash[0] ^= 1;
        assert!(broken.check_successor_of(&a).is_err());
    }

    proptest! {
        #[test]
        fn test_manifest_round_trip(
            log2_m in 0u8..=6,
            epoch in any::<u64>(),
            key_epoch in any::<u32>(),
            log_root in proptest::collection::vec(any::<u8>(), 0..300),
            api in "[ -~]{0,64}",
            meta in "[0-9.]{0,12}",
        ) {
            let mut m = sample(log2_m);
            m.epoch = epoch;
            m.key_epoch = key_epoch;
            m.log_root = log_root;
            m.api_endpoint = api;
            m.phone_metadata_version = meta;
            let bytes = m.sign(&key()).unwrap();
            let back = Manifest::verify(&bytes, &key().verifying_key()).unwrap();
            prop_assert_eq!(back.sign(&key()).unwrap(), bytes);
            prop_assert_eq!(back, m);
        }

        #[test]
        fn test_verify_never_panics(bytes in proptest::collection::vec(any::<u8>(), 0..400)) {
            let _ = Manifest::verify(&bytes, &key().verifying_key());
        }
    }
}
