//! A client-side reader for a full download: verify the manifest, check every partition against
//! it, then answer membership and resolve records locally.

use ed25519_dalek::VerifyingKey;
use sha2::{Digest, Sha256};

use super::key_table::{self, Entry};
use super::manifest::{ArtifactBlock, Kind, Manifest};
use super::oprf::OprfOutput;
use super::{Error, Result, filter};

/// The result of looking up one contact.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup {
    /// The filter does not contain the contact.
    NotMember,
    /// The filter says member and no record in either slot opens (architecture section 4.4).
    /// Treat as not discoverable, do not deposit, and count it.
    Unresolvable,
    Resolved(Entry),
}

/// Both artifacts of one manifest, verified.
#[derive(Debug)]
pub struct Directory {
    pub manifest: Manifest,
    filter: Vec<Vec<u8>>,
    key_table: Vec<Vec<u8>>,
}

fn check_partitions(block: &ArtifactBlock, kind: Kind, parts: &[Vec<u8>]) -> Result<()> {
    if parts.len() != block.partition_hashes.len() {
        return Err(Error::Malformed("partition count"));
    }
    for (p, h) in parts.iter().zip(&block.partition_hashes) {
        if p.len() != block.partition_len(kind) {
            return Err(Error::Malformed("partition length"));
        }
        if Sha256::digest(p)[..] != h[..] {
            return Err(Error::PartitionHash);
        }
    }
    Ok(())
}

fn bucket<'a>(block: &ArtifactBlock, kind: Kind, parts: &'a [Vec<u8>], i: u64) -> &'a [u8] {
    let p = block.log2_partition_buckets;
    let len = kind.bucket_len();
    let off = (i & ((1u64 << p) - 1)) as usize * len;
    &parts[(i >> p) as usize][off..off + len]
}

impl Directory {
    pub fn open(
        manifest: &[u8],
        pinned: &VerifyingKey,
        filter: Vec<Vec<u8>>,
        key_table: Vec<Vec<u8>>,
    ) -> Result<Self> {
        let manifest = Manifest::verify(manifest, pinned)?;
        check_partitions(&manifest.filter, Kind::Filter, &filter)?;
        check_partitions(&manifest.key_table, Kind::KeyTable, &key_table)?;
        Ok(Self {
            manifest,
            filter,
            key_table,
        })
    }

    pub fn log2_m(&self) -> u8 {
        self.manifest.filter.log2_m
    }

    /// Encoded filter bucket `i`. `i` must be below `m`.
    pub fn filter_bucket(&self, i: u64) -> &[u8] {
        bucket(&self.manifest.filter, Kind::Filter, &self.filter, i)
    }

    /// Encoded key-table bucket `i`. `i` must be below `m`.
    pub fn key_table_bucket(&self, i: u64) -> &[u8] {
        bucket(&self.manifest.key_table, Kind::KeyTable, &self.key_table, i)
    }

    pub fn contains(&self, out: &OprfOutput) -> bool {
        let (i1, i2, t) = filter::locate(out, self.log2_m());
        filter::bucket_contains(self.filter_bucket(i1), t)
            || filter::bucket_contains(self.filter_bucket(i2), t)
    }

    pub fn lookup(&self, out: &OprfOutput) -> Lookup {
        if !self.contains(out) {
            return Lookup::NotMember;
        }
        let key = key_table::record_key(out, self.manifest.epoch);
        let (h1, h2) = key_table::slots(out, self.log2_m());
        key_table::open_in_bucket(&key, self.key_table_bucket(h1))
            .or_else(|| {
                (h2 != h1)
                    .then(|| key_table::open_in_bucket(&key, self.key_table_bucket(h2)))
                    .flatten()
            })
            .map_or(Lookup::Unresolvable, Lookup::Resolved)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l1::manifest::tests::sample;
    use ed25519_dalek::SigningKey;

    fn signed(m: &Manifest) -> (Vec<u8>, VerifyingKey) {
        let sk = SigningKey::from_bytes(&[4u8; 32]);
        (m.sign(&sk).unwrap(), sk.verifying_key())
    }

    fn parts(block: &ArtifactBlock, kind: Kind, fill: u8) -> Vec<Vec<u8>> {
        vec![vec![fill; block.partition_len(kind)]; block.partition_hashes.len()]
    }

    fn hashed(mut m: Manifest, f: &[Vec<u8>], k: &[Vec<u8>]) -> Manifest {
        m.filter.partition_hashes = f.iter().map(|p| Sha256::digest(p).into()).collect();
        m.key_table.partition_hashes = k.iter().map(|p| Sha256::digest(p).into()).collect();
        m
    }

    #[test]
    fn test_open_rejects_wrong_partitions() {
        let base = sample(3);
        let f = parts(&base.filter, Kind::Filter, 0);
        let k = parts(&base.key_table, Kind::KeyTable, 7);
        let m = hashed(base, &f, &k);
        let (bytes, vk) = signed(&m);
        assert!(Directory::open(&bytes, &vk, f.clone(), k.clone()).is_ok());

        let mut bad = k.clone();
        bad[1][0] ^= 1;
        assert_eq!(
            Directory::open(&bytes, &vk, f.clone(), bad).unwrap_err(),
            Error::PartitionHash
        );
        let mut short = f.clone();
        short[0].pop();
        assert!(Directory::open(&bytes, &vk, short, k.clone()).is_err());
        assert!(Directory::open(&bytes, &vk, f[..1].to_vec(), k).is_err());
    }

    #[test]
    fn test_empty_directory_finds_nothing() {
        let base = sample(3);
        let f = parts(&base.filter, Kind::Filter, 0);
        let k = parts(&base.key_table, Kind::KeyTable, 7);
        let m = hashed(base, &f, &k);
        let (bytes, vk) = signed(&m);
        let d = Directory::open(&bytes, &vk, f, k).unwrap();
        assert_eq!(d.lookup(&OprfOutput([3u8; 64])), Lookup::NotMember);
    }

    #[test]
    fn test_member_with_no_record_is_unresolvable() {
        // Every filter slot holds the tag 0x03030303, so any output with that tag is a member,
        // and the key table is filler.
        let base = sample(3);
        let f = parts(&base.filter, Kind::Filter, 3);
        let k = parts(&base.key_table, Kind::KeyTable, 7);
        let m = hashed(base, &f, &k);
        let (bytes, vk) = signed(&m);
        let d = Directory::open(&bytes, &vk, f, k).unwrap();
        assert_eq!(d.lookup(&OprfOutput([3u8; 64])), Lookup::Unresolvable);
    }
}
