//! The L1 builder: user table in, filter and key-table partitions and a signed manifest out.
//!
//! Derivations and codecs come from `mcd_core::l1` (layout in `docs/03-l1-artifact-formats.md`).
//! This crate owns only placement: choosing the capacity, cuckoo insertion into both tables, and
//! filling empty key-table slots. Both artifacts come from one snapshot under one manifest, which
//! architecture section 4.4 makes a correctness requirement.

use ed25519_dalek::SigningKey;
use mcd_core::l1::key_table::{self, Entry};
use mcd_core::l1::manifest::{ArtifactBlock, Kind, Manifest};
use mcd_core::l1::oprf::{self, OprfOutput};
use mcd_core::l1::{BUCKET_SLOTS, filter};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};

pub mod cli;
pub mod publish;

/// Eviction bound per insertion, as in the reference implementation (cuckoo note section 2.3).
pub const MAX_KICKS: usize = 500;

/// One registered user as the builder receives it. The number arrives canonical from Firebase,
/// so the builder validates its syntax and never parses it.
#[derive(Clone, PartialEq, Eq)]
pub struct User {
    pub e164: String,
    pub pubkey: [u8; 32],
    pub generation: u32,
}

impl core::fmt::Debug for User {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("User(..)")
    }
}

/// Errors carry row positions, never numbers or keys.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    #[error("user {row}: {source}")]
    InvalidUser {
        row: usize,
        source: mcd_core::l1::Error,
    },
    #[error("user {row}: duplicate number")]
    Duplicate { row: usize },
    #[error("OPRF outputs do not match the user table one to one")]
    OutputCount,
    #[error("no capacity up to 2^32 buckets fits the user table")]
    Capacity,
    #[error(transparent)]
    Core(#[from] mcd_core::l1::Error),
}

/// Manifest values the builder does not derive, plus placement policy.
#[derive(Debug, Clone)]
pub struct Config {
    pub epoch: u64,
    pub prev_manifest_hash: [u8; 32],
    pub key_epoch: u32,
    pub api_endpoint: String,
    pub phone_metadata_version: String,
    /// Largest load `n / (3 m)` the first capacity attempt accepts. Insertion failure doubles `m`.
    pub max_load: f64,
    pub filter_log2_partition_buckets: u8,
    pub key_table_log2_partition_buckets: u8,
}

impl Config {
    pub fn new(epoch: u64, prev_manifest_hash: [u8; 32], key_epoch: u32) -> Self {
        Self {
            epoch,
            prev_manifest_hash,
            key_epoch,
            api_endpoint: String::new(),
            phone_metadata_version: String::new(),
            max_load: 0.9,
            filter_log2_partition_buckets: filter::DEFAULT_LOG2_PARTITION_BUCKETS,
            key_table_log2_partition_buckets: key_table::DEFAULT_LOG2_PARTITION_BUCKETS,
        }
    }
}

/// Placement statistics, reported alongside the artifacts.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Stats {
    pub users: usize,
    pub log2_m: u8,
    /// Capacity attempts that failed before this one.
    pub doublings: u32,
    pub filter_kicks: u64,
    pub filter_longest_chain: usize,
    pub key_table_kicks: u64,
    pub key_table_longest_chain: usize,
}

impl Stats {
    pub fn load(&self) -> f64 {
        self.users as f64 / (BUCKET_SLOTS as f64 * (1u64 << self.log2_m) as f64)
    }
}

/// The OPRF public keys the manifest advertises. A deployed build takes them as configuration, so
/// it needs no seed (`docs/03` section 7.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKeys {
    /// `k_epoch`'s public key for the build's key epoch.
    pub oprf: [u8; 32],
    /// `k_log`'s public key.
    pub log: [u8; 32],
}

impl PublicKeys {
    /// Derives both keys from the seed, for builds that hold it (the CLI and tests).
    pub fn from_seed(seed: &[u8; 32], key_epoch: u32) -> Result<Self, BuildError> {
        Ok(Self {
            oprf: oprf::public_key(&oprf::epoch_server(seed, key_epoch)?),
            log: oprf::public_key(&oprf::log_server(seed)?),
        })
    }
}

/// Everything one build publishes.
#[derive(Debug)]
pub struct Artifacts {
    pub manifest: Vec<u8>,
    pub manifest_body: Manifest,
    pub filter_partitions: Vec<Vec<u8>>,
    pub key_table_partitions: Vec<Vec<u8>>,
    pub stats: Stats,
}

/// Evaluates every user under `k_epoch`, rejecting bad numbers, bad keys and duplicates.
pub fn evaluate_users(
    seed: &[u8; 32],
    key_epoch: u32,
    users: &[User],
) -> Result<Vec<OprfOutput>, BuildError> {
    let server = oprf::epoch_server(seed, key_epoch)?;
    let mut seen = std::collections::HashSet::with_capacity(users.len());
    users
        .iter()
        .enumerate()
        .map(|(row, u)| {
            key_table::validate_pubkey(&u.pubkey)
                .map_err(|source| BuildError::InvalidUser { row, source })?;
            let out = oprf::evaluate(&server, &u.e164)
                .map_err(|source| BuildError::InvalidUser { row, source })?;
            if !seen.insert(out.0) {
                return Err(BuildError::Duplicate { row });
            }
            Ok(out)
        })
        .collect()
}

/// Smallest `log2_m` with `n <= max_load * 3 * 2^log2_m`.
pub fn initial_log2_m(n: usize, max_load: f64) -> u8 {
    (0u8..=32)
        .find(|&l| n as f64 <= max_load * (BUCKET_SLOTS as f64) * (1u64 << l) as f64)
        .unwrap_or(32)
}

/// Inserts every tag. Returns `None` when an insertion exceeds `MAX_KICKS`.
pub fn place_filter<R: RngCore>(
    outs: &[OprfOutput],
    log2_m: u8,
    rng: &mut R,
    stats: &mut Stats,
) -> Option<Vec<filter::Bucket>> {
    let mut table = vec![[0u32; BUCKET_SLOTS]; 1usize << log2_m];
    for out in outs {
        let (i1, i2, mut t) = filter::locate(out, log2_m);
        if put_tag(&mut table[i1 as usize], t) || put_tag(&mut table[i2 as usize], t) {
            continue;
        }
        let mut i = if rng.next_u32() & 1 == 0 { i1 } else { i2 };
        let mut placed = false;
        for kick in 1..=MAX_KICKS {
            let slot = (rng.next_u32() as usize) % BUCKET_SLOTS;
            core::mem::swap(&mut t, &mut table[i as usize][slot]);
            i = filter::alt_bucket(i, t, log2_m);
            stats.filter_kicks += 1;
            if put_tag(&mut table[i as usize], t) {
                stats.filter_longest_chain = stats.filter_longest_chain.max(kick);
                placed = true;
                break;
            }
        }
        if !placed {
            return None;
        }
    }
    Some(table)
}

fn put_tag(bucket: &mut filter::Bucket, t: u32) -> bool {
    match bucket.iter_mut().find(|s| **s == 0) {
        Some(s) => {
            *s = t;
            true
        }
        None => false,
    }
}

/// Places every user index in one of its two key-table buckets. `None` on `MAX_KICKS`.
pub fn place_key_table<R: RngCore>(
    outs: &[OprfOutput],
    log2_m: u8,
    rng: &mut R,
    stats: &mut Stats,
) -> Option<Vec<[Option<u32>; BUCKET_SLOTS]>> {
    let mut table = vec![[None; BUCKET_SLOTS]; 1usize << log2_m];
    let slots: Vec<(u64, u64)> = outs.iter().map(|o| key_table::slots(o, log2_m)).collect();
    for u in 0..outs.len() as u32 {
        let (h1, h2) = slots[u as usize];
        if put_user(&mut table[h1 as usize], u) || put_user(&mut table[h2 as usize], u) {
            continue;
        }
        let mut cur = u;
        let mut i = if rng.next_u32() & 1 == 0 { h1 } else { h2 };
        let mut placed = false;
        for kick in 1..=MAX_KICKS {
            let slot = (rng.next_u32() as usize) % BUCKET_SLOTS;
            // Every slot of a full bucket is Some, so the swap always yields a user.
            let evicted = table[i as usize][slot]
                .replace(cur)
                .expect("full bucket has no empty slot");
            cur = evicted;
            let (a, b) = slots[cur as usize];
            i = if i == a { b } else { a };
            stats.key_table_kicks += 1;
            if put_user(&mut table[i as usize], cur) {
                stats.key_table_longest_chain = stats.key_table_longest_chain.max(kick);
                placed = true;
                break;
            }
        }
        if !placed {
            return None;
        }
    }
    Some(table)
}

fn put_user(bucket: &mut [Option<u32>; BUCKET_SLOTS], u: u32) -> bool {
    match bucket.iter_mut().find(|s| s.is_none()) {
        Some(s) => {
            *s = Some(u);
            true
        }
        None => false,
    }
}

fn partition(bytes: Vec<u8>, partition_len: usize) -> (Vec<Vec<u8>>, Vec<[u8; 32]>) {
    let parts: Vec<Vec<u8>> = bytes.chunks(partition_len).map(<[u8]>::to_vec).collect();
    let hashes = parts.iter().map(|p| Sha256::digest(p).into()).collect();
    (parts, hashes)
}

/// Builds both artifacts and the signed manifest from one snapshot.
pub fn build<R: RngCore + CryptoRng>(
    users: &[User],
    seed: &[u8; 32],
    signing_key: &SigningKey,
    cfg: &Config,
    rng: &mut R,
) -> Result<Artifacts, BuildError> {
    let outs = evaluate_users(seed, cfg.key_epoch, users)?;
    let entries: Vec<Entry> = users
        .iter()
        .map(|u| Entry {
            pubkey: u.pubkey,
            generation: u.generation,
        })
        .collect();
    let keys = PublicKeys::from_seed(seed, cfg.key_epoch)?;
    build_from_outputs(&entries, &outs, &keys, signing_key, cfg, rng)
}

/// [`build`] from `k_epoch` outputs, with no seed: what a deployed build reads from the user table
/// (`docs/03` section 7.4). `outs[i]` must be entry `i`'s number under `cfg.key_epoch`, and `keys`
/// that key epoch's public keys. Lengths and uniqueness are rechecked here, because a duplicate
/// output would seal two entries under one record key and the fixed nonce. Each entry's key is
/// validated, as [`evaluate_users`] does for a [`User`], and so are both of `keys`: a manifest
/// advertising an invalid key would be signed, and no client could verify a proof against it.
pub fn build_from_outputs<R: RngCore + CryptoRng>(
    entries: &[Entry],
    outs: &[OprfOutput],
    keys: &PublicKeys,
    signing_key: &SigningKey,
    cfg: &Config,
    rng: &mut R,
) -> Result<Artifacts, BuildError> {
    let users = entries;
    key_table::validate_pubkey(&keys.oprf)?;
    key_table::validate_pubkey(&keys.log)?;
    for (row, e) in entries.iter().enumerate() {
        key_table::validate_pubkey(&e.pubkey)
            .map_err(|source| BuildError::InvalidUser { row, source })?;
    }
    if outs.len() != users.len() {
        return Err(BuildError::OutputCount);
    }
    let mut seen = std::collections::HashSet::with_capacity(outs.len());
    if let Some(row) = outs.iter().position(|o| !seen.insert(o.0)) {
        return Err(BuildError::Duplicate { row });
    }
    let mut stats = Stats {
        users: users.len(),
        ..Stats::default()
    };
    let mut log2_m = initial_log2_m(users.len(), cfg.max_load);
    let (filter_table, kt_table) = loop {
        // Placement statistics describe the attempt that succeeds.
        stats = Stats {
            users: users.len(),
            doublings: stats.doublings,
            ..Stats::default()
        };
        let f = place_filter(outs, log2_m, rng, &mut stats);
        let k = f
            .is_some()
            .then(|| place_key_table(outs, log2_m, rng, &mut stats))
            .flatten();
        if let (Some(f), Some(k)) = (f, k) {
            break (f, k);
        }
        if log2_m == 32 {
            return Err(BuildError::Capacity);
        }
        log2_m += 1;
        stats.doublings += 1;
    };
    stats.log2_m = log2_m;

    let filter_bytes: Vec<u8> = filter_table
        .iter()
        .flat_map(filter::encode_bucket)
        .collect();
    let mut kt_bytes = Vec::with_capacity(kt_table.len() * key_table::BUCKET_LEN);
    for slot in kt_table.iter().flatten() {
        match slot {
            Some(u) => {
                let u = *u as usize;
                let key = key_table::record_key(&outs[u], cfg.epoch);
                kt_bytes.extend_from_slice(&key_table::seal(&key, &users[u])?);
            }
            None => {
                let mut filler = [0u8; key_table::RECORD_LEN];
                rng.fill_bytes(&mut filler);
                kt_bytes.extend_from_slice(&filler);
            }
        }
    }

    let fp = cfg.filter_log2_partition_buckets.min(log2_m);
    let kp = cfg.key_table_log2_partition_buckets.min(log2_m);
    let (filter_partitions, filter_hashes) =
        partition(filter_bytes, (1usize << fp) * Kind::Filter.bucket_len());
    let (key_table_partitions, kt_hashes) =
        partition(kt_bytes, (1usize << kp) * Kind::KeyTable.bucket_len());

    let manifest_body = Manifest {
        epoch: cfg.epoch,
        prev_manifest_hash: cfg.prev_manifest_hash,
        key_epoch: cfg.key_epoch,
        oprf_public_key: keys.oprf,
        log_public_key: keys.log,
        log_root: Vec::new(),
        api_endpoint: cfg.api_endpoint.clone(),
        phone_metadata_version: cfg.phone_metadata_version.clone(),
        filter: ArtifactBlock {
            log2_m,
            log2_partition_buckets: fp,
            partition_hashes: filter_hashes,
        },
        key_table: ArtifactBlock {
            log2_m,
            log2_partition_buckets: kp,
            partition_hashes: kt_hashes,
        },
    };
    let manifest = manifest_body.sign(signing_key)?;
    Ok(Artifacts {
        manifest,
        manifest_body,
        filter_partitions,
        key_table_partitions,
        stats,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_initial_log2_m() {
        assert_eq!(initial_log2_m(0, 0.9), 0);
        assert_eq!(initial_log2_m(2, 0.9), 0);
        assert_eq!(initial_log2_m(3, 0.9), 1);
        assert_eq!(initial_log2_m(100_000, 0.9), 16);
        assert_eq!(initial_log2_m(usize::MAX, 0.9), 32);
    }

    #[test]
    fn test_user_debug_hides_fields() {
        let u = User {
            e164: "+15550000000".into(),
            pubkey: [1; 32],
            generation: 3,
        };
        assert_eq!(format!("{u:?}"), "User(..)");
    }
}
