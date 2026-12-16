//! Seeded synthetic user tables, in place of the directory service's real table.

#![allow(dead_code)]

use curve25519_dalek::ristretto::RistrettoPoint;
use ed25519_dalek::SigningKey;
use mcd_builder::{Artifacts, User};
use mcd_core::l1::reader::Directory;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::{RngCore, SeedableRng};

pub const OPRF_SEED: [u8; 32] = [0x11; 32];

pub fn signing_key() -> SigningKey {
    SigningKey::from_bytes(&[0x22; 32])
}

pub fn rng(seed: u8) -> ChaCha20Rng {
    ChaCha20Rng::from_seed([seed; 32])
}

pub fn pubkey<R: RngCore>(rng: &mut R) -> [u8; 32] {
    let mut wide = [0u8; 64];
    rng.fill_bytes(&mut wide);
    RistrettoPoint::from_uniform_bytes(&wide)
        .compress()
        .to_bytes()
}

/// `n` distinct users with `+1` numbers, random keys and small generations.
pub fn synthetic_users(n: usize, seed: u8) -> Vec<User> {
    let mut rng = rng(seed);
    let mut seen = std::collections::HashSet::with_capacity(n);
    let mut users = Vec::with_capacity(n);
    while users.len() < n {
        let e164 = format!("+1{:010}", rng.next_u64() % 10_000_000_000);
        if !seen.insert(e164.clone()) {
            continue;
        }
        users.push(User {
            e164,
            pubkey: pubkey(&mut rng),
            generation: rng.next_u32() % 4,
        });
    }
    users
}

/// What a deployed build reads for each user: its key and generation, no number.
pub fn entries(users: &[User]) -> Vec<mcd_core::l1::key_table::Entry> {
    users
        .iter()
        .map(|u| mcd_core::l1::key_table::Entry {
            pubkey: u.pubkey,
            generation: u.generation,
        })
        .collect()
}

/// The manifest's public keys for key epoch 0, from the test seed.
pub fn public_keys() -> mcd_builder::PublicKeys {
    mcd_builder::PublicKeys::from_seed(&OPRF_SEED, 0).unwrap()
}

/// Numbers no synthetic table contains: `+44` rather than `+1`.
pub fn non_members(n: usize) -> Vec<String> {
    (0..n).map(|i| format!("+44{:010}", i)).collect()
}

pub fn open(a: &Artifacts) -> Directory {
    Directory::open(
        &a.manifest,
        &signing_key().verifying_key(),
        a.filter_partitions.clone(),
        a.key_table_partitions.clone(),
    )
    .expect("artifacts verify")
}
