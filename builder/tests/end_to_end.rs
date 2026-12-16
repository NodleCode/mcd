//! Builder output read back through the `mcd-core` reader.

mod common;

use common::*;
use mcd_builder::{BuildError, Config, User, build, build_from_outputs, evaluate_users};
use mcd_core::l1::key_table::Entry;
use mcd_core::l1::manifest::Manifest;
use mcd_core::l1::oprf;
use mcd_core::l1::reader::{Directory, Lookup};

fn cfg(epoch: u64) -> Config {
    let mut c = Config::new(epoch, [0u8; 32], 0);
    c.api_endpoint = "https://l1.example.test".into();
    c.phone_metadata_version = "9.0.43".into();
    c
}

fn assert_resolves_all(d: &Directory, users: &[User], key_epoch: u32) {
    let server = oprf::epoch_server(&OPRF_SEED, key_epoch).unwrap();
    for u in users {
        let out = oprf::evaluate(&server, &u.e164).unwrap();
        assert_eq!(
            d.lookup(&out),
            Lookup::Resolved(Entry {
                pubkey: u.pubkey,
                generation: u.generation
            })
        );
    }
}

fn count_non_member_hits(d: &Directory, n: usize) -> usize {
    let server = oprf::epoch_server(&OPRF_SEED, 0).unwrap();
    non_members(n)
        .iter()
        .filter(|e| d.lookup(&oprf::evaluate(&server, e).unwrap()) != Lookup::NotMember)
        .count()
}

#[test]
fn test_empty_table_builds_one_bucket() {
    let a = build(&[], &OPRF_SEED, &signing_key(), &cfg(1), &mut rng(1)).unwrap();
    assert_eq!(a.stats.log2_m, 0);
    let d = open(&a);
    assert_eq!(count_non_member_hits(&d, 10), 0);
}

#[test]
fn test_small_tables_resolve_every_user() {
    for n in [1, 2, 3, 7, 50, 2_000] {
        let users = synthetic_users(n, n as u8);
        let a = build(&users, &OPRF_SEED, &signing_key(), &cfg(1), &mut rng(2)).unwrap();
        assert!(a.stats.load() <= 0.9 || a.stats.doublings > 0);
        let d = open(&a);
        assert_resolves_all(&d, &users, 0);
        assert_eq!(count_non_member_hits(&d, 200), 0);
    }
}

#[test]
fn test_partition_boundaries_with_small_partitions() {
    let users = synthetic_users(500, 9);
    let mut c = cfg(1);
    c.filter_log2_partition_buckets = 2;
    c.key_table_log2_partition_buckets = 0;
    let a = build(&users, &OPRF_SEED, &signing_key(), &c, &mut rng(3)).unwrap();
    let m = 1usize << a.stats.log2_m;
    assert_eq!(a.filter_partitions.len(), m / 4);
    assert_eq!(a.key_table_partitions.len(), m);
    assert_resolves_all(&open(&a), &users, 0);
}

#[test]
fn test_chained_epochs_and_rotation() {
    let mut users = synthetic_users(300, 4);
    let a = build(&users, &OPRF_SEED, &signing_key(), &cfg(1), &mut rng(4)).unwrap();
    let old = users[0].clone();
    users[0].pubkey = pubkey(&mut rng(99));
    users[0].generation = old.generation + 1;
    let mut c2 = cfg(2);
    c2.prev_manifest_hash = a.manifest_body.body_hash().unwrap();
    let b = build(&users, &OPRF_SEED, &signing_key(), &c2, &mut rng(5)).unwrap();

    let db = open(&b);
    db.manifest.check_successor_of(&open(&a).manifest).unwrap();
    assert_resolves_all(&db, &users, 0);

    // The old epoch's records do not open under the new epoch's salt, so a reader never sees
    // the stale key, and the rotated user's two records use different keys.
    let server = oprf::epoch_server(&OPRF_SEED, 0).unwrap();
    let out = oprf::evaluate(&server, &old.e164).unwrap();
    let old_key = mcd_core::l1::key_table::record_key(&out, 1);
    let (h1, h2) = mcd_core::l1::key_table::slots(&out, b.stats.log2_m);
    for h in [h1, h2] {
        assert_eq!(
            mcd_core::l1::key_table::open_in_bucket(&old_key, db.key_table_bucket(h)),
            None
        );
    }
}

#[test]
fn test_key_epoch_rotation_changes_every_output() {
    let users = synthetic_users(100, 6);
    let mut c = cfg(1);
    c.key_epoch = 7;
    let a = build(&users, &OPRF_SEED, &signing_key(), &c, &mut rng(6)).unwrap();
    let d = open(&a);
    assert_eq!(
        Manifest::verify(&a.manifest, &signing_key().verifying_key())
            .unwrap()
            .key_epoch,
        7
    );
    assert_resolves_all(&d, &users, 7);
    // Under the old key every user is a non-member.
    let server0 = oprf::epoch_server(&OPRF_SEED, 0).unwrap();
    let hits = users
        .iter()
        .filter(|u| d.lookup(&oprf::evaluate(&server0, &u.e164).unwrap()) != Lookup::NotMember)
        .count();
    assert_eq!(hits, 0);
}

#[test]
fn test_rejects_bad_rows_without_echoing_them() {
    let mut users = synthetic_users(3, 7);
    users[1].e164 = "15550001111".into();
    let err = build(&users, &OPRF_SEED, &signing_key(), &cfg(1), &mut rng(7)).unwrap_err();
    assert!(matches!(err, BuildError::InvalidUser { row: 1, .. }));
    assert!(!err.to_string().contains("1555"));

    let mut users = synthetic_users(3, 7);
    users[2].pubkey = [0u8; 32];
    assert!(matches!(
        evaluate_users(&OPRF_SEED, 0, &users).unwrap_err(),
        BuildError::InvalidUser { row: 2, .. }
    ));

    let mut users = synthetic_users(3, 7);
    users[2].e164 = users[0].e164.clone();
    assert_eq!(
        evaluate_users(&OPRF_SEED, 0, &users).unwrap_err(),
        BuildError::Duplicate { row: 2 }
    );
}

#[test]
fn test_overfull_load_forces_doubling() {
    // 384 users at max_load 1.0 starts at exactly 3 * 2^7 slots, which cuckoo insertion cannot
    // fill, so the builder must double.
    let users = synthetic_users(384, 8);
    let mut c = cfg(1);
    c.max_load = 1.0;
    let a = build(&users, &OPRF_SEED, &signing_key(), &c, &mut rng(8)).unwrap();
    assert!(a.stats.doublings >= 1, "{:?}", a.stats);
    assert_resolves_all(&open(&a), &users, 0);
}

/// The done-when gate: 100k synthetic users, parsed and resolved by the `mcd-core` reader.
#[test]
fn test_hundred_thousand_users_resolve() {
    let users = synthetic_users(100_000, 42);
    let a = build(&users, &OPRF_SEED, &signing_key(), &cfg(1), &mut rng(42)).unwrap();
    assert_eq!(a.stats.log2_m, 16);
    let d = open(&a);
    assert_resolves_all(&d, &users, 0);
    assert_eq!(count_non_member_hits(&d, 1_000), 0);
}

#[test]
fn test_build_from_outputs_rejects_mismatched_outputs() {
    let users = synthetic_users(5, 10);
    let outs = evaluate_users(&OPRF_SEED, 0, &users).unwrap();
    let es = entries(&users);
    let go = |o: &[mcd_core::l1::oprf::OprfOutput]| {
        build_from_outputs(
            &es,
            o,
            &public_keys(),
            &signing_key(),
            &cfg(1),
            &mut rng(10),
        )
        .unwrap_err()
    };
    assert_eq!(go(&outs[..4]), BuildError::OutputCount);
    let mut longer = outs.clone();
    longer.push(outs[0].clone());
    assert_eq!(go(&longer), BuildError::OutputCount);
    let mut dup = outs.clone();
    dup[3] = dup[1].clone();
    assert_eq!(go(&dup), BuildError::Duplicate { row: 3 });
    // An entry's key is validated, as `evaluate_users` does for a user.
    // So are the manifest's public keys, whoever calls this.
    for keys in [
        mcd_builder::PublicKeys {
            oprf: [0; 32],
            ..public_keys()
        },
        mcd_builder::PublicKeys {
            log: [0xff; 32],
            ..public_keys()
        },
    ] {
        assert_eq!(
            build_from_outputs(&es, &outs, &keys, &signing_key(), &cfg(1), &mut rng(10))
                .unwrap_err(),
            BuildError::Core(mcd_core::l1::Error::InvalidPublicKey)
        );
    }
    let mut bad = es.clone();
    bad[2].pubkey = [0; 32];
    assert!(matches!(
        build_from_outputs(
            &bad,
            &outs,
            &public_keys(),
            &signing_key(),
            &cfg(1),
            &mut rng(10)
        ),
        Err(BuildError::InvalidUser { row: 2, .. })
    ));
}

#[test]
fn test_build_from_outputs_matches_a_build_with_the_seed() {
    // No seed: outputs and public keys are enough, and the reader resolves every user.
    let users = synthetic_users(50, 11);
    let outs = evaluate_users(&OPRF_SEED, 0, &users).unwrap();
    let a = build_from_outputs(
        &entries(&users),
        &outs,
        &public_keys(),
        &signing_key(),
        &cfg(1),
        &mut rng(11),
    )
    .unwrap();
    let keys = public_keys();
    assert_eq!(a.manifest_body.oprf_public_key, keys.oprf);
    assert_eq!(a.manifest_body.log_public_key, keys.log);
    assert_resolves_all(&open(&a), &users, 0);
}
