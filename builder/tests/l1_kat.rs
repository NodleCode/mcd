//! Generates `harness/vectors/l1-kat.json` and fails on any difference from the checked-in file.
//! Regenerate deliberately with `MCD_REGENERATE_VECTORS=1 cargo test -p mcd-builder --test l1_kat`,
//! and only under the freeze rule in `harness/vectors/README.md`.

mod common;

use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use common::*;
use mcd_builder::{Artifacts, Config, build};
use mcd_core::l1::filter;
use mcd_core::l1::key_table::{self, Entry};
use mcd_core::l1::manifest::Manifest;
use mcd_core::l1::oprf::{self, OprfOutput};
use mcd_core::l1::reader::Lookup;
use serde_json::{Value, json};

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../harness/vectors/l1-kat.json"
);

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

fn out_from(prefix: &[(usize, u8)]) -> OprfOutput {
    let mut o: [u8; 64] = core::array::from_fn(|i| (i as u8).wrapping_mul(37).wrapping_add(11));
    for &(i, b) in prefix {
        o[i] = b;
    }
    OprfOutput(o)
}

fn oprf_vectors() -> Value {
    let cases = [
        (0u32, "+1"),
        (0, "+14155550100"),
        (0, "+447700900123"),
        (0, "+123456789012345"),
        (1, "+14155550100"),
        (u32::MAX, "+9"),
    ];
    let seed = OPRF_SEED;
    let rows: Vec<Value> = cases
        .iter()
        .map(|&(key_epoch, e164)| {
            let server = oprf::epoch_server(&seed, key_epoch).unwrap();
            json!({
                "key_epoch": key_epoch,
                "e164": e164,
                "input": h(&oprf::oprf_input(e164).unwrap()),
                "oprf_public_key": h(&oprf::public_key(&server)),
                "output": h(&oprf::evaluate(&server, e164).unwrap().0),
            })
        })
        .collect();
    json!({
        "seed": h(&seed),
        "log_public_key": h(&oprf::public_key(&oprf::log_server(&seed).unwrap())),
        "cases": rows,
        "rejected_e164": ["", "+", "+0123", "14155550100", "+1234567890123456", "+1 415", "+1a"],
    })
}

fn derivation_vectors() -> Value {
    let outs = [
        ("ordinary", out_from(&[])),
        ("zero_tag", out_from(&[(8, 0), (9, 0), (10, 0), (11, 0)])),
        ("all_ones", OprfOutput([0xFF; 64])),
        ("all_zero", OprfOutput([0x00; 64])),
    ];
    let mut rows = Vec::new();
    for (name, out) in &outs {
        for log2_m in [0u8, 1, 4, 16, 32] {
            let (i1, i2, tag) = filter::locate(out, log2_m);
            let (h1, h2) = key_table::slots(out, log2_m);
            rows.push(json!({
                "name": name, "output": h(&out.0), "log2_m": log2_m,
                "i1": i1, "tag": tag, "i2": i2, "h1": h1, "h2": h2,
            }));
        }
    }
    let record_keys: Vec<Value> = [0u64, 1, u64::MAX]
        .iter()
        .map(|&epoch| {
            let out = &outs[0].1;
            json!({"output": h(&out.0), "epoch": epoch.to_string(), "record_key": h(&key_table::record_key(out, epoch))})
        })
        .collect();
    json!({"slices": rows, "record_keys": record_keys})
}

fn bucket_vectors() -> Value {
    let rows: Vec<Value> = [
        [0u32, 0, 0],
        [7, 0, 0],
        [0, 9, 3],
        [5, 5, 1],
        [u32::MAX, 1, 0x8000_0000],
    ]
    .iter()
    .map(|b| json!({"tags": b, "encoded": h(&filter::encode_bucket(b))}))
    .collect();
    let alt: Vec<Value> = [
        (0u64, 1u32, 4u8),
        (5, 0xDEAD_BEEF, 4),
        (1234, 42, 16),
        (0, 1, 0),
        (0xFFFF_FFFF, 7, 32),
    ]
    .iter()
    .map(|&(i, t, l)| json!({"i": i, "tag": t, "log2_m": l, "alt": filter::alt_bucket(i, t, l)}))
    .collect();
    json!({"buckets": rows, "alt": alt})
}

fn record_vectors() -> Value {
    let out = out_from(&[]);
    let entry = Entry {
        pubkey: pubkey(&mut rng(50)),
        generation: 0x0102_0304,
    };
    let key = key_table::record_key(&out, 5);
    let record = key_table::seal(&key, &entry).unwrap();
    let mut flipped = record;
    flipped[40] ^= 0x01;
    let mut filler = [0u8; key_table::RECORD_LEN];
    rand_chacha::rand_core::RngCore::fill_bytes(&mut rng(51), &mut filler);
    // Authenticates, but carries the identity: readers must still refuse it (architecture 5.1).
    let identity = ChaCha20Poly1305::new(&Key::from(key))
        .encrypt(
            &Nonce::from([0u8; 12]),
            [0u8; key_table::PLAINTEXT_LEN].as_slice(),
        )
        .unwrap();
    let wrong_epoch_key = key_table::record_key(&out, 6);
    json!({
        "output": h(&out.0), "epoch": 5, "record_key": h(&key),
        "pubkey": h(&entry.pubkey), "generation": entry.generation, "record": h(&record),
        "must_not_open": [
            {"why": "key from epoch 6", "record_key": h(&wrong_epoch_key), "record": h(&record)},
            {"why": "bit 0 of octet 40 flipped", "record_key": h(&key), "record": h(&flipped)},
            {"why": "filler", "record_key": h(&key), "record": h(&filler)},
            {"why": "authenticated identity public key", "record_key": h(&key), "record": h(&identity)},
        ],
    })
}

fn directory(name: &str, why: &str, a: &Artifacts, lookups: Vec<Value>) -> Value {
    json!({
        "name": name, "why": why,
        "verifying_key": h(signing_key().verifying_key().as_bytes()),
        "manifest": h(&a.manifest),
        "manifest_body_hash": h(&a.manifest_body.body_hash().unwrap()),
        "filter_partitions": a.filter_partitions.iter().map(|p| h(p)).collect::<Vec<_>>(),
        "key_table_partitions": a.key_table_partitions.iter().map(|p| h(p)).collect::<Vec<_>>(),
        "lookups": lookups,
    })
}

fn lookups(a: &Artifacts, users: &[mcd_builder::User], extra: &[&str]) -> Vec<Value> {
    let d = open(a);
    let server = oprf::epoch_server(&OPRF_SEED, a.manifest_body.key_epoch).unwrap();
    let numbers = users
        .iter()
        .map(|u| u.e164.as_str())
        .chain(extra.iter().copied());
    numbers
        .map(|e| {
            let out = oprf::evaluate(&server, e).unwrap();
            let mut v = json!({"e164": e, "output": h(&out.0)});
            match d.lookup(&out) {
                Lookup::Resolved(en) => {
                    v["expect"] = json!("resolved");
                    v["pubkey"] = json!(h(&en.pubkey));
                    v["generation"] = json!(en.generation);
                }
                Lookup::NotMember => v["expect"] = json!("not_member"),
                Lookup::Unresolvable => v["expect"] = json!("unresolvable"),
            }
            v
        })
        .collect()
}

fn small_users(n: usize, seed: u8) -> Vec<mcd_builder::User> {
    synthetic_users(n, seed)
}

fn directory_vectors() -> Value {
    let mut cfg = Config::new(1, [0u8; 32], 0);
    cfg.api_endpoint = "https://l1.example.test".into();
    cfg.phone_metadata_version = "9.0.21".into();
    let mut dirs = Vec::new();

    let empty = build(&[], &OPRF_SEED, &signing_key(), &cfg, &mut rng(60)).unwrap();
    dirs.push(directory(
        "empty",
        "no users, one bucket, all filler",
        &empty,
        lookups(&empty, &[], &["+14155550100"]),
    ));

    // Full buckets and an eviction chain: 3 * 2^3 = 24 slots at max_load 0.95 holds 22 users.
    let mut full_cfg = cfg.clone();
    full_cfg.max_load = 0.95;
    full_cfg.filter_log2_partition_buckets = 1;
    full_cfg.key_table_log2_partition_buckets = 2;
    let users = small_users(22, 61);
    let full = build(&users, &OPRF_SEED, &signing_key(), &full_cfg, &mut rng(61)).unwrap();
    assert_eq!(full.stats.log2_m, 3);
    assert!(
        full.stats.filter_kicks > 0 && full.stats.key_table_kicks > 0,
        "{:?}",
        full.stats
    );
    assert!(full.filter_partitions.len() == 4 && full.key_table_partitions.len() == 2);
    let full_buckets = full
        .filter_partitions
        .concat()
        .chunks(12)
        .filter(|b| !b.chunks(4).any(|t| t == [0; 4]))
        .count();
    assert!(full_buckets > 0);
    dirs.push(directory(
        "full_buckets_eviction_chain_partition_boundaries",
        "22 users in 8 buckets (load 0.92): full buckets, evictions in both tables, 4 filter and 2 key-table partitions",
        &full,
        lookups(&full, &users, &["+447700900123", "+9"]),
    ));

    // A chained successor with one rotated user and a non-empty reserved log_root.
    let mut rotated = users.clone();
    rotated[0].pubkey = pubkey(&mut rng(62));
    rotated[0].generation += 1;
    let mut next_cfg = full_cfg.clone();
    next_cfg.epoch = 2;
    next_cfg.prev_manifest_hash = full.manifest_body.body_hash().unwrap();
    let mut next = build(
        &rotated,
        &OPRF_SEED,
        &signing_key(),
        &next_cfg,
        &mut rng(62),
    )
    .unwrap();
    next.manifest_body.log_root = b"reserved: phase-0 readers parse and ignore this".to_vec();
    next.manifest = next.manifest_body.sign(&signing_key()).unwrap();
    dirs.push(directory(
        "chained_successor_with_log_root",
        "epoch 2 chained to the previous directory, first user rotated, non-empty log_root",
        &next,
        lookups(&next, &rotated[..3], &[]),
    ));

    let mut bad = empty.manifest.clone();
    let last = bad.len() - 1;
    bad[last] ^= 0x01;
    json!({
        "directories": dirs,
        "bad_manifests": [
            {"why": "signature bit flipped", "manifest": h(&bad)},
            {"why": "trailing octet", "manifest": h(&[empty.manifest.clone(), vec![0]].concat())},
            {"why": "truncated signature", "manifest": h(&empty.manifest[..empty.manifest.len() - 1])},
        ],
    })
}

fn corpus() -> String {
    let v = json!({
        "corpus": "mcd-l1",
        "version": 1,
        "spec": "docs/03-l1-artifact-formats.md",
        "encoding": "hex for octet strings, JSON numbers for integers below 2^53, decimal strings for u64 epochs in derivations.record_keys",
        "oprf": oprf_vectors(),
        "derivations": derivation_vectors(),
        "filter": bucket_vectors(),
        "records": record_vectors(),
        "artifacts": directory_vectors(),
    });
    serde_json::to_string_pretty(&v).unwrap() + "\n"
}

#[test]
fn test_l1_corpus_matches_checked_in_file() {
    let generated = corpus();
    if std::env::var_os("MCD_REGENERATE_VECTORS").is_some() {
        std::fs::write(PATH, &generated).unwrap();
    }
    let on_disk = std::fs::read_to_string(PATH).expect("harness/vectors/l1-kat.json exists");
    assert!(
        on_disk == generated,
        "l1-kat.json differs from mcd-core output; see harness/vectors/README.md"
    );
    // The chained vector really chains.
    let vk = signing_key().verifying_key();
    let v: Value = serde_json::from_str(&on_disk).unwrap();
    let dirs = v["artifacts"]["directories"].as_array().unwrap();
    let m = |i: usize| {
        Manifest::verify(
            &hex::decode(dirs[i]["manifest"].as_str().unwrap()).unwrap(),
            &vk,
        )
        .unwrap()
    };
    m(2).check_successor_of(&m(1)).unwrap();
}
