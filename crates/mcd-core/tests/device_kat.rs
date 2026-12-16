//! Generates `harness/vectors/device-kat.json` from `mcd_core::device` and fails on any difference
//! from the checked-in file, then checks the file the way the Kotlin and Swift clients do: by
//! reading only its inputs and recomputing every output. Regenerate deliberately with
//! `MCD_REGENERATE_VECTORS=1 cargo test -p mcd-core --test device_kat`, and only under the freeze
//! rule in `harness/vectors/README.md`.

use curve25519_dalek::scalar::Scalar;
use mcd_core::device::Seed;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../harness/vectors/device-kat.json"
);

const INDEXES: [u32; 4] = [0, 1, 2, u32::MAX];

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    hex::decode(v.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}

/// The corpus seeds: public test values, never for use outside tests.
fn seeds() -> Vec<(&'static str, [u8; 32])> {
    vec![
        ("counting", core::array::from_fn(|i| i as u8)),
        ("all_ff", [0xff; 32]),
        (
            "hashed",
            Sha256::digest(b"nodle/mcd/device/kat/seed/v1").into(),
        ),
    ]
}

fn generate() -> String {
    let mut keys = Vec::new();
    for (name, bytes) in seeds() {
        let seed = Seed::from_bytes(bytes);
        for i in INDEXES {
            let k = seed.keys(i).unwrap();
            let wide = seed.x_wide(i);
            keys.push(json!({
                "seed_name": name, "seed": h(&bytes), "index": i,
                "x_wide": h(&wide),
                "x": h(&Scalar::from_bytes_mod_order_wide(&wide).to_bytes()),
                "enroll_seed": h(&k.enroll_seed),
                "discovery_key": h(&k.discovery_key()),
                "enroll_key": h(&k.enroll_key()),
            }));
        }
    }
    let counting = Seed::from_bytes(seeds()[0].1);
    let other = Seed::from_bytes(seeds()[1].1);
    let recovery = json!([
        {"name": "found_at_its_index", "seed": h(&seeds()[0].1), "max": 8,
         "discovery_key": h(&counting.keys(5).unwrap().discovery_key()), "index": 5},
        {"name": "beyond_the_bound", "seed": h(&seeds()[0].1), "max": 4,
         "discovery_key": h(&counting.keys(5).unwrap().discovery_key()), "index": null},
        {"name": "another_seeds_key", "seed": h(&seeds()[0].1), "max": 8,
         "discovery_key": h(&other.keys(0).unwrap().discovery_key()), "index": null},
    ]);
    let corpus = json!({
        "corpus": "mcd-device",
        "version": 1,
        "spec": "docs/03-l1-artifact-formats.md section 8",
        "encoding": "hex for octet strings, JSON numbers for integers. Seeds are public test values and must never be used outside tests.",
        "keys": keys,
        "index_recovery": recovery,
    });
    serde_json::to_string_pretty(&corpus).unwrap() + "\n"
}

#[test]
fn test_generated_corpus_matches_the_file() {
    let fresh = generate();
    if std::env::var_os("MCD_REGENERATE_VECTORS").is_some() {
        std::fs::write(PATH, &fresh).unwrap();
    }
    let on_disk = std::fs::read_to_string(PATH).expect("harness/vectors/device-kat.json exists");
    assert!(
        on_disk == fresh,
        "device-kat.json differs from mcd-core. Never edit an expected value in place (harness/vectors/README.md)"
    );
}

fn file() -> Value {
    serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap()
}

#[test]
fn test_file_keys() {
    for c in file()["keys"].as_array().unwrap() {
        let seed = Seed::from_bytes(arr(&c["seed"]));
        let i = c["index"].as_u64().unwrap() as u32;
        let k = seed.keys(i).unwrap();
        assert_eq!(seed.x_wide(i), arr::<64>(&c["x_wide"]));
        assert_eq!(
            Scalar::from_bytes_mod_order_wide(&arr(&c["x_wide"])).to_bytes(),
            arr::<32>(&c["x"])
        );
        assert_eq!(k.enroll_seed, arr::<32>(&c["enroll_seed"]));
        assert_eq!(k.discovery_key(), arr::<32>(&c["discovery_key"]));
        assert_eq!(k.enroll_key(), arr::<32>(&c["enroll_key"]));
    }
}

#[test]
fn test_file_index_recovery() {
    for c in file()["index_recovery"].as_array().unwrap() {
        let seed = Seed::from_bytes(arr(&c["seed"]));
        let got = seed.index_of(&arr(&c["discovery_key"]), c["max"].as_u64().unwrap() as u32);
        assert_eq!(
            got.map(u64::from),
            c["index"].as_u64(),
            "{}",
            c["name"].as_str().unwrap()
        );
    }
}
