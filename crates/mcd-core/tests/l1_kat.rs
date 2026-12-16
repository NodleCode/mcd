//! Checks `mcd_core::l1` against the canonical `harness/vectors/l1-kat.json`, the same file the
//! Kotlin and Swift clients will be gated on.

use ed25519_dalek::VerifyingKey;
use mcd_core::l1::filter;
use mcd_core::l1::key_table::{self, Entry};
use mcd_core::l1::manifest::Manifest;
use mcd_core::l1::oprf::{self, OprfOutput};
use mcd_core::l1::reader::{Directory, Lookup};
use serde_json::Value;

fn corpus() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../harness/vectors/l1-kat.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}

fn out(v: &Value) -> OprfOutput {
    OprfOutput(arr(v))
}

fn num(v: &Value) -> u64 {
    v.as_u64().unwrap()
}

#[test]
fn test_oprf_vectors() {
    let c = corpus();
    let o = &c["oprf"];
    let seed: [u8; 32] = arr(&o["seed"]);
    assert_eq!(
        oprf::public_key(&oprf::log_server(&seed).unwrap()),
        arr::<32>(&o["log_public_key"])
    );
    for case in o["cases"].as_array().unwrap() {
        let e164 = case["e164"].as_str().unwrap();
        let server = oprf::epoch_server(&seed, num(&case["key_epoch"]) as u32).unwrap();
        assert_eq!(oprf::oprf_input(e164).unwrap(), bytes(&case["input"]));
        assert_eq!(
            oprf::public_key(&server),
            arr::<32>(&case["oprf_public_key"])
        );
        assert_eq!(oprf::evaluate(&server, e164).unwrap(), out(&case["output"]));
    }
    for bad in o["rejected_e164"].as_array().unwrap() {
        assert!(oprf::oprf_input(bad.as_str().unwrap()).is_err());
    }
}

#[test]
fn test_derivation_vectors() {
    let c = corpus();
    let d = &c["derivations"];
    for s in d["slices"].as_array().unwrap() {
        let o = out(&s["output"]);
        let l = num(&s["log2_m"]) as u8;
        assert_eq!(
            filter::locate(&o, l),
            (num(&s["i1"]), num(&s["i2"]), num(&s["tag"]) as u32)
        );
        assert_eq!(key_table::slots(&o, l), (num(&s["h1"]), num(&s["h2"])));
    }
    let zero = &d["slices"]
        .as_array()
        .unwrap()
        .iter()
        .find(|s| s["name"] == "zero_tag")
        .unwrap();
    assert_eq!(num(&zero["tag"]), 1);
    for r in d["record_keys"].as_array().unwrap() {
        let epoch: u64 = r["epoch"].as_str().unwrap().parse().unwrap();
        assert_eq!(
            key_table::record_key(&out(&r["output"]), epoch),
            arr::<32>(&r["record_key"])
        );
    }
}

#[test]
fn test_filter_codec_vectors() {
    let c = corpus();
    for b in c["filter"]["buckets"].as_array().unwrap() {
        let tags: [u32; 3] = serde_json::from_value(b["tags"].clone()).unwrap();
        let enc = bytes(&b["encoded"]);
        assert_eq!(filter::encode_bucket(&tags).as_slice(), enc.as_slice());
        assert_eq!(
            filter::encode_bucket(&filter::decode_bucket(&enc).unwrap()).as_slice(),
            enc.as_slice()
        );
    }
    for a in c["filter"]["alt"].as_array().unwrap() {
        let (i, t, l) = (num(&a["i"]), num(&a["tag"]) as u32, num(&a["log2_m"]) as u8);
        assert_eq!(filter::alt_bucket(i, t, l), num(&a["alt"]));
    }
}

#[test]
fn test_record_vectors() {
    let c = corpus();
    let r = &c["records"];
    let key: [u8; 32] = arr(&r["record_key"]);
    assert_eq!(
        key_table::record_key(&out(&r["output"]), num(&r["epoch"])),
        key
    );
    let entry = Entry {
        pubkey: arr(&r["pubkey"]),
        generation: num(&r["generation"]) as u32,
    };
    assert_eq!(
        key_table::seal(&key, &entry).unwrap().as_slice(),
        bytes(&r["record"]).as_slice()
    );
    assert_eq!(key_table::open(&key, &bytes(&r["record"])), Some(entry));
    for bad in r["must_not_open"].as_array().unwrap() {
        let k: [u8; 32] = arr(&bad["record_key"]);
        assert_eq!(
            key_table::open(&k, &bytes(&bad["record"])),
            None,
            "{}",
            bad["why"]
        );
    }
}

#[test]
fn test_artifact_vectors() {
    let c = corpus();
    let a = &c["artifacts"];
    for d in a["directories"].as_array().unwrap() {
        let vk = VerifyingKey::from_bytes(&arr(&d["verifying_key"])).unwrap();
        let parts = |k: &str| {
            d[k].as_array()
                .unwrap()
                .iter()
                .map(bytes)
                .collect::<Vec<_>>()
        };
        let dir = Directory::open(
            &bytes(&d["manifest"]),
            &vk,
            parts("filter_partitions"),
            parts("key_table_partitions"),
        )
        .unwrap_or_else(|e| panic!("{}: {e}", d["name"]));
        assert_eq!(
            dir.manifest.body_hash().unwrap(),
            arr::<32>(&d["manifest_body_hash"])
        );
        for l in d["lookups"].as_array().unwrap() {
            let got = dir.lookup(&out(&l["output"]));
            let want = match l["expect"].as_str().unwrap() {
                "resolved" => Lookup::Resolved(Entry {
                    pubkey: arr(&l["pubkey"]),
                    generation: num(&l["generation"]) as u32,
                }),
                "not_member" => Lookup::NotMember,
                _ => Lookup::Unresolvable,
            };
            assert_eq!(got, want, "{}", d["name"]);
        }
    }
    let vk = VerifyingKey::from_bytes(&arr(&a["directories"][0]["verifying_key"])).unwrap();
    for bad in a["bad_manifests"].as_array().unwrap() {
        assert!(
            Manifest::verify(&bytes(&bad["manifest"]), &vk).is_err(),
            "{}",
            bad["why"]
        );
    }
}
