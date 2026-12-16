//! Generates `harness/vectors/crypto-kat.json` from `mcd_core::l2` and fails on any difference
//! from the checked-in file, then checks the file the way the Kotlin and Swift clients will: by
//! reading only its inputs and recomputing every output. Regenerate deliberately with
//! `MCD_REGENERATE_VECTORS=1 cargo test -p mcd-core --test l2_kat`, and only under the freeze rule
//! in `harness/vectors/README.md`.

use curve25519_dalek::scalar::Scalar;
use mcd_core::l1::key_table::Entry;
use mcd_core::l2::Error;
use mcd_core::l2::derive::{self, Pair, Party, PrivateKey, Side};
use mcd_core::l2::envelope::{self, Opened};
use mcd_core::l2::epoch::{DayCheck, check_day};
use mcd_core::l2::payload::{self, Decoded, PAYLOAD_LEN, Payload};
use serde_json::{Value, json};
use sha2::{Digest, Sha512};

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../harness/vectors/crypto-kat.json"
);

/// 2026-11-25, the day the corpus was frozen. Only the differences from it matter.
const TODAY: u32 = 20_782;

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

/// A fixed test scalar: SHA-512 of a label, reduced mod ℓ.
fn test_key(name: &str) -> [u8; 32] {
    let d = Sha512::digest(format!("nodle/mcd/l2/kat/{name}"));
    Scalar::from_bytes_mod_order_wide(&d.into()).to_bytes()
}

struct P {
    e164: &'static str,
    key: &'static str,
    generation: u32,
}

fn x_of(p: &P) -> PrivateKey {
    PrivateKey::from_bytes(test_key(p.key)).unwrap()
}

fn party_json(p: &P) -> Value {
    let x = x_of(p);
    json!({"e164": p.e164, "x": h(&test_key(p.key)), "pub": h(&x.public_key()), "generation": p.generation})
}

fn party<'a>(p: &'a P) -> Party<'a> {
    Party {
        e164: p.e164,
        record: Entry {
            pubkey: x_of(p).public_key(),
            generation: p.generation,
        },
    }
}

fn side_name(s: Side) -> u8 {
    s as u8
}

const ALICE_US: &str = "+14155550100";
const BOB_UK: &str = "+447700900123";

fn basic_pair() -> (P, P) {
    (
        P {
            e164: ALICE_US,
            key: "alice",
            generation: 0,
        },
        P {
            e164: BOB_UK,
            key: "bob",
            generation: 3,
        },
    )
}

// ---- generation ------------------------------------------------------------------------------

fn validation_vectors() -> Value {
    let accepted = [
        "+1",
        "+9",
        "+14155550100",
        "+447700900123",
        "+123456789012345",
    ];
    let rejected = [
        "",
        "+",
        "14155550100",
        "+0123",
        "+1234567890123456",
        "+1 415 555 0100",
        "+1-4155550100",
        "+١٢٣",
    ];
    let ell = Scalar::ZERO - Scalar::ONE;
    let mut ell_bytes = ell.to_bytes();
    ell_bytes[0] += 1; // ℓ - 1 + 1 = ℓ, which is not canonical.
    let bad_scalars = [
        ("zero", [0u8; 32]),
        ("equal to the group order", ell_bytes),
        ("all 0xff", [0xFFu8; 32]),
    ];
    for (_, b) in &bad_scalars {
        assert_eq!(
            PrivateKey::from_bytes(*b).unwrap_err(),
            Error::InvalidPrivateKey
        );
    }
    let mut high_bit = x_of(&basic_pair().0).public_key();
    high_bit[31] |= 0x80;
    let mut negative = [0u8; 32];
    negative[0] = 1;
    let bad_pubs = [
        ("identity", [0u8; 32]),
        ("all 0xff, not a canonical field element", [0xFFu8; 32]),
        ("valid key with the high bit set", high_bit),
        ("s = 1 is negative, not a canonical encoding", negative),
    ];
    let alice = x_of(&basic_pair().0);
    for (_, b) in &bad_pubs {
        assert_eq!(
            derive::shared_secret(&alice, b).unwrap_err(),
            Error::InvalidPublicKey
        );
    }
    json!({
        "e164_accepted": accepted,
        "e164_rejected": rejected,
        "private_keys_accepted": [h(&Scalar::ONE.to_bytes()), h(&(ell).to_bytes())],
        "private_keys_rejected": bad_scalars.iter().map(|(why, b)| json!({"why": why, "x": h(b)})).collect::<Vec<_>>(),
        "public_keys_rejected": bad_pubs.iter().map(|(why, b)| json!({"why": why, "pub": h(b)})).collect::<Vec<_>>(),
    })
}

fn ordering_vectors() -> Value {
    let cases = [
        ("+9", "+12"),
        ("+12", "+9"),
        ("+12", "+1"),
        (BOB_UK, ALICE_US),
        ("+447700900123", "+447700900124"),
    ];
    cases
        .iter()
        .map(|&(a, b)| {
            let (lo, hi) = if a.as_bytes() <= b.as_bytes() {
                (a, b)
            } else {
                (b, a)
            };
            json!({"a": a, "b": b, "lo": lo, "hi": hi, "side_a": u8::from(a != lo), "side_b": u8::from(b != lo)})
        })
        .collect::<Vec<_>>()
        .into()
}

fn pair_cases() -> Vec<(&'static str, P, P)> {
    let (a, b) = basic_pair();
    let p = |e164, key, generation| P {
        e164,
        key,
        generation,
    };
    vec![
        ("basic", a, b),
        (
            "byte_order_not_numeric",
            p("+9", "alice", 0),
            p("+12", "bob", 0),
        ),
        (
            "prefix_sorts_first",
            p("+12", "alice", 0),
            p("+1", "bob", 0),
        ),
        ("generations_1_23", p("+1", "alice", 1), p("+2", "bob", 23)),
        ("generations_12_3", p("+1", "alice", 12), p("+2", "bob", 3)),
        (
            "max_generations",
            p(ALICE_US, "carol", u32::MAX),
            p(BOB_UK, "bob", u32::MAX - 1),
        ),
    ]
}

fn pair_vectors() -> Value {
    pair_cases()
        .iter()
        .map(|(name, a, b)| {
            let (pa, pb) = (party(a), party(b));
            let from_a = derive::derive(&x_of(a), pa, pb).unwrap();
            let from_b = derive::derive(&x_of(b), pb, pa).unwrap();
            assert_eq!(from_a.idx, from_b.idx);
            assert_eq!((from_a.k_lo, from_a.k_hi), (from_b.k_lo, from_b.k_hi));
            assert_ne!(from_a.side, from_b.side);
            let (lo, hi) = derive::order(pa, pb);
            json!({
                "name": name,
                "a": party_json(a),
                "b": party_json(b),
                "shared_secret": h(&derive::shared_secret(&x_of(a), &pb.record.pubkey).unwrap()),
                "lo": lo.e164,
                "ctx": h(&derive::ctx(&lo, &hi)),
                "idx": h(&from_a.idx),
                "idx_hex": from_a.idx_hex(),
                "k_lo": h(&from_a.k_lo),
                "k_hi": h(&from_a.k_hi),
                "side_a": side_name(from_a.side),
                "side_b": side_name(from_b.side),
            })
        })
        .collect::<Vec<_>>()
        .into()
}

fn rejected_pair_vectors() -> Value {
    let (a, b) = basic_pair();
    let mut cases = vec![("self_pair", party_json(&a), party_json(&a), Error::SelfPair)];
    let own = derive::derive(&x_of(&a), party(&a), party(&a)).unwrap_err();
    assert_eq!(own, Error::SelfPair);
    let mut ident = party_json(&b);
    ident["pub"] = json!(h(&[0u8; 32]));
    cases.push((
        "peer_identity_public_key",
        party_json(&a),
        ident,
        Error::InvalidPublicKey,
    ));
    let mut noncanon = party_json(&b);
    noncanon["pub"] = json!(h(&[0xFFu8; 32]));
    cases.push((
        "peer_non_canonical_public_key",
        party_json(&a),
        noncanon,
        Error::InvalidPublicKey,
    ));
    let mut bare = party_json(&b);
    bare["e164"] = json!("447700900123");
    cases.push((
        "peer_e164_without_plus",
        party_json(&a),
        bare,
        Error::InvalidE164,
    ));
    let mut own_ident = party_json(&a);
    own_ident["pub"] = json!(h(&[0u8; 32]));
    cases.push((
        "own_identity_public_key",
        own_ident,
        party_json(&b),
        Error::InvalidPublicKey,
    ));
    cases
        .into_iter()
        .map(|(why, own, peer, err)| {
            assert_eq!(derive_from_json(&own, &peer).unwrap_err(), err);
            json!({"why": why, "own": own, "peer": peer, "expected": error_name(&err)})
        })
        .collect::<Vec<_>>()
        .into()
}

fn error_name(e: &Error) -> &'static str {
    match e {
        Error::SelfPair => "self_pair_skipped",
        Error::InvalidPublicKey => "invalid_public_key",
        Error::InvalidE164 => "invalid_e164",
        Error::InvalidPrivateKey => "invalid_private_key",
        Error::IdentitySharedSecret => "identity_shared_secret",
        Error::ValueTooLong => "value_too_long",
        Error::InvalidFieldTag => "invalid_field_tag",
    }
}

fn filler(n: usize, seed: u8) -> Vec<u8> {
    (0..n)
        .map(|i| (i as u8).wrapping_mul(29).wrapping_add(seed))
        .collect()
}

const MANIFEST_HASH: [u8; 32] = [
    0x5d, 0x41, 0x40, 0x2a, 0xbc, 0x4b, 0x2a, 0x76, 0xb9, 0x71, 0x9d, 0x91, 0x10, 0x17, 0xc5, 0x92,
    0x28, 0xb4, 0x6e, 0x8d, 0x3f, 0x21, 0x0e, 0x07, 0x4c, 0x52, 0x9a, 0x11, 0xe6, 0x3b, 0x8f, 0x04,
];

fn payload(field_tag: u8, ack: bool, value: Vec<u8>) -> Payload {
    Payload {
        day: TODAY,
        field_tag,
        ack,
        manifest_epoch: (1 << 53) + 7,
        manifest_hash: MANIFEST_HASH,
        value,
    }
}

fn payload_json(p: &Payload) -> Value {
    json!({
        "day": p.day,
        "field_tag": p.field_tag,
        "ack": p.ack,
        "manifest_epoch": p.manifest_epoch.to_string(),
        "manifest_hash": h(&p.manifest_hash),
        "value": h(&p.value),
    })
}

fn encode_cases() -> Vec<(&'static str, Payload)> {
    vec![
        (
            "connection_ack_clear",
            payload(payload::FIELD_CONNECTION, false, filler(42, 1)),
        ),
        (
            "connection_ack_set",
            payload(payload::FIELD_CONNECTION, true, filler(42, 1)),
        ),
        (
            "connection_empty_value",
            payload(payload::FIELD_CONNECTION, false, vec![]),
        ),
        (
            "connection_max_value",
            payload(payload::FIELD_CONNECTION, true, filler(180, 2)),
        ),
        (
            "reserved_kem_pub",
            payload(payload::FIELD_KEM_PUB, false, filler(180, 3)),
        ),
        (
            "reserved_kem_ct",
            payload(payload::FIELD_KEM_CT, false, filler(7, 4)),
        ),
    ]
}

fn decoded_json(d: &Decoded) -> Value {
    match d {
        Decoded::Payload(p) => json!({"outcome": "payload", "payload": payload_json(p)}),
        Decoded::UnknownFieldTag => json!({"outcome": "skipped_unknown_field_tag"}),
        Decoded::Malformed => json!({"outcome": "fails_to_open"}),
    }
}

fn decode_cases() -> Vec<(&'static str, [u8; PAYLOAD_LEN])> {
    let base = payload(payload::FIELD_CONNECTION, false, filler(42, 1))
        .encode()
        .unwrap();
    let with = |f: &dyn Fn(&mut [u8; PAYLOAD_LEN])| {
        let mut b = base;
        f(&mut b);
        b
    };
    vec![
        ("unknown_flag_bit_ignored", with(&|b| b[6] = 0x80)),
        ("all_flag_bits_set_reads_ack", with(&|b| b[6] = 0xFF)),
        ("extension_area_ignored", with(&|b| b[48 + 42..].fill(0xA5))),
        (
            "unknown_field_tag_skipped",
            with(&|b| b[5] = payload::FIELD_KEM_PUB),
        ),
        ("field_tag_zero_skipped", with(&|b| b[5] = 0x00)),
        ("unknown_suite_fails", with(&|b| b[0] = 0x02)),
        ("suite_zero_fails", with(&|b| b[0] = 0x00)),
        ("value_len_181_fails", with(&|b| b[47] = 181)),
        ("value_len_180_accepted", with(&|b| b[47] = 180)),
    ]
}

fn payload_vectors() -> Value {
    let encode: Vec<Value> = encode_cases()
        .iter()
        .map(|(name, p)| {
            let b = p.encode().unwrap();
            assert_eq!(b.len(), PAYLOAD_LEN);
            json!({"name": name, "payload": payload_json(p), "plaintext": h(&b)})
        })
        .collect();
    let decode: Vec<Value> = decode_cases()
        .iter()
        .map(|(name, b)| json!({"name": name, "plaintext": h(b), "expected": decoded_json(&Payload::decode(b))}))
        .collect();
    let mut too_long = payload(payload::FIELD_CONNECTION, false, filler(181, 5));
    assert_eq!(too_long.encode().unwrap_err(), Error::ValueTooLong);
    too_long.value.clear();
    too_long.field_tag = 0;
    assert_eq!(too_long.encode().unwrap_err(), Error::InvalidFieldTag);
    json!({"encode": encode, "decode": decode})
}

fn basic_pairs() -> (Pair, Pair) {
    let (a, b) = basic_pair();
    (
        derive::derive(&x_of(&a), party(&a), party(&b)).unwrap(),
        derive::derive(&x_of(&b), party(&b), party(&a)).unwrap(),
    )
}

fn envelope_vectors() -> Value {
    let (pa, pb) = basic_pairs();
    let p0 = payload(payload::FIELD_CONNECTION, false, filler(42, 1));
    let p1 = payload(payload::FIELD_CONNECTION, true, filler(64, 9));
    let n0 = [0x11u8; 12];
    let n1: [u8; 12] = core::array::from_fn(|i| i as u8);
    let e0 = envelope::seal(&pa, n0, &p0.encode().unwrap());
    let e1 = envelope::seal(&pb, n1, &p1.encode().unwrap());
    assert_eq!(envelope::open(&pb, &e0), Opened::Payload(p0.clone()));
    assert_eq!(envelope::open(&pa, &e1), Opened::Payload(p1.clone()));

    let flip = |i: usize| {
        let mut e = e0;
        e[i] ^= 0x01;
        e.to_vec()
    };
    let pt0 = p0.encode().unwrap();
    let wrong_idx = [0x42u8; 32];
    let mut bad_suite = pt0;
    bad_suite[0] = 0x02;
    let mut kem_tag = pt0;
    kem_tag[5] = payload::FIELD_KEM_PUB;
    let mut flags = pt0;
    flags[6] = 0x81;
    let raw = |key: &[u8; 32], idx: &[u8; 32], side: Side, pt: &[u8; PAYLOAD_LEN]| {
        envelope::seal_raw(key, idx, side, n0, pt).to_vec()
    };
    let opened_by_b: Vec<(&str, Vec<u8>)> = vec![
        ("nonce_bit_flipped", flip(0)),
        ("ciphertext_bit_flipped", flip(12)),
        ("tag_bit_flipped", flip(255)),
        ("truncated_to_255", e0[..255].to_vec()),
        ("extended_to_257", [e0.as_slice(), &[0]].concat()),
        ("wrong_side_in_ad", raw(&pa.k_lo, &pa.idx, Side::Hi, &pt0)),
        ("sealed_under_k_hi", raw(&pa.k_hi, &pa.idx, Side::Lo, &pt0)),
        ("wrong_idx_in_ad", raw(&pa.k_lo, &wrong_idx, Side::Lo, &pt0)),
        (
            "authenticated_unknown_suite",
            raw(&pa.k_lo, &pa.idx, Side::Lo, &bad_suite),
        ),
        (
            "authenticated_unknown_field_tag",
            raw(&pa.k_lo, &pa.idx, Side::Lo, &kem_tag),
        ),
        (
            "authenticated_unknown_flag_bit",
            raw(&pa.k_lo, &pa.idx, Side::Lo, &flags),
        ),
    ];
    let cases: Vec<Value> = opened_by_b
        .iter()
        .map(|(name, e)| {
            json!({"name": name, "envelope": h(e), "expected": opened_json(&envelope::open(&pb, e))})
        })
        .collect();
    json!({
        "pair": "basic",
        "note": "a is side 0 (lo) and b is side 1 (hi). Each case is opened by b, so with k_lo and ad = idx || 0x00.",
        "sealed": [
            {"by": "a", "side": 0, "nonce": h(&n0), "plaintext": h(&pt0), "envelope": h(&e0), "envelope_hex_len": h(&e0).len()},
            {"by": "b", "side": 1, "nonce": h(&n1), "plaintext": h(&p1.encode().unwrap()), "envelope": h(&e1), "envelope_hex_len": h(&e1).len()},
        ],
        "opened_by_b": cases,
    })
}

fn opened_json(o: &Opened) -> Value {
    match o {
        Opened::Payload(p) => json!({"outcome": "payload", "payload": payload_json(p)}),
        Opened::Skipped => json!({"outcome": "skipped_unknown_field_tag"}),
        Opened::FailedToOpen => json!({"outcome": "fails_to_open_counted"}),
    }
}

fn day_name(d: DayCheck) -> &'static str {
    match d {
        DayCheck::Accepted => "accepted",
        DayCheck::TooOld => "too_old",
        DayCheck::TooNew => "too_new",
        DayCheck::Rollback => "rollback_ignored",
    }
}

fn epoch_vectors() -> Value {
    let t = TODAY;
    let cases: [(&str, u32, Option<u32>); 9] = [
        ("same_day", t, None),
        ("21_days_behind", t - 21, None),
        ("22_days_behind", t - 22, None),
        ("1_day_ahead", t + 1, None),
        ("2_days_ahead", t + 2, None),
        ("equal_to_seen_same_day_ack", t, Some(t)),
        ("lower_than_seen", t - 1, Some(t)),
        ("higher_than_seen", t, Some(t - 3)),
        ("lower_than_seen_and_too_old", t - 30, Some(t)),
    ];
    let rows: Vec<Value> = cases
        .iter()
        .map(|&(name, day, seen)| {
            json!({"name": name, "day": day, "today": t, "highest_accepted": seen, "expected": day_name(check_day(day, t, seen))})
        })
        .collect();
    json!({"today_note": "today is 2026-11-25 as a UTC day number; only differences matter", "cases": rows})
}

fn corpus() -> String {
    let v = json!({
        "corpus": "mcd-l2",
        "version": 1,
        "spec": "docs/02-wire-formats.md",
        "encoding": "hex for octet strings, JSON numbers for integers below 2^53, decimal strings for u64 manifest_epoch. Test keys are SHA-512(\"nodle/mcd/l2/kat/\" || name) reduced mod l; they are public and must never be used outside tests.",
        "validation": validation_vectors(),
        "ordering": ordering_vectors(),
        "pairs": pair_vectors(),
        "rejected_pairs": rejected_pair_vectors(),
        "payloads": payload_vectors(),
        "envelopes": envelope_vectors(),
        "epochs": epoch_vectors(),
    });
    serde_json::to_string_pretty(&v).unwrap() + "\n"
}

#[test]
fn test_l2_corpus_matches_checked_in_file() {
    let generated = corpus();
    if std::env::var_os("MCD_REGENERATE_VECTORS").is_some() {
        std::fs::write(PATH, &generated).unwrap();
    }
    let on_disk = std::fs::read_to_string(PATH).expect("harness/vectors/crypto-kat.json exists");
    assert!(
        on_disk == generated,
        "crypto-kat.json differs from mcd-core output; see harness/vectors/README.md"
    );
}

// ---- reading the file as a client would ------------------------------------------------------

fn file() -> Value {
    serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap()
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}

fn party_from(v: &Value) -> Party<'_> {
    Party {
        e164: v["e164"].as_str().unwrap(),
        record: Entry {
            pubkey: arr(&v["pub"]),
            generation: v["generation"].as_u64().unwrap() as u32,
        },
    }
}

fn derive_from_json(own: &Value, peer: &Value) -> Result<Pair, Error> {
    derive::derive(
        &PrivateKey::from_bytes(arr(&own["x"]))?,
        party_from(own),
        party_from(peer),
    )
}

fn payload_from(v: &Value) -> Payload {
    Payload {
        day: v["day"].as_u64().unwrap() as u32,
        field_tag: v["field_tag"].as_u64().unwrap() as u8,
        ack: v["ack"].as_bool().unwrap(),
        manifest_epoch: v["manifest_epoch"].as_str().unwrap().parse().unwrap(),
        manifest_hash: arr(&v["manifest_hash"]),
        value: bytes(&v["value"]),
    }
}

#[test]
fn test_file_validation_and_ordering() {
    let c = file();
    let v = &c["validation"];
    let alice = PrivateKey::from_bytes(arr(&c["pairs"][0]["a"]["x"])).unwrap();
    for e in v["e164_accepted"].as_array().unwrap() {
        assert!(mcd_core::l1::oprf::validate_e164(e.as_str().unwrap()).is_ok());
    }
    for e in v["e164_rejected"].as_array().unwrap() {
        assert!(mcd_core::l1::oprf::validate_e164(e.as_str().unwrap()).is_err());
    }
    for x in v["private_keys_accepted"].as_array().unwrap() {
        assert!(PrivateKey::from_bytes(arr(x)).is_ok());
    }
    for r in v["private_keys_rejected"].as_array().unwrap() {
        assert!(PrivateKey::from_bytes(arr(&r["x"])).is_err());
    }
    for r in v["public_keys_rejected"].as_array().unwrap() {
        assert_eq!(
            derive::shared_secret(&alice, &arr(&r["pub"])),
            Err(Error::InvalidPublicKey)
        );
    }
    for o in c["ordering"].as_array().unwrap() {
        let s = |k: &str| o[k].as_str().unwrap();
        let p = |e| Party {
            e164: e,
            record: Entry {
                pubkey: [0; 32],
                generation: 0,
            },
        };
        let (lo, hi) = derive::order(p(s("a")), p(s("b")));
        assert_eq!((lo.e164, hi.e164), (s("lo"), s("hi")));
    }
}

#[test]
fn test_file_pairs() {
    let c = file();
    for p in c["pairs"].as_array().unwrap() {
        let (a, b) = (&p["a"], &p["b"]);
        assert_eq!(
            PrivateKey::from_bytes(arr(&a["x"])).unwrap().public_key(),
            arr::<32>(&a["pub"])
        );
        let from_a = derive_from_json(a, b).unwrap();
        let from_b = derive_from_json(b, a).unwrap();
        let (lo, hi) = derive::order(party_from(a), party_from(b));
        assert_eq!(lo.e164, p["lo"].as_str().unwrap());
        assert_eq!(derive::ctx(&lo, &hi), bytes(&p["ctx"]));
        assert_eq!(
            derive::shared_secret(
                &PrivateKey::from_bytes(arr(&a["x"])).unwrap(),
                &arr(&b["pub"])
            )
            .unwrap(),
            arr::<32>(&p["shared_secret"])
        );
        for pair in [&from_a, &from_b] {
            assert_eq!(pair.idx, arr::<32>(&p["idx"]));
            assert_eq!(pair.idx_hex(), p["idx_hex"].as_str().unwrap());
            assert_eq!(pair.k_lo, arr::<32>(&p["k_lo"]));
            assert_eq!(pair.k_hi, arr::<32>(&p["k_hi"]));
        }
        assert_eq!(from_a.side as u64, p["side_a"].as_u64().unwrap());
        assert_eq!(from_b.side as u64, p["side_b"].as_u64().unwrap());
    }
    let by = |n: &str| {
        c["pairs"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["name"] == n)
            .unwrap()
            .clone()
    };
    let (g1, g2) = (by("generations_1_23"), by("generations_12_3"));
    assert_ne!(g1["ctx"], g2["ctx"]);
    assert_ne!(g1["idx"], g2["idx"]);
    let bo = by("byte_order_not_numeric");
    assert_eq!(bo["lo"], "+12");
    for r in c["rejected_pairs"].as_array().unwrap() {
        let err = derive_from_json(&r["own"], &r["peer"]).unwrap_err();
        assert_eq!(error_name(&err), r["expected"].as_str().unwrap());
    }
}

#[test]
fn test_file_payloads() {
    let c = file();
    for e in c["payloads"]["encode"].as_array().unwrap() {
        let pt = bytes(&e["plaintext"]);
        assert_eq!(pt.len(), PAYLOAD_LEN);
        assert_eq!(payload_from(&e["payload"]).encode().unwrap().to_vec(), pt);
    }
    for d in c["payloads"]["decode"].as_array().unwrap() {
        let got = Payload::decode(&arr(&d["plaintext"]));
        assert_eq!(decoded_json(&got), d["expected"], "{}", d["name"]);
    }
}

#[test]
fn test_file_envelopes() {
    let c = file();
    let p = &c["pairs"][0];
    assert_eq!(c["envelopes"]["pair"], p["name"]);
    let pa = derive_from_json(&p["a"], &p["b"]).unwrap();
    let pb = derive_from_json(&p["b"], &p["a"]).unwrap();
    for s in c["envelopes"]["sealed"].as_array().unwrap() {
        let (own, peer) = if s["by"] == "a" {
            (&pa, &pb)
        } else {
            (&pb, &pa)
        };
        let pt: [u8; PAYLOAD_LEN] = arr(&s["plaintext"]);
        let e = envelope::seal(own, arr(&s["nonce"]), &pt);
        assert_eq!(e.to_vec(), bytes(&s["envelope"]));
        assert_eq!(s["envelope_hex_len"], 512);
        let Opened::Payload(got) = envelope::open(peer, &e) else {
            panic!("sealed vector must open");
        };
        assert_eq!(got.encode().unwrap(), pt);
    }
    for o in c["envelopes"]["opened_by_b"].as_array().unwrap() {
        let got = envelope::open(&pb, &bytes(&o["envelope"]));
        assert_eq!(opened_json(&got), o["expected"], "{}", o["name"]);
    }
}

#[test]
fn test_file_epochs() {
    let c = file();
    for e in c["epochs"]["cases"].as_array().unwrap() {
        let seen = e["highest_accepted"].as_u64().map(|v| v as u32);
        let got = check_day(
            e["day"].as_u64().unwrap() as u32,
            e["today"].as_u64().unwrap() as u32,
            seen,
        );
        assert_eq!(
            day_name(got),
            e["expected"].as_str().unwrap(),
            "{}",
            e["name"]
        );
    }
}
