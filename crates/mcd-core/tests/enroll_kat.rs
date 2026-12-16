//! Generates `harness/vectors/enroll-kat.json` from `mcd_core::l1::enroll` and fails on any
//! difference from the checked-in file, then checks the file the way the Kotlin and Swift clients
//! will: by reading only its inputs and recomputing every output. Regenerate deliberately with
//! `MCD_REGENERATE_VECTORS=1 cargo test -p mcd-core --test enroll_kat`, and only under the freeze
//! rule in `harness/vectors/README.md`.

use curve25519_dalek::constants::ED25519_BASEPOINT_POINT as B;
use curve25519_dalek::edwards::CompressedEdwardsY;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use ed25519_dalek::{Signer, SigningKey};
use mcd_core::l1::Error;
use mcd_core::l1::enroll::{self, Kind, Link, Record, SUITE_ED25519};
use mcd_core::l1::oprf;
use mcd_core::l2::derive::PrivateKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256, Sha512};

const PATH: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../harness/vectors/enroll-kat.json"
);

/// The OPRF seed the corpus is built under. Public, test only.
const SEED: [u8; 32] = *b"nodle/mcd/l1/kat/enroll-seed/v1!";
const NUMBER: &str = "+14155550100";
const OTHER: &str = "+447700900123";

fn h(b: &[u8]) -> String {
    hex::encode(b)
}

fn bytes(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn arr<const N: usize>(v: &Value) -> [u8; N] {
    bytes(v).try_into().unwrap()
}

/// A discovery key: SHA-512 of a label reduced mod ℓ, as the L2 corpus derives its keys.
fn discovery_key(name: &str) -> [u8; 32] {
    let d = Sha512::digest(format!("nodle/mcd/l1/kat/x/{name}"));
    let x = Scalar::from_bytes_mod_order_wide(&d.into()).to_bytes();
    PrivateKey::from_bytes(x).unwrap().public_key()
}

/// An `sk_enroll` seed: SHA-256 of a label.
fn enroll_seed(name: &str) -> [u8; 32] {
    Sha256::digest(format!("nodle/mcd/l1/kat/enroll/{name}")).into()
}

fn enroll_pub(name: &str) -> [u8; 32] {
    SigningKey::from_bytes(&enroll_seed(name))
        .verifying_key()
        .to_bytes()
}

fn label_of(e164: &str) -> [u8; 32] {
    enroll::log_label(&oprf::log_server(&SEED).unwrap(), e164).unwrap()
}

fn link_json(l: &Link) -> Value {
    json!({
        "suite": l.suite, "kind": l.kind as u8, "generation": l.generation, "prev": h(&l.prev),
        "discovery_key": h(&l.discovery_key), "enroll_key": h(&l.enroll_key),
    })
}

/// A link from the corpus. `kind` is read as a byte, so an unknown value fails as it would in a
/// client.
fn link_from(v: &Value) -> Result<Link, Error> {
    Ok(Link {
        suite: v["suite"].as_u64().unwrap() as u8,
        kind: Kind::from_byte(v["kind"].as_u64().unwrap() as u8)?,
        generation: v["generation"].as_u64().unwrap() as u32,
        prev: arr(&v["prev"]),
        discovery_key: arr(&v["discovery_key"]),
        enroll_key: arr(&v["enroll_key"]),
    })
}

fn error_name(e: &Error) -> &'static str {
    match e {
        Error::InvalidPublicKey => "invalid_discovery_key",
        Error::InvalidEnrollKey => "invalid_enroll_key",
        Error::KindMismatch => "kind_mismatch",
        Error::WrongGeneration => "wrong_generation",
        Error::WrongPrev => "wrong_prev",
        Error::EnrollSignature => "bad_signature",
        Error::Unsupported("enrollment kind") => "unsupported_kind",
        Error::Unsupported("enrollment suite") => "unsupported_suite",
        other => panic!("unexpected error {other:?}"),
    }
}

struct Gen {
    name: &'static str,
    kind: Kind,
    keys: &'static str,
    signer: &'static str,
}

/// Root, rotation, re-root: the three kinds, in the order a chain can hold them.
const CHAIN: [Gen; 3] = [
    Gen {
        name: "root",
        kind: Kind::Root,
        keys: "gen0",
        signer: "gen0",
    },
    Gen {
        name: "rotation",
        kind: Kind::Rotate,
        keys: "gen1",
        signer: "gen0",
    },
    Gen {
        name: "reroot",
        kind: Kind::Reroot,
        keys: "gen2",
        signer: "gen2",
    },
];

fn sign(signer: &str, label: &[u8; 32], link: &Link) -> [u8; 64] {
    SigningKey::from_bytes(&enroll_seed(signer))
        .sign(&enroll::message(label, link))
        .to_bytes()
}

fn build_chain() -> Vec<Record> {
    let label = label_of(NUMBER);
    let mut records: Vec<Record> = Vec::new();
    for g in &CHAIN {
        let link = Link {
            suite: SUITE_ED25519,
            kind: g.kind,
            generation: records.len() as u32,
            prev: enroll::next_prev(&label, records.last()),
            discovery_key: discovery_key(g.keys),
            enroll_key: enroll_pub(g.keys),
        };
        records.push(Record {
            sig: sign(g.signer, &label, &link),
            link,
        });
    }
    records
}

/// The signer's secret scalar `a`: the clamped first half of SHA-512 of its seed (RFC 8032).
fn secret_scalar(signer: &str) -> Scalar {
    let hd = Sha512::digest(enroll_seed(signer));
    let mut a = [0u8; 32];
    a.copy_from_slice(&hd[..32]);
    a[0] &= 248;
    a[31] &= 127;
    a[31] |= 64;
    Scalar::from_bytes_mod_order(a)
}

/// The challenge `k = SHA-512(R || A || M) mod ℓ`.
fn challenge(r: &[u8; 32], pk: &[u8; 32], msg: &[u8]) -> Scalar {
    Scalar::from_bytes_mod_order_wide(
        &Sha512::new()
            .chain_update(r)
            .chain_update(pk)
            .chain_update(msg)
            .finalize()
            .into(),
    )
}

/// A signature whose `R` carries an order-4 component that the equation cancels: libsodium's
/// `crypto_sign_verify_detached` accepts it, the spec's exact comparison does not.
fn torsion_r_signature(signer: &str, msg: &[u8]) -> [u8; 64] {
    let pk = enroll_pub(signer);
    let r = Scalar::from_bytes_mod_order_wide(
        &Sha512::digest(b"nodle/mcd/l1/kat/torsion-nonce").into(),
    );
    let t4 = CompressedEdwardsY([0u8; 32]).decompress().unwrap();
    assert!(t4.is_small_order() && !t4.is_identity());
    let r_t = (r * B + t4).compress().to_bytes();
    let s = r + challenge(&r_t, &pk, msg) * secret_scalar(signer);
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r_t);
    sig[32..].copy_from_slice(&s.to_bytes());
    sig
}

/// A signature with `R` the identity and `S = k·a`, so `[S]B = R + [k]A` holds exactly. Only the
/// small-order check on `R` rejects it.
fn identity_r_signature(signer: &str, msg: &[u8]) -> [u8; 64] {
    let pk = enroll_pub(signer);
    let mut r = [0u8; 32];
    r[0] = 1;
    let k = challenge(&r, &pk, msg);
    let s = k * secret_scalar(signer);
    let a_point = CompressedEdwardsY(pk).decompress().unwrap();
    assert_eq!(s * B, k * a_point, "the equation must hold");
    let mut sig = [0u8; 64];
    sig[..32].copy_from_slice(&r);
    sig[32..].copy_from_slice(&s.to_bytes());
    sig
}

/// `S + ℓ`: the same signature with a non-canonical `S`.
fn non_canonical_s(sig: &[u8; 64]) -> [u8; 64] {
    const L: [u8; 32] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde,
        0x14, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ];
    let mut out = *sig;
    let mut carry = 0u16;
    for i in 0..32 {
        let v = sig[32 + i] as u16 + L[i] as u16 + carry;
        out[32 + i] = v as u8;
        carry = v >> 8;
    }
    out
}

/// A second, non-canonical encoding (`y + p`) of a large-order point.
fn non_canonical_key() -> [u8; 32] {
    (2u8..19)
        .flat_map(|y| [0x7fu8, 0xff].map(move |t| (y, t)))
        .map(|(y, t)| {
            let mut b = [0xffu8; 32];
            b[0] = 0xed + y;
            b[31] = t;
            b
        })
        .find(|b| {
            CompressedEdwardsY(*b)
                .decompress()
                .is_some_and(|p| !p.is_small_order() && p.compress().to_bytes() != *b)
        })
        .unwrap()
}

fn rejected() -> Vec<Value> {
    let label = label_of(NUMBER);
    let chain = build_chain();
    let (root, rot) = (chain[0], chain[1]);
    let next = |keys: &str, kind: Kind, current: Option<&Record>| Link {
        suite: SUITE_ED25519,
        kind,
        generation: current.map_or(0, |c| c.link.generation + 1),
        prev: enroll::next_prev(&label, current),
        discovery_key: discovery_key(keys),
        enroll_key: enroll_pub(keys),
    };
    let mut out = Vec::new();
    let mut case = |name: &str,
                    current: Option<usize>,
                    link: Value,
                    lbl: &[u8; 32],
                    sig: [u8; 64],
                    expected: &str| {
        out.push(json!({
            "name": name, "current": current, "label": h(lbl), "link": link, "sig": h(&sig),
            "expected": expected,
        }));
    };

    let l = next("gen1", Kind::Rotate, Some(&root));
    case(
        "rotation_signed_by_new_key",
        Some(0),
        link_json(&l),
        &label,
        sign("gen1", &label, &l),
        "bad_signature",
    );

    let mut l = next("gen1", Kind::Rotate, Some(&root));
    l.prev = [0; 32];
    case(
        "wrong_prev",
        Some(0),
        link_json(&l),
        &label,
        sign("gen0", &label, &l),
        "wrong_prev",
    );

    let mut l = next("gen1", Kind::Rotate, Some(&root));
    l.generation = 2;
    case(
        "generation_skips",
        Some(0),
        link_json(&l),
        &label,
        sign("gen0", &label, &l),
        "wrong_generation",
    );

    let l = next("gen1", Kind::Root, Some(&root));
    case(
        "root_over_an_existing_record",
        Some(0),
        link_json(&l),
        &label,
        sign("gen1", &label, &l),
        "kind_mismatch",
    );

    let l = next("gen0", Kind::Rotate, None);
    case(
        "rotation_without_a_record",
        None,
        link_json(&l),
        &label,
        sign("gen0", &label, &l),
        "kind_mismatch",
    );

    let l = next("gen0", Kind::Reroot, None);
    case(
        "reroot_without_a_record",
        None,
        link_json(&l),
        &label,
        sign("gen0", &label, &l),
        "kind_mismatch",
    );

    // Signed over the other number's label, presented for this number.
    let other = label_of(OTHER);
    let l = next("gen0", Kind::Root, None);
    case(
        "another_numbers_label",
        None,
        link_json(&l),
        &label,
        sign("gen0", &other, &l),
        "bad_signature",
    );

    let l = next("gen0", Kind::Root, None);
    let msg = enroll::message(&label, &l);
    case(
        "non_canonical_s",
        None,
        link_json(&l),
        &label,
        non_canonical_s(&sign("gen0", &label, &l)),
        "bad_signature",
    );
    case(
        "r_with_order_4_component",
        None,
        link_json(&l),
        &label,
        torsion_r_signature("gen0", &msg),
        "bad_signature",
    );
    case(
        "small_order_r",
        None,
        link_json(&l),
        &label,
        identity_r_signature("gen0", &msg),
        "bad_signature",
    );

    let mut l = next("gen0", Kind::Root, None);
    l.enroll_key = non_canonical_key();
    case(
        "non_canonical_enroll_key",
        None,
        link_json(&l),
        &label,
        [0u8; 64],
        "invalid_enroll_key",
    );

    let mut l = next("gen0", Kind::Root, None);
    l.enroll_key = [0; 32];
    l.enroll_key[0] = 1; // the identity: small order
    case(
        "small_order_enroll_key",
        None,
        link_json(&l),
        &label,
        [0u8; 64],
        "invalid_enroll_key",
    );

    let mut l = next("gen0", Kind::Root, None);
    l.discovery_key = [0; 32];
    case(
        "identity_discovery_key",
        None,
        link_json(&l),
        &label,
        [0u8; 64],
        "invalid_discovery_key",
    );

    let l = next("gen0", Kind::Root, None);
    let mut v = link_json(&l);
    v["kind"] = json!(4);
    case(
        "unknown_kind",
        None,
        v,
        &label,
        [0u8; 64],
        "unsupported_kind",
    );
    let mut v = link_json(&l);
    v["suite"] = json!(2);
    case(
        "unknown_suite",
        None,
        v,
        &label,
        [0u8; 64],
        "unsupported_suite",
    );

    // A rotation must name generation 1's record, not the root's.
    let mut l = next("gen2", Kind::Rotate, Some(&rot));
    l.prev = enroll::record_hash(&label, &root);
    case(
        "prev_names_an_older_record",
        Some(1),
        link_json(&l),
        &label,
        sign("gen1", &label, &l),
        "wrong_prev",
    );
    out
}

fn generate() -> String {
    let log = oprf::log_server(&SEED).unwrap();
    let labels: Vec<Value> = [NUMBER, OTHER, "+12", "+9"]
        .iter()
        .map(|n| {
            let out = oprf::evaluate(&log, n).unwrap();
            json!({"e164": n, "out_log": h(&out.0), "label": h(&enroll::label(&out))})
        })
        .collect();
    let label = label_of(NUMBER);
    let records: Vec<Value> = build_chain()
        .iter()
        .zip(&CHAIN)
        .map(|(r, g)| {
            json!({
                "name": g.name, "link": link_json(&r.link),
                "enroll_seed": h(&enroll_seed(g.keys)), "signer_seed": h(&enroll_seed(g.signer)),
                "msg": h(&enroll::message(&label, &r.link)), "sig": h(&r.sig),
                "record_hash": h(&enroll::record_hash(&label, r)),
                "grant_pk": (g.kind != Kind::Rotate).then(|| h(&enroll::grant_commitment(SUITE_ED25519, &r.link.discovery_key, &r.link.enroll_key))),
            })
        })
        .collect();
    let commitments: Vec<Value> = [("gen0", "gen0"), ("gen0", "gen1")]
        .iter()
        .map(|(x, e)| {
            let (d, k) = (discovery_key(x), enroll_pub(e));
            json!({"suite": 1, "discovery_key": h(&d), "enroll_key": h(&k),
                   "pk": h(&enroll::grant_commitment(1, &d, &k))})
        })
        .collect();
    let v = json!({
        "corpus": "mcd-l1-enroll",
        "version": 1,
        "spec": "docs/03-l1-artifact-formats.md section 7",
        "note": "Test seeds and keys are public: SHA-256 or SHA-512 of a label. Never use them outside tests.",
        "seed": h(&SEED),
        "log_public_key": h(&oprf::public_key(&log)),
        "labels": labels,
        "grant_commitments": commitments,
        "chain": {"e164": NUMBER, "label": h(&label), "records": records},
        "rejected": rejected(),
    });
    serde_json::to_string_pretty(&v).unwrap() + "\n"
}

#[test]
fn test_generated_corpus_matches_the_file() {
    let fresh = generate();
    if std::env::var_os("MCD_REGENERATE_VECTORS").is_some() {
        std::fs::write(PATH, &fresh).unwrap();
    }
    let on_disk = std::fs::read_to_string(PATH).expect("harness/vectors/enroll-kat.json exists");
    assert!(
        on_disk == fresh,
        "enroll-kat.json differs from mcd-core. Never edit an expected value in place (harness/vectors/README.md)"
    );
}

fn file() -> Value {
    serde_json::from_str(&std::fs::read_to_string(PATH).unwrap()).unwrap()
}

#[test]
fn test_file_labels() {
    let c = file();
    let seed: [u8; 32] = arr(&c["seed"]);
    let log = oprf::log_server(&seed).unwrap();
    assert_eq!(oprf::public_key(&log), arr::<32>(&c["log_public_key"]));
    for l in c["labels"].as_array().unwrap() {
        let out = oprf::evaluate(&log, l["e164"].as_str().unwrap()).unwrap();
        assert_eq!(out.0, arr::<64>(&l["out_log"]));
        assert_eq!(enroll::label(&out), arr::<32>(&l["label"]));
    }
}

#[test]
fn test_file_chain_verifies_and_reproduces() {
    let c = file();
    let label: [u8; 32] = arr(&c["chain"]["label"]);
    let mut current: Option<Record> = None;
    for r in c["chain"]["records"].as_array().unwrap() {
        let link = link_from(&r["link"]).unwrap();
        let msg = enroll::message(&label, &link);
        assert_eq!(msg.to_vec(), bytes(&r["msg"]));
        // Ed25519 is deterministic, so the signature is reproducible from the signer's seed.
        let sig = SigningKey::from_bytes(&arr(&r["signer_seed"]))
            .sign(&msg)
            .to_bytes();
        assert_eq!(sig, arr::<64>(&r["sig"]));
        assert_eq!(
            SigningKey::from_bytes(&arr(&r["enroll_seed"]))
                .verifying_key()
                .to_bytes(),
            link.enroll_key
        );
        assert_eq!(
            enroll::check_link(&label, current.as_ref(), &link, &sig),
            Ok(())
        );
        let rec = Record { link, sig };
        assert_eq!(
            enroll::record_hash(&label, &rec),
            arr::<32>(&r["record_hash"])
        );
        if let Some(pk) = r["grant_pk"].as_str() {
            let got = enroll::grant_commitment(link.suite, &link.discovery_key, &link.enroll_key);
            assert_eq!(h(&got), pk);
        }
        current = Some(rec);
    }
    for g in c["grant_commitments"].as_array().unwrap() {
        let got = enroll::grant_commitment(
            g["suite"].as_u64().unwrap() as u8,
            &arr(&g["discovery_key"]),
            &arr(&g["enroll_key"]),
        );
        assert_eq!(got, arr::<32>(&g["pk"]));
    }
    let gc = c["grant_commitments"].as_array().unwrap();
    assert_ne!(
        gc[0]["pk"], gc[1]["pk"],
        "the commitment covers the enroll key"
    );
}

#[test]
fn test_file_rejected_records() {
    let c = file();
    let label: [u8; 32] = arr(&c["chain"]["label"]);
    let records: Vec<Record> = c["chain"]["records"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| Record {
            link: link_from(&r["link"]).unwrap(),
            sig: arr(&r["sig"]),
        })
        .collect();
    for r in c["rejected"].as_array().unwrap() {
        let name = r["name"].as_str().unwrap();
        assert_eq!(arr::<32>(&r["label"]), label, "{name}");
        let current = r["current"].as_u64().map(|i| &records[i as usize]);
        let got = link_from(&r["link"])
            .and_then(|link| enroll::check_link(&label, current, &link, &arr(&r["sig"])));
        let err = got.expect_err(name);
        assert_eq!(error_name(&err), r["expected"].as_str().unwrap(), "{name}");
    }
}
