//! Stack doc section 8 measurements. Run in release:
//! `cargo test --release -p mcd-builder --test measure -- --ignored --nocapture`

mod common;

use std::time::Instant;

use common::*;
use mcd_builder::{
    Config, Stats, build_from_outputs, evaluate_users, place_filter, place_key_table,
};
use mcd_core::l1::oprf::OprfOutput;
use mcd_core::l1::reader::Lookup;
use rand_chacha::rand_core::RngCore;

fn random_outputs(n: usize, seed: u8) -> Vec<OprfOutput> {
    let mut r = rng(seed);
    (0..n)
        .map(|_| {
            let mut o = [0u8; 64];
            r.fill_bytes(&mut o);
            OprfOutput(o)
        })
        .collect()
}

/// Largest prefix of `outs` that places in `2^log2_m` buckets, by bisection.
fn failure_onset(outs: &[OprfOutput], log2_m: u8, key_table: bool) -> usize {
    let (mut lo, mut hi) = (0usize, outs.len());
    while lo + 1 < hi {
        let mid = (lo + hi) / 2;
        let mut s = Stats::default();
        let ok = if key_table {
            place_key_table(&outs[..mid], log2_m, &mut rng(7), &mut s).is_some()
        } else {
            place_filter(&outs[..mid], log2_m, &mut rng(7), &mut s).is_some()
        };
        if ok { lo = mid } else { hi = mid }
    }
    lo
}

#[test]
#[ignore = "measurement; run in release with --ignored --nocapture"]
fn measure_hundred_thousand() {
    let n = 100_000;
    let users = synthetic_users(n, 42);
    let mut cfg = Config::new(1, [0u8; 32], 0);
    cfg.api_endpoint = "https://l1.example.test".into();
    cfg.phone_metadata_version = "9.0.43".into();

    let t = Instant::now();
    let outs = evaluate_users(&OPRF_SEED, 0, &users).unwrap();
    let t_oprf = t.elapsed();
    let t = Instant::now();
    let a = build_from_outputs(
        &entries(&users),
        &outs,
        &public_keys(),
        &signing_key(),
        &cfg,
        &mut rng(42),
    )
    .unwrap();
    let t_place = t.elapsed();

    let fb: usize = a.filter_partitions.iter().map(Vec::len).sum();
    let kb: usize = a.key_table_partitions.iter().map(Vec::len).sum();
    println!(
        "users {n}, log2_m {}, load {:.4}",
        a.stats.log2_m,
        a.stats.load()
    );
    println!(
        "filter {fb} B in {} partitions = {:.2} B/user",
        a.filter_partitions.len(),
        fb as f64 / n as f64
    );
    println!(
        "key table {kb} B in {} partitions = {:.2} B/user",
        a.key_table_partitions.len(),
        kb as f64 / n as f64
    );
    println!("manifest {} B", a.manifest.len());
    println!(
        "OPRF evaluation {:?} ({:.1} us/user), placement+seal+sign {:?}",
        t_oprf,
        t_oprf.as_secs_f64() * 1e6 / n as f64,
        t_place
    );
    println!("{:?}", a.stats);

    let d = open(&a);

    // FPP on the built filter: the expected number of occupied slots across a random query's two
    // buckets, over 2^32. Exact for uniform tags, so it needs no 2^30 lookups to observe.
    let queries = random_outputs(2_000_000, 1);
    let occupied: u64 = queries
        .iter()
        .map(|q| {
            let (i1, i2, _) = mcd_core::l1::filter::locate(q, d.log2_m());
            let count = |i: u64| {
                d.filter_bucket(i)
                    .chunks(4)
                    .filter(|t| *t != [0u8; 4])
                    .count() as u64
            };
            if i1 == i2 {
                count(i1)
            } else {
                count(i1) + count(i2)
            }
        })
        .sum();
    let fpp = occupied as f64 / queries.len() as f64 / 2f64.powi(32);
    let hits = queries.iter().filter(|q| d.contains(q)).count();
    println!(
        "FPP from occupancy {:.3e} = 2^{:.2}; direct: {hits} hits in {} random lookups",
        fpp,
        fpp.log2(),
        queries.len()
    );
    println!(
        "FPP at a full 0.9 load would be {:.3e} = 2^{:.2}",
        6.0 * 0.9 / 2f64.powi(32),
        (6.0 * 0.9 / 2f64.powi(32)).log2()
    );

    // Trial decryption for a 500-contact address book.
    for (label, members) in [
        ("500 members", 500usize),
        ("50 members + 450 non-members", 50),
    ] {
        let mut book: Vec<OprfOutput> = outs[..members].to_vec();
        book.extend(random_outputs(500 - members, 2));
        let reps = 200;
        let t = Instant::now();
        let mut resolved = 0;
        for _ in 0..reps {
            resolved = book
                .iter()
                .filter(|o| matches!(d.lookup(o), Lookup::Resolved(_)))
                .count();
        }
        let per_book = t.elapsed() / reps;
        assert_eq!(resolved, members);
        println!("lookup of a 500-contact book ({label}): {per_book:?}");
    }
    println!(
        "unresolvable baseline per 500 non-member contacts: {:.3e}",
        500.0 * fpp
    );

    // Where a member's lookup time goes.
    use mcd_core::l1::key_table;
    let reps = 20_000u32;
    let o = &outs[0];
    let key = key_table::record_key(o, 1);
    let filler = [0x5Au8; key_table::RECORD_LEN];
    let pk = users[0].pubkey;
    let time = |f: &dyn Fn()| {
        let t = Instant::now();
        for _ in 0..reps {
            f();
        }
        t.elapsed() / reps
    };
    println!(
        "record_key (HKDF) {:?}",
        time(&|| {
            std::hint::black_box(key_table::record_key(std::hint::black_box(o), 1));
        })
    );
    println!(
        "one failed AEAD open {:?}",
        time(&|| {
            std::hint::black_box(key_table::open(&key, std::hint::black_box(&filler)));
        })
    );
    println!(
        "pubkey validation (ristretto decode) {:?}",
        time(&|| {
            std::hint::black_box(key_table::validate_pubkey(std::hint::black_box(&pk))).ok();
        })
    );
}

#[test]
#[ignore = "measurement; run in release with --ignored --nocapture"]
fn measure_failure_onset() {
    for log2_m in [12u8, 16, 17] {
        let slots = 3usize << log2_m;
        for (name, kt) in [("filter", false), ("key table", true)] {
            let loads: Vec<f64> = (0..5)
                .map(|s| {
                    failure_onset(&random_outputs(slots, 10 + s), log2_m, kt) as f64 / slots as f64
                })
                .collect();
            let min = loads.iter().cloned().fold(1.0, f64::min);
            let max = loads.iter().cloned().fold(0.0, f64::max);
            println!(
                "{name} 2^{log2_m} buckets: first failure at load {min:.4} to {max:.4} over 5 seeds"
            );
        }
    }
}
