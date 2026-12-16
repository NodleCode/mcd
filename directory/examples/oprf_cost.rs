//! Batch OPRF cost for a 500-element request (stack doc section 8):
//! `cargo run --release -p mcd-directory --example oprf_cost`.
//!
//! Times the server side of one request: deserializing the blinded elements and the batched
//! evaluation with its DLEQ proof. Phase 2 adds a second batch under `k_log` (architecture 4.1),
//! which costs the same again.

use std::time::Instant;

use voprf::{BlindedElement, Ristretto255, VoprfClient};

const N: usize = 500;
const RUNS: usize = 20;

fn main() {
    let mut rng = rand_core::OsRng;
    let server = mcd_core::l1::oprf::epoch_server(&[7u8; 32], 0).expect("key derives");
    let wire: Vec<Vec<u8>> = (0..N)
        .map(|i| {
            let input = mcd_core::l1::oprf::oprf_input(&format!("+1415555{i:04}")).expect("valid");
            VoprfClient::<Ristretto255>::blind(&input, &mut rng)
                .expect("blinds")
                .message
                .serialize()
                .to_vec()
        })
        .collect();

    let mut times = Vec::with_capacity(RUNS);
    for _ in 0..RUNS {
        let t = Instant::now();
        let elements: Vec<BlindedElement<Ristretto255>> = wire
            .iter()
            .map(|b| BlindedElement::deserialize(b).expect("valid element"))
            .collect();
        let out = server
            .batch_blind_evaluate(&mut rng, &elements)
            .expect("evaluates");
        assert_eq!(out.messages.len(), N);
        times.push(t.elapsed());
    }
    times.sort();
    let median = times[RUNS / 2];
    println!(
        "{N} elements: median {:.2} ms, min {:.2} ms, max {:.2} ms over {RUNS} runs ({:.1} us per element)",
        median.as_secs_f64() * 1e3,
        times[0].as_secs_f64() * 1e3,
        times[RUNS - 1].as_secs_f64() * 1e3,
        median.as_secs_f64() * 1e6 / N as f64,
    );
}
