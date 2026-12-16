//! Seeded synthetic users: numbers, discovery keys, attestation tiers and address books.

use std::collections::{BTreeSet, HashMap, HashSet};

use mcd_core::l1::key_table::Entry;
use mcd_core::l2::derive::PrivateKey;
use rand_chacha::ChaCha20Rng;
use rand_chacha::rand_core::RngCore;

/// trust-relay attestation cohorts, in the order of architecture section 8.1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Tier {
    Unattested,
    Basic,
    Device,
    Strong,
}

impl Tier {
    pub const ALL: [Tier; 4] = [Tier::Unattested, Tier::Basic, Tier::Device, Tier::Strong];

    /// Daily `mcd:oprf` limit, in evaluated elements (architecture section 8.1).
    pub fn daily_limit(self) -> usize {
        match self {
            Tier::Unattested => 5,
            Tier::Basic => 10,
            Tier::Device => 100,
            Tier::Strong => 500,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Tier::Unattested => "unattested",
            Tier::Basic => "basic",
            Tier::Device => "device",
            Tier::Strong => "strong",
        }
    }
}

/// One registered user. Never formatted with its number or key.
pub struct User {
    pub e164: String,
    pub key: PrivateKey,
    pub entry: Entry,
    pub tier: Tier,
    /// The address book as the client holds it: canonical numbers, registered or not, in the
    /// order the client evaluates them.
    pub book: Vec<String>,
    /// Connection material sealed into every envelope, standing in for an XMTP address.
    pub connection: Vec<u8>,
}

impl core::fmt::Debug for User {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("User")
            .field("tier", &self.tier)
            .field("book_len", &self.book.len())
            .finish_non_exhaustive()
    }
}

/// How the population is drawn.
#[derive(Debug, Clone, PartialEq)]
pub struct Shape {
    pub users: usize,
    /// Registered contacts each user picks before reciprocation.
    pub contacts: usize,
    /// Probability that a picked contact lists the picker back.
    pub mutual: f64,
    /// Unregistered numbers in each book.
    pub unregistered: usize,
    /// Relative weights of `Tier::ALL`.
    pub tier_weights: [u32; 4],
}

/// The users, and the ground truth the sim checks clients against. Clients see only their own
/// `User`, the directory and the rendezvous.
#[derive(Debug)]
pub struct Population {
    pub users: Vec<User>,
    /// Registered contacts of each user, by user index.
    pub lists: Vec<BTreeSet<usize>>,
    by_number: HashMap<String, usize>,
}

/// A uniform draw in `[0, 1)`.
pub fn unit(rng: &mut ChaCha20Rng) -> f64 {
    (rng.next_u64() >> 11) as f64 / (1u64 << 53) as f64
}

/// A uniform draw in `[0, n)`. `n` must be positive. The modulo bias is irrelevant at these sizes.
pub fn below(rng: &mut ChaCha20Rng, n: usize) -> usize {
    (rng.next_u64() % n as u64) as usize
}

fn shuffle<T>(rng: &mut ChaCha20Rng, v: &mut [T]) {
    for i in (1..v.len()).rev() {
        v.swap(i, below(rng, i + 1));
    }
}

/// A canonical, non-zero scalar: clearing the top four bits puts it below 2^252 < ℓ.
fn private_key(rng: &mut ChaCha20Rng) -> PrivateKey {
    loop {
        let mut b = [0u8; 32];
        rng.fill_bytes(&mut b);
        b[31] &= 0x0f;
        if let Ok(k) = PrivateKey::from_bytes(b) {
            return k;
        }
    }
}

fn distinct_numbers(rng: &mut ChaCha20Rng, prefix: &str, n: usize) -> Vec<String> {
    let mut seen = HashSet::with_capacity(n);
    let mut out = Vec::with_capacity(n);
    while out.len() < n {
        let e164 = format!("{prefix}{:010}", rng.next_u64() % 10_000_000_000);
        if seen.insert(e164.clone()) {
            out.push(e164);
        }
    }
    out
}

fn tier(rng: &mut ChaCha20Rng, weights: &[u32; 4]) -> Tier {
    let total: u32 = weights.iter().sum();
    if total == 0 {
        return Tier::Strong;
    }
    let mut r = (rng.next_u32() % total) as i64;
    for (t, w) in Tier::ALL.iter().zip(weights) {
        r -= i64::from(*w);
        if r < 0 {
            return *t;
        }
    }
    Tier::Strong
}

impl Population {
    pub fn generate(shape: &Shape, rng: &mut ChaCha20Rng) -> Self {
        let n = shape.users;
        // Registered users are +1 numbers and unregistered contacts +44, so the two never collide.
        let numbers = distinct_numbers(rng, "+1", n);
        let pool = distinct_numbers(rng, "+44", n.max(shape.unregistered).max(1));

        let mut lists = vec![BTreeSet::new(); n];
        let picks = shape.contacts.min(n.saturating_sub(1));
        for u in 0..n {
            let mut chosen = BTreeSet::new();
            while chosen.len() < picks {
                let v = below(rng, n);
                if v != u {
                    chosen.insert(v);
                }
            }
            for v in chosen {
                lists[u].insert(v);
                if unit(rng) < shape.mutual {
                    lists[v].insert(u);
                }
            }
        }

        let users = (0..n)
            .map(|u| {
                let key = private_key(rng);
                let entry = Entry {
                    pubkey: key.public_key(),
                    generation: rng.next_u32() % 4,
                };
                let mut book: Vec<String> = lists[u].iter().map(|&v| numbers[v].clone()).collect();
                let mut extra = BTreeSet::new();
                while extra.len() < shape.unregistered {
                    extra.insert(below(rng, pool.len()));
                }
                book.extend(extra.into_iter().map(|i| pool[i].clone()));
                shuffle(rng, &mut book);
                User {
                    e164: numbers[u].clone(),
                    key,
                    entry,
                    tier: tier(rng, &shape.tier_weights),
                    book,
                    connection: format!("xmtp:sim:{u}").into_bytes(),
                }
            })
            .collect();

        let by_number = numbers
            .into_iter()
            .enumerate()
            .map(|(i, e)| (e, i))
            .collect();
        Self {
            users,
            lists,
            by_number,
        }
    }

    /// The registered user holding `e164`, if any. Ground truth, never consulted by a client.
    pub fn user_of(&self, e164: &str) -> Option<usize> {
        self.by_number.get(e164).copied()
    }

    /// Whether `u` and `v` list each other.
    pub fn mutual(&self, u: usize, v: usize) -> bool {
        self.lists[u].contains(&v) && self.lists[v].contains(&u)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::rand_core::SeedableRng;

    fn shape(mutual: f64) -> Shape {
        Shape {
            users: 50,
            contacts: 6,
            mutual,
            unregistered: 3,
            tier_weights: [1, 1, 1, 1],
        }
    }

    #[test]
    fn test_books_follow_the_shape() {
        let p = Population::generate(&shape(1.0), &mut ChaCha20Rng::seed_from_u64(1));
        for (u, user) in p.users.iter().enumerate() {
            assert!(p.lists[u].len() >= 6);
            assert_eq!(user.book.len(), p.lists[u].len() + 3);
            assert!(!p.lists[u].contains(&u));
            for &v in &p.lists[u] {
                // Every pick is reciprocated at mutual = 1.
                assert!(p.mutual(u, v));
                assert_eq!(p.user_of(&p.users[v].e164), Some(v));
            }
            let unregistered = user.book.iter().filter(|e| e.starts_with("+44")).count();
            assert_eq!(unregistered, 3);
            assert!(
                user.book
                    .iter()
                    .all(|e| e.starts_with("+44") || p.user_of(e).is_some())
            );
        }
        assert_eq!(p.user_of("+440000000000"), None);
        assert!(!format!("{:?}", p.users[0]).contains('+'));
    }

    #[test]
    fn test_no_reciprocation_at_mutual_zero_is_rare() {
        let p = Population::generate(&shape(0.0), &mut ChaCha20Rng::seed_from_u64(2));
        let mutual = (0..50)
            .flat_map(|u| p.lists[u].iter().map(move |&v| (u, v)))
            .filter(|&(u, v)| p.mutual(u, v))
            .count();
        // Only independent picks can be mutual: about 50 * 6 * 6 / 49 directed edges.
        assert!(mutual < 60, "{mutual}");
    }

    #[test]
    fn test_tiers_and_limits() {
        let mut rng = ChaCha20Rng::seed_from_u64(3);
        assert_eq!(tier(&mut rng, &[0, 0, 0, 0]), Tier::Strong);
        assert_eq!(tier(&mut rng, &[0, 5, 0, 0]), Tier::Basic);
        let limits: Vec<_> = Tier::ALL.iter().map(|t| t.daily_limit()).collect();
        assert_eq!(limits, [5, 10, 100, 500]);
        let names: Vec<_> = Tier::ALL.iter().map(|t| t.name()).collect();
        assert_eq!(names, ["unattested", "basic", "device", "strong"]);
    }

    #[test]
    fn test_a_single_user_has_an_empty_registered_book() {
        let mut s = shape(0.5);
        s.users = 1;
        let p = Population::generate(&s, &mut ChaCha20Rng::seed_from_u64(4));
        assert!(p.lists[0].is_empty());
        assert_eq!(p.users[0].book.len(), 3);
    }
}
