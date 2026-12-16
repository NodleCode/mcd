//! An in-memory model of the frozen rendezvous `v1` (architecture section 5.2, table at its end).
//!
//! It keeps the semantics a client can observe, and nothing else: `sync` validates the body,
//! replaces the caller's whole side, then reads the peer side in the same step; `drop` removes the
//! caller's side and leaves no tombstone; every write lives `V1_TTL_SECS` from the moment it is
//! stored. There is no bare read. It takes `idx` as the wire's 64 lowercase hex characters so the
//! model can later be swapped for an HTTP client of the real routes.

use std::collections::HashMap;

use mcd_core::l2::envelope::ENVELOPE_LEN;

/// `V1_IDX_BYTES`.
pub const V1_IDX_BYTES: usize = 32;
/// `V1_SLOT_QUOTA`: envelopes per side, and the most one `sync` may carry.
pub const V1_SLOT_QUOTA: usize = 1;
/// `V1_TTL_SECS`: one TTL for every `v1` record.
pub const V1_TTL_SECS: u64 = 604_800;

/// Why the rendezvous refused a request. The real routes answer `400`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Rejected {
    #[error("idx is not {} lowercase hex characters", 2 * V1_IDX_BYTES)]
    Idx,
    #[error("side is not 0 or 1")]
    Side,
    /// No envelopes would be a bare read, more than `V1_SLOT_QUOTA` exceeds the slot.
    #[error("sync carries no envelope or more than the slot quota")]
    EnvelopeCount,
    #[error("envelope is not {ENVELOPE_LEN} octets")]
    EnvelopeLen,
}

struct Record {
    envelopes: Vec<Vec<u8>>,
    expires_at: u64,
}

/// Live records at one instant.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Occupancy {
    /// `(idx, side)` records.
    pub records: usize,
    /// Indexes with at least one side.
    pub indexes: usize,
}

/// The store, keyed by `idx`, one optional record per side.
#[derive(Default)]
pub struct Rendezvous {
    pairs: HashMap<[u8; V1_IDX_BYTES], [Option<Record>; 2]>,
}

/// Parses the canonical spelling only: uppercase and any other length are rejected, not normalised.
fn parse_idx(hex: &str) -> Result<[u8; V1_IDX_BYTES], Rejected> {
    let b = hex.as_bytes();
    if b.len() != 2 * V1_IDX_BYTES {
        return Err(Rejected::Idx);
    }
    let nibble = |c: u8| match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(Rejected::Idx),
    };
    let mut idx = [0u8; V1_IDX_BYTES];
    for (o, pair) in idx.iter_mut().zip(b.chunks_exact(2)) {
        *o = (nibble(pair[0])? << 4) | nibble(pair[1])?;
    }
    Ok(idx)
}

fn parse_side(side: u8) -> Result<usize, Rejected> {
    if side > 1 {
        return Err(Rejected::Side);
    }
    Ok(usize::from(side))
}

fn live(r: &Option<Record>, now: u64) -> bool {
    r.as_ref().is_some_and(|r| r.expires_at > now)
}

impl Rendezvous {
    pub fn new() -> Self {
        Self::default()
    }

    /// `POST /v1/sync`: replace `(idx, side)` with `envelopes`, then return the peer side's
    /// envelopes, or none.
    pub fn sync(
        &mut self,
        now: u64,
        idx: &str,
        side: u8,
        envelopes: &[&[u8]],
    ) -> Result<Vec<Vec<u8>>, Rejected> {
        let idx = parse_idx(idx)?;
        let side = parse_side(side)?;
        if envelopes.is_empty() || envelopes.len() > V1_SLOT_QUOTA {
            return Err(Rejected::EnvelopeCount);
        }
        if envelopes.iter().any(|e| e.len() != ENVELOPE_LEN) {
            return Err(Rejected::EnvelopeLen);
        }
        let sides = self.pairs.entry(idx).or_default();
        sides[side] = Some(Record {
            envelopes: envelopes.iter().map(|e| e.to_vec()).collect(),
            expires_at: now + V1_TTL_SECS,
        });
        let peer = &mut sides[1 - side];
        if !live(peer, now) {
            *peer = None;
            return Ok(Vec::new());
        }
        Ok(peer
            .as_ref()
            .map(|r| r.envelopes.clone())
            .unwrap_or_default())
    }

    /// `POST /v1/drop`: remove `(idx, side)`, and the index with it once both sides are gone.
    pub fn drop_side(&mut self, idx: &str, side: u8) -> Result<(), Rejected> {
        let idx = parse_idx(idx)?;
        let side = parse_side(side)?;
        if let Some(sides) = self.pairs.get_mut(&idx) {
            sides[side] = None;
            if sides.iter().all(Option::is_none) {
                self.pairs.remove(&idx);
            }
        }
        Ok(())
    }

    /// Removes every record whose TTL has run out by `now`, as Redis expiry would.
    pub fn expire(&mut self, now: u64) {
        self.pairs.retain(|_, sides| {
            for s in sides.iter_mut() {
                if !live(s, now) {
                    *s = None;
                }
            }
            sides.iter().any(Option::is_some)
        });
    }

    /// Drops every record at once, standing in for a Memorystore loss without persistence
    /// (architecture section 5.4). Nothing tells a client: the next `sync` just reads an empty
    /// peer side.
    pub fn flush(&mut self) {
        self.pairs.clear();
    }

    /// Live records and indexes at `now`.
    pub fn occupancy(&self, now: u64) -> Occupancy {
        self.pairs.values().fold(Occupancy::default(), |mut o, s| {
            let n = s.iter().filter(|r| live(r, now)).count();
            o.records += n;
            o.indexes += usize::from(n > 0);
            o
        })
    }

    /// Whether `(idx, side)` holds a live record. An inspection hook for the sim's assertions,
    /// which the real service does not offer: there is no bare read on the wire.
    pub fn holds(&self, now: u64, idx: &[u8; V1_IDX_BYTES], side: u8) -> bool {
        self.pairs
            .get(idx)
            .is_some_and(|s| live(&s[usize::from(side & 1)], now))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const IDX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn env(fill: u8) -> Vec<u8> {
        vec![fill; ENVELOPE_LEN]
    }

    #[test]
    fn test_first_sync_is_empty_and_second_side_reads_the_first() {
        let mut r = Rendezvous::new();
        assert_eq!(r.sync(0, IDX, 0, &[&env(1)]), Ok(vec![]));
        assert_eq!(r.sync(1, IDX, 1, &[&env(2)]), Ok(vec![env(1)]));
        assert_eq!(r.sync(2, IDX, 0, &[&env(3)]), Ok(vec![env(2)]));
        assert_eq!(
            r.occupancy(2),
            Occupancy {
                records: 2,
                indexes: 1
            }
        );
    }

    #[test]
    fn test_sync_replaces_the_whole_side() {
        let mut r = Rendezvous::new();
        r.sync(0, IDX, 0, &[&env(1)]).unwrap();
        r.sync(0, IDX, 0, &[&env(4)]).unwrap();
        assert_eq!(r.sync(0, IDX, 1, &[&env(2)]), Ok(vec![env(4)]));
    }

    #[test]
    fn test_wire_validation() {
        let mut r = Rendezvous::new();
        let e = env(1);
        assert_eq!(r.sync(0, IDX, 0, &[]), Err(Rejected::EnvelopeCount));
        assert_eq!(r.sync(0, IDX, 0, &[&e, &e]), Err(Rejected::EnvelopeCount));
        assert_eq!(r.sync(0, IDX, 0, &[&e[..255]]), Err(Rejected::EnvelopeLen));
        assert_eq!(r.sync(0, IDX, 2, &[&e]), Err(Rejected::Side));
        assert_eq!(r.drop_side(IDX, 2), Err(Rejected::Side));
        for bad in [&IDX[..62], &IDX.to_uppercase(), &IDX.replace('0', "g")] {
            assert_eq!(r.sync(0, bad, 0, &[&e]), Err(Rejected::Idx));
            assert_eq!(r.drop_side(bad, 0), Err(Rejected::Idx));
        }
        assert_eq!(r.occupancy(0), Occupancy::default());
    }

    #[test]
    fn test_drop_removes_the_side_and_then_the_index() {
        let mut r = Rendezvous::new();
        r.sync(0, IDX, 0, &[&env(1)]).unwrap();
        r.sync(0, IDX, 1, &[&env(2)]).unwrap();
        r.drop_side(IDX, 1).unwrap();
        assert_eq!(r.sync(1, IDX, 0, &[&env(1)]), Ok(vec![]));
        r.drop_side(IDX, 0).unwrap();
        assert!(r.pairs.is_empty());
        // Dropping what is not there is not an error.
        r.drop_side(IDX, 0).unwrap();
    }

    #[test]
    fn test_flush_empties_the_store() {
        let mut r = Rendezvous::new();
        r.sync(0, IDX, 0, &[&env(1)]).unwrap();
        r.sync(0, IDX, 1, &[&env(2)]).unwrap();
        r.flush();
        assert_eq!(r.occupancy(0), Occupancy::default());
        assert_eq!(r.sync(1, IDX, 1, &[&env(2)]), Ok(vec![]));
    }

    #[test]
    fn test_ttl_expires_records() {
        let mut r = Rendezvous::new();
        let idx = parse_idx(IDX).unwrap();
        r.sync(0, IDX, 0, &[&env(1)]).unwrap();
        assert!(r.holds(V1_TTL_SECS - 1, &idx, 0));
        assert!(!r.holds(V1_TTL_SECS, &idx, 0));
        // An expired peer side reads as empty.
        assert_eq!(r.sync(V1_TTL_SECS, IDX, 1, &[&env(2)]), Ok(vec![]));
        r.expire(2 * V1_TTL_SECS);
        assert!(r.pairs.is_empty());
        r.sync(0, IDX, 0, &[&env(1)]).unwrap();
        r.expire(1);
        assert_eq!(r.occupancy(1).records, 1);
    }
}
