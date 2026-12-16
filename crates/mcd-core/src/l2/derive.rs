//! Inputs, shared secret, pair ordering and the HKDF derivations (spec sections 1 to 4).

use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::IsIdentity;
use hkdf::Hkdf;
use sha2::Sha256;

use super::{Error, Result};
use crate::l1::key_table::Entry;
use crate::l1::oprf::validate_e164;

const CTX_DOMAIN: &[u8] = b"nodle/mcd/l2/v1";
const IDX_LABEL: &[u8] = b"nodle/mcd/l2/v1/idx";
const ENV0_LABEL: &[u8] = b"nodle/mcd/l2/v1/env0";
const ENV1_LABEL: &[u8] = b"nodle/mcd/l2/v1/env1";

/// A validated discovery private key: canonical, non-zero. Never formatted.
#[derive(Clone)]
pub struct PrivateKey(Scalar);

impl core::fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("PrivateKey(..)")
    }
}

impl PrivateKey {
    /// Accepts 32 little-endian octets only if they are a canonical scalar (`< ℓ`) and not zero.
    pub fn from_bytes(bytes: [u8; 32]) -> Result<Self> {
        let s = Option::<Scalar>::from(Scalar::from_canonical_bytes(bytes))
            .ok_or(Error::InvalidPrivateKey)?;
        if s == Scalar::ZERO {
            return Err(Error::InvalidPrivateKey);
        }
        Ok(Self(s))
    }

    /// `x · B`, compressed.
    pub fn public_key(&self) -> [u8; 32] {
        RistrettoPoint::mul_base(&self.0).compress().to_bytes()
    }
}

/// One side of a pair as published: canonical number, public key and generation. Never formatted:
/// the number and the discovery key are both on the "Never log" list (AGENTS.md).
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Party<'a> {
    pub e164: &'a str,
    pub record: Entry,
}

impl core::fmt::Debug for Party<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Party(..)")
    }
}

/// Which half of the pair a client is: 0 for `lo`, 1 for `hi`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Side {
    Lo = 0,
    Hi = 1,
}

impl Side {
    pub fn peer(self) -> Side {
        match self {
            Side::Lo => Side::Hi,
            Side::Hi => Side::Lo,
        }
    }
}

/// Decodes a public key, rejecting non-canonical encodings and the identity (rule 3).
fn decode_pubkey(pubkey: &[u8; 32]) -> Result<RistrettoPoint> {
    match CompressedRistretto(*pubkey).decompress() {
        Some(p) if !p.is_identity() => Ok(p),
        _ => Err(Error::InvalidPublicKey),
    }
}

/// Validates every input field of a party (spec section 1).
pub fn validate_party(p: &Party<'_>) -> Result<()> {
    validate_e164(p.e164).map_err(|_| Error::InvalidE164)?;
    decode_pubkey(&p.record.pubkey).map(|_| ())
}

/// `S = x · peer_pub`, canonical encoding. Rejects an invalid peer key and an identity result.
pub fn shared_secret(x: &PrivateKey, peer_pub: &[u8; 32]) -> Result<[u8; 32]> {
    let s = x.0 * decode_pubkey(peer_pub)?;
    if s.is_identity() {
        return Err(Error::IdentitySharedSecret);
    }
    Ok(s.compress().to_bytes())
}

/// Orders two parties byte-wise over their E.164 strings, `+` included (rule 2).
pub fn order<'a>(a: Party<'a>, b: Party<'a>) -> (Party<'a>, Party<'a>) {
    if a.e164.as_bytes() <= b.e164.as_bytes() {
        (a, b)
    } else {
        (b, a)
    }
}

/// `"nodle/mcd/l2/v1" || lp(lo) || lp(hi) || lo_pub || hi_pub || u32(gen_lo) || u32(gen_hi)`.
/// Expects validated parties, whose numbers are at most 16 octets.
pub fn ctx(lo: &Party<'_>, hi: &Party<'_>) -> Vec<u8> {
    let mut c = Vec::with_capacity(CTX_DOMAIN.len() + 2 + 32 + 64 + 8);
    c.extend_from_slice(CTX_DOMAIN);
    for e in [lo.e164, hi.e164] {
        // validate_e164 caps a number at 16 octets, so the length fits a u8.
        c.push(e.len() as u8);
        c.extend_from_slice(e.as_bytes());
    }
    c.extend_from_slice(&lo.record.pubkey);
    c.extend_from_slice(&hi.record.pubkey);
    c.extend_from_slice(&lo.record.generation.to_be_bytes());
    c.extend_from_slice(&hi.record.generation.to_be_bytes());
    c
}

fn kdf(s: &[u8; 32], label: &[u8], ctx: &[u8]) -> [u8; 32] {
    let hk = Hkdf::<Sha256>::new(None, s);
    let mut out = [0u8; 32];
    // 32 octets is far below HKDF-SHA-256's 8160-octet limit.
    hk.expand_multi_info(&[label, ctx], &mut out)
        .expect("32 is a valid HKDF output length");
    out
}

/// Everything a client derives for one pair. Never formatted: `idx` must never reach a log, and
/// the keys are secrets (AGENTS.md "Never log").
#[derive(Clone, PartialEq, Eq)]
pub struct Pair {
    pub idx: [u8; 32],
    pub k_lo: [u8; 32],
    pub k_hi: [u8; 32],
    pub side: Side,
}

impl core::fmt::Debug for Pair {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Pair(..)")
    }
}

impl Pair {
    /// The key a side seals under: `k_lo` for side 0, `k_hi` for side 1.
    pub fn key(&self, side: Side) -> &[u8; 32] {
        match side {
            Side::Lo => &self.k_lo,
            Side::Hi => &self.k_hi,
        }
    }

    /// `idx` as the 64 lowercase hex characters the rendezvous accepts.
    pub fn idx_hex(&self) -> String {
        self.idx.iter().map(|b| format!("{b:02x}")).collect()
    }
}

/// Derives the pair between `own` (holding `x`) and `peer`. Validates both parties, skips a
/// self-pair with [`Error::SelfPair`], and computes `idx`, `k_lo`, `k_hi` and `own`'s side.
pub fn derive(x: &PrivateKey, own: Party<'_>, peer: Party<'_>) -> Result<Pair> {
    validate_party(&own)?;
    validate_party(&peer)?;
    if own.e164 == peer.e164 {
        return Err(Error::SelfPair);
    }
    let s = shared_secret(x, &peer.record.pubkey)?;
    let (lo, hi) = order(own, peer);
    let c = ctx(&lo, &hi);
    Ok(Pair {
        idx: kdf(&s, IDX_LABEL, &c),
        k_lo: kdf(&s, ENV0_LABEL, &c),
        k_hi: kdf(&s, ENV1_LABEL, &c),
        side: if own.e164 == lo.e164 {
            Side::Lo
        } else {
            Side::Hi
        },
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn key(n: u64) -> PrivateKey {
        PrivateKey::from_bytes(Scalar::from(n).to_bytes()).unwrap()
    }

    pub(crate) fn party<'a>(e164: &'a str, x: &PrivateKey, generation: u32) -> Party<'a> {
        Party {
            e164,
            record: Entry {
                pubkey: x.public_key(),
                generation,
            },
        }
    }

    #[test]
    fn test_private_key_rejects_zero_and_non_canonical() {
        assert_eq!(
            PrivateKey::from_bytes([0u8; 32]).unwrap_err(),
            Error::InvalidPrivateKey
        );
        assert_eq!(
            PrivateKey::from_bytes([0xFFu8; 32]).unwrap_err(),
            Error::InvalidPrivateKey
        );
        assert!(PrivateKey::from_bytes(Scalar::ONE.to_bytes()).is_ok());
        assert_eq!(format!("{:?}", key(3)), "PrivateKey(..)");
    }

    #[test]
    fn test_both_sides_derive_the_same_pair_with_opposite_sides() {
        let (a, b) = (key(7), key(11));
        let (pa, pb) = (party("+9", &a, 1), party("+12", &b, 2));
        let from_a = derive(&a, pa, pb).unwrap();
        let from_b = derive(&b, pb, pa).unwrap();
        assert_eq!(from_a.idx, from_b.idx);
        assert_eq!((from_a.k_lo, from_a.k_hi), (from_b.k_lo, from_b.k_hi));
        // "+12" sorts before "+9" byte-wise, so b is lo.
        assert_eq!((from_a.side, from_b.side), (Side::Hi, Side::Lo));
        assert_ne!(from_a.idx, from_a.k_lo);
        assert_ne!(from_a.k_lo, from_a.k_hi);
        assert_eq!(from_a.idx_hex().len(), 64);
        assert_eq!(format!("{from_a:?}"), "Pair(..)");
        assert_eq!(format!("{pa:?}"), "Party(..)");
        assert_eq!(from_a.key(Side::Lo), &from_a.k_lo);
        assert_eq!(Side::Lo.peer(), Side::Hi);
        assert_eq!(Side::Hi.peer(), Side::Lo);
    }

    #[test]
    fn test_generation_encoding_separates_1_23_from_12_3() {
        let (a, b) = (key(7), key(11));
        let p1 = derive(&a, party("+1", &a, 1), party("+2", &b, 23)).unwrap();
        let p2 = derive(&a, party("+1", &a, 12), party("+2", &b, 3)).unwrap();
        assert_ne!(p1.idx, p2.idx);
    }

    #[test]
    fn test_derive_rejects_bad_inputs_and_self_pair() {
        let (a, b) = (key(7), key(11));
        let own = party("+14155550100", &a, 0);
        assert_eq!(derive(&a, own, own).unwrap_err(), Error::SelfPair);
        let mut bad = party("+447700900123", &b, 0);
        bad.record.pubkey = [0u8; 32];
        assert_eq!(derive(&a, own, bad).unwrap_err(), Error::InvalidPublicKey);
        assert_eq!(
            derive(&a, own, party("0447700900123", &b, 0)).unwrap_err(),
            Error::InvalidE164
        );
        assert_eq!(
            shared_secret(&a, &[0u8; 32]).unwrap_err(),
            Error::InvalidPublicKey
        );
    }
}
