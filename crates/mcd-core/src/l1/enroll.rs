//! The enrollment chain (spec section 7): the `k_log` label, the signed message, the grant
//! commitment, and the rules a new generation must meet against the current one.

use curve25519_dalek::edwards::CompressedEdwardsY;
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use voprf::{Ristretto255, VoprfServer};

use super::key_table::validate_pubkey;
use super::oprf::{self, OprfOutput};
use super::{Error, Result};

/// Suite 1: Ed25519 (RFC 8032, pure).
pub const SUITE_ED25519: u8 = 1;
/// Octets in the signed message.
pub const MSG_LEN: usize = 156;
/// Octets in a suite-1 signature.
pub const SIG_LEN: usize = 64;

const MSG_LABEL: &[u8] = b"nodle/mcd/l1/v1/enroll";
const LOG_LABEL: &[u8] = b"nodle/mcd/l1/v1/log-label";
const GRANT_LABEL: &[u8] = b"nodle/mcd/l1/v1/grant";

/// How a generation was authorized.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Root = 1,
    Reroot = 2,
    Rotate = 3,
}

impl Kind {
    pub fn from_byte(b: u8) -> Result<Self> {
        match b {
            1 => Ok(Kind::Root),
            2 => Ok(Kind::Reroot),
            3 => Ok(Kind::Rotate),
            _ => Err(Error::Unsupported("enrollment kind")),
        }
    }
}

/// The signed fields of one generation, everything except `label`. Never formatted: it holds a
/// discovery key (AGENTS.md "Never log").
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Link {
    pub suite: u8,
    pub kind: Kind,
    pub generation: u32,
    pub prev: [u8; 32],
    pub discovery_key: [u8; 32],
    pub enroll_key: [u8; 32],
}

impl core::fmt::Debug for Link {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Link(..)")
    }
}

/// A generation as stored: its link and signature.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Record {
    pub link: Link,
    pub sig: [u8; SIG_LEN],
}

/// `SHA-256("nodle/mcd/l1/v1/log-label" || out_log)`.
pub fn label(out_log: &OprfOutput) -> [u8; 32] {
    Sha256::new()
        .chain_update(LOG_LABEL)
        .chain_update(out_log.0)
        .finalize()
        .into()
}

/// The label of `e164` under `k_log`, computed directly by the service.
pub fn log_label(log: &VoprfServer<Ristretto255>, e164: &str) -> Result<[u8; 32]> {
    Ok(label(&oprf::evaluate(log, e164)?))
}

/// The signed message (spec section 7.2).
pub fn message(label: &[u8; 32], link: &Link) -> [u8; MSG_LEN] {
    let mut m = [0u8; MSG_LEN];
    let parts: [&[u8]; 7] = [
        MSG_LABEL,
        &[link.suite, link.kind as u8],
        label,
        &link.generation.to_be_bytes(),
        &link.prev,
        &link.discovery_key,
        &link.enroll_key,
    ];
    let mut at = 0;
    for p in parts {
        m[at..at + p.len()].copy_from_slice(p);
        at += p.len();
    }
    m
}

/// `SHA-256(msg || sig)` of a record: the `prev` of the record that extends it.
pub fn record_hash(label: &[u8; 32], record: &Record) -> [u8; 32] {
    Sha256::new()
        .chain_update(message(label, &record.link))
        .chain_update(record.sig)
        .finalize()
        .into()
}

/// `prev` for a record extending `current`, or zeros for a root.
pub fn next_prev(label: &[u8; 32], current: Option<&Record>) -> [u8; 32] {
    current.map_or([0u8; 32], |r| record_hash(label, r))
}

/// The grant's `pk` before base64url: a commitment to both public keys (spec section 7.3).
pub fn grant_commitment(suite: u8, discovery_key: &[u8; 32], enroll_key: &[u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(GRANT_LABEL)
        .chain_update([suite])
        .chain_update(discovery_key)
        .chain_update(enroll_key)
        .finalize()
        .into()
}

/// Canonical Ed25519 encoding (it re-encodes to the same octets) and not of small order.
/// `VerifyingKey::from_bytes` decodes under ZIP-215 rules, so the re-encoding check is explicit.
pub fn validate_enroll_key(key: &[u8; 32]) -> Result<()> {
    match VerifyingKey::from_bytes(key) {
        Ok(vk) if !vk.is_weak() && vk.to_edwards().compress().to_bytes() == *key => Ok(()),
        _ => Err(Error::InvalidEnrollKey),
    }
}

/// Spec section 7.3's verification rule: canonical `S`, canonical non-small-order `A` and `R`, and
/// the cofactorless equation compared exactly. `verify_strict` covers all of it except the
/// canonical encoding of `A`, checked first.
pub fn verify(signer: &[u8; 32], msg: &[u8], sig: &[u8; SIG_LEN]) -> Result<()> {
    validate_enroll_key(signer).map_err(|_| Error::EnrollSignature)?;
    let mut r = [0u8; 32];
    r.copy_from_slice(&sig[..32]);
    if CompressedEdwardsY(r)
        .decompress()
        .is_none_or(|p| p.is_small_order())
    {
        return Err(Error::EnrollSignature);
    }
    VerifyingKey::from_bytes(signer)
        .and_then(|vk| vk.verify_strict(msg, &Signature::from_bytes(sig)))
        .map_err(|_| Error::EnrollSignature)
}

/// Checks that `link`, signed by `sig`, may follow `current` for the number whose label is
/// `label` (spec section 7.3, the grant aside). Errors carry no key or label.
pub fn check_link(
    label: &[u8; 32],
    current: Option<&Record>,
    link: &Link,
    sig: &[u8; SIG_LEN],
) -> Result<()> {
    if link.suite != SUITE_ED25519 {
        return Err(Error::Unsupported("enrollment suite"));
    }
    validate_pubkey(&link.discovery_key)?;
    validate_enroll_key(&link.enroll_key)?;
    let signer = match (link.kind, current) {
        (Kind::Root, None) | (Kind::Reroot, Some(_)) => link.enroll_key,
        (Kind::Rotate, Some(c)) => c.link.enroll_key,
        _ => return Err(Error::KindMismatch),
    };
    let expected_generation = match current {
        None => Some(0),
        Some(c) => c.link.generation.checked_add(1),
    };
    if expected_generation != Some(link.generation) {
        return Err(Error::WrongGeneration);
    }
    if link.prev != next_prev(label, current) {
        return Err(Error::WrongPrev);
    }
    verify(&signer, &message(label, link), sig)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    const SEED: [u8; 32] = [5u8; 32];
    const NUMBER: &str = "+14155550100";

    fn x_pub(seed: u8) -> [u8; 32] {
        crate::l2::derive::PrivateKey::from_bytes([seed & 0x0f; 32])
            .unwrap()
            .public_key()
    }

    fn sk(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn lbl() -> [u8; 32] {
        log_label(&oprf::log_server(&SEED).unwrap(), NUMBER).unwrap()
    }

    fn signed(kind: Kind, current: Option<&Record>, keys: u8, signer: &SigningKey) -> Record {
        let link = Link {
            suite: SUITE_ED25519,
            kind,
            generation: current.map_or(0, |c| c.link.generation + 1),
            prev: next_prev(&lbl(), current),
            discovery_key: x_pub(keys),
            enroll_key: sk(keys).verifying_key().to_bytes(),
        };
        let sig = signer.sign(&message(&lbl(), &link)).to_bytes();
        Record { link, sig }
    }

    #[test]
    fn test_chain_root_rotate_reroot_is_accepted() {
        let l = lbl();
        let root = signed(Kind::Root, None, 1, &sk(1));
        assert_eq!(check_link(&l, None, &root.link, &root.sig), Ok(()));
        let rot = signed(Kind::Rotate, Some(&root), 2, &sk(1));
        assert_eq!(check_link(&l, Some(&root), &rot.link, &rot.sig), Ok(()));
        let rr = signed(Kind::Reroot, Some(&rot), 3, &sk(3));
        assert_eq!(check_link(&l, Some(&rot), &rr.link, &rr.sig), Ok(()));
        assert_ne!(record_hash(&l, &root), record_hash(&l, &rot));
        assert_eq!(format!("{:?}", root.link), "Link(..)");
    }

    #[test]
    fn test_check_link_rejections() {
        let l = lbl();
        let root = signed(Kind::Root, None, 1, &sk(1));
        assert_eq!(
            check_link(&l, Some(&root), &root.link, &root.sig),
            Err(Error::KindMismatch)
        );
        let rot = signed(Kind::Rotate, Some(&root), 2, &sk(1));
        assert_eq!(
            check_link(&l, None, &rot.link, &rot.sig),
            Err(Error::KindMismatch)
        );
        // A rotation signed by the new key, not the current one.
        let bad = signed(Kind::Rotate, Some(&root), 2, &sk(2));
        assert_eq!(
            check_link(&l, Some(&root), &bad.link, &bad.sig),
            Err(Error::EnrollSignature)
        );
        let mut skip = rot.link;
        skip.generation = 2;
        assert_eq!(
            check_link(&l, Some(&root), &skip, &rot.sig),
            Err(Error::WrongGeneration)
        );
        let mut wrong_prev = rot.link;
        wrong_prev.prev = [0; 32];
        assert_eq!(
            check_link(&l, Some(&root), &wrong_prev, &rot.sig),
            Err(Error::WrongPrev)
        );
        let mut suite = root.link;
        suite.suite = 2;
        assert_eq!(
            check_link(&l, None, &suite, &root.sig),
            Err(Error::Unsupported("enrollment suite"))
        );
        let mut identity = root.link;
        identity.discovery_key = [0; 32];
        assert_eq!(
            check_link(&l, None, &identity, &root.sig),
            Err(Error::InvalidPublicKey)
        );
        let mut weak = root.link;
        weak.enroll_key = [0; 32];
        weak.enroll_key[0] = 1;
        assert_eq!(
            check_link(&l, None, &weak, &root.sig),
            Err(Error::InvalidEnrollKey)
        );
        let other = log_label(&oprf::log_server(&SEED).unwrap(), "+447700900123").unwrap();
        assert_eq!(
            check_link(&other, None, &root.link, &root.sig),
            Err(Error::EnrollSignature)
        );
        let mut top = root;
        top.link.generation = u32::MAX;
        let mut next = rot.link;
        next.generation = 0;
        assert_eq!(
            check_link(&l, Some(&top), &next, &rot.sig),
            Err(Error::WrongGeneration)
        );
        assert_eq!(
            Kind::from_byte(4),
            Err(Error::Unsupported("enrollment kind"))
        );
        assert_eq!(Kind::from_byte(2), Ok(Kind::Reroot));
        assert!(log_label(&oprf::log_server(&SEED).unwrap(), "123").is_err());
    }

    #[test]
    fn test_verify_rejects_small_order_r_and_non_canonical_a() {
        let s = sk(1);
        let a = s.verifying_key().to_bytes();
        let msg = b"m";
        let good = s.sign(msg).to_bytes();
        assert_eq!(verify(&a, msg, &good), Ok(()));
        let mut sig = good;
        sig[..32].copy_from_slice(&[0u8; 32]); // y = 0 is a point of order 4
        assert_eq!(verify(&a, msg, &sig), Err(Error::EnrollSignature));
        sig[..32].copy_from_slice(&[0xffu8; 32]); // not a point
        assert_eq!(verify(&a, msg, &sig), Err(Error::EnrollSignature));
        // y + p for small y re-encodes differently: a second encoding of a canonical point.
        let non_canonical = (2u8..19)
            .flat_map(|y| [0x7fu8, 0xff].map(move |t| (y, t)))
            .map(|(y, t)| {
                let mut b = [0xffu8; 32];
                b[0] = 0xed + y;
                b[31] = t;
                b
            })
            .find(|b| VerifyingKey::from_bytes(b).is_ok_and(|vk| !vk.is_weak()))
            .unwrap();
        assert_eq!(
            validate_enroll_key(&non_canonical),
            Err(Error::InvalidEnrollKey)
        );
        assert_eq!(
            verify(&non_canonical, msg, &good),
            Err(Error::EnrollSignature)
        );
    }

    #[test]
    fn test_grant_commitment_covers_both_keys() {
        let a = grant_commitment(1, &[1; 32], &[2; 32]);
        assert_ne!(a, grant_commitment(1, &[1; 32], &[3; 32]));
        assert_ne!(a, grant_commitment(2, &[1; 32], &[2; 32]));
        assert_ne!(a, grant_commitment(1, &[4; 32], &[2; 32]));
    }
}
