//! The 256-octet sealed envelope (spec section 7).

use chacha20poly1305::aead::{Aead, KeyInit, Payload as AeadPayload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};

use super::derive::{Pair, Side};
use super::payload::{Decoded, PAYLOAD_LEN, Payload};

pub const NONCE_LEN: usize = 12;
pub const TAG_LEN: usize = 16;
/// `V1_ENVELOPE_BYTES` (architecture section 5.2).
pub const ENVELOPE_LEN: usize = NONCE_LEN + PAYLOAD_LEN + TAG_LEN;

/// The result of opening a peer's envelope. Failure is an ordinary outcome, never an error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Opened {
    Payload(Payload),
    /// Authenticated, but a field tag this version does not know. Skip it, and count it as a
    /// failed open until a suite that uses the tag ships (architecture section 5.4).
    Skipped,
    /// Wrong length, failed authentication, unknown suite or `value_len > 180`. Treat the index
    /// as unmatched, show nothing, and count it (architecture section 5.2).
    FailedToOpen,
}

/// `idx || u8(side)`, the side being the sender's.
fn ad(idx: &[u8; 32], side: Side) -> [u8; 33] {
    let mut a = [0u8; 33];
    a[..32].copy_from_slice(idx);
    a[32] = side as u8;
    a
}

/// Seals a plaintext as `side` under `key`. The caller supplies a fresh CSPRNG nonce for every
/// seal: `key` lasts as long as the pair, so a repeated nonce breaks ChaCha20-Poly1305.
pub fn seal_raw(
    key: &[u8; 32],
    idx: &[u8; 32],
    side: Side,
    nonce: [u8; NONCE_LEN],
    plaintext: &[u8; PAYLOAD_LEN],
) -> [u8; ENVELOPE_LEN] {
    let ct = ChaCha20Poly1305::new(&Key::from(*key))
        .encrypt(
            &Nonce::from(nonce),
            AeadPayload {
                msg: plaintext,
                aad: &ad(idx, side),
            },
        )
        // ChaCha20-Poly1305 only fails to encrypt above 2^38 octets.
        .expect("228 octets is a valid ChaCha20-Poly1305 message");
    let mut e = [0u8; ENVELOPE_LEN];
    e[..NONCE_LEN].copy_from_slice(&nonce);
    e[NONCE_LEN..].copy_from_slice(&ct);
    e
}

/// Opens an envelope sealed by `side` under `key`. `None` for a wrong length or a failed
/// authentication.
pub fn open_raw(
    key: &[u8; 32],
    idx: &[u8; 32],
    side: Side,
    envelope: &[u8],
) -> Option<[u8; PAYLOAD_LEN]> {
    if envelope.len() != ENVELOPE_LEN {
        return None;
    }
    let (nonce, ct) = envelope.split_at(NONCE_LEN);
    let nonce: [u8; NONCE_LEN] = nonce.try_into().expect("split at NONCE_LEN");
    let pt = ChaCha20Poly1305::new(&Key::from(*key))
        .decrypt(
            &Nonce::from(nonce),
            AeadPayload {
                msg: ct,
                aad: &ad(idx, side),
            },
        )
        .ok()?;
    pt.try_into().ok()
}

/// Seals an encoded payload as this client's side of `pair`.
pub fn seal(
    pair: &Pair,
    nonce: [u8; NONCE_LEN],
    plaintext: &[u8; PAYLOAD_LEN],
) -> [u8; ENVELOPE_LEN] {
    seal_raw(pair.key(pair.side), &pair.idx, pair.side, nonce, plaintext)
}

/// Opens the peer's envelope at `pair`.
pub fn open(pair: &Pair, envelope: &[u8]) -> Opened {
    let peer = pair.side.peer();
    match open_raw(pair.key(peer), &pair.idx, peer, envelope).map(|p| Payload::decode(&p)) {
        Some(Decoded::Payload(p)) => Opened::Payload(p),
        Some(Decoded::UnknownFieldTag) => Opened::Skipped,
        Some(Decoded::Malformed) | None => Opened::FailedToOpen,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::l2::derive::derive;
    use crate::l2::derive::tests::{key, party};
    use crate::l2::payload::FIELD_KEM_PUB;
    use crate::l2::payload::tests::sample;

    fn pairs() -> (Pair, Pair) {
        let (a, b) = (key(7), key(11));
        let (pa, pb) = (party("+14155550100", &a, 0), party("+447700900123", &b, 3));
        (derive(&a, pa, pb).unwrap(), derive(&b, pb, pa).unwrap())
    }

    #[test]
    fn test_each_side_opens_the_others_envelope_only() {
        let (a, b) = pairs();
        let pt = sample(true).encode().unwrap();
        let e = seal(&a, [3u8; NONCE_LEN], &pt);
        assert_eq!(e.len(), 256);
        assert_eq!(open(&b, &e), Opened::Payload(sample(true)));
        // The sender cannot open its own envelope as if it were the peer's.
        assert_eq!(open(&a, &e), Opened::FailedToOpen);
    }

    #[test]
    fn test_tampering_and_wrong_length_fail_to_open() {
        let (a, b) = pairs();
        let e = seal(&a, [3u8; NONCE_LEN], &sample(false).encode().unwrap());
        for i in [0, 11, 12, 239, 240, 255] {
            let mut t = e;
            t[i] ^= 1;
            assert_eq!(open(&b, &t), Opened::FailedToOpen);
        }
        assert_eq!(open(&b, &e[..255]), Opened::FailedToOpen);
        assert_eq!(
            open(&b, &[e.as_slice(), &[0]].concat()),
            Opened::FailedToOpen
        );
    }

    #[test]
    fn test_unknown_field_tag_is_skipped_and_bad_suite_fails() {
        let (a, b) = pairs();
        let mut pt = sample(false).encode().unwrap();
        pt[5] = FIELD_KEM_PUB;
        assert_eq!(open(&b, &seal(&a, [1; 12], &pt)), Opened::Skipped);
        pt[0] = 0x02;
        assert_eq!(open(&b, &seal(&a, [1; 12], &pt)), Opened::FailedToOpen);
    }
}
