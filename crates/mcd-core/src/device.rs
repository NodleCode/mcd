//! The device seed and the key pairs derived from it (`docs/03-l1-artifact-formats.md` section 8):
//! a discovery key `x_i` and an enrollment signer `sk_enroll_i` per key index `i`.

use curve25519_dalek::scalar::Scalar;
use ed25519_dalek::SigningKey;
use hkdf::Hkdf;
use sha2::Sha256;

use crate::l2::derive::PrivateKey;

/// Octets in a seed.
pub const SEED_LEN: usize = 32;

const X_LABEL: &[u8] = b"nodle/mcd/device/v1/x";
const ENROLL_LABEL: &[u8] = b"nodle/mcd/device/v1/enroll";

/// Errors from the derivation. None carries the seed or a key.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// `x_i` reduced to zero, which has probability about 2^-252 (spec section 8.1).
    #[error("derived a zero discovery scalar")]
    ZeroScalar,
}

/// The account seed. Never formatted.
#[derive(Clone)]
pub struct Seed([u8; SEED_LEN]);

impl core::fmt::Debug for Seed {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Seed(..)")
    }
}

impl Seed {
    pub fn from_bytes(bytes: [u8; SEED_LEN]) -> Self {
        Self(bytes)
    }

    fn hkdf(&self, label: &[u8], index: u32, out: &mut [u8]) {
        let info = [label, &index.to_be_bytes()].concat();
        Hkdf::<Sha256>::new(None, &self.0)
            .expand(&info, out)
            .expect("64 octets is within HKDF-SHA-256's output limit");
    }

    /// The 64-octet HKDF output that `x_i` is reduced from.
    pub fn x_wide(&self, index: u32) -> [u8; 64] {
        let mut out = [0u8; 64];
        self.hkdf(X_LABEL, index, &mut out);
        out
    }

    /// The key pair at `index`.
    pub fn keys(&self, index: u32) -> Result<DeviceKeys, Error> {
        let x = Scalar::from_bytes_mod_order_wide(&self.x_wide(index)).to_bytes();
        let discovery = PrivateKey::from_bytes(x).map_err(|_| Error::ZeroScalar)?;
        let mut enroll_seed = [0u8; 32];
        self.hkdf(ENROLL_LABEL, index, &mut enroll_seed);
        Ok(DeviceKeys {
            index,
            discovery,
            enroll_seed,
        })
    }

    /// The first index in `0..=max` whose discovery key is `discovery_key` (spec section 8.2).
    pub fn index_of(&self, discovery_key: &[u8; 32], max: u32) -> Option<u32> {
        (0..=max).find(|&i| {
            self.keys(i)
                .is_ok_and(|k| k.discovery.public_key() == *discovery_key)
        })
    }
}

/// One key pair of a seed. Which generation it enrolls as is the chain's business. Never formatted.
#[derive(Clone)]
pub struct DeviceKeys {
    pub index: u32,
    pub discovery: PrivateKey,
    /// The RFC 8032 secret key of `sk_enroll`.
    pub enroll_seed: [u8; 32],
}

impl core::fmt::Debug for DeviceKeys {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        write!(f, "DeviceKeys(index: {}, ..)", self.index)
    }
}

impl DeviceKeys {
    /// `X_pub_i`, published in the key table.
    pub fn discovery_key(&self) -> [u8; 32] {
        self.discovery.public_key()
    }

    /// `vk_enroll_i`, the Ed25519 public key of `sk_enroll`.
    pub fn enroll_key(&self) -> [u8; 32] {
        SigningKey::from_bytes(&self.enroll_seed)
            .verifying_key()
            .to_bytes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixed() -> Seed {
        Seed::from_bytes(core::array::from_fn(|i| i as u8))
    }

    #[test]
    fn test_keys_are_deterministic_per_index_and_distinct_across() {
        let a = fixed().keys(0).unwrap();
        let b = fixed().keys(0).unwrap();
        let c = fixed().keys(1).unwrap();
        assert_eq!(a.discovery_key(), b.discovery_key());
        assert_eq!(a.enroll_key(), b.enroll_key());
        assert_ne!(a.discovery_key(), c.discovery_key());
        assert_ne!(a.enroll_seed, c.enroll_seed);
        assert!(crate::l1::key_table::validate_pubkey(&a.discovery_key()).is_ok());
        assert!(crate::l1::enroll::validate_enroll_key(&a.enroll_key()).is_ok());
    }

    #[test]
    fn test_the_values_the_clients_pinned_while_provisional() {
        let k0 = fixed().keys(0).unwrap();
        let k1 = fixed().keys(1).unwrap();
        let h = |b: [u8; 32]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        assert_eq!(
            h(k0.discovery_key()),
            "c4c5ddac568776c5c4169fbee3be0c1c1a4db0263997138a34c6122d3f09043b"
        );
        assert_eq!(
            h(k0.enroll_key()),
            "e819bc1248ea69bea48bc8fe3786fe0b34e8168aa337bcb2de3a1f9e965a9332"
        );
        assert_eq!(
            h(k1.discovery_key()),
            "5ee4c05aa26ebcec1e50addcb84f04c07f32d6fc73bade7808e7b48f4e91806e"
        );
        assert_eq!(
            h(k1.enroll_key()),
            "ac33c46347c93a58c60d55d39b1f9ecd6e1bd2a034fb991b788486be6069888a"
        );
    }

    #[test]
    fn test_index_recovery() {
        let k3 = fixed().keys(3).unwrap();
        assert_eq!(fixed().index_of(&k3.discovery_key(), 8), Some(3));
        assert_eq!(fixed().index_of(&k3.discovery_key(), 2), None);
        let other = Seed::from_bytes([0xff; 32]).keys(0).unwrap();
        assert_eq!(fixed().index_of(&other.discovery_key(), 8), None);
    }

    #[test]
    fn test_nothing_secret_is_formatted() {
        let k = fixed().keys(7).unwrap();
        assert_eq!(format!("{:?}", fixed()), "Seed(..)");
        assert_eq!(format!("{k:?}"), "DeviceKeys(index: 7, ..)");
        assert_eq!(
            Error::ZeroScalar.to_string(),
            "derived a zero discovery scalar"
        );
    }
}
