//! L2 rendezvous: input validation, the pair derivation (`idx`, `k_lo`, `k_hi`, `side`), the
//! deposit payload, the sealed envelope and the re-assertion epoch checks. Normative layout:
//! `docs/02-wire-formats.md`.

pub mod derive;
pub mod envelope;
pub mod epoch;
pub mod payload;

/// Errors from L2 derivations and codecs. None of them carries a number, key, `idx` or payload.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("not a canonical E.164 number")]
    InvalidE164,
    #[error("private key is not a canonical, non-zero scalar")]
    InvalidPrivateKey,
    #[error("public key is not a canonical, non-identity ristretto255 point")]
    InvalidPublicKey,
    #[error("shared secret is the identity")]
    IdentitySharedSecret,
    #[error("own number paired with itself")]
    SelfPair,
    #[error("payload value longer than {} octets", payload::MAX_VALUE_LEN)]
    ValueTooLong,
    #[error("field tag 0x00 is invalid")]
    InvalidFieldTag,
}

pub type Result<T> = core::result::Result<T, Error>;
