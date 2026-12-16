//! L1 directory: OPRF keys and input, the partitioned cuckoo filter, the encrypted key table, the
//! signed manifest and the enrollment chain. Normative layout: `docs/03-l1-artifact-formats.md`.

pub mod enroll;
pub mod filter;
pub mod key_table;
pub mod manifest;
pub mod oprf;
pub mod reader;

/// Slots per bucket in both artifacts (architecture section 4.1).
pub const BUCKET_SLOTS: usize = 3;

/// Errors from L1 derivations and codecs. None of them carries a number, key or OPRF output.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("not a canonical E.164 number")]
    InvalidE164,
    #[error("OPRF evaluation failed")]
    Oprf,
    #[error("public key is not a canonical, non-identity ristretto255 point")]
    InvalidPublicKey,
    #[error("malformed {0}")]
    Malformed(&'static str),
    #[error("unsupported {0}")]
    Unsupported(&'static str),
    #[error("manifest signature does not verify")]
    BadSignature,
    #[error("partition hash mismatch")]
    PartitionHash,
    #[error("enrollment key is not a canonical, large-order Ed25519 point")]
    InvalidEnrollKey,
    #[error("enrollment kind does not match the number's chain")]
    KindMismatch,
    #[error("enrollment generation is not the next one")]
    WrongGeneration,
    #[error("enrollment prev does not name the current record")]
    WrongPrev,
    #[error("enrollment signature does not verify")]
    EnrollSignature,
}

pub type Result<T> = core::result::Result<T, Error>;

/// Reads the first 8 octets of `bytes` as a big-endian integer.
fn be_u64(bytes: &[u8]) -> u64 {
    let mut b = [0u8; 8];
    b.copy_from_slice(&bytes[..8]);
    u64::from_be_bytes(b)
}
