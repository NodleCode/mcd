//! OPRF keys and input (spec section 1). RFC 9497 VOPRF over ristretto255-SHA512.

use voprf::{Ristretto255, VoprfServer};

use super::{Error, Result};

/// The 64-octet RFC 9497 `Finalize` output for one number. Everything in both artifacts is keyed
/// by it, so it is as sensitive as the number itself and never formatted.
#[derive(Clone, PartialEq, Eq)]
pub struct OprfOutput(pub [u8; 64]);

impl core::fmt::Debug for OprfOutput {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("OprfOutput(..)")
    }
}

const INPUT_LABEL: &[u8] = b"nodle/mcd/l1/v1/";
const K_EPOCH_LABEL: &[u8] = b"nodle/mcd/l1/v1/k_epoch";
const K_LOG_LABEL: &[u8] = b"nodle/mcd/l1/v1/k_log";

/// Checks `+[1-9][0-9]{0,14}`.
pub fn validate_e164(e164: &str) -> Result<()> {
    let b = e164.as_bytes();
    let ok = b.len() >= 2
        && b.len() <= 16
        && b[0] == b'+'
        && (b'1'..=b'9').contains(&b[1])
        && b[2..].iter().all(u8::is_ascii_digit);
    if ok { Ok(()) } else { Err(Error::InvalidE164) }
}

/// `"nodle/mcd/l1/v1/" || E164`.
pub fn oprf_input(e164: &str) -> Result<Vec<u8>> {
    validate_e164(e164)?;
    Ok([INPUT_LABEL, e164.as_bytes()].concat())
}

/// `k_epoch` for `key_epoch`, by RFC 9497 `DeriveKeyPair`.
pub fn epoch_server(seed: &[u8; 32], key_epoch: u32) -> Result<VoprfServer<Ristretto255>> {
    let info = [K_EPOCH_LABEL, &key_epoch.to_be_bytes()].concat();
    VoprfServer::new_from_seed(seed, &info).map_err(|_| Error::Oprf)
}

/// `k_log`, which never rotates. Reserved: only its public key is published in phase 0.
pub fn log_server(seed: &[u8; 32]) -> Result<VoprfServer<Ristretto255>> {
    VoprfServer::new_from_seed(seed, K_LOG_LABEL).map_err(|_| Error::Oprf)
}

/// Compressed public key `k * B` of a server.
pub fn public_key(server: &VoprfServer<Ristretto255>) -> [u8; 32] {
    server.get_public_key().compress().to_bytes()
}

/// Server-side evaluation of one number. Equal to what a client gets from blind, evaluate and
/// finalize under the same key.
pub fn evaluate(server: &VoprfServer<Ristretto255>, e164: &str) -> Result<OprfOutput> {
    let out = server
        .evaluate(&oprf_input(e164)?)
        .map_err(|_| Error::Oprf)?;
    let mut o = [0u8; 64];
    o.copy_from_slice(&out);
    Ok(OprfOutput(o))
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_chacha::rand_core::SeedableRng;
    use voprf::VoprfClient;

    const SEED: [u8; 32] = [7u8; 32];

    #[test]
    fn test_validate_e164_accepts_and_rejects() {
        for ok in ["+1", "+447700900123", "+123456789012345"] {
            assert!(validate_e164(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "+",
            "1234",
            "+0123",
            "+1234567890123456",
            "+12a4",
            " +123",
            "+12 3",
        ] {
            assert_eq!(validate_e164(bad), Err(Error::InvalidE164), "{bad}");
        }
    }

    #[test]
    fn test_server_evaluate_equals_blind_client_finalize() {
        let server = epoch_server(&SEED, 3).unwrap();
        let input = oprf_input("+14155550100").unwrap();
        let mut rng = ChaCha20Rng::from_seed([1u8; 32]);
        let blind = VoprfClient::<Ristretto255>::blind(&input, &mut rng).unwrap();
        let eval = server.blind_evaluate(&mut rng, &blind.message);
        let client_out = blind
            .state
            .finalize(&input, &eval.message, &eval.proof, server.get_public_key())
            .unwrap();
        assert_eq!(
            &client_out[..],
            &evaluate(&server, "+14155550100").unwrap().0
        );
    }

    #[test]
    fn test_key_epochs_and_log_key_are_distinct() {
        let a = public_key(&epoch_server(&SEED, 0).unwrap());
        let b = public_key(&epoch_server(&SEED, 1).unwrap());
        let l = public_key(&log_server(&SEED).unwrap());
        assert_ne!(a, b);
        assert_ne!(a, l);
        assert_ne!(b, l);
    }

    #[test]
    fn test_evaluate_rejects_bad_number_and_hides_output_in_debug() {
        let server = epoch_server(&SEED, 0).unwrap();
        assert_eq!(evaluate(&server, "12345").unwrap_err(), Error::InvalidE164);
        let out = evaluate(&server, "+12345").unwrap();
        assert_eq!(format!("{out:?}"), "OprfOutput(..)");
    }
}
