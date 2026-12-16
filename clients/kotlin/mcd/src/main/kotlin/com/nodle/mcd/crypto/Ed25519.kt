package com.nodle.mcd.crypto

import com.ionspin.kotlin.crypto.signature.Signature
import org.bouncycastle.math.ec.rfc8032.Ed25519 as BcEd25519

/**
 * Ed25519 (RFC 8032, pure) under docs/03 section 7.3's verification rule: canonical `S`,
 * canonical `A` and `R` that are not of small order, and `[S]B - [k]A` compared with `R` exactly.
 *
 * libsodium's `crypto_sign_verify_detached` at the pinned release enforces all of it but one part:
 * it does not report a non-canonical or small-order `A` separately from a bad signature, so
 * [isValidKey] checks the key with BouncyCastle first. BouncyCastle's own `verify` must not be
 * used: it accepts the corpus's `small_order_r` and `r_with_order_4_component` records. The
 * enrollment corpus pins every case, so a libsodium upgrade that relaxes the `R` comparison
 * (as its development branch does) fails CI rather than shipping.
 */
internal object Ed25519 {
    const val KEY_LEN = 32
    const val SIG_LEN = 64
    const val SEED_LEN = 32

    /** A canonical point encoding that is not of small order. */
    fun isValidKey(key: ByteArray): Boolean =
        key.size == KEY_LEN && BcEd25519.validatePublicKeyPartial(key, 0)

    fun verify(key: ByteArray, msg: ByteArray, sig: ByteArray): Boolean {
        if (!isValidKey(key) || sig.size != SIG_LEN) return false
        Sodium.ensure()
        return try {
            Signature.verifyDetached(sig.asUByteArray(), msg.asUByteArray(), key.asUByteArray())
            true
        } catch (_: Exception) {
            false
        }
    }

    /** The public key of a 32-octet RFC 8032 seed. */
    fun publicKey(seed: ByteArray): ByteArray {
        require(seed.size == SEED_LEN)
        Sodium.ensure()
        return Signature.seedKeypair(seed.asUByteArray()).publicKey.asByteArray()
    }

    /** An ordinary, deterministic RFC 8032 signature. */
    fun sign(seed: ByteArray, msg: ByteArray): ByteArray {
        require(seed.size == SEED_LEN)
        Sodium.ensure()
        val secret = Signature.seedKeypair(seed.asUByteArray()).secretKey
        try {
            return Signature.detached(msg.asUByteArray(), secret).asByteArray()
        } finally {
            secret.fill(0u)
        }
    }
}
