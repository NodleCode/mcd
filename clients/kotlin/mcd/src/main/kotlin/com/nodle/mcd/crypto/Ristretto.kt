package com.nodle.mcd.crypto

import com.ionspin.kotlin.crypto.ristretto255.Ristretto255LowLevel
import com.nodle.mcd.internal.isAllZero

/** ristretto255 over libsodium. Every point and scalar is its canonical 32-octet encoding. */
internal object Ristretto {
    const val LEN = 32

    /** ℓ, the group order, little-endian. */
    private val ORDER = "edd3f55c1a631258d69cf7a2def9de1400000000000000000000000000000010".hexToByteArray()

    /**
     * `s < ℓ`, comparing as little-endian integers. Fixed work over all 32 octets with no
     * data-dependent branch, since `s` may be the secret discovery scalar.
     */
    fun isCanonicalScalar(s: ByteArray): Boolean {
        if (s.size != LEN) return false
        // Computes the borrow of s - ℓ: set exactly when s < ℓ.
        var borrow = 0
        for (i in 0 until LEN) {
            val d = (s[i].toInt() and 0xff) - (ORDER[i].toInt() and 0xff) - borrow
            borrow = (d ushr 31) and 1
        }
        return borrow == 1
    }

    /**
     * A canonical encoding that is not the identity. libsodium's `is_valid_point` checks the
     * encoding only and accepts the identity, whose one canonical encoding is all zeros
     * (harness/vectors/CRYPTO-FREEZE.md), so the identity check is ours.
     */
    fun isValidNonIdentity(p: ByteArray): Boolean {
        if (p.size != LEN || p.isAllZero()) return false
        Sodium.ensure()
        return Ristretto255LowLevel.isValidPoint(p.asUByteArray())
    }

    /** `n · p`, or null when libsodium refuses: an invalid point or an identity result. */
    fun mul(n: ByteArray, p: ByteArray): ByteArray? = attempt {
        Ristretto255LowLevel.scalarMultiplication(n.asUByteArray(), p.asUByteArray())
    }

    /** `n · B`, or null for a zero scalar. */
    fun mulBase(n: ByteArray): ByteArray? = attempt {
        Ristretto255LowLevel.scalarMultiplicationBase(n.asUByteArray())
    }

    fun add(p: ByteArray, q: ByteArray): ByteArray? = attempt {
        Ristretto255LowLevel.addPoints(p.asUByteArray(), q.asUByteArray())
    }

    /** The one-way map of 64 uniform octets to a point (RFC 9496 section 4.3.4). */
    fun fromUniform(bytes: ByteArray): ByteArray {
        require(bytes.size == 64)
        Sodium.ensure()
        return Ristretto255LowLevel.pointFromHash(bytes.asUByteArray()).asByteArray()
    }

    /** Reduces 64 little-endian octets modulo ℓ. */
    fun reduce(wide: ByteArray): ByteArray {
        require(wide.size == 64)
        Sodium.ensure()
        return Ristretto255LowLevel.reduceScalar(wide.asUByteArray()).asByteArray()
    }

    fun invert(s: ByteArray): ByteArray? = attempt { Ristretto255LowLevel.invertScalar(s.asUByteArray()) }

    /** A uniformly random non-zero scalar from libsodium's CSPRNG. */
    fun randomScalar(): ByteArray {
        Sodium.ensure()
        return Ristretto255LowLevel.randomScalar().asByteArray()
    }

    private inline fun attempt(op: () -> UByteArray): ByteArray? {
        Sodium.ensure()
        return try {
            op().asByteArray()
        } catch (_: Exception) {
            // ionspin raises on every non-zero libsodium return. The value carries no input.
            null
        }
    }
}
