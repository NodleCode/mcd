package com.nodle.mcd.crypto

import com.nodle.mcd.internal.constantTimeEquals
import com.nodle.mcd.internal.sha512
import com.nodle.mcd.internal.u16

/**
 * The client half of RFC 9497 VOPRF (mode `0x01`) with ristretto255-SHA512, the suite docs/03
 * section 1 fixes: blind, verify the server's batched DLEQ proof, unblind and finalize. The group
 * is libsodium's. What is built here is the RFC's own composition over it, checked against
 * RFC 9497 Appendix A.1.2 and against the L1 corpus.
 */
internal object Voprf {
    internal val CONTEXT = "OPRFV1-".encodeToByteArray() + byteArrayOf(0x01) +
        "-ristretto255-SHA512".encodeToByteArray()
    private val HASH_TO_GROUP_DST = "HashToGroup-".encodeToByteArray() + CONTEXT
    private val HASH_TO_SCALAR_DST = "HashToScalar-".encodeToByteArray() + CONTEXT
    private val SEED_DST = "Seed-".encodeToByteArray() + CONTEXT
    private val COMPOSITE = "Composite".encodeToByteArray()
    internal val CHALLENGE = "Challenge".encodeToByteArray()
    private val FINALIZE = "Finalize".encodeToByteArray()

    /** The canonical encoding of ristretto255's base point. */
    internal val GENERATOR = "e2f2ae0a6abc4e71a884a961c500515f58e30b6aa582dd8db6a65945e08d2d76".hexToByteArray()

    /** One blinded input: the secret `blind` and the element sent to the server. */
    class Blinded(val blind: ByteArray, val element: ByteArray) {
        override fun toString(): String = "Blinded(..)"
    }

    /** `expand_message_xmd` with SHA-512 (RFC 9380 section 5.3.1). */
    fun expandMessageXmd(msg: ByteArray, dst: ByteArray, len: Int): ByteArray {
        require(dst.size <= 255 && len in 1..(255 * 64))
        val dstPrime = dst + byteArrayOf(dst.size.toByte())
        val b0 = sha512(ByteArray(128), msg, u16(len), byteArrayOf(0), dstPrime)
        val out = ByteArray(len)
        var prev = sha512(b0, byteArrayOf(1), dstPrime)
        var i = 1
        var at = 0
        while (true) {
            prev.copyInto(out, at, 0, minOf(64, len - at))
            at += 64
            if (at >= len) return out
            i += 1
            val x = ByteArray(64) { (b0[it].toInt() xor prev[it].toInt()).toByte() }
            prev = sha512(x, byteArrayOf(i.toByte()), dstPrime)
        }
    }

    fun hashToGroup(input: ByteArray): ByteArray =
        Ristretto.fromUniform(expandMessageXmd(input, HASH_TO_GROUP_DST, 64))

    fun hashToScalar(input: ByteArray, dst: ByteArray = HASH_TO_SCALAR_DST): ByteArray =
        Ristretto.reduce(expandMessageXmd(input, dst, 64))

    /** `Blind`. [blind] is a fresh random scalar except in known-answer tests. */
    fun blind(input: ByteArray, blind: ByteArray = Ristretto.randomScalar()): Blinded {
        val p = hashToGroup(input)
        // HashToGroup lands on the identity with negligible probability. RFC 9497 calls it an
        // InvalidInputError, and libsodium refuses the multiplication.
        val element = Ristretto.mul(blind, p) ?: throw IllegalArgumentException("input maps to the identity")
        return Blinded(blind, element)
    }

    /**
     * Verifies the batched proof for `evaluated[i] = k · blinded[i]` against `pk = k · B`, then
     * finalizes every input. Returns null when anything fails: a non-canonical or identity element,
     * a non-canonical proof scalar, or a proof that does not verify. The caller treats all of these
     * as "the directory misbehaved" and learns nothing about which inputs are members.
     */
    fun finalize(
        inputs: List<ByteArray>,
        blinded: List<Blinded>,
        evaluated: List<ByteArray>,
        proof: ByteArray,
        pk: ByteArray,
    ): List<ByteArray>? {
        require(inputs.size == blinded.size)
        if (evaluated.size != blinded.size || evaluated.isEmpty()) return null
        if (!Ristretto.isValidNonIdentity(pk) || evaluated.any { !Ristretto.isValidNonIdentity(it) }) return null
        if (!verifyProof(pk, blinded.map { it.element }, evaluated, proof)) return null
        return inputs.indices.map { i ->
            val inv = Ristretto.invert(blinded[i].blind) ?: return null
            val n = Ristretto.mul(inv, evaluated[i]) ?: return null
            sha512(u16(inputs[i].size), inputs[i], u16(n.size), n, FINALIZE)
        }
    }

    /** RFC 9497 section 2.2.2 `VerifyProof`, with `A = G` and `B = pk`. */
    fun verifyProof(pk: ByteArray, c: List<ByteArray>, d: List<ByteArray>, proof: ByteArray): Boolean {
        if (proof.size != 64) return false
        val pc = proof.copyOfRange(0, 32)
        val ps = proof.copyOfRange(32, 64)
        if (!Ristretto.isCanonicalScalar(pc) || !Ristretto.isCanonicalScalar(ps)) return false
        val (m, z) = computeComposites(pk, c, d) ?: return false
        val t2 = combine(ps, GENERATOR, pc, pk) ?: return false
        val t3 = combine(ps, m, pc, z) ?: return false
        val transcript = lp(pk) + lp(m) + lp(z) + lp(t2) + lp(t3) + CHALLENGE
        return hashToScalar(transcript).constantTimeEquals(pc)
    }

    /** RFC 9497 section 2.2.1 `ComputeComposites`, the client's form (no private key). */
    internal fun computeComposites(b: ByteArray, c: List<ByteArray>, d: List<ByteArray>): Pair<ByteArray, ByteArray>? {
        val seed = sha512(lp(b), lp(SEED_DST))
        var m: ByteArray? = null
        var z: ByteArray? = null
        for (i in c.indices) {
            val di = hashToScalar(lp(seed) + u16(i) + lp(c[i]) + lp(d[i]) + COMPOSITE)
            val mi = Ristretto.mul(di, c[i]) ?: return null
            val zi = Ristretto.mul(di, d[i]) ?: return null
            m = if (m == null) mi else Ristretto.add(mi, m) ?: return null
            z = if (z == null) zi else Ristretto.add(zi, z) ?: return null
        }
        return Pair(m ?: return null, z ?: return null)
    }

    /** `a · p + b · q`. */
    private fun combine(a: ByteArray, p: ByteArray, b: ByteArray, q: ByteArray): ByteArray? {
        val x = Ristretto.mul(a, p) ?: return null
        val y = Ristretto.mul(b, q) ?: return null
        return Ristretto.add(x, y)
    }

    internal fun lp(b: ByteArray): ByteArray = u16(b.size) + b
}
