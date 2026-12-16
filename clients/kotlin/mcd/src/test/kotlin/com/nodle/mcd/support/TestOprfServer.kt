package com.nodle.mcd.support

import com.ionspin.kotlin.crypto.ristretto255.Ristretto255LowLevel
import com.nodle.mcd.crypto.Ristretto
import com.nodle.mcd.crypto.Sodium
import com.nodle.mcd.crypto.Voprf
import com.nodle.mcd.internal.u16

/**
 * The server half of RFC 9497 VOPRF, for tests only: `DeriveKeyPair`, `BlindEvaluate` and
 * `GenerateProof` (sections 3.2.1, 3.3.2 and 2.2.1). It reproduces the corpora's keys from their
 * seeds and lets client tests play a directory, including one that misbehaves.
 */
class TestOprfServer(val sk: ByteArray) {
    val pk: ByteArray = Ristretto.mulBase(sk)!!

    fun evaluate(blinded: ByteArray): ByteArray = Ristretto.mul(sk, blinded)!!

    /** The unblinded output for a number, computed directly as the builder does. */
    fun evaluateDirect(e164: String): ByteArray {
        val input = "nodle/mcd/l1/v1/$e164".encodeToByteArray()
        val n = Ristretto.mul(sk, Voprf.hashToGroup(input))!!
        return com.nodle.mcd.internal.sha512(u16(input.size), input, u16(n.size), n, "Finalize".encodeToByteArray())
    }

    /** `GenerateProof` with `ComputeCompositesFast`. [r] is random except in known-answer tests. */
    fun proof(c: List<ByteArray>, d: List<ByteArray>, r: ByteArray = Ristretto.randomScalar()): ByteArray {
        val (m, _) = Voprf.computeComposites(pk, c, d)!!
        val z = Ristretto.mul(sk, m)!!
        val t2 = Ristretto.mulBase(r)!!
        val t3 = Ristretto.mul(r, m)!!
        val transcript = Voprf.lp(pk) + Voprf.lp(m) + Voprf.lp(z) + Voprf.lp(t2) + Voprf.lp(t3) + Voprf.CHALLENGE
        val challenge = Voprf.hashToScalar(transcript)
        Sodium.ensure()
        val ck = Ristretto255LowLevel.multiplyScalars(challenge.asUByteArray(), sk.asUByteArray())
        val s = Ristretto255LowLevel.subtractScalars(r.asUByteArray(), ck).asByteArray()
        return challenge + s
    }

    /** Evaluates a batch and proves it, as `POST /v1/evaluate` does. */
    fun evaluateBatch(blinded: List<ByteArray>): Pair<List<ByteArray>, ByteArray> {
        val evaluated = blinded.map(::evaluate)
        return evaluated to proof(blinded, evaluated)
    }

    companion object {
        private val DST = "DeriveKeyPair".encodeToByteArray() + Voprf.CONTEXT

        /** RFC 9497 `DeriveKeyPair(seed, info)`. */
        fun derive(seed: ByteArray, info: ByteArray): TestOprfServer {
            val input = seed + u16(info.size) + info
            for (counter in 0..255) {
                val sk = Voprf.hashToScalar(input + byteArrayOf(counter.toByte()), DST)
                if (sk.any { it != 0.toByte() }) return TestOprfServer(sk)
            }
            error("DeriveKeyPairError")
        }
    }
}
