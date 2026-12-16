package com.nodle.mcd.crypto

import java.math.BigInteger
import java.security.SecureRandom
import kotlin.test.Test
import kotlin.test.assertEquals

class RistrettoTest {
    private val order = BigInteger.TWO.pow(252) + BigInteger("27742317777372353535851937790883648493")

    private fun le(n: BigInteger): ByteArray {
        val be = n.toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
        return ByteArray(32).also { out -> be.reversed().forEachIndexed { i, b -> out[i] = b } }
    }

    @Test
    fun test_canonical_scalar_comparison_matches_big_integer() {
        val edges = listOf(BigInteger.ZERO, BigInteger.ONE, order - BigInteger.ONE, order, order + BigInteger.ONE, BigInteger.TWO.pow(256) - BigInteger.ONE)
        val rnd = SecureRandom()
        val random = List(2_000) { BigInteger(256, rnd) } + List(2_000) { order + BigInteger.valueOf(rnd.nextLong()) }
        for (n in edges + random.filter { it.signum() >= 0 && it.bitLength() <= 256 }) {
            assertEquals(n < order, Ristretto.isCanonicalScalar(le(n)), n.toString(16))
        }
    }
}
