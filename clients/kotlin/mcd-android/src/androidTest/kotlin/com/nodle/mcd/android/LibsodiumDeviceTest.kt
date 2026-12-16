package com.nodle.mcd.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.ionspin.kotlin.crypto.LibsodiumInitializer
import com.ionspin.kotlin.crypto.ristretto255.Ristretto255LowLevel
import com.nodle.mcd.keys.DeviceSeed
import org.json.JSONObject
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith

/**
 * The packaged libsodium on a device: every ristretto255 call the client makes resolves and
 * computes. JVM tests load the desktop build, so only this catches a minimal Android build.
 */
@RunWith(AndroidJUnit4::class)
@OptIn(ExperimentalUnsignedTypes::class, ExperimentalStdlibApi::class)
class LibsodiumDeviceTest {
    @Before
    fun load() {
        if (!LibsodiumInitializer.isInitialized()) LibsodiumInitializer.initializeWithCallback {}
    }

    /** `harness/vectors/device-kat.json`: `reduce`, `n · B` and Ed25519 key derivation. */
    @Test
    fun test_device_seed_matches_the_corpus() {
        val json = InstrumentationRegistry.getInstrumentation().context.assets.open("device-kat.json")
            .use { it.readBytes().decodeToString() }
        val cases = JSONObject(json).getJSONArray("keys")
        assertTrue(cases.length() > 0)
        for (i in 0 until cases.length()) {
            val c = cases.getJSONObject(i)
            val keys = DeviceSeed(c.getString("seed").hexToByteArray()).keys(c.getInt("index").toUInt())
            assertArrayEquals(c.getString("discovery_key").hexToByteArray(), keys.discoveryKey)
            assertArrayEquals(c.getString("enroll_key").hexToByteArray(), keys.enrollKey)
        }
    }

    /** An OPRF blind, evaluation and unblind: `r⁻¹ · k · (r · P) = k · P`. */
    @Test
    fun test_oprf_blind_round_trip() {
        val p = Ristretto255LowLevel.pointFromHash(UByteArray(64) { it.toUByte() })
        val r = Ristretto255LowLevel.randomScalar()
        val k = Ristretto255LowLevel.reduceScalar(UByteArray(64) { (it * 7).toUByte() })

        val blinded = Ristretto255LowLevel.scalarMultiplication(r, p)
        assertTrue(Ristretto255LowLevel.isValidPoint(blinded))
        val evaluated = Ristretto255LowLevel.scalarMultiplication(k, blinded)
        val unblinded = Ristretto255LowLevel.scalarMultiplication(Ristretto255LowLevel.invertScalar(r), evaluated)
        assertEquals(Ristretto255LowLevel.scalarMultiplication(k, p).toList(), unblinded.toList())

        // k · B + k · P = k · (B + P)
        val base = Ristretto255LowLevel.scalarMultiplicationBase(k)
        val sum = Ristretto255LowLevel.addPoints(base, Ristretto255LowLevel.scalarMultiplication(k, p))
        val b = Ristretto255LowLevel.scalarMultiplicationBase(UByteArray(32).also { it[0] = 1u })
        assertEquals(Ristretto255LowLevel.scalarMultiplication(k, Ristretto255LowLevel.addPoints(b, p)).toList(), sum.toList())
    }
}
