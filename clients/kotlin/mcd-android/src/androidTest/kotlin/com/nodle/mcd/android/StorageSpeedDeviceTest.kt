package com.nodle.mcd.android

import android.os.Build
import android.security.keystore.KeyInfo
import android.util.Log
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.nodle.mcd.keys.DataKey
import com.nodle.mcd.keys.EnvelopeBlobStore
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyStore
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import kotlin.random.Random

/**
 * Save speed on a device: a state blob the size a 500-contact book and 512 held tokens produce,
 * sealed the way 0.2.0 did (AES-GCM directly on the Keystore key) and the way 0.2.1 does (a data
 * key the Keystore key wraps, software AES-GCM). Logs under [TAG]. The old path is measured, not
 * asserted: on StrongBox it takes seconds a save.
 */
@RunWith(AndroidJUnit4::class)
class StorageSpeedDeviceTest {
    private val ctx = InstrumentationRegistry.getInstrumentation().targetContext

    @Test
    fun test_direct_keystore_sealing_speed() {
        val key = KeystoreWrappingKey(ctx, "com.nodle.mcd.bench.direct")
        log("securityLevel ${securityLevel(key.get())}")
        val store = SealedBlobStore(key, NoBackupFileStore(ctx, "bench-direct.bin"))
        for (size in listOf(STATE_WITH_TOKENS, STATE_WITHOUT_TOKENS)) {
            val blob = Random(1).nextBytes(size)
            store.write(blob) // warm-up
            val ms = time(5) { store.write(blob) }
            val readMs = time(3) { store.read() }
            log("direct size=$size writeMs=$ms readMs=$readMs")
        }
        store.delete()
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry("com.nodle.mcd.bench.direct")
    }

    @Test
    fun test_envelope_sealing_speed() {
        val key = KeystoreWrappingKey(ctx, "com.nodle.mcd.bench.envelope")
        log("securityLevel ${securityLevel(key.get())}")
        val wrapped = SealedBlobStore(key, NoBackupFileStore(ctx, "bench-datakey.bin"))
        val unwrapMs = time(1) { DataKey(wrapped).get() } // creates and wraps
        val dataKey = DataKey(wrapped)
        val firstGetMs = time(1) { dataKey.get() } // unwraps through the hardware once
        log("envelope dataKey createMs=$unwrapMs unwrapMs=$firstGetMs")
        val store = EnvelopeBlobStore(dataKey, NoBackupFileStore(ctx, "bench-envelope.bin"), "state")
        for (size in listOf(STATE_WITH_TOKENS, STATE_WITHOUT_TOKENS)) {
            val blob = Random(1).nextBytes(size)
            store.write(blob)
            val ms = timeMicros(20) { store.write(blob) }
            val readMs = timeMicros(20) { store.read() }
            log("envelope size=$size writeMicros=$ms readMicros=$readMs")
            assertTrue("envelope save of $size took ${ms}us", ms < 250_000)
        }
        val round = Random(2).nextBytes(STATE_WITHOUT_TOKENS)
        val roundMs = time(1) { repeat(ROUND_SAVES) { store.write(round) } }
        log("envelope round saves=$ROUND_SAVES size=$STATE_WITHOUT_TOKENS totalMs=$roundMs")
        store.delete()
        wrapped.delete()
        KeyStore.getInstance("AndroidKeyStore").apply { load(null) }.deleteEntry("com.nodle.mcd.bench.envelope")
    }

    private fun timeMicros(n: Int, block: () -> Unit): Long {
        val t0 = System.nanoTime()
        repeat(n) { block() }
        return (System.nanoTime() - t0) / n / 1_000
    }

    private fun securityLevel(key: SecretKey): String {
        val info = SecretKeyFactory.getInstance(key.algorithm, "AndroidKeyStore").getKeySpec(key, KeyInfo::class.java) as KeyInfo
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
            when (info.securityLevel) {
                android.security.keystore.KeyProperties.SECURITY_LEVEL_STRONGBOX -> "STRONGBOX"
                android.security.keystore.KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT -> "TEE"
                else -> info.securityLevel.toString()
            }
        } else {
            @Suppress("DEPRECATION")
            "insideSecureHardware=${info.isInsideSecureHardware}"
        }
    }

    private fun time(n: Int, block: () -> Unit): Long {
        val t0 = System.nanoTime()
        repeat(n) { block() }
        return (System.nanoTime() - t0) / n / 1_000_000
    }

    private fun log(msg: String) {
        Log.i(TAG, msg)
    }

    private companion object {
        const val TAG = "McdStorageSpeed"
        const val STATE_WITH_TOKENS = 541_588
        const val STATE_WITHOUT_TOKENS = 159_125

        /** Saves in a round with 50 due introductions: about three each (spend, step, after). */
        const val ROUND_SAVES = 150
    }
}
