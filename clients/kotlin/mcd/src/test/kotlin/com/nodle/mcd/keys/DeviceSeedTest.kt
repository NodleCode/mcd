package com.nodle.mcd.keys

import com.nodle.mcd.crypto.Ed25519
import com.nodle.mcd.crypto.Ristretto
import com.nodle.mcd.crypto.hkdfSha256
import com.nodle.mcd.internal.u32
import com.nodle.mcd.support.Corpus
import com.nodle.mcd.support.hex
import com.nodle.mcd.support.int
import com.nodle.mcd.support.objs
import com.nodle.mcd.support.optStr
import com.nodle.mcd.support.str
import com.nodle.mcd.support.uint
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

class DeviceSeedTest {
    /** `harness/vectors/device-kat.json`, the frozen derivation (docs/03 section 8). */
    @Test
    fun test_device_kat_keys() {
        val kat = Corpus.load("device-kat.json")
        assertEquals("mcd-device", kat.str("corpus"))
        assertEquals(1, kat.int("version"))
        for (c in kat.objs("keys")) {
            val seedBytes = c.hex("seed")
            val i = c.uint("index")
            val name = "${c.str("seed_name")} at index $i"
            val wide = hkdfSha256(seedBytes, null, "nodle/mcd/device/v1/x".encodeToByteArray() + u32(i), 64)
            assertContentEquals(c.hex("x_wide"), wide, name)
            assertContentEquals(c.hex("x"), Ristretto.reduce(wide), name)
            assertContentEquals(
                c.hex("enroll_seed"),
                hkdfSha256(seedBytes, null, "nodle/mcd/device/v1/enroll".encodeToByteArray() + u32(i)),
                name,
            )
            val k = DeviceSeed(seedBytes).keys(i)
            assertContentEquals(c.hex("x"), k.discoveryPrivateKey.scalar, name)
            assertContentEquals(c.hex("discovery_key"), k.discoveryKey, name)
            assertContentEquals(c.hex("enroll_key"), k.enrollKey, name)
        }
    }

    @Test
    fun test_device_kat_index_recovery() {
        for (c in Corpus.load("device-kat.json").objs("index_recovery")) {
            val got = DeviceSeed(c.hex("seed")).indexOf(c.hex("discovery_key"), c.uint("max"))
            assertEquals(c.optStr("index")?.toUInt(), got, c.str("name"))
        }
    }

    @Test
    fun test_keys_are_deterministic_per_index_and_distinct_across() {
        val seed = DeviceSeed(ByteArray(32) { it.toByte() })
        val a = seed.keys(0u)
        val b = DeviceSeed(seed.export()).keys(0u)
        assertContentEquals(a.discoveryKey, b.discoveryKey)
        assertContentEquals(a.enrollKey, b.enrollKey)
        val c = seed.keys(1u)
        assertFalse(a.discoveryKey.contentEquals(c.discoveryKey))
        assertFalse(a.enrollKey.contentEquals(c.enrollKey))
        assertTrue(Ristretto.isValidNonIdentity(a.discoveryKey))
        assertTrue(Ed25519.isValidKey(a.enrollKey))
        assertTrue(Ed25519.verify(a.enrollKey, "m".encodeToByteArray(), a.sign("m".encodeToByteArray())))
        assertEquals(43, a.grantCommitment().length)
        assertEquals("DeviceSeed(..)", seed.toString())
        assertEquals("SeedKeys(index=0, ..)", a.toString())
        // A transferred seed finds its index from the published key.
        assertEquals(1u, seed.indexOf(c.discoveryKey, 4u))
        assertEquals(null, seed.indexOf(DeviceSeed.generate().keys(0u).discoveryKey, 4u))
        assertFailsWith<IllegalArgumentException> { DeviceSeed(ByteArray(31)) }
    }

    private class MemoryStore : BlobStore {
        var blob: ByteArray? = null
        override fun read() = blob?.copyOf()
        override fun write(blob: ByteArray) {
            Thread.yield()
            this.blob = blob.copyOf()
        }
        override fun delete() { blob = null }
    }

    private fun aes(): SecretKey = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()

    @Test
    fun test_vault_seals_and_opens() {
        val key = aes()
        val store = MemoryStore()
        val vault = SeedVault({ key }, store)
        assertNull(vault.load())
        val seed = vault.loadOrCreate()
        assertContentEquals(seed.export(), vault.loadOrCreate().export())
        // The blob holds no plaintext seed.
        assertEquals(61, store.blob!!.size)
        assertFalse(store.blob!!.toList().windowed(32).any { it == seed.export().toList() })
        // A tampered blob, another key or a damaged version refuse to open.
        val good = store.blob!!.copyOf()
        store.blob = good.copyOf().also { it[30] = (it[30].toInt() xor 1).toByte() }
        assertFailsWith<SeedUnavailableException> { vault.load() }
        store.blob = good
        assertFailsWith<SeedUnavailableException> { SeedVault({ aes() }, store).load() }
        store.blob = good.copyOf().also { it[0] = 2 }
        assertFailsWith<SeedUnavailableException> { vault.load() }
        vault.delete()
        assertNull(vault.load())
    }

    @Test
    fun test_concurrent_first_use_yields_the_persisted_seed() {
        val key = aes()
        val store = MemoryStore()
        val pool = java.util.concurrent.Executors.newFixedThreadPool(8)
        val start = java.util.concurrent.CountDownLatch(1)
        // Each caller has its own vault over the same storage, as separate androidSeedVault calls do.
        val futures = List(16) { pool.submit<ByteArray> { start.await(); SeedVault({ key }, store).loadOrCreate().export() } }
        start.countDown()
        val seeds = futures.map { it.get().toList() }.toSet()
        pool.shutdown()
        assertEquals(1, seeds.size)
        assertEquals(seeds.single(), SeedVault({ key }, store).load()!!.export().toList())
    }
}
