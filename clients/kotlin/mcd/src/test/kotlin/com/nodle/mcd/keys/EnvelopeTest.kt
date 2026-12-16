package com.nodle.mcd.keys

import java.io.IOException
import javax.crypto.Cipher
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNotNull
import kotlin.test.assertNull

class EnvelopeTest {
    /** A blob in memory whose next write or delete can fail, as a crash or a full disk would. */
    private class Blob : BlobStore {
        var bytes: ByteArray? = null
        var failWrite = false
        var failDelete = false
        var reads = 0
        override fun read() = bytes.also { reads++ }
        override fun write(blob: ByteArray) {
            if (failWrite) throw IOException("process died")
            bytes = blob
        }
        override fun delete() {
            if (failDelete) throw IOException("could not delete")
            bytes = null
        }
    }

    /** Seals the way 0.2.0 did: AES-GCM directly under the wrapping key, `nonce || ct || tag`. */
    private class Direct(private val key: WrappingKey, private val inner: BlobStore) : BlobStore {
        override fun read(): ByteArray? = inner.read()?.let { b ->
            Cipher.getInstance("AES/GCM/NoPadding").run {
                init(Cipher.DECRYPT_MODE, key.get(), GCMParameterSpec(128, b, 0, 12))
                doFinal(b, 12, b.size - 12)
            }
        }
        override fun write(blob: ByteArray) {
            val c = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.ENCRYPT_MODE, key.get()) }
            inner.write(c.iv + c.doFinal(blob))
        }
        override fun delete() = inner.delete()
    }

    private val hardware = WrappingKey { SecretKeySpec(ByteArray(32) { 7 }, "AES") }
    private val wrappedKey = Blob()
    private var unlocked = true
    private val dataKey = DataKey(Direct(hardware, wrappedKey), { unlocked })
    private val legacyFile = Blob()
    private val newFile = Blob()
    private fun store() = EnvelopeBlobStore(dataKey, newFile, "state", Direct(hardware, legacyFile))

    @Test
    fun test_a_record_round_trips_and_the_data_key_is_stored_wrapped_once() {
        val s = store()
        s.write("state".encodeToByteArray())
        assertContentEquals("state".encodeToByteArray(), s.read())
        assertEquals(1 + 12 + 5 + 16, newFile.bytes!!.size)
        assertNotNull(wrappedKey.bytes)
        // Unwrapped once: later records do not read the wrapped key again.
        val reads = wrappedKey.reads
        repeat(3) { s.write(ByteArray(1000)) }
        assertEquals(reads, wrappedKey.reads)
    }

    @Test
    fun test_one_records_file_cannot_stand_in_for_another() {
        store().write("state".encodeToByteArray())
        val sessions = EnvelopeBlobStore(dataKey, Blob().also { it.bytes = newFile.bytes }, "sessions")
        assertFailsWith<SeedUnavailableException> { sessions.read() }
    }

    @Test
    fun test_a_damaged_or_unknown_record_does_not_open() {
        val s = store()
        s.write("state".encodeToByteArray())
        newFile.bytes = newFile.bytes!!.also { it[it.size - 1] = (it[it.size - 1] + 1).toByte() }
        assertFailsWith<SeedUnavailableException> { s.read() }
        newFile.bytes = byteArrayOf(2) + ByteArray(40)
        assertFailsWith<SeedUnavailableException> { s.read() }
    }

    @Test
    fun test_a_record_from_0_2_0_migrates_once_and_the_old_file_goes() {
        Direct(hardware, legacyFile).write("old state".encodeToByteArray())
        val s = store()
        assertContentEquals("old state".encodeToByteArray(), s.read())
        assertNotNull(newFile.bytes)
        assertNull(legacyFile.bytes)
        assertContentEquals("old state".encodeToByteArray(), store().read())
    }

    @Test
    fun test_a_failed_rewrite_still_serves_the_old_record_and_retries_later() {
        Direct(hardware, legacyFile).write("old state".encodeToByteArray())
        // A full disk, say: valid data, not damage. It is served, and nothing asks for a reset.
        newFile.failWrite = true
        assertContentEquals("old state".encodeToByteArray(), store().read())
        assertNull(newFile.bytes)
        assertNotNull(legacyFile.bytes)
        newFile.failWrite = false
        assertContentEquals("old state".encodeToByteArray(), store().read())
        assertNotNull(newFile.bytes)
        assertNull(legacyFile.bytes)
    }

    @Test
    fun test_a_crash_after_the_new_record_but_before_the_old_is_deleted_loses_nothing() {
        Direct(hardware, legacyFile).write("old state".encodeToByteArray())
        legacyFile.failDelete = true
        assertContentEquals("old state".encodeToByteArray(), store().read())
        assertNotNull(legacyFile.bytes)
        // The new record wins from now on: a newer write is not shadowed by the old file.
        store().write("newer".encodeToByteArray())
        assertContentEquals("newer".encodeToByteArray(), store().read())
        legacyFile.failDelete = false
        store().write("newest".encodeToByteArray())
        assertNull(legacyFile.bytes)
    }

    @Test
    fun test_a_crash_inside_delete_never_brings_stale_data_back() {
        // Both files exist: an earlier cleanup of the old one failed.
        Direct(hardware, legacyFile).write("stale".encodeToByteArray())
        store().write("current".encodeToByteArray())
        legacyFile.bytes = Blob().also { Direct(hardware, it).write("stale".encodeToByteArray()) }.bytes
        // The process dies after the first deletion: it must be the old file that went.
        newFile.failDelete = true
        assertFailsWith<IOException> { store().delete() }
        assertNull(legacyFile.bytes)
        newFile.failDelete = false
        assertContentEquals("current".encodeToByteArray(), store().read())
    }

    @Test
    fun test_delete_removes_both_files_so_old_data_never_returns() {
        Direct(hardware, legacyFile).write("old state".encodeToByteArray())
        newFile.bytes = byteArrayOf(9)
        store().delete()
        assertNull(newFile.bytes)
        assertNull(legacyFile.bytes)
        assertNull(store().read())
    }

    @Test
    fun test_a_locked_device_drops_the_cached_key_and_opens_nothing() {
        val s = store()
        s.write("state".encodeToByteArray())
        unlocked = false
        assertFailsWith<SeedUnavailableException> { s.read() }
        assertFailsWith<SeedUnavailableException> { s.write(ByteArray(1)) }
        val reads = wrappedKey.reads
        unlocked = true
        assertContentEquals("state".encodeToByteArray(), s.read())
        // The key was unwrapped again: the cache did not outlive the lock.
        assertEquals(reads + 1, wrappedKey.reads)
    }

    @Test
    fun test_a_malformed_data_key_is_refused() {
        wrappedKey.bytes = null
        Direct(hardware, wrappedKey).write(ByteArray(16))
        assertFailsWith<SeedUnavailableException> { store().write(ByteArray(1)) }
    }
}
