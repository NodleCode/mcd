package com.nodle.mcd.client

import com.nodle.mcd.keys.DeviceSeed
import com.nodle.mcd.keys.SeedVault
import java.io.IOException
import javax.crypto.spec.SecretKeySpec
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertNull

class StorageGenerationsTest {
    /** Two generations in memory, a marker that can crash on write, and a deletion that can fail. */
    private class Device {
        var marker = GenerationMarker.Marker(StorageProtection.BACKGROUND)
        /** The marker write (1-based, counted from now) at which the process dies. */
        var crashOnMarkerWrite = 0
        private var markerWrites = 0
        var supportsLocked = true
        var failDeletions = 0
        val blobs = StorageProtection.entries.associateWith { Triple(MemoryStorage.Blob(), MemoryStorage.Blob(), MemoryStorage.Blob()) }

        fun generations() = StorageGenerations(
            object : GenerationMarker {
                override fun read() = marker
                override fun write(marker: GenerationMarker.Marker) {
                    if (++markerWrites == crashOnMarkerWrite) throw IOException("process died")
                    this@Device.marker = marker
                }
            },
            { mode ->
                val (seed, state, sessions) = blobs.getValue(mode)
                StorageRecords(SeedVault({ SecretKeySpec(ByteArray(32) { mode.ordinal.toByte() }, "AES") }, seed), state, sessions)
            },
            { mode ->
                if (failDeletions > 0) {
                    failDeletions--
                    throw IOException("could not delete")
                }
                blobs.getValue(mode).toList().forEach { it.delete() }
            },
            { it != StorageProtection.LOCKED || supportsLocked },
        )

        fun holds(mode: StorageProtection) = blobs.getValue(mode).toList().any { it.bytes != null }
    }

    @Test
    fun test_a_switch_copies_then_deletes_the_old_generation() {
        val d = Device()
        val g = d.generations().also { it.open() }
        val seed = DeviceSeed.generate()
        g.records().seed.save(seed)
        g.records().state.write("state".encodeToByteArray())
        g.change(StorageProtection.LOCKED)
        assertEquals(StorageProtection.LOCKED, g.current)
        assertContentEquals(seed.export(), g.records().seed.load()!!.export())
        assertContentEquals("state".encodeToByteArray(), g.records().state.read())
        assertEquals(false, d.holds(StorageProtection.BACKGROUND))
        assertNull(g.pendingDeletion)
    }

    @Test
    fun test_a_crash_while_copying_keeps_the_old_generation_and_deletes_the_scratch_copy() {
        val d = Device()
        val g = d.generations().also { it.open() }
        g.records().state.write("state".encodeToByteArray())
        // The second marker write is the switch itself: the process dies after copying, before it.
        d.crashOnMarkerWrite = 2
        assertFailsWith<IOException> { g.change(StorageProtection.LOCKED) }
        assertEquals(true, d.holds(StorageProtection.LOCKED)) // the scratch copy, marked for deletion
        assertEquals(StorageProtection.LOCKED, g.pendingDeletion)
        val reopened = d.generations().also { it.open() }
        assertEquals(StorageProtection.BACKGROUND, reopened.current)
        assertEquals(false, d.holds(StorageProtection.LOCKED))
        assertContentEquals("state".encodeToByteArray(), reopened.records().state.read())
    }

    @Test
    fun test_a_record_absent_at_the_source_is_deleted_at_the_destination() {
        val d = Device()
        val g = d.generations().also { it.open() }
        g.records().state.write("state".encodeToByteArray())
        // A stale destination record left by anything earlier.
        d.blobs.getValue(StorageProtection.LOCKED).third.write("stale".encodeToByteArray())
        g.change(StorageProtection.LOCKED)
        assertNull(g.records().sessions.read())
        assertContentEquals("state".encodeToByteArray(), g.records().state.read())
    }

    @Test
    fun test_an_unsupported_mode_is_refused_before_anything_changes() {
        val d = Device().apply { supportsLocked = false }
        val g = d.generations().also { it.open() }
        g.records().state.write("state".encodeToByteArray())
        val before = d.marker
        assertFailsWith<IllegalArgumentException> { g.change(StorageProtection.LOCKED) }
        assertEquals(before, d.marker)
        assertEquals(false, d.holds(StorageProtection.LOCKED))
    }

    @Test
    fun test_a_failed_deletion_stays_pending_is_reported_and_is_finished_later() {
        val d = Device()
        val g = d.generations().also { it.open() }
        g.records().state.write("state".encodeToByteArray())
        d.failDeletions = 1
        assertFailsWith<IOException> { g.change(StorageProtection.LOCKED) }
        // The switch happened; the old generation is pending deletion, not forgotten.
        assertEquals(StorageProtection.LOCKED, g.current)
        assertEquals(StorageProtection.BACKGROUND, g.pendingDeletion)
        assertEquals(true, d.holds(StorageProtection.BACKGROUND))
        // Opening again finishes it.
        d.generations().open()
        assertNull(g.pendingDeletion)
        assertEquals(false, d.holds(StorageProtection.BACKGROUND))
    }

    @Test
    fun test_every_switch_first_finishes_a_pending_deletion_or_refuses() {
        val d = Device()
        val g = d.generations().also { it.open() }
        g.records().state.write("state".encodeToByteArray())
        d.failDeletions = 2
        assertFailsWith<IOException> { g.change(StorageProtection.LOCKED) }
        // Still failing: the next switch refuses rather than stacking a second pending generation.
        assertFailsWith<IOException> { g.change(StorageProtection.BACKGROUND) }
        assertEquals(StorageProtection.LOCKED, g.current)
        g.change(StorageProtection.BACKGROUND)
        assertEquals(StorageProtection.BACKGROUND, g.current)
        assertContentEquals("state".encodeToByteArray(), g.records().state.read())
        assertEquals(false, d.holds(StorageProtection.LOCKED))
    }

    @Test
    fun test_a_switch_copies_the_token_record_before_the_state() {
        val blobs = StorageProtection.entries.associateWith { List(4) { MemoryStorage.Blob() } }
        var current = GenerationMarker.Marker(StorageProtection.BACKGROUND)
        val order = mutableListOf<String>()
        class Logged(val name: String, val inner: MemoryStorage.Blob) : com.nodle.mcd.keys.BlobStore by inner {
            override fun write(blob: ByteArray) {
                order += name
                inner.write(blob)
            }
        }
        val g = StorageGenerations(
            object : GenerationMarker {
                override fun read() = current
                override fun write(marker: GenerationMarker.Marker) { current = marker }
            },
            { mode ->
                val (seed, state, sessions, tokens) = blobs.getValue(mode)
                StorageRecords(SeedVault({ SecretKeySpec(ByteArray(32) { 1 }, "AES") }, seed), Logged("state", state), sessions, Logged("tokens", tokens))
            },
            { mode -> blobs.getValue(mode).forEach { it.delete() } },
        ).also { it.open() }
        g.records().tokens!!.write("tokens".encodeToByteArray())
        g.records().state.write("state".encodeToByteArray())
        order.clear()
        g.change(StorageProtection.LOCKED)
        assertContentEquals("tokens".encodeToByteArray(), g.records().tokens!!.read())
        assertEquals(listOf("tokens", "state"), order)
        assertNull(blobs.getValue(StorageProtection.BACKGROUND)[3].bytes)
    }
}
