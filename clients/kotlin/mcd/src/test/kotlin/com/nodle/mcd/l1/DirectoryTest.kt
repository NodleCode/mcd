package com.nodle.mcd.l1

import com.nodle.mcd.ArtifactException
import com.nodle.mcd.crypto.Ristretto
import com.nodle.mcd.support.TestDirectory
import java.security.SecureRandom
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

class DirectoryTest {
    private val rnd = SecureRandom()

    private fun output() = OprfOutput(ByteArray(64).also(rnd::nextBytes))

    private fun key() = Ristretto.mulBase(Ristretto.randomScalar())!!

    @Test
    fun test_filter_member_without_a_record_is_unresolvable() {
        val resolved = output()
        val missing = output()
        val pub = key()
        val d = TestDirectory(log2m = 6, oprfPublicKey = key())
            .add(resolved, Entry(pub, 4u))
            .add(missing, Entry(key(), 0u), withRecord = false)
        val filter = d.filterPartitions()
        val table = d.keyTablePartitions()
        val dir = Directory.open(d.manifest(filter, table), d.verifyingKey, filter, table)
        val r = assertIs<Lookup.Resolved>(dir.resolve(resolved))
        assertContentEquals(pub, r.entry.pubkey)
        assertEquals(4u, r.entry.generation)
        assertEquals(Lookup.Unresolvable, dir.resolve(missing))
        assertEquals(Lookup.NotMember, dir.resolve(output()))
        assertEquals("9.0.43", dir.manifest.phoneMetadataVersion)
        assertEquals("https://directory.test", dir.manifest.apiEndpoint)
    }

    @Test
    fun test_a_phone_metadata_mismatch_is_reported_and_lookups_still_run() {
        val out = output()
        val pub = key()
        val d = TestDirectory(oprfPublicKey = key(), phoneMetadataVersion = "9.0.21").add(out, Entry(pub, 0u))
        val filter = d.filterPartitions()
        val table = d.keyTablePartitions()
        val dir = Directory.open(d.manifest(filter, table), d.verifyingKey, filter, table)
        assertFalse(dir.manifest.phoneMetadataMatches)
        assertContentEquals(pub, assertIs<Lookup.Resolved>(dir.resolve(out)).entry.pubkey)
        assertTrue(Manifest.verify(TestDirectory(oprfPublicKey = key()).manifest(), d.verifyingKey).phoneMetadataMatches)
    }

    @Test
    fun test_a_record_under_another_epoch_does_not_open() {
        val out = output()
        val d = TestDirectory(epoch = 1u, oprfPublicKey = key()).add(out, Entry(key(), 0u))
        val table = d.keyTablePartitions()
        // The same records published under a manifest of epoch 2: the salt differs.
        val e2 = TestDirectory(epoch = 2u, oprfPublicKey = d.oprfPublicKey).add(out, Entry(key(), 0u), withRecord = false)
        val filter = e2.filterPartitions()
        val dir = Directory.open(e2.manifest(filter, table), e2.verifyingKey, filter, table)
        assertEquals(Lookup.Unresolvable, dir.resolve(out))
    }

    private fun open(d: TestDirectory): Directory {
        val filter = d.filterPartitions()
        val table = d.keyTablePartitions()
        return Directory.open(d.manifest(filter, table), d.verifyingKey, filter, table)
    }

    @Test
    fun test_self_check_match_opens_lookups() {
        val own = output()
        val peer = output()
        val enrolled = Entry(key(), 2u)
        val dir = open(TestDirectory(log2m = 6, oprfPublicKey = key()).add(own, enrolled).add(peer, Entry(key(), 0u)))
        assertFailsWith<SelfCheckRequiredException> { dir.lookup(peer) }
        assertEquals(SelfCheck.MATCH, dir.checkSelf(own, Entry(enrolled.pubkey, 2u)))
        assertIs<Lookup.Resolved>(dir.lookup(peer))
        // A failing check on the same manifest closes lookups again.
        assertEquals(SelfCheck.SUBSTITUTED, dir.checkSelf(own, Entry(key(), 2u)))
        assertFailsWith<SelfCheckRequiredException> { dir.lookup(peer) }
    }

    @Test
    fun test_own_view_needs_a_matching_self_check() {
        val own = output()
        val enrolled = Entry(key(), 1u)
        val dir = open(TestDirectory(oprfPublicKey = key()).add(own, enrolled))
        val value = "xmtp".encodeToByteArray()
        assertFailsWith<SelfCheckRequiredException> { dir.ownView(value) }
        assertEquals(SelfCheck.MATCH, dir.checkSelf(own, enrolled))
        val view = dir.ownView(value)
        assertTrue(view.isValid)
        assertTrue(view.isFor(dir.manifest))
        assertFalse(view.isFor(open(TestDirectory(epoch = dir.manifest.epoch, oprfPublicKey = key())).manifest), "same epoch, other body")
        // A failing check on the same manifest refuses new views and revokes the one already out.
        assertEquals(SelfCheck.STALE_GENERATION, dir.checkSelf(own, Entry(key(), 2u)))
        assertFailsWith<SelfCheckRequiredException> { dir.ownView(value) }
        assertFalse(view.isValid)
        assertEquals(SelfCheck.MATCH, dir.checkSelf(own, enrolled))
        assertTrue(dir.ownView(value).isValid)
        assertFalse(view.isValid, "a revoked view stays revoked")
    }

    @Test
    fun test_self_check_detects_a_substituted_key() {
        val own = output()
        val mine = key()
        // The directory publishes another key for the own number, at the same generation and at a later one.
        for (published in listOf(Entry(key(), 1u), Entry(key(), 2u), Entry(mine, 2u))) {
            val dir = open(TestDirectory(oprfPublicKey = key()).add(own, published))
            assertEquals(SelfCheck.SUBSTITUTED, dir.checkSelf(own, Entry(mine, 1u)))
            assertFailsWith<SelfCheckRequiredException> { dir.lookup(output()) }
        }
    }

    @Test
    fun test_self_check_reports_the_own_number_missing_after_enrollment() {
        val own = output()
        val enrolled = Entry(key(), 0u)
        // A build without the enrollment, and one whose filter holds it but no record opens.
        for (d in listOf(
            TestDirectory(oprfPublicKey = key()).add(output(), Entry(key(), 0u)),
            TestDirectory(oprfPublicKey = key()).add(own, enrolled, withRecord = false),
        )) {
            val dir = open(d)
            assertEquals(SelfCheck.MISSING, dir.checkSelf(own, enrolled))
            assertFailsWith<SelfCheckRequiredException> { dir.lookup(output()) }
        }
    }

    @Test
    fun test_self_check_reports_a_stale_generation() {
        val own = output()
        val dir = open(TestDirectory(oprfPublicKey = key()).add(own, Entry(key(), 3u)))
        assertEquals(SelfCheck.STALE_GENERATION, dir.checkSelf(own, Entry(key(), 4u)))
        assertFailsWith<SelfCheckRequiredException> { dir.lookup(output()) }
    }

    @Test
    fun test_partition_shape_errors() {
        val d = TestDirectory(oprfPublicKey = key())
        val filter = d.filterPartitions()
        val table = d.keyTablePartitions()
        val manifest = Manifest.verify(d.manifest(filter, table), d.verifyingKey)
        assertEquals(1, manifest.filter.partitionCount)
        assertFailsWith<ArtifactException> { Directory.open(manifest, filter + filter, table) }
        assertFailsWith<ArtifactException> { Directory.open(manifest, listOf(filter[0] + 0), table) }
    }
}
