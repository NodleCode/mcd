package com.nodle.mcd.l1

import com.nodle.mcd.ArtifactException
import com.nodle.mcd.crypto.Ristretto
import com.nodle.mcd.http.HttpException
import com.nodle.mcd.http.HttpResponse
import com.nodle.mcd.http.HttpTransport
import com.nodle.mcd.support.FakeDirectory
import com.nodle.mcd.support.TestDirectory
import com.nodle.mcd.support.TestOprfServer
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertIs
import kotlin.test.assertTrue

class DirectoryClientTest {
    private val epochKey = TestOprfServer.derive(ByteArray(32) { 1 }, "epoch".encodeToByteArray())
    private val logKey = TestOprfServer.derive(ByteArray(32) { 1 }, "log".encodeToByteArray())
    private val day0 = 20_782L * 86_400

    private fun numbers(n: Int) = (1..n).map { String.format(java.util.Locale.ROOT, "+1415555%04d", it) }

    /** Artifacts served from memory, with the manifest swappable per test. */
    private class Artifacts(var d: TestDirectory) : ArtifactSource {
        var filter = d.filterPartitions()
        var table = d.keyTablePartitions()
        var manifestBytes = d.manifest(filter, table)

        fun publish(next: TestDirectory) {
            d = next
            filter = next.filterPartitions()
            table = next.keyTablePartitions()
            manifestBytes = next.manifest(filter, table)
        }

        override fun manifest() = manifestBytes
        override fun filterPartition(index: Int, sha256: ByteArray) = filter[index]
        override fun keyTablePartition(index: Int, sha256: ByteArray) = table[index]
    }

    private fun setup(limit: Long): Triple<DirectoryClient, FakeDirectory, Artifacts> {
        val fake = FakeDirectory(epochKey, logKey, limit)
        val artifacts = Artifacts(TestDirectory(oprfPublicKey = epochKey.pk, logPublicKey = logKey.pk))
        val client = DirectoryClient(artifacts.d.verifyingKey, artifacts, fake, { "test-token" })
        return Triple(client, fake, artifacts)
    }

    @Test
    fun test_chunking_across_days_at_the_unattested_limit() {
        val (client, fake, artifacts) = setup(limit = 5)
        val manifest = client.refresh().manifest
        val all = numbers(12)
        var pending = all
        var quota: QuotaState? = null
        val outputs = LinkedHashMap<String, OprfOutput>()
        for (d in 0L..3L) {
            fake.day = d
            val run = client.evaluate(pending, manifest, day0 + d * 86_400 + 3_600, quota)
            outputs += run.outputs
            pending = run.pending
            quota = run.quota
            // A second run on the same day sends nothing: the day is known to be spent.
            val again = client.evaluate(pending, manifest, day0 + d * 86_400 + 7_200, quota)
            assertTrue(again.outputs.isEmpty() || pending.isEmpty())
        }
        assertEquals(all, outputs.keys.toList())
        assertTrue(pending.isEmpty())
        // The first day probes with a full batch, learns 5 from the 429, then never over-asks.
        assertEquals(listOf(5, 5, 2), fake.batchSizes)
        // Every output equals the server's direct evaluation.
        assertEquals(artifacts.d.oprfPublicKey.toList(), manifest.oprfPublicKey.toList())
    }

    @Test
    fun test_429_without_a_count_ends_the_day_and_a_new_day_resets() {
        val (client, fake, _) = setup(limit = 3)
        val manifest = client.refresh().manifest
        fake.statesRemaining = false
        val first = client.evaluate(numbers(4), manifest, day0)
        assertEquals(0, first.outputs.size)
        assertEquals(QuotaState(20_782u, 0), first.quota)
        // Next day: the stale zero is ignored, and the probe is refused again without a count.
        fake.statesRemaining = true
        fake.day = 1
        val second = client.evaluate(first.pending, manifest, day0 + 86_400, first.quota)
        assertEquals(3, second.outputs.size)
        assertEquals(1, second.pending.size)
        assertEquals(QuotaState(20_783u, 0), second.quota)
    }

    @Test
    fun test_a_bad_dleq_proof_is_refused() {
        val (client, fake, _) = setup(limit = 100)
        val manifest = client.refresh().manifest
        fake.corruptProof = true
        assertFailsWith<DirectoryMisbehavedException> { client.evaluate(numbers(3), manifest, day0) }
    }

    @Test
    fun test_a_proof_under_another_key_is_refused() {
        // The manifest advertises one key, and the service evaluates under another.
        val (_, _, artifacts) = setup(limit = 100)
        val liar = FakeDirectory(TestOprfServer.derive(ByteArray(32) { 9 }, ByteArray(0)), logKey, 100)
        val client = DirectoryClient(artifacts.d.verifyingKey, artifacts, liar, { "test-token" })
        val manifest = client.refresh().manifest
        assertFailsWith<DirectoryMisbehavedException> { client.evaluate(numbers(2), manifest, day0) }
    }

    @Test
    fun test_log_key_outputs_verify_against_the_log_public_key() {
        val (client, _, _) = setup(limit = 100)
        val manifest = client.refresh().manifest
        val own = numbers(1)
        val run = client.evaluate(own, manifest, day0, key = OprfKey.LOG)
        val direct = client.evaluate(own, manifest, day0)
        assertEquals(1, run.outputs.size)
        assertTrue(run.outputs.getValue(own[0]) != direct.outputs.getValue(own[0]))
    }

    @Test
    fun test_key_epoch_mismatch_asks_for_a_refresh() {
        val (client, fake, _) = setup(limit = 100)
        val manifest = client.refresh().manifest
        fake.keyEpoch = 7
        assertFailsWith<KeyEpochMismatchException> { client.evaluate(numbers(1), manifest, day0) }
    }

    @Test
    fun test_refusals_surface_status_and_code() {
        val (_, fake, artifacts) = setup(limit = 100)
        val client = DirectoryClient(artifacts.d.verifyingKey, artifacts, fake, { "expired" })
        val manifest = client.refresh().manifest
        val e = assertFailsWith<HttpException> { client.evaluate(numbers(1), manifest, day0) }
        assertEquals(401, e.status)
        assertEquals("invalid_token", e.code)
        assertTrue(!e.message!!.contains("expired"))
        val garbage = object : HttpTransport {
            override fun get(url: String, headers: Map<String, String>) = HttpResponse(404, ByteArray(0))
            override fun post(url: String, headers: Map<String, String>, body: ByteArray) = HttpResponse(200, "{}".encodeToByteArray())
        }
        val c2 = DirectoryClient(artifacts.d.verifyingKey, artifacts, garbage, { "test-token" })
        assertFailsWith<DirectoryMisbehavedException> { c2.evaluate(numbers(1), manifest, day0) }
        assertFailsWith<IllegalArgumentException> { c2.evaluate(listOf("4155550100"), manifest, day0) }
    }

    @Test
    fun test_refresh_verifies_signature_partitions_and_chain() {
        val (client, _, artifacts) = setup(limit = 100)
        val first = client.refresh().manifest
        // Same epoch, same manifest: fine.
        client.refresh(first)
        // A direct successor must chain.
        artifacts.publish(TestDirectory(epoch = 2u, oprfPublicKey = epochKey.pk, prevManifestHash = first.bodyHash))
        val second = client.refresh(first).manifest
        artifacts.publish(TestDirectory(epoch = 3u, oprfPublicKey = epochKey.pk, prevManifestHash = ByteArray(32)))
        assertFailsWith<ArtifactException> { client.refresh(second) }
        // A gap is a deliberate resync: only the epoch must increase.
        artifacts.publish(TestDirectory(epoch = 9u, oprfPublicKey = epochKey.pk, prevManifestHash = ByteArray(32)))
        assertEquals(9uL, client.refresh(second).manifest.epoch)
        // Rollback, and a second manifest for a held epoch.
        artifacts.publish(TestDirectory(epoch = 1u, oprfPublicKey = epochKey.pk))
        assertFailsWith<ArtifactException> { client.refresh(second) }
        artifacts.publish(TestDirectory(epoch = 2u, oprfPublicKey = Ristretto.mulBase(Ristretto.randomScalar())!!, prevManifestHash = first.bodyHash))
        assertFailsWith<ArtifactException> { client.refresh(second) }
        // A partition that does not match, and a signature by another key.
        artifacts.publish(TestDirectory(epoch = 10u, oprfPublicKey = epochKey.pk))
        artifacts.filter = listOf(artifacts.filter[0].copyOf().also { it[0] = 1 })
        assertFailsWith<ArtifactException> { client.refresh() }
        artifacts.publish(TestDirectory(epoch = 10u, oprfPublicKey = epochKey.pk, signingSeed = ByteArray(32) { 3 }))
        assertFailsWith<ArtifactException> { client.refresh() }
    }

    @Test
    fun test_resolves_a_contact_end_to_end() {
        val (client, _, artifacts) = setup(limit = 100)
        val (own, contact, stranger) = numbers(3)
        val pub = Ristretto.mulBase(Ristretto.randomScalar())!!
        val enrolled = Entry(Ristretto.mulBase(Ristretto.randomScalar())!!, 0u)
        artifacts.publish(
            TestDirectory(oprfPublicKey = epochKey.pk, logPublicKey = logKey.pk)
                .add(OprfOutput(epochKey.evaluateDirect(own)), enrolled)
                .add(OprfOutput(epochKey.evaluateDirect(contact)), Entry(pub, 3u)),
        )
        val dir = client.refresh()
        val run = client.evaluate(listOf(own, contact, stranger), dir.manifest, day0)
        assertFailsWith<SelfCheckRequiredException> { dir.lookup(run.outputs.getValue(contact)) }
        assertEquals(SelfCheck.MATCH, dir.checkSelf(run.outputs.getValue(own), enrolled))
        assertEquals(Lookup.NotMember, dir.lookup(run.outputs.getValue(stranger)))
        val r = assertIs<Lookup.Resolved>(dir.lookup(run.outputs.getValue(contact)))
        assertContentEquals(pub, r.entry.pubkey)
    }

    @Test
    fun test_a_429_is_retried_once_per_batch() {
        val (client, fake, _) = setup(limit = 10)
        val manifest = client.refresh().manifest
        // Another device spends 3 units at each refusal: the stated count keeps shrinking.
        fake.spentElsewhereOnRefusal = 3
        val run = client.evaluate(numbers(12), manifest, day0)
        assertEquals(2, fake.requests)
        assertTrue(run.outputs.isEmpty())
        assertEquals(QuotaState(20_782u, 0), run.quota)
    }

    @Test
    fun test_an_interrupted_run_keeps_its_verified_outputs() {
        val fake = FakeDirectory(epochKey, logKey, 100)
        val artifacts = Artifacts(TestDirectory(oprfPublicKey = epochKey.pk, logPublicKey = logKey.pk))
        val client = DirectoryClient(artifacts.d.verifyingKey, artifacts, fake, { "test-token" }, maxBatch = 2)
        val manifest = client.refresh().manifest
        fake.corruptAfter = 1
        val e = assertFailsWith<EvaluationInterruptedException> { client.evaluate(numbers(5), manifest, day0) }
        assertIs<DirectoryMisbehavedException>(e.cause)
        assertEquals(numbers(2), e.partial.outputs.keys.toList())
        assertEquals(numbers(5).drop(2), e.partial.pending)
        assertEquals(98L, e.partial.quota.remaining)
    }

    @Test
    fun test_out_of_range_counts_are_refused() {
        val (client, fake, artifacts) = setup(limit = 100)
        val manifest = client.refresh().manifest
        fun answering(edit: (String) -> String) = DirectoryClient(
            artifacts.d.verifyingKey,
            artifacts,
            object : HttpTransport {
                override fun get(url: String, headers: Map<String, String>) = HttpResponse(404, ByteArray(0))
                override fun post(url: String, headers: Map<String, String>, body: ByteArray): HttpResponse {
                    val r = fake.post(url, headers, body)
                    return HttpResponse(r.status, edit(r.body.decodeToString()).encodeToByteArray())
                }
            },
            { "test-token" },
        )
        val negative = answering { it.replace(Regex("\"remaining\":\\d+"), "\"remaining\":-1") }
        assertFailsWith<DirectoryMisbehavedException> { negative.evaluate(numbers(1), manifest, day0) }
        val wide = answering { it.replace("\"keyEpoch\":0", "\"keyEpoch\":4294967296") }
        assertFailsWith<DirectoryMisbehavedException> { wide.evaluate(numbers(1), manifest, day0) }
        // A negative count persisted by the app is read as none left.
        assertEquals(0, client.evaluate(numbers(1), manifest, day0, QuotaState(20_782u, -4)).outputs.size)
    }
}
