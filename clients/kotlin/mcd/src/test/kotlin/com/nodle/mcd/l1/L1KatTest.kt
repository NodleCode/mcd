package com.nodle.mcd.l1

import com.nodle.mcd.ArtifactException
import com.nodle.mcd.E164
import com.nodle.mcd.crypto.Voprf
import com.nodle.mcd.internal.u32
import com.nodle.mcd.support.Corpus
import com.nodle.mcd.support.TestOprfServer
import com.nodle.mcd.support.arr
import com.nodle.mcd.support.hex
import com.nodle.mcd.support.int
import com.nodle.mcd.support.obj
import com.nodle.mcd.support.objs
import com.nodle.mcd.support.str
import com.nodle.mcd.support.strs
import com.nodle.mcd.support.uint
import com.nodle.mcd.support.ulong
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** The L1 gate: `harness/vectors/l1-kat.json` (docs/03 section 6). */
class L1KatTest {
    private val c = Corpus.load("l1-kat.json")

    private fun out(hex: String) = OprfOutput(hex.hexToByteArray())

    @Test
    fun test_corpus_header() {
        assertEquals("mcd-l1", c.str("corpus"))
        assertEquals(1, c.int("version"))
    }

    @Test
    fun test_oprf_outputs_through_blind_evaluate_finalize() {
        val o = c.obj("oprf")
        val seed = o.hex("seed")
        val log = TestOprfServer.derive(seed, "nodle/mcd/l1/v1/k_log".encodeToByteArray())
        assertContentEquals(o.hex("log_public_key"), log.pk)
        for (case in o.objs("cases")) {
            val e164 = case.str("e164")
            val input = OprfOutput.input(e164)
            assertContentEquals(case.hex("input"), input, e164)
            val server = TestOprfServer.derive(seed, "nodle/mcd/l1/v1/k_epoch".encodeToByteArray() + u32(case.uint("key_epoch")))
            assertContentEquals(case.hex("oprf_public_key"), server.pk, e164)
            // The client's whole path: blind, a proven evaluation, verify against the published key.
            val blinded = Voprf.blind(input)
            val (evaluated, proof) = server.evaluateBatch(listOf(blinded.element))
            val output = Voprf.finalize(listOf(input), listOf(blinded), evaluated, proof, case.hex("oprf_public_key"))
            assertContentEquals(case.hex("output"), output!!.single(), e164)
        }
        for (bad in o.strs("rejected_e164")) {
            assertFalse(E164.isValid(bad), bad)
            assertFailsWith<IllegalArgumentException> { OprfOutput.input(bad) }
        }
    }

    @Test
    fun test_slices_and_record_keys() {
        val d = c.obj("derivations")
        for (s in d.objs("slices")) {
            val o = out(s.str("output"))
            val log2m = s.int("log2_m")
            val (i1, i2, tag) = Filter.locate(o, log2m)
            val (h1, h2) = KeyTable.slots(o, log2m)
            val got = listOf(i1, i2, tag.toULong(), h1, h2)
            val want = listOf(s.ulong("i1"), s.ulong("i2"), s.ulong("tag"), s.ulong("h1"), s.ulong("h2"))
            assertEquals(want, got, "${s.str("name")} log2_m=$log2m")
        }
        for (r in d.objs("record_keys")) {
            assertContentEquals(r.hex("record_key"), KeyTable.recordKey(out(r.str("output")), r.ulong("epoch")))
        }
    }

    @Test
    fun test_filter_alt_and_bucket_codec() {
        val f = c.obj("filter")
        for (a in f.objs("alt")) {
            val log2m = a.int("log2_m")
            val alt = Filter.altBucket(a.ulong("i"), a.uint("tag"), log2m)
            assertEquals(a.ulong("alt"), alt)
            assertEquals(a.ulong("i"), Filter.altBucket(alt, a.uint("tag"), log2m))
        }
        for (b in f.objs("buckets")) {
            val tags = b.arr("tags").map { it.jsonPrimitive.content.toUInt() }
            val encoded = b.hex("encoded")
            assertContentEquals(encoded, Filter.encodeBucket(tags))
            assertEquals(tags.sorted(), Filter.decodeBucket(encoded).sorted())
            tags.filter { it != 0u }.forEach { assertTrue(Filter.bucketContains(encoded, 0, it)) }
        }
        assertFailsWith<IllegalArgumentException> { Filter.decodeBucket(ByteArray(11)) }
    }

    @Test
    fun test_records_open_and_must_not_open() {
        val r = c.obj("records")
        val key = KeyTable.recordKey(out(r.str("output")), r.ulong("epoch"))
        assertContentEquals(r.hex("record_key"), key)
        val entry = KeyTable.open(key, r.hex("record"))!!
        assertContentEquals(r.hex("pubkey"), entry.pubkey)
        assertEquals(r.uint("generation"), entry.generation)
        for (bad in r.objs("must_not_open")) {
            assertNull(KeyTable.open(bad.hex("record_key"), bad.hex("record")), bad.str("why"))
        }
    }

    @Test
    fun test_directories_verify_and_answer_lookups() {
        val dirs = c.obj("artifacts").objs("directories")
        val opened = dirs.map { d ->
            val dir = Directory.open(
                d.hex("manifest"),
                d.hex("verifying_key"),
                d.strs("filter_partitions").map { it.hexToByteArray() },
                d.strs("key_table_partitions").map { it.hexToByteArray() },
            )
            assertContentEquals(d.hex("manifest_body_hash"), dir.manifest.bodyHash, d.str("name"))
            for (l in d.objs("lookups")) {
                val got = dir.resolve(out(l.str("output")))
                when (l.str("expect")) {
                    "resolved" -> {
                        val e = assertIs<Lookup.Resolved>(got, l.str("e164")).entry
                        assertContentEquals(l.hex("pubkey"), e.pubkey)
                        assertEquals(l.uint("generation"), e.generation)
                    }
                    "not_member" -> assertEquals(Lookup.NotMember, got)
                    else -> assertEquals(Lookup.Unresolvable, got)
                }
            }
            dir
        }
        // The third manifest chains to the second. The second has the first's epoch, so it does not.
        opened[2].manifest.checkSuccessorOf(opened[1].manifest)
        assertFailsWith<ArtifactException> { opened[1].manifest.checkSuccessorOf(opened[0].manifest) }
        assertFailsWith<ArtifactException> { opened[2].manifest.checkSuccessorOf(opened[0].manifest) }
    }

    @Test
    fun test_bad_manifests_are_rejected() {
        val a = c.obj("artifacts")
        val key = a.objs("directories")[0].hex("verifying_key")
        for (bad in a.objs("bad_manifests")) {
            assertFailsWith<ArtifactException>(bad.str("why")) { Manifest.verify(bad.hex("manifest"), key) }
        }
    }

    @Test
    fun test_a_tampered_partition_or_wrong_key_is_rejected() {
        val d = c.obj("artifacts").objs("directories")[1]
        val filter = d.strs("filter_partitions").map { it.hexToByteArray() }
        val table = d.strs("key_table_partitions").map { it.hexToByteArray() }
        val manifest = d.hex("manifest")
        val key = d.hex("verifying_key")
        val flipped = filter.mapIndexed { i, p -> if (i == 1) p.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() } else p }
        assertFailsWith<ArtifactException> { Directory.open(manifest, key, flipped, table) }
        assertFailsWith<ArtifactException> { Directory.open(manifest, key, filter.dropLast(1), table) }
        assertFailsWith<ArtifactException> { Directory.open(manifest, key, filter, table.map { it.copyOf(it.size - 1) }) }
        val otherKey = key.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        assertFailsWith<ArtifactException> { Directory.open(manifest, otherKey, filter, table) }
        assertFailsWith<ArtifactException> { Manifest.verify(manifest.copyOf(10), key) }
    }

    @Test
    fun test_sensitive_values_are_never_formatted() {
        val r = c.obj("records")
        val o = out(r.str("output"))
        val entry = KeyTable.open(KeyTable.recordKey(o, r.ulong("epoch")), r.hex("record"))!!
        for (s in listOf(o.toString(), entry.toString(), Lookup.Resolved(entry).toString())) {
            assertFalse(s.contains(r.str("pubkey").take(8)) || s.contains(r.str("output").take(8)), s)
        }
    }

    @Test
    fun test_outputs_round_trip_through_the_device_encoding() {
        val o = out(c.obj("records").str("output"))
        val back = OprfOutput.fromByteArray(o.toByteArray())
        assertEquals(o, back)
        val r = c.obj("records")
        assertContentEquals(r.hex("record_key"), KeyTable.recordKey(back, r.ulong("epoch")))
        assertFailsWith<IllegalArgumentException> { OprfOutput.fromByteArray(ByteArray(63)) }
    }
}
