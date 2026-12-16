package com.nodle.mcd.l1

import com.nodle.mcd.crypto.Ed25519
import com.nodle.mcd.crypto.Voprf
import com.nodle.mcd.support.Corpus
import com.nodle.mcd.support.TestOprfServer
import com.nodle.mcd.support.hex
import com.nodle.mcd.support.int
import com.nodle.mcd.support.obj
import com.nodle.mcd.support.objs
import com.nodle.mcd.support.optStr
import com.nodle.mcd.support.str
import com.nodle.mcd.support.uint
import kotlinx.serialization.json.JsonObject
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/** The enrollment gate: `harness/vectors/enroll-kat.json` (docs/03 section 7.5). Verify-based. */
class EnrollKatTest {
    private val c = Corpus.load("enroll-kat.json")
    private val chain = c.obj("chain")
    private val records = chain.objs("records")

    private fun link(l: JsonObject) = EnrollLink(
        suite = l.int("suite"),
        kind = EnrollKind.fromCode(l.int("kind")),
        generation = l.uint("generation"),
        prev = l.hex("prev"),
        discoveryKey = l.hex("discovery_key"),
        enrollKey = l.hex("enroll_key"),
    )

    private fun record(r: JsonObject) = EnrollRecord(link(r.obj("link")), r.hex("sig"))

    @Test
    fun test_corpus_header() {
        assertEquals("mcd-l1-enroll", c.str("corpus"))
        assertEquals(1, c.int("version"))
    }

    @Test
    fun test_labels_through_a_verified_k_log_evaluation() {
        val log = TestOprfServer.derive(c.hex("seed"), "nodle/mcd/l1/v1/k_log".encodeToByteArray())
        assertContentEquals(c.hex("log_public_key"), log.pk)
        for (l in c.objs("labels")) {
            val input = OprfOutput.input(l.str("e164"))
            val blinded = Voprf.blind(input)
            val (evaluated, proof) = log.evaluateBatch(listOf(blinded.element))
            val outLog = Voprf.finalize(listOf(input), listOf(blinded), evaluated, proof, c.hex("log_public_key"))!!.single()
            assertContentEquals(l.hex("out_log"), outLog)
            assertContentEquals(l.hex("label"), Enrollment.label(OprfOutput(outLog)))
        }
    }

    @Test
    fun test_chain_messages_signatures_and_hashes() {
        val label = chain.hex("label")
        var current: EnrollRecord? = null
        for (r in records) {
            val name = r.str("name")
            val rec = record(r)
            assertContentEquals(r.hex("msg"), Enrollment.message(label, rec.link), name)
            assertEquals(Enrollment.MSG_LEN, r.hex("msg").size)
            assertContentEquals(r.obj("link").hex("enroll_key"), Ed25519.publicKey(r.hex("enroll_seed")), name)
            // RFC 8032 signing is deterministic, so libsodium reproduces the signature exactly.
            assertContentEquals(r.hex("sig"), Ed25519.sign(r.hex("signer_seed"), r.hex("msg")), name)
            Enrollment.checkLink(label, current, rec.link, rec.sig)
            assertContentEquals(r.hex("record_hash"), Enrollment.recordHash(label, rec), name)
            // A rotation carries no grant, so only a root and a re-root have a commitment.
            r.optStr("grant_pk")?.let {
                assertContentEquals(it.hexToByteArray(), Enrollment.grantCommitment(rec.link.suite, rec.link.discoveryKey, rec.link.enrollKey), name)
            }
            current = rec
        }
    }

    @Test
    fun test_grant_commitments() {
        val gs = c.objs("grant_commitments")
        for (g in gs) {
            assertContentEquals(g.hex("pk"), Enrollment.grantCommitment(g.int("suite"), g.hex("discovery_key"), g.hex("enroll_key")))
        }
        assertFalse(gs[0].hex("pk").contentEquals(gs[1].hex("pk")))
    }

    @Test
    fun test_rejected_records_with_their_reason() {
        for (r in c.objs("rejected")) {
            val name = r.str("name")
            val current = r.optStr("current")?.let { record(records[it.toInt()]) }
            val e = assertFailsWith<EnrollmentException>(name) {
                Enrollment.checkLink(r.hex("label"), current, link(r.obj("link")), r.hex("sig"))
            }
            assertEquals(r.str("expected"), e.reason.code, name)
        }
    }

    @Test
    fun test_enroll_key_validation() {
        assertTrue(Enrollment.isValidEnrollKey(records[0].obj("link").hex("enroll_key")))
        val bad = c.objs("rejected").filter { it.str("expected") == "invalid_enroll_key" }
        assertEquals(2, bad.size)
        bad.forEach { assertFalse(Enrollment.isValidEnrollKey(it.obj("link").hex("enroll_key")), it.str("name")) }
        assertFalse(Enrollment.isValidEnrollKey(ByteArray(31)))
    }

    @Test
    fun test_records_round_trip_through_the_device_encoding() {
        val label = chain.hex("label")
        var current: EnrollRecord? = null
        for (r in records) {
            val decoded = EnrollRecord.decode(record(r).encode())
            // The decoded record verifies as the original does, and extends the same way.
            Enrollment.checkLink(label, current, decoded.link, decoded.sig)
            assertContentEquals(r.hex("record_hash"), Enrollment.recordHash(label, decoded))
            current = decoded
        }
        assertFailsWith<IllegalArgumentException> { EnrollRecord.decode(ByteArray(165)) }
        val unknownKind = record(records[0]).encode().also { it[1] = 9 }
        assertEquals("unsupported_kind", assertFailsWith<EnrollmentException> { EnrollRecord.decode(unknownKind) }.reason.code)
    }
}
