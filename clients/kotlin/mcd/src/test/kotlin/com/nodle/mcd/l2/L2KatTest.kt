package com.nodle.mcd.l2

import com.nodle.mcd.E164
import com.nodle.mcd.l1.Entry
import com.nodle.mcd.support.Corpus
import com.nodle.mcd.support.hex
import com.nodle.mcd.support.int
import com.nodle.mcd.support.obj
import com.nodle.mcd.support.objs
import com.nodle.mcd.support.optStr
import com.nodle.mcd.support.str
import com.nodle.mcd.support.strs
import com.nodle.mcd.support.uint
import com.nodle.mcd.support.ulong
import kotlinx.serialization.json.JsonObject
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertIs
import kotlin.test.assertTrue

/** The L2 gate: `harness/vectors/crypto-kat.json` (docs/02 section 9). */
class L2KatTest {
    private val c = Corpus.load("crypto-kat.json")

    private fun party(p: JsonObject) = Party(p.str("e164"), Entry(p.hex("pub"), p.uint("generation")))

    private fun pairNamed(name: String) = c.objs("pairs").single { it.str("name") == name }

    private fun payload(p: JsonObject) = Payload(
        day = p.uint("day"),
        fieldTag = p.int("field_tag"),
        ack = p.str("ack").toBooleanStrict(),
        manifestEpoch = p.ulong("manifest_epoch"),
        manifestHash = p.hex("manifest_hash"),
        value = p.hex("value"),
    )

    @Test
    fun test_corpus_header() {
        assertEquals("mcd-l2", c.str("corpus"))
        assertEquals(1, c.int("version"))
    }

    @Test
    fun test_validation() {
        val v = c.obj("validation")
        v.strs("e164_accepted").forEach { assertTrue(E164.isValid(it), it) }
        v.strs("e164_rejected").forEach { assertFalse(E164.isValid(it), it) }
        v.strs("private_keys_accepted").forEach { PrivateKey(it.hexToByteArray()) }
        for (bad in v.objs("private_keys_rejected")) {
            val e = assertFailsWith<PairException>(bad.str("why")) { PrivateKey(bad.hex("x")) }
            assertEquals(PairException.Reason.INVALID_PRIVATE_KEY, e.reason)
        }
        val x = PrivateKey(v.strs("private_keys_accepted")[0].hexToByteArray())
        for (bad in v.objs("public_keys_rejected")) {
            val e = assertFailsWith<PairException>(bad.str("why")) { Pair.sharedSecret(x, bad.hex("pub")) }
            assertEquals(PairException.Reason.INVALID_PUBLIC_KEY, e.reason)
        }
    }

    @Test
    fun test_ordering_and_side() {
        val any = Entry(pairNamed("basic").obj("a").hex("pub"), 0u)
        for (o in c.objs("ordering")) {
            val a = Party(o.str("a"), any)
            val b = Party(o.str("b"), any)
            val (lo, hi) = Pair.order(a, b)
            assertEquals(o.str("lo"), lo.e164)
            assertEquals(o.str("hi"), hi.e164)
            assertEquals(o.int("side_a"), if (a.e164 == lo.e164) 0 else 1)
            assertEquals(o.int("side_b"), if (b.e164 == lo.e164) 0 else 1)
        }
    }

    @Test
    fun test_pair_derivations_from_both_views() {
        for (p in c.objs("pairs")) {
            val name = p.str("name")
            val a = p.obj("a")
            val b = p.obj("b")
            val xa = PrivateKey(a.hex("x"))
            val xb = PrivateKey(b.hex("x"))
            assertContentEquals(a.hex("pub"), xa.publicKey(), name)
            assertContentEquals(b.hex("pub"), xb.publicKey(), name)
            assertContentEquals(p.hex("shared_secret"), Pair.sharedSecret(xa, b.hex("pub")), name)
            assertContentEquals(p.hex("shared_secret"), Pair.sharedSecret(xb, a.hex("pub")), name)
            val (lo, hi) = Pair.order(party(a), party(b))
            assertEquals(p.str("lo"), lo.e164, name)
            assertContentEquals(p.hex("ctx"), Pair.ctx(lo, hi), name)
            val fromA = Pair.derive(xa, party(a), party(b))
            val fromB = Pair.derive(xb, party(b), party(a))
            for ((pair, side) in listOf(fromA to p.int("side_a"), fromB to p.int("side_b"))) {
                assertContentEquals(p.hex("idx"), pair.idx, name)
                assertEquals(p.str("idx_hex"), pair.idxHex(), name)
                assertContentEquals(p.hex("k_lo"), pair.kLo, name)
                assertContentEquals(p.hex("k_hi"), pair.kHi, name)
                assertEquals(side, pair.side.wire, name)
            }
        }
    }

    @Test
    fun test_rejected_pairs() {
        for (r in c.objs("rejected_pairs")) {
            val own = r.obj("own")
            val want = when (r.str("expected")) {
                "self_pair_skipped" -> PairException.Reason.SELF_PAIR
                "invalid_public_key" -> PairException.Reason.INVALID_PUBLIC_KEY
                "invalid_e164" -> PairException.Reason.INVALID_E164
                else -> error("unknown expectation ${r.str("expected")}")
            }
            val e = assertFailsWith<PairException>(r.str("why")) {
                Pair.derive(PrivateKey(own.hex("x")), party(own), party(r.obj("peer")))
            }
            assertEquals(want, e.reason, r.str("why"))
        }
    }

    @Test
    fun test_payload_encode_and_decode() {
        val p = c.obj("payloads")
        for (e in p.objs("encode")) {
            assertContentEquals(e.hex("plaintext"), payload(e.obj("payload")).encode(), e.str("name"))
        }
        for (d in p.objs("decode")) {
            val name = d.str("name")
            val got = Payload.decode(d.hex("plaintext"))
            val expected = d.obj("expected")
            when (expected.str("outcome")) {
                "payload" -> assertEquals(payload(expected.obj("payload")), assertIs<Payload.Decoded.Ok>(got, name).payload, name)
                "skipped_unknown_field_tag" -> assertEquals(Payload.Decoded.UnknownFieldTag, got, name)
                "fails_to_open" -> assertEquals(Payload.Decoded.Malformed, got, name)
                else -> error("unknown outcome in $name")
            }
        }
    }

    @Test
    fun test_payload_encode_refuses_invalid_fields() {
        val base = payload(c.obj("payloads").objs("encode")[0].obj("payload"))
        assertFailsWith<IllegalArgumentException> {
            Payload(base.day, 0, false, base.manifestEpoch, base.manifestHash, ByteArray(0)).encode()
        }
        assertFailsWith<IllegalArgumentException> {
            Payload(base.day, 1, false, base.manifestEpoch, base.manifestHash, ByteArray(181)).encode()
        }
    }

    @Test
    fun test_envelopes_seal_and_open() {
        val e = c.obj("envelopes")
        val p = pairNamed(e.str("pair"))
        val a = p.obj("a")
        val b = p.obj("b")
        val pairs = mapOf(
            "a" to Pair.derive(PrivateKey(a.hex("x")), party(a), party(b)),
            "b" to Pair.derive(PrivateKey(b.hex("x")), party(b), party(a)),
        )
        for (s in e.objs("sealed")) {
            val sealer = pairs.getValue(s.str("by"))
            assertEquals(s.int("side"), sealer.side.wire)
            val envelope = Envelope.seal(sealer, s.hex("nonce"), s.hex("plaintext"))
            assertContentEquals(s.hex("envelope"), envelope)
            assertEquals(s.int("envelope_hex_len"), envelope.size * 2)
            // The peer opens it and reads the same plaintext.
            val opener = pairs.getValue(if (s.str("by") == "a") "b" else "a")
            val opened = assertIs<Opened.Ok>(Envelope.open(opener, envelope))
            assertContentEquals(s.hex("plaintext"), opened.payload.encode())
            // The sealer cannot open its own envelope as if it were the peer's.
            assertEquals(Opened.FailedToOpen, Envelope.open(sealer, envelope))
        }
        for (o in e.objs("opened_by_b")) {
            val name = o.str("name")
            val got = Envelope.open(pairs.getValue("b"), o.hex("envelope"))
            val expected = o.obj("expected")
            when (expected.str("outcome")) {
                "fails_to_open_counted" -> assertEquals(Opened.FailedToOpen, got, name)
                "skipped_unknown_field_tag" -> assertEquals(Opened.Skipped, got, name)
                "payload" -> assertEquals(payload(expected.obj("payload")), assertIs<Opened.Ok>(got, name).payload, name)
                else -> error("unknown outcome in $name")
            }
        }
    }

    @Test
    fun test_random_nonces_differ_and_open() {
        val p = pairNamed("basic")
        val a = Pair.derive(PrivateKey(p.obj("a").hex("x")), party(p.obj("a")), party(p.obj("b")))
        val b = Pair.derive(PrivateKey(p.obj("b").hex("x")), party(p.obj("b")), party(p.obj("a")))
        val pt = c.obj("envelopes").objs("sealed")[0].hex("plaintext")
        val e1 = Envelope.seal(a, pt)
        val e2 = Envelope.seal(a, pt)
        assertFalse(e1.contentEquals(e2))
        assertIs<Opened.Ok>(Envelope.open(b, e1))
        assertIs<Opened.Ok>(Envelope.open(b, e2))
    }

    @Test
    fun test_epoch_checks() {
        for (e in c.obj("epochs").objs("cases")) {
            val want = when (e.str("expected")) {
                "accepted" -> Epoch.Check.ACCEPTED
                "too_old" -> Epoch.Check.TOO_OLD
                "too_new" -> Epoch.Check.TOO_NEW
                "rollback_ignored" -> Epoch.Check.ROLLBACK
                else -> error("unknown expectation in ${e.str("name")}")
            }
            assertEquals(want, Epoch.check(e.uint("day"), e.uint("today"), e.optStr("highest_accepted")?.toUInt()), e.str("name"))
        }
        assertEquals(20782u, Epoch.dayOf(20782L * 86_400 + 86_399))
    }

    @Test
    fun test_sensitive_values_are_never_formatted() {
        val p = pairNamed("basic")
        val a = p.obj("a")
        val pair = Pair.derive(PrivateKey(a.hex("x")), party(a), party(p.obj("b")))
        for (s in listOf(pair.toString(), PrivateKey(a.hex("x")).toString(), party(a).toString())) {
            assertFalse(s.contains(p.str("idx_hex").take(8)) || s.contains(a.str("e164")) || s.contains(a.str("x").take(8)), s)
        }
    }
}
