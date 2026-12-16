package com.nodle.mcd.crypto

import com.nodle.mcd.support.TestOprfServer
import com.nodle.mcd.support.hex
import com.nodle.mcd.support.objs
import com.nodle.mcd.support.strs
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonObject
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertNotNull
import kotlin.test.assertNull

/** RFC 9497 Appendix A.1.2: the client is validated against the standard, not our reading of it. */
class VoprfTest {
    private val rfc: JsonObject = Json.parseToJsonElement(
        checkNotNull(javaClass.getResource("/rfc9497-voprf-ristretto255-sha512.json")).readText(),
    ).jsonObject

    private val server = TestOprfServer.derive(rfc.hex("seed"), rfc.hex("key_info"))

    private fun List<String>.bytes() = map { it.hexToByteArray() }

    @Test
    fun test_derive_key_pair_matches_rfc() {
        assertContentEquals(rfc.hex("sk"), server.sk)
        assertContentEquals(rfc.hex("pk"), server.pk)
    }

    @Test
    fun test_rfc_vectors_blind_verify_and_finalize() {
        for (v in rfc.objs("vectors")) {
            val inputs = v.strs("inputs").bytes()
            val blinded = inputs.zip(v.strs("blinds").bytes()) { input, b -> Voprf.blind(input, b) }
            assertEquals(v.strs("blinded_elements"), blinded.map { it.element.toHexString() })
            val evaluated = v.strs("evaluation_elements").bytes()
            assertEquals(evaluated.map { it.toHexString() }, blinded.map { server.evaluate(it.element).toHexString() })
            // The test server's prover reproduces the RFC's proof, so client tests can trust it.
            val proof = server.proof(blinded.map { it.element }, evaluated, v.hex("proof_random_scalar"))
            assertContentEquals(v.hex("proof"), proof)
            val outputs = Voprf.finalize(inputs, blinded, evaluated, proof, server.pk)
            assertEquals(v.strs("outputs"), assertNotNull(outputs).map { it.toHexString() })
        }
    }

    @Test
    fun test_bad_proofs_and_elements_are_refused() {
        val v = rfc.objs("vectors")[2]
        val inputs = v.strs("inputs").bytes()
        val blinded = inputs.zip(v.strs("blinds").bytes()) { input, b -> Voprf.blind(input, b) }
        val evaluated = v.strs("evaluation_elements").bytes()
        val proof = v.hex("proof")
        val pk = server.pk
        assertNotNull(Voprf.finalize(inputs, blinded, evaluated, proof, pk))
        for (i in listOf(0, 31, 32, 63)) {
            val bad = proof.copyOf().also { it[i] = (it[i].toInt() xor 1).toByte() }
            assertNull(Voprf.finalize(inputs, blinded, evaluated, bad, pk), "flipped proof octet $i")
        }
        // Evaluations swapped: each is a valid point, but not k times its own blinded element.
        assertNull(Voprf.finalize(inputs, blinded, evaluated.reversed(), proof, pk))
        // A different key, the identity, a non-canonical scalar and a short proof.
        assertNull(Voprf.finalize(inputs, blinded, evaluated, proof, TestOprfServer.derive(ByteArray(32), ByteArray(0)).pk))
        assertNull(Voprf.finalize(inputs, blinded, listOf(evaluated[0], ByteArray(32)), proof, pk))
        assertNull(Voprf.finalize(inputs, blinded, evaluated, proof.copyOf(63), pk))
        val nonCanonical = proof.copyOf().also { it.fill(0xff.toByte(), 32, 64) }
        assertNull(Voprf.finalize(inputs, blinded, evaluated, nonCanonical, pk))
        assertNull(Voprf.finalize(inputs, blinded, evaluated.take(1), proof, pk))
    }

    @Test
    fun test_random_blinds_round_trip_through_the_test_server() {
        val inputs = (1..5).map { "input $it".encodeToByteArray() }
        val blinded = inputs.map { Voprf.blind(it) }
        val (evaluated, proof) = server.evaluateBatch(blinded.map { it.element })
        val outputs = assertNotNull(Voprf.finalize(inputs, blinded, evaluated, proof, server.pk))
        // A fresh blind gives the same output: the OPRF is a function of the input alone.
        val again = Voprf.blind(inputs[0])
        val (e2, p2) = server.evaluateBatch(listOf(again.element))
        assertContentEquals(outputs[0], Voprf.finalize(inputs.take(1), listOf(again), e2, p2, server.pk)!![0])
    }

    @Test
    fun test_expand_message_xmd_matches_rfc_9380() {
        // RFC 9380 Appendix K.3, expand_message_xmd(SHA-512), msg = "". 0x80 octets takes two blocks.
        val dst = "QUUX-V01-CS02-with-expander-SHA512-256".encodeToByteArray()
        assertContentEquals(
            "6b9a7312411d92f921c6f68ca0b6380730a1a4d982c507211a90964c394179ba".hexToByteArray(),
            Voprf.expandMessageXmd(ByteArray(0), dst, 0x20),
        )
        assertContentEquals(
            ("41b037d1734a5f8df225dd8c7de38f851efdb45c372887be655212d07251b921b052b62eaed99b46f72f2ef4cc96bfaf" +
                "254ebbbec091e1a3b9e4fb5e5b619d2e0c5414800a1d882b62bb5cd1778f098b8eb6cb399d5d9d18f5d5842cf5d13d" +
                "7eb00a7cff859b605da678b318bd0e65ebff70bec88c753b159a805d2c89c55961").hexToByteArray(),
            Voprf.expandMessageXmd(ByteArray(0), dst, 0x80),
        )
    }
}
