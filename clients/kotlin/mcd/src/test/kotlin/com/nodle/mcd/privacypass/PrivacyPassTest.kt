package com.nodle.mcd.privacypass

import com.nodle.mcd.http.HttpException
import com.nodle.mcd.http.HttpResponse
import com.nodle.mcd.http.HttpTransport
import com.nodle.mcd.internal.sha256
import com.nodle.mcd.support.hex
import com.nodle.mcd.support.int
import com.nodle.mcd.support.obj
import com.nodle.mcd.support.objs
import com.nodle.mcd.support.str
import com.nodle.mcd.support.strs
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.crypto.digests.SHA384Digest
import org.bouncycastle.crypto.engines.RSAEngine
import org.bouncycastle.crypto.generators.RSAKeyPairGenerator
import org.bouncycastle.crypto.params.RSAKeyGenerationParameters
import org.bouncycastle.crypto.params.RSAKeyParameters
import org.bouncycastle.crypto.signers.PSSSigner
import org.bouncycastle.crypto.signers.RSABlindSignatureServer
import org.bouncycastle.asn1.pkcs.RSAPublicKey
import java.math.BigInteger
import java.security.SecureRandom
import java.util.Base64
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertTrue

/**
 * Gated on trust-relay's redemption vectors (`tests/fixtures/privacy_pass/redemption_vectors.json`,
 * TOKEN-SPEC section 12), minted by its real issuer from fixed test keys and copied here because
 * that repository is not checked out beside this one. The verifier below implements the checklist
 * steps that need no state; it accepts the fixture's valid tokens and refuses its randomized one,
 * so tokens this client finalizes and the verifier accepts are tokens trust-relay's origin accepts.
 */
class PrivacyPassTest {
    private val v: JsonObject = Json.parseToJsonElement(
        checkNotNull(javaClass.getResource("/trust-relay-privacy-pass-redemption-vectors.json")).readText(),
    ).jsonObject

    /** TOKEN-SPEC section 12.3 steps 1 to 4 and 6: length, type, challenge, key, signature. */
    private fun verify(token: ByteArray, keys: List<IssuerKey>, digests: Set<String>): String {
        if (token.size != PrivacyPassIssuer.TOKEN_LEN) return "reject_length"
        if (((token[0].toInt() and 0xff) shl 8 or (token[1].toInt() and 0xff)) != 2) return "reject_token_type"
        if (token.copyOfRange(34, 66).toHexString() !in digests) return "reject_challenge_digest"
        val key = keys.firstOrNull { it.tokenKeyId.contentEquals(token.copyOfRange(66, 98)) } ?: return "reject_unknown_key"
        val pss = PSSSigner(RSAEngine(), SHA384Digest(), SHA384Digest(), 48)
        pss.init(false, key.rsa)
        pss.update(token, 0, 98)
        return if (pss.verifySignature(token.copyOfRange(98, token.size))) "accept" else "reject_signature"
    }

    private fun fixtureKeys() = v.objs("keys").map { IssuerKey(it.hex("spki"), it.str("not_before").toLong()) }

    @Test
    fun test_challenge_and_key_ids_match_trust_relay() {
        for (c in v.objs("challenges")) {
            val ch = TokenChallenge(c.str("issuer_name"), c.str("origin_info"))
            assertContentEquals(c.hex("token_challenge"), ch.encode())
            assertContentEquals(c.hex("challenge_digest"), ch.digest())
        }
        assertContentEquals(v.objs("challenges")[0].hex("challenge_digest"), TokenChallenge.PRODUCTION.digest())
        for (k in v.objs("keys")) {
            val key = IssuerKey(k.hex("spki"), 0)
            assertContentEquals(k.hex("token_key_id"), key.tokenKeyId)
            assertEquals(k.int("truncated_token_key_id"), key.truncatedTokenKeyId)
        }
        val dir = IssuerDirectory.parse(v.obj("issuer_directory").toString().encodeToByteArray())
        assertEquals("https://trust-relay.nodle.com/v1/privacy-pass/token-request", dir.issuerRequestUri)
        assertEquals(2, dir.keys.size)
        assertContentEquals(v.objs("keys").single { it.str("label") == "current" }.hex("token_key_id"), dir.current().tokenKeyId)
    }

    @Test
    fun test_the_verifier_agrees_with_every_stateless_fixture_case() {
        val keys = fixtureKeys()
        val digests = v.strs("accepted_challenge_digests").toSet()
        val stateful = setOf("reject_key_expired", "reject_nonce_spent")
        for (case in v.objs("cases")) {
            val expected = case.str("expected")
            if (expected in stateful) continue
            assertEquals(expected, verify(case.hex("token"), keys, digests), case.str("name"))
        }
        assertTrue(v.objs("cases").any { it.str("name") == "randomized_variant" })
    }

    /** trust-relay's issuer in miniature: the directory, and blind signing under one key. */
    private class Issuer(bits: Int = 2048) : HttpTransport {
        val pair = RSAKeyPairGenerator().apply {
            init(RSAKeyGenerationParameters(BigInteger.valueOf(65537), SecureRandom(), bits, 80))
        }.generateKeyPair()
        val pub = pair.public as RSAKeyParameters
        val spki = SubjectPublicKeyInfo(
            AlgorithmIdentifier(PKCSObjectIdentifiers.rsaEncryption, org.bouncycastle.asn1.DERNull.INSTANCE),
            RSAPublicKey(pub.modulus, pub.exponent),
        ).encoded
        val server = RSABlindSignatureServer(pair.private as RSAKeyParameters)
        var status = 200
        var lastAuth: String? = null
        var corrupt = false
        val b64 = Base64.getUrlEncoder().withoutPadding()

        override fun get(url: String, headers: Map<String, String>): HttpResponse {
            check(url == "https://issuer.test/.well-known/private-token-issuer-directory")
            val body = """{"issuer-request-uri":"https://issuer.test/v1/privacy-pass/token-request",""" +
                """"token-keys":[{"token-type":2,"token-key":"${b64.encodeToString(spki)}","not-before":1}]}"""
            return HttpResponse(200, body.encodeToByteArray())
        }

        /** Caps how many of the request's blinds are signed; null signs all (default). */
        var issueAtMost: Int? = null

        override fun post(url: String, headers: Map<String, String>, body: ByteArray): HttpResponse {
            lastAuth = headers["Authorization"]
            if (status == 429) return HttpResponse(429, """{"error":"quota_exceeded","remaining":2}""".encodeToByteArray())
            if (status != 200) return HttpResponse(status, """{"error":"phone_unverified"}""".encodeToByteArray())
            val reqs = Json.parseToJsonElement(body.decodeToString()).jsonObject.getValue("tokenRequests").jsonArray
            val take = issueAtMost?.coerceIn(0, reqs.size) ?: reqs.size
            val sigs = reqs.take(take).map {
                val tr = Base64.getUrlDecoder().decode(it.jsonPrimitive.content)
                check(tr.size == 3 + 256 && tr[0] == 0.toByte() && tr[1] == 2.toByte())
                check((tr[2].toInt() and 0xff) == (sha256(spki)[31].toInt() and 0xff))
                val s = server.blindSign(tr.copyOfRange(3, tr.size))
                if (corrupt) s[10] = (s[10].toInt() xor 1).toByte()
                "\"${b64.encodeToString(s)}\""
            }
            return HttpResponse(200, """{"tokenResponses":[${sigs.joinToString(",")}],"issued":${sigs.size},"remaining":9,"allotment":20,"epoch":1,"refreshAfter":0}""".encodeToByteArray())
        }
    }

    @Test
    fun test_partial_and_zero_issuance_match_swift() {
        val issuer = Issuer()
        val client = PrivacyPassIssuer(issuer, { "w" }, "https://issuer.test")
        val dir = client.directory()
        issuer.issueAtMost = 0
        assertEquals(emptyList(), client.issue(dir, 4), "issued: 0 is success with nothing minted")
        issuer.issueAtMost = 2
        assertEquals(2, client.issue(dir, 4).size, "a prefix of the request is accepted")
    }

    @Test
    fun test_issued_tokens_verify_as_trust_relay_checks_them() {
        val issuer = Issuer()
        val client = PrivacyPassIssuer(issuer, { "wallet-jwt" }, "https://issuer.test/")
        val dir = client.directory()
        val tokens = client.issue(dir, 3)
        assertEquals("Bearer wallet-jwt", issuer.lastAuth)
        assertEquals(3, tokens.size)
        val digests = setOf(TokenChallenge.PRODUCTION.digest().toHexString())
        tokens.forEach {
            assertEquals(PrivacyPassIssuer.TOKEN_LEN, it.size)
            assertEquals("accept", verify(it, dir.keys, digests))
        }
        // Fresh nonces: no two tokens share one.
        assertEquals(3, tokens.map { it.copyOfRange(2, 34).toList() }.toSet().size)
        // A token for another origin's challenge is refused by this origin.
        val foreign = PrivacyPassIssuer(issuer, { "w" }, "https://issuer.test", TokenChallenge("trust-relay.nodle.com", "other-origin.example")).issue(dir, 1)
        assertEquals("reject_challenge_digest", verify(foreign.single(), dir.keys, digests))
    }

    @Test
    fun test_issuance_refusals() {
        val issuer = Issuer()
        val client = PrivacyPassIssuer(issuer, { "w" }, "https://issuer.test")
        val dir = client.directory()
        issuer.corrupt = true
        assertFailsWith<PrivacyPassException> { client.issue(dir, 1) }
        issuer.corrupt = false
        issuer.status = 429
        assertEquals(2L, assertFailsWith<AllotmentExceededException> { client.issue(dir, 4) }.remaining)
        issuer.status = 403
        assertEquals("phone_unverified", assertFailsWith<HttpException> { client.issue(dir, 1) }.code)
        assertFailsWith<IllegalArgumentException> { client.issue(dir, 0) }
        assertFailsWith<PrivacyPassException> { IssuerDirectory.parse("{}".encodeToByteArray()) }
        assertFailsWith<PrivacyPassException> {
            IssuerDirectory.parse("""{"issuer-request-uri":"u","token-keys":[{"token-type":1,"token-key":"AA"}]}""".encodeToByteArray())
        }
        assertFailsWith<PrivacyPassException> { IssuerKey(ByteArray(10), 0) }
        // A 1024-bit key is not the type 0x0002 key size.
        assertFailsWith<PrivacyPassException> { IssuerKey(Issuer(1024).spki, 0) }
        assertFalse(TokenChallenge.PRODUCTION.encode().isEmpty())
    }

    @Test
    fun test_the_bearer_goes_only_to_the_issuers_own_https_origin() {
        val issuer = Issuer()
        var read = 0
        val bearer = { read++; "w" }
        val client = PrivacyPassIssuer(issuer, bearer, "https://issuer.test")
        val good = client.directory()
        val key = good.keys
        for (uri in listOf(
            "http://issuer.test/v1/privacy-pass/token-request",
            "https://elsewhere.test/v1/privacy-pass/token-request",
            "https://issuer.test:8443/v1/privacy-pass/token-request",
            "not a url",
        )) {
            assertFailsWith<PrivacyPassException>(uri) { client.issue(IssuerDirectory(uri, key), 1) }
        }
        assertEquals(0, read)
        // The default port and letter case are the same origin.
        assertEquals(1, client.issue(IssuerDirectory("https://ISSUER.test:443/v1/privacy-pass/token-request", key), 1).size)
        // Plain HTTP only with the explicit local-services opt-in.
        assertFailsWith<PrivacyPassException> { PrivacyPassIssuer(issuer, bearer, "http://issuer.test") }
        PrivacyPassIssuer(issuer, bearer, "http://issuer.test", allowInsecureHttp = true)
    }

    @Test
    fun test_challenge_names_fit_their_length_prefix() {
        val longest = "a".repeat(TokenChallenge.MAX_NAME_LEN)
        assertEquals(2 + 2 + longest.length + 1 + 2 + 1, TokenChallenge(longest, "b").encode().size)
        assertFailsWith<IllegalArgumentException> { TokenChallenge(longest + "a", "b") }
        assertFailsWith<IllegalArgumentException> { TokenChallenge("a", longest + "a") }
        assertFailsWith<IllegalArgumentException> { TokenChallenge("", "b") }
        assertFailsWith<IllegalArgumentException> { TokenChallenge("caf\u00e9", "b") }
    }
}
