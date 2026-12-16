package com.nodle.mcd.trustrelay

import com.nodle.mcd.http.HttpResponse
import com.nodle.mcd.http.HttpTransport
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlin.test.Test
import kotlin.test.assertEquals

class TrustRelayClientTest {
    private class Recording : HttpTransport {
        var body: String? = null
        override fun get(url: String, headers: Map<String, String>) = HttpResponse(404, ByteArray(0))
        override fun post(url: String, headers: Map<String, String>, body: ByteArray): HttpResponse {
            this.body = body.decodeToString()
            return HttpResponse(200, """{"grant":"g","expiresIn":300}""".encodeToByteArray())
        }
    }

    private val siwe = SiweConfig("localhost", "http://localhost:3001", 324)

    @Test
    fun test_delete_grant_sends_no_key_commitment() {
        val http = Recording()
        assertEquals("g", TrustRelayClient("https://tr.test", http, siwe).enrollmentGrant("bearer", "id", "c", null, "delete"))
        // TOKEN-SPEC section 11: `discoveryPubkeySha256` must not be set for `delete`.
        val sent = Json.parseToJsonElement(http.body!!).jsonObject
        assertEquals(setOf("idToken", "challenge", "kind"), sent.keys)
        assertEquals("delete", sent.getValue("kind").jsonPrimitive.content)
    }

    @Test
    fun test_grant_claims_read_the_phone_number() {
        fun jwt(payload: String) = "eyJhbGciOiJFZERTQSJ9." +
            java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(payload.encodeToByteArray()) + ".c2ln"
        assertEquals("+14155550100", GrantClaims.phoneNumber(jwt("{\"phone_number\":\"+14155550100\",\"kind\":\"delete\"}")))
        assertEquals(null, GrantClaims.phoneNumber(jwt("{\"kind\":\"delete\"}")))
        assertEquals(null, GrantClaims.phoneNumber("not-a-jwt"))
        assertEquals(null, GrantClaims.phoneNumber("a.%%%.c"))
    }

    @Test
    fun test_root_grant_sends_the_commitment() {
        val http = Recording()
        TrustRelayClient("https://tr.test", http, siwe).enrollmentGrant("bearer", "id", "c", "commitment", "root")
        val sent = Json.parseToJsonElement(http.body!!).jsonObject
        assertEquals("commitment", sent.getValue("discoveryPubkeySha256").jsonPrimitive.content)
    }
}
