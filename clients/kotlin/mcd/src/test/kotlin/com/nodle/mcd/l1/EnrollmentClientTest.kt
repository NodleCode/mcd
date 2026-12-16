package com.nodle.mcd.l1

import com.nodle.mcd.http.HttpException
import com.nodle.mcd.http.HttpResponse
import com.nodle.mcd.http.HttpTransport
import com.nodle.mcd.keys.DeviceSeed
import com.nodle.mcd.support.FakeEnrollService
import com.nodle.mcd.support.TestOprfServer
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class EnrollmentClientTest {
    private val phone = "+14155550100"
    private val service = FakeEnrollService(TestOprfServer.derive(ByteArray(32) { 2 }, "log".encodeToByteArray()))
    private val client = EnrollmentClient("https://directory.test/", service)
    private val label = service.label(phone)

    private fun grant(kind: String, keys: com.nodle.mcd.keys.SeedKeys) = "$kind|$phone|${keys.grantCommitment()}"

    @Test
    fun test_root_rotation_and_reroot_chain() {
        val seed = DeviceSeed.generate()
        val g0 = seed.keys(0u)
        val root = client.root(phone, label, g0, grant("root", g0))
        val g1 = seed.keys(1u)
        val rotated = client.rotate(phone, label, root, g0, g1)
        assertEquals(1u, rotated.link.generation)
        // The seed is lost. With no knowledge of the chain, a new seed's keys at index 0 get the
        // grant, the head reveals the generation, and the same grant enrolls them there.
        val fresh = DeviceSeed.generate().keys(0u)
        val reGrant = grant("reroot", fresh)
        val head = client.head(reGrant)
        assertEquals(2u, head.generation)
        assertContentEquals(Enrollment.recordHash(label, rotated), head.prev)
        val rerooted = client.reroot(phone, label, head, fresh, reGrant)
        assertEquals(2u, rerooted.link.generation)
        assertEquals(EnrollKind.REROOT, rerooted.link.kind)
        assertEquals(3, service.chains.getValue(phone).size)
        // Each stored link verifies as the next of the one before, as an auditor would check.
        val chain = service.chains.getValue(phone)
        chain.forEachIndexed { i, r -> Enrollment.checkLink(label, chain.getOrNull(i - 1), r.link, r.sig) }
    }

    @Test
    fun test_service_refusals() {
        val seed = DeviceSeed.generate()
        val g0 = seed.keys(0u)
        // A grant for other keys, then the same grant replayed.
        val other = DeviceSeed.generate().keys(0u)
        assertEquals("grant_mismatch", assertFailsWith<HttpException> { client.root(phone, label, g0, grant("root", other)) }.code)
        assertEquals("grant_replayed", assertFailsWith<HttpException> { client.root(phone, label, g0, grant("root", other)) }.code)
        val root = client.root(phone, label, g0, grant("root", g0))
        // A second root for an enrolled number.
        val again = DeviceSeed.generate().keys(0u)
        assertEquals("kind_mismatch", assertFailsWith<HttpException> { client.root(phone, label, again, grant("root", again)) }.code)
        // A re-root head needs a re-root grant.
        assertEquals("grant_mismatch", assertFailsWith<HttpException> { client.head(grant("root", g0)) }.code)
        // Local checks fail before anything is sent.
        assertFailsWith<IllegalArgumentException> { client.rotate(phone, label, root, seed.keys(5u), seed.keys(1u)) }
        assertFailsWith<IllegalArgumentException> { client.root("4155550100", label, g0, "x") }
    }

    @Test
    fun test_delete_removes_the_enrollment_and_refuses_bad_grants() {
        val g0 = DeviceSeed.generate().keys(0u)
        client.root(phone, label, g0, grant("root", g0))
        client.delete("delete|$phone")
        assertEquals(null, service.chains[phone], "the chain is gone")
        assertEquals(setOf("grant"), service.lastDeleteBody, "the body is exactly {\"grant\": ...}")
        // The next enrollment is a root at generation 0 again, under new keys.
        val g1 = DeviceSeed.generate().keys(0u)
        assertEquals(0u, client.root(phone, label, g1, grant("root", g1)).link.generation)

        val replay = assertFailsWith<HttpException> { client.delete("delete|$phone") }
        assertEquals(409 to "grant_replayed", replay.status to replay.code)
        val mismatch = assertFailsWith<HttpException> { client.delete(grant("reroot", g1)) }
        assertEquals(403 to "grant_mismatch", mismatch.status to mismatch.code)
        val invalid = assertFailsWith<HttpException> { client.delete("not-a-jwt") }
        assertEquals(401 to "invalid_grant", invalid.status to invalid.code)
        service.unavailable = true
        assertEquals(503, assertFailsWith<HttpException> { client.delete("delete|+447700900123") }.status)
    }

    @Test
    fun test_malformed_responses() {
        val g0 = DeviceSeed.generate().keys(0u)
        fun answering(status: Int, reply: String) = EnrollmentClient(
            "https://directory.test",
            object : HttpTransport {
                override fun get(url: String, headers: Map<String, String>) = HttpResponse(404, ByteArray(0))
                override fun post(url: String, headers: Map<String, String>, body: ByteArray) = HttpResponse(status, reply.encodeToByteArray())
            },
        )
        assertFailsWith<EnrollmentResponseException> { answering(201, """{"generation":4}""").root(phone, label, g0, "g") }
        assertFailsWith<EnrollmentResponseException> { answering(201, "nope").root(phone, label, g0, "g") }
        assertFailsWith<EnrollmentResponseException> { answering(200, """{"generation":2,"prev":"AAAA"}""").head("g") }
        assertFailsWith<EnrollmentResponseException> { answering(200, """{"generation":0,"prev":"${"A".repeat(43)}"}""").head("g") }
        assertFailsWith<EnrollmentResponseException> { answering(200, "[]").head("g") }
        assertEquals(503, assertFailsWith<HttpException> { answering(503, "").head("g") }.status)
    }
}
