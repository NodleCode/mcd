package com.nodle.mcd.support

import com.nodle.mcd.http.HttpResponse
import com.nodle.mcd.http.HttpTransport
import com.nodle.mcd.l1.EnrollKind
import com.nodle.mcd.l1.EnrollLink
import com.nodle.mcd.l1.EnrollRecord
import com.nodle.mcd.l1.Enrollment
import com.nodle.mcd.l1.EnrollmentException
import com.nodle.mcd.l1.OprfOutput
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import java.util.Base64

/**
 * `POST /v1/enroll` and `/v1/enroll/head` as `mcd-directory` answers them, with grants modelled as
 * `kind|phone|pk` strings, single-use, instead of trust-relay JWTs.
 */
class FakeEnrollService(private val log: TestOprfServer) : HttpTransport {
    val chains = HashMap<String, MutableList<EnrollRecord>>()
    private val spent = HashSet<String>()
    var lastDeleteBody: Set<String>? = null
    var unavailable = false
    private val b64 = Base64.getUrlEncoder().withoutPadding()
    private val unb64 = Base64.getUrlDecoder()

    /**
     * A trust-relay-shaped grant (`header.payload.sig`, as the facade's tests mint them) reduced to
     * the `kind|phone|pk` form this fake checks. Other grants pass through.
     */
    private fun canon(grant: String): String {
        val parts = grant.split('.')
        if (parts.size != 3) return grant
        val c = Json.parseToJsonElement(unb64.decode(parts[1]).decodeToString()).jsonObject
        val kind = c.getValue("kind").jsonPrimitive.content
        val phone = c.getValue("phone_number").jsonPrimitive.content
        return c["pk"]?.jsonPrimitive?.content?.let { "$kind|$phone|$it" } ?: "$kind|$phone"
    }

    fun label(e164: String) = Enrollment.label(OprfOutput(log.evaluateDirect(e164)))

    private fun err(status: Int, code: String) = HttpResponse(status, """{"error":"$code"}""".encodeToByteArray())

    override fun get(url: String, headers: Map<String, String>) = err(404, "not_found")

    override fun post(url: String, headers: Map<String, String>, body: ByteArray): HttpResponse {
        val req = Json.parseToJsonElement(body.decodeToString()).jsonObject
        if (url.endsWith("/v1/enroll/delete")) {
            // docs/03 section 7.4: verify, spend, require kind delete with no pk, delete, 204 either way.
            lastDeleteBody = req.keys
            if (unavailable) return err(503, "unavailable")
            val raw = req.getValue("grant").jsonPrimitive.content
            val grant = canon(raw)
            val parts = grant.split("|")
            if (parts.size < 2) return err(401, "invalid_grant")
            if (!spent.add(raw)) return err(409, "grant_replayed")
            if (parts.size != 2 || parts[0] != "delete") return err(403, "grant_mismatch")
            chains.remove(parts[1])
            return HttpResponse(204, ByteArray(0))
        }
        if (url.endsWith("/v1/enroll/head")) {
            val (kind, phone) = canon(req.getValue("grant").jsonPrimitive.content).split("|")
            if (kind != "reroot") return err(403, "grant_mismatch")
            val chain = chains[phone] ?: return err(409, "kind_mismatch")
            val current = chain.last()
            return HttpResponse(
                200,
                """{"generation":${current.link.generation + 1u},"prev":"${b64.encodeToString(Enrollment.recordHash(label(phone), current))}"}""".encodeToByteArray(),
            )
        }
        check(url.endsWith("/v1/enroll"))
        val kindWire = req.getValue("kind").jsonPrimitive.content
        val phone = req.getValue("phoneNumber").jsonPrimitive.content
        val kind = EnrollKind.entries.single { it.wire == kindWire }
        val dk = unb64.decode(req.getValue("discoveryKey").jsonPrimitive.content)
        val ek = unb64.decode(req.getValue("enrollKey").jsonPrimitive.content)
        val rawGrant = req["grant"]?.jsonPrimitive?.content
        val grant = rawGrant?.let(::canon)
        if (kind == EnrollKind.ROTATE) {
            if (grant != null) return err(400, "invalid_request")
        } else {
            grant ?: return err(401, "invalid_grant")
            if (!spent.add(rawGrant)) return err(409, "grant_replayed")
            val pk = b64.encodeToString(Enrollment.grantCommitment(1, dk, ek))
            if (grant != "$kindWire|$phone|$pk") return err(403, "grant_mismatch")
        }
        val label = label(phone)
        val chain = chains[phone]
        val link = EnrollLink(
            req.getValue("suite").jsonPrimitive.int, kind, req.getValue("generation").jsonPrimitive.long.toUInt(),
            Enrollment.nextPrev(label, chain?.last()), dk, ek,
        )
        val sig = unb64.decode(req.getValue("signature").jsonPrimitive.content)
        try {
            Enrollment.checkLink(label, chain?.last(), link, sig)
        } catch (e: EnrollmentException) {
            return err(409, e.reason.code)
        }
        chains.getOrPut(phone) { mutableListOf() } += EnrollRecord(link, sig)
        return HttpResponse(201, """{"generation":${link.generation}}""".encodeToByteArray())
    }
}
