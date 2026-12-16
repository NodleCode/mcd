package com.nodle.mcd.support

import com.nodle.mcd.http.HttpResponse
import com.nodle.mcd.http.HttpTransport
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.put
import java.util.Base64

/**
 * `POST /v1/evaluate` as `mcd-directory` answers it: bearer required, one quota unit per element
 * charged all-or-nothing per UTC day, `429` with `remaining` (architecture section 8.1).
 */
class FakeDirectory(
    val epochKey: TestOprfServer,
    val logKey: TestOprfServer,
    var dailyLimit: Long,
    var keyEpoch: Long = 0,
) : HttpTransport {
    var day: Long = 0
    private val spent = HashMap<Long, Long>()
    val batchSizes = mutableListOf<Int>()

    /** Corrupts the next proof, to play a directory that lies about the key. */
    var corruptProof = false

    /** Units another device on the same number spends each time this one is refused. */
    var spentElsewhereOnRefusal = 0L

    /** Corrupts every proof after this many good batches. */
    var corruptAfter = Int.MAX_VALUE

    var requests = 0

    /** Whether a `429` states the remaining count. trust-relay's status call may fail. */
    var statesRemaining = true

    private val b64 = Base64.getUrlEncoder().withoutPadding()
    private val unb64 = Base64.getUrlDecoder()

    override fun get(url: String, headers: Map<String, String>): HttpResponse = HttpResponse(404, ByteArray(0))

    override fun post(url: String, headers: Map<String, String>, body: ByteArray): HttpResponse {
        check(url.endsWith("/v1/evaluate"))
        requests += 1
        if (headers["Authorization"] != "Bearer test-token") return HttpResponse(401, """{"error":"invalid_token"}""".encodeToByteArray())
        val req = Json.parseToJsonElement(body.decodeToString()).jsonObject
        val elements = req.getValue("blindedElements").jsonArray.map { unb64.decode(it.jsonPrimitive.content) }
        val key = req["key"]?.jsonPrimitive?.content ?: "epoch"
        if (elements.isEmpty()) return HttpResponse(400, """{"error":"empty_batch"}""".encodeToByteArray())
        val used = spent.getOrDefault(day, 0)
        val left = dailyLimit - used
        if (elements.size > left) {
            spent[day] = used + spentElsewhereOnRefusal
            val b = if (statesRemaining) """{"error":"quota_exceeded","remaining":$left}""" else """{"error":"quota_exceeded"}"""
            return HttpResponse(429, b.encodeToByteArray())
        }
        spent[day] = used + elements.size
        batchSizes += elements.size
        val server = if (key == "log") logKey else epochKey
        var (evaluated, proof) = server.evaluateBatch(elements)
        if (corruptProof || batchSizes.size > corruptAfter) proof = proof.copyOf().also { it[0] = (it[0].toInt() xor 1).toByte() }
        val resp = buildJsonObject {
            put("key", key)
            put("keyEpoch", keyEpoch)
            put("evaluatedElements", JsonArray(evaluated.map { JsonPrimitive(b64.encodeToString(it)) }))
            put("proof", b64.encodeToString(proof))
            put("remaining", left - elements.size)
        }
        return HttpResponse(200, resp.toString().encodeToByteArray())
    }
}
