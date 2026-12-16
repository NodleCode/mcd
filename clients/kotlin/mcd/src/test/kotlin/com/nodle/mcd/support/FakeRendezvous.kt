package com.nodle.mcd.support

import com.nodle.mcd.http.HttpResponse
import com.nodle.mcd.http.HttpTransport
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.io.IOException

/**
 * Rendezvous `v1` as frozen in architecture section 5.2 and modelled by `harness/sim`: `sync`
 * replaces the caller's whole side and reads the peer side in one step, `drop` removes a side with
 * no tombstone, and every write lives 7 days. Faults: [flush], and [loseNext] for a response lost
 * after the write committed, and [badGatewayNext] for a `502` after the write committed.
 */
class FakeRendezvous : HttpTransport {
    var now: Long = 0
    private val store = HashMap<String, Array<Pair<String, Long>?>>()
    val requests = mutableListOf<Triple<String, Map<String, String>, String>>()
    var loseNext = 0
    var malformedNext = false
    var badGatewayNext = false
    var failDrops = 0

    fun sides(idx: String): Int = store[idx]?.count { it != null && it.second > now } ?: 0

    fun flush() = store.clear()

    /** Writes a peer envelope directly, as a party holding `idx` could. */
    fun put(idx: String, side: Int, envelopeHex: String) {
        store.getOrPut(idx) { arrayOfNulls(2) }[side] = envelopeHex to now + TTL
    }

    override fun get(url: String, headers: Map<String, String>) = HttpResponse(404, ByteArray(0))

    override fun post(url: String, headers: Map<String, String>, body: ByteArray): HttpResponse {
        val text = body.decodeToString()
        requests += Triple(url, headers, text)
        val req = Json.parseToJsonElement(text).jsonObject
        val idx = req.getValue("idx").jsonPrimitive.content
        val side = req.getValue("side").jsonPrimitive.int
        check(idx.length == 64 && idx.all { it in '0'..'9' || it in 'a'..'f' } && side in 0..1)
        if (url.endsWith("/v1/drop")) {
            if (failDrops > 0) {
                failDrops -= 1
                throw IOException("connection reset")
            }
            store[idx]?.set(side, null)
            return HttpResponse(204, ByteArray(0))
        }
        check(url.endsWith("/v1/sync"))
        if (headers["Authorization"]?.startsWith("PrivateToken token=") != true) return HttpResponse(401, ByteArray(0))
        val envs = req.getValue("envelopes").jsonArray.map { it.jsonPrimitive.content }
        check(envs.size == 1 && envs[0].length == 512)
        val sides = store.getOrPut(idx) { arrayOfNulls(2) }
        sides[side] = envs[0] to now + TTL
        val peer = sides[1 - side]?.takeIf { it.second > now }
        if (loseNext > 0) {
            loseNext -= 1
            throw IOException("response lost")
        }
        if (badGatewayNext) {
            badGatewayNext = false
            return HttpResponse(502, ByteArray(0))
        }
        if (malformedNext) {
            malformedNext = false
            return HttpResponse(200, "{".encodeToByteArray())
        }
        val out = peer?.let { "[\"${it.first}\"]" } ?: "[]"
        return HttpResponse(200, """{"envelopes":$out}""".encodeToByteArray())
    }

    companion object {
        const val TTL = 604_800L
    }
}
