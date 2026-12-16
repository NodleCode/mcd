package com.nodle.mcd.l2

import com.nodle.mcd.http.HttpTransport
import com.nodle.mcd.http.JSON_HEADERS
import com.nodle.mcd.http.b64url
import com.nodle.mcd.http.fail
import com.nodle.mcd.http.json
import com.nodle.mcd.internal.toHex
import kotlinx.serialization.Serializable
import java.io.IOException

/**
 * Supplies one RFC 9578 type `0x0002` token per `sync`, serialized as the `Token` structure.
 * Issuance is a trust-relay call the app already makes, so the library only spends. Never log one.
 */
public fun interface PrivacyPassTokens {
    public fun next(): ByteArray
}

/** What one `sync` returned. */
public sealed interface SyncResponse {
    /**
     * The peer side's envelopes, empty when it holds none. An entry the client cannot parse is kept as
     * an empty array, which fails to open and is counted, so it never reads as an empty peer side.
     */
    public class Envelopes(public val envelopes: List<ByteArray>) : SyncResponse {
        override fun toString(): String = "Envelopes(${envelopes.size})"
    }

    /**
     * No usable response arrived: none at all, or a body that does not parse. The write may have
     * committed and the token is spent, but the client learns neither the peer side nor whether its
     * own envelope is stored (architecture section 5.2).
     */
    public data object Lost : SyncResponse
}

/**
 * Rendezvous `v1` (architecture section 5.2): `POST /v1/sync` and `POST /v1/drop`. `idx` travels in
 * the body only, never the path, and one index per request.
 */
public class RendezvousClient(
    baseUrl: String,
    private val http: HttpTransport,
    private val tokens: PrivacyPassTokens,
) {
    private val base = baseUrl.trimEnd('/')

    /** Replaces this side of [pair] with [envelope] and reads the peer side, spending one token. */
    public fun sync(pair: Pair, envelope: ByteArray): SyncResponse = sync(pair, envelope, tokens.next())

    /** The next token, taken before anything about the deposit is recorded: none left means nothing sent. */
    internal fun nextToken(): ByteArray = tokens.next()

    internal fun sync(pair: Pair, envelope: ByteArray, token: ByteArray): SyncResponse {
        require(envelope.size == Envelope.LEN)
        val body = json.encodeToString(
            SyncRequest.serializer(),
            SyncRequest(pair.idxHex(), pair.side.wire, listOf(envelope.toHex())),
        ).encodeToByteArray()
        val headers = JSON_HEADERS + ("Authorization" to "PrivateToken token=${b64url(token)}")
        val r = try {
            http.post("$base/v1/sync", headers, body)
        } catch (_: IOException) {
            return SyncResponse.Lost
        }
        if (r.status != 200) r.fail()
        val resp = runCatching { json.decodeFromString(SyncResponseBody.serializer(), r.body.decodeToString()) }
            .getOrElse { return SyncResponse.Lost }
        return SyncResponse.Envelopes(resp.envelopes.map(::parseEnvelope))
    }

    /** Removes this side of [pair]. No token: knowing `idx` is the authorization. */
    public fun drop(pair: Pair): Unit = drop(pair.idxHex(), pair.side.wire)

    /** [drop] by the index and side alone, for a withdrawal kept after its keys were deleted. */
    internal fun drop(idxHex: String, side: Int) {
        val body = json.encodeToString(DropRequest.serializer(), DropRequest(idxHex, side)).encodeToByteArray()
        val r = http.post("$base/v1/drop", JSON_HEADERS, body)
        if (r.status != 204 && r.status != 200) r.fail()
    }

    private fun parseEnvelope(hex: String): ByteArray =
        if (hex.length == 2 * Envelope.LEN && hex.all { it in '0'..'9' || it in 'a'..'f' }) hex.hexToByteArray() else ByteArray(0)
}

@Serializable
internal class SyncRequest(val idx: String, val side: Int, val envelopes: List<String>)

@Serializable
internal class SyncResponseBody(val envelopes: List<String>)

@Serializable
internal class DropRequest(val idx: String, val side: Int)
