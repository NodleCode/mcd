package com.nodle.mcd.staging

import com.nodle.mcd.http.HttpResponse
import com.nodle.mcd.http.HttpTransport
import com.nodle.mcd.http.UrlConnectionTransport
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.IOException
import java.net.URI
import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse as JdkResponse
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * One request the driver sent to the rendezvous, kept in memory only: the telemetry scan needs every
 * `idx`, token and envelope that crossed the wire. Never printed, and [toString] shows nothing.
 */
class Sent(
    val path: String,
    val authorization: String?,
    val idxHex: String?,
    val side: Int?,
    val envelopeHex: String?,
    val body: ByteArray,
    /** The response status, or null when the driver cut the connection or none arrived. */
    var status: Int? = null,
    var responseText: String? = null,
    /** The peer side a 200 `sync` returned, as hex. In memory only, for the checks. */
    var responseEnvelopes: List<String>? = null,
    /** The whole response body, in memory only: the L1 checks read evaluate responses and refusals. */
    var responseBody: ByteArray? = null,
) {
    override fun toString(): String = "Sent($path, status=$status)"
}

@Serializable
private class WireBody(val idx: String, val side: Int, val envelopes: List<String> = emptyList())

@Serializable
private class SyncBody(val envelopes: List<String>)

private val json = Json { ignoreUnknownKeys = true }

/**
 * The library's [UrlConnectionTransport], recording every request. When [cutNextSync] is set, the
 * next `POST /v1/sync` is written in full over a raw TLS socket that is then closed without reading,
 * and an [IOException] is thrown, as a phone losing its network right after sending would see.
 */
class RecordingTransport(private val inner: HttpTransport = UrlConnectionTransport()) : HttpTransport {
    val sent = mutableListOf<Sent>()

    @Volatile
    var cutNextSync = false

    override fun get(url: String, headers: Map<String, String>): HttpResponse = inner.get(url, headers)

    override fun post(url: String, headers: Map<String, String>, body: ByteArray): HttpResponse {
        val path = URI(url).path
        val parsed = runCatching { json.decodeFromString(WireBody.serializer(), body.decodeToString()) }.getOrNull()
        val rec = Sent(path, headers["Authorization"], parsed?.idx, parsed?.side, parsed?.envelopes?.firstOrNull(), body)
        sent += rec
        if (path == "/v1/sync" && cutNextSync) {
            cutNextSync = false
            writeThenClose(url, headers, body)
            throw IOException("connection cut after sending")
        }
        val r = inner.post(url, headers, body)
        rec.status = r.status
        rec.responseText = if (r.status != 200) r.body.decodeToString().take(40) else null
        rec.responseBody = r.body
        if (r.status == 200 && path == "/v1/sync") {
            rec.responseEnvelopes = runCatching { json.decodeFromString(SyncBody.serializer(), r.body.decodeToString()).envelopes }.getOrNull()
        }
        return r
    }

    /**
     * The same request through the JDK's [java.net.http.HttpClient], which keeps a 401's body: the
     * library's transport streams its POSTs and may lose it, and the checks need `token spent` apart
     * from `token required`.
     */
    fun postReadingRefusals(url: String, headers: Map<String, String>, body: ByteArray): Sent {
        val path = URI(url).path
        val parsed = runCatching { json.decodeFromString(WireBody.serializer(), body.decodeToString()) }.getOrNull()
        val rec = Sent(path, headers["Authorization"], parsed?.idx, parsed?.side, parsed?.envelopes?.firstOrNull(), body)
        sent += rec
        val req = HttpRequest.newBuilder(URI(url)).POST(HttpRequest.BodyPublishers.ofByteArray(body))
        headers.forEach { (k, v) -> req.header(k, v) }
        val r = client.send(req.build(), JdkResponse.BodyHandlers.ofByteArray())
        rec.status = r.statusCode()
        rec.responseText = if (r.statusCode() != 200) r.body().decodeToString().take(40) else null
        rec.responseBody = r.body()
        return rec
    }

    private val client = HttpClient.newHttpClient()

    fun syncs(): List<Sent> = sent.filter { it.path == "/v1/sync" }

    fun drops(): List<Sent> = sent.filter { it.path == "/v1/drop" }
}

/** Writes one HTTP/1.1 POST over TLS, flushes, and closes the socket without reading a byte. */
fun writeThenClose(url: String, headers: Map<String, String>, body: ByteArray) {
    val u = URI(url)
    require(u.scheme == "https")
    val port = if (u.port == -1) 443 else u.port
    (SSLSocketFactory.getDefault().createSocket(u.host, port) as SSLSocket).use { s ->
        // A raw SSLSocket checks the chain but not the name: verify the host as HTTPS does.
        s.sslParameters = s.sslParameters.apply { endpointIdentificationAlgorithm = "HTTPS" }
        s.startHandshake()
        val head = buildString {
            append("POST ${u.rawPath} HTTP/1.1\r\n")
            append("Host: ${u.host}\r\n")
            headers.forEach { (k, v) -> append("$k: $v\r\n") }
            append("Content-Length: ${body.size}\r\n")
            append("Connection: close\r\n\r\n")
        }
        val out = s.outputStream
        out.write(head.encodeToByteArray())
        out.write(body)
        out.flush()
    }
}
