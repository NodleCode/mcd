package com.nodle.mcd.http

import com.nodle.mcd.McdException
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.URI

/** One HTTP response. Bodies are small JSON or one artifact partition. */
public class HttpResponse(public val status: Int, public val body: ByteArray)

/**
 * The library's only network seam. Calls block: run them off the main thread. Implementations must
 * not log request or response bodies, URLs with query strings, or the `Authorization` header: they
 * carry bearer tokens, Privacy Pass tokens, blinded elements and `idx` (AGENTS.md "Never log").
 * Throw [IOException] when no response arrived.
 */
public interface HttpTransport {
    public fun get(url: String, headers: Map<String, String> = emptyMap()): HttpResponse

    public fun post(url: String, headers: Map<String, String>, body: ByteArray): HttpResponse
}

/** A request that reached the server and was refused. [code] is the body's `error` field, if any. */
public class HttpException(public val status: Int, public val code: String?) :
    McdException("HTTP $status${code?.let { " $it" } ?: ""}")

/** [HttpTransport] over [HttpURLConnection], which both Android and the JVM ship. */
public class UrlConnectionTransport(
    private val connectTimeoutMillis: Int = 5_000,
    private val readTimeoutMillis: Int = 15_000,
    /**
     * The largest body read before validation. A partition is at most a few MiB at the builder's
     * defaults (docs/03 section 4); raise it for a deployment that publishes larger ones.
     */
    private val maxResponseBytes: Int = 16 * 1024 * 1024,
) : HttpTransport {
    override fun get(url: String, headers: Map<String, String>): HttpResponse = request("GET", url, headers, null)

    override fun post(url: String, headers: Map<String, String>, body: ByteArray): HttpResponse =
        request("POST", url, headers, body)

    private fun request(method: String, url: String, headers: Map<String, String>, body: ByteArray?): HttpResponse {
        val conn = URI(url).toURL().openConnection() as HttpURLConnection
        try {
            conn.requestMethod = method
            conn.connectTimeout = connectTimeoutMillis
            conn.readTimeout = readTimeoutMillis
            conn.instanceFollowRedirects = false
            conn.useCaches = false
            headers.forEach { (k, v) -> conn.setRequestProperty(k, v) }
            if (body != null) {
                conn.doOutput = true
                // Streaming mode stops the JDK replaying a POST whose response was lost, which would
                // charge an evaluate batch twice or redeem a sync token twice. Its cost: a 401 may
                // arrive without its body, so the status alone reports it.
                conn.setFixedLengthStreamingMode(body.size)
                conn.outputStream.use { it.write(body) }
            }
            val status = conn.responseCode
            val stream = if (status >= 400) conn.errorStream else conn.inputStream
            return HttpResponse(status, stream?.use(::readBounded) ?: ByteArray(0))
        } finally {
            conn.disconnect()
        }
    }

    private fun readBounded(input: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(16 * 1024)
        while (true) {
            val n = input.read(buf)
            if (n < 0) return out.toByteArray()
            if (out.size() + n > maxResponseBytes) throw IOException("response larger than $maxResponseBytes octets")
            out.write(buf, 0, n)
        }
    }
}
