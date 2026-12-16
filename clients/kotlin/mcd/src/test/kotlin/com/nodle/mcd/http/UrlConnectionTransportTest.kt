package com.nodle.mcd.http

import com.nodle.mcd.l1.HttpArtifactSource
import com.sun.net.httpserver.HttpServer
import java.net.InetSocketAddress
import kotlin.test.AfterTest
import kotlin.test.Test
import kotlin.test.assertContentEquals
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith

class UrlConnectionTransportTest {
    private val server = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0).apply {
        createContext("/a/") { ex ->
            val name = ex.requestURI.path.removePrefix("/a/")
            val body = if (name == "manifest.bin" || name == "filter-0001.bin" || name == "key-table-0012.bin") name.encodeToByteArray() else null
            if (body == null) {
                ex.sendResponseHeaders(404, -1)
            } else {
                ex.sendResponseHeaders(200, body.size.toLong())
                ex.responseBody.use { it.write(body) }
            }
            ex.close()
        }
        createContext("/echo") { ex ->
            val got = ex.requestBody.readBytes()
            val auth = ex.requestHeaders.getFirst("Authorization")
            val body = when (auth) {
                "Bearer t" -> got
                "Bearer leak" -> """{"error":"eyJhbGciOi.leaked.token","remaining":-3}""".encodeToByteArray()
                else -> """{"error":"phone_unverified"}""".encodeToByteArray()
            }
            ex.sendResponseHeaders(if (auth == "Bearer t") 200 else 403, body.size.toLong())
            ex.responseBody.use { it.write(body) }
            ex.close()
        }
        start()
    }
    private val base = "http://127.0.0.1:${server.address.port}"

    @AfterTest
    fun stop() = server.stop(0)

    @Test
    fun test_artifact_source_reads_the_builder_layout() {
        val src = HttpArtifactSource("$base/a/", UrlConnectionTransport())
        assertContentEquals("manifest.bin".encodeToByteArray(), src.manifest())
        val h = ByteArray(32)
        assertContentEquals("filter-0001.bin".encodeToByteArray(), src.filterPartition(1, h))
        assertContentEquals("key-table-0012.bin".encodeToByteArray(), src.keyTablePartition(12, h))
        assertEquals(404, assertFailsWith<HttpException> { src.filterPartition(2, h) }.status)
    }

    @Test
    fun test_post_sends_body_and_headers_and_reads_errors() {
        val t = UrlConnectionTransport()
        val ok = t.post("$base/echo", mapOf("Authorization" to "Bearer t"), "hello".encodeToByteArray())
        assertEquals(200, ok.status)
        assertContentEquals("hello".encodeToByteArray(), ok.body)
        val refused = t.post("$base/echo", emptyMap(), ByteArray(0))
        assertEquals(403, refused.status)
        assertEquals("phone_unverified", errorBody(refused).error)
        // Text that is not a plain reason code never reaches an exception, nor a negative count.
        val leak = t.post("$base/echo", mapOf("Authorization" to "Bearer leak"), ByteArray(0))
        assertEquals(null, errorBody(leak).error)
        assertEquals(null, errorBody(leak).remaining)
        fun code(e: String) = errorBody(HttpResponse(400, """{"error":"$e"}""".encodeToByteArray())).error
        assertEquals("quota_exceeded", code("quota_exceeded"))
        assertEquals(null, code("ab".repeat(32)))
        assertEquals(null, code("a".repeat(41)))
        assertEquals(null, code("x_1"))
        // A body over the bound is refused while it is read.
        val small = UrlConnectionTransport(maxResponseBytes = 4)
        assertFailsWith<java.io.IOException> { small.post("$base/echo", mapOf("Authorization" to "Bearer t"), "hello".encodeToByteArray()) }
    }
}
