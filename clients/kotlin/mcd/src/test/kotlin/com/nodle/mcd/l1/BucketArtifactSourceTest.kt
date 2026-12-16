package com.nodle.mcd.l1

import com.nodle.mcd.http.HttpResponse
import com.nodle.mcd.http.HttpTransport
import com.nodle.mcd.internal.sha256
import com.nodle.mcd.internal.toHex
import com.nodle.mcd.support.FakeDirectory
import com.nodle.mcd.support.TestDirectory
import com.nodle.mcd.support.TestOprfServer
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertTrue

class BucketArtifactSourceTest {
    /** A public bucket in memory, laid out as `mcd-builder publish` writes it. */
    private class Bucket : HttpTransport {
        val objects = HashMap<String, ByteArray>()
        val fetched = mutableListOf<String>()

        override fun get(url: String, headers: Map<String, String>): HttpResponse {
            val path = url.removePrefix("https://storage.test/b/l1/staging/")
            fetched += path
            return objects[path]?.let { HttpResponse(200, it) } ?: HttpResponse(404, ByteArray(0))
        }

        override fun post(url: String, headers: Map<String, String>, body: ByteArray) = HttpResponse(405, ByteArray(0))
    }

    @Test
    fun test_refresh_reads_the_published_layout_filter_first() {
        val key = TestOprfServer.derive(ByteArray(32) { 4 }, ByteArray(0))
        val d = TestDirectory(oprfPublicKey = key.pk)
        val filter = d.filterPartitions()
        val table = d.keyTablePartitions()
        val bucket = Bucket()
        bucket.objects["manifest.bin"] = d.manifest(filter, table)
        (filter + table).forEach { bucket.objects["partitions/${sha256(it).toHex()}.bin"] = it }
        val client = DirectoryClient(d.verifyingKey, BucketArtifactSource("https://storage.test/b/l1/staging/", bucket), FakeDirectory(key, key, 5), { "t" })
        val dir = client.refresh()
        assertEquals(1uL, dir.manifest.epoch)
        assertEquals(
            listOf("manifest.bin", "partitions/${sha256(filter[0]).toHex()}.bin", "partitions/${sha256(table[0]).toHex()}.bin"),
            bucket.fetched,
        )
        // A partition missing from the bucket surfaces as the store's refusal, never a partial directory.
        bucket.objects.remove("partitions/${sha256(table[0]).toHex()}.bin")
        assertTrue(assertFailsWith<com.nodle.mcd.http.HttpException> { client.refresh() }.status == 404)
        assertFailsWith<IllegalArgumentException> {
            BucketArtifactSource("https://storage.test/b/l1/staging", bucket).filterPartition(0, ByteArray(31))
        }
    }
}
