package com.nodle.mcd.l1

import com.nodle.mcd.http.HttpTransport
import com.nodle.mcd.http.fail
import com.nodle.mcd.internal.toHex
import java.util.Locale

/**
 * Where the signed manifest and both artifacts' partitions come from. Each partition is asked for
 * by its index and by the SHA-256 the verified manifest lists for it, so a content-addressed store
 * can name it by hash. Nothing a source returns is trusted: [DirectoryClient] checks it.
 */
public interface ArtifactSource {
    public fun manifest(): ByteArray

    public fun filterPartition(index: Int, sha256: ByteArray): ByteArray

    public fun keyTablePartition(index: Int, sha256: ByteArray): ByteArray
}

/**
 * Reads `mcd-builder build`'s local output (`manifest.bin`, `filter-0000.bin`, `key-table-0000.bin`,
 * ...) under [baseUrl], as a directory served for local testing. The published bucket uses
 * [BucketArtifactSource].
 */
public class HttpArtifactSource(private val baseUrl: String, private val http: HttpTransport) : ArtifactSource {
    private fun fetch(name: String): ByteArray {
        val r = http.get("${baseUrl.trimEnd('/')}/$name")
        if (r.status != 200) r.fail()
        return r.body
    }

    override fun manifest(): ByteArray = fetch("manifest.bin")

    override fun filterPartition(index: Int, sha256: ByteArray): ByteArray =
        fetch(String.format(Locale.ROOT, "filter-%04d.bin", index))

    override fun keyTablePartition(index: Int, sha256: ByteArray): ByteArray =
        fetch(String.format(Locale.ROOT, "key-table-%04d.bin", index))
}

/**
 * Reads the layout `mcd-builder publish` writes to its bucket (docs/04-deployment.md): the latest
 * signed manifest at `manifest.bin`, and every partition at `partitions/{sha256}.bin`, named by the
 * lowercase hex hash the manifest lists. [baseUrl] is the bucket's public URL with its prefix, for
 * example `https://storage.googleapis.com/BUCKET/l1/staging`.
 */
public class BucketArtifactSource(private val baseUrl: String, private val http: HttpTransport) : ArtifactSource {
    private fun fetch(name: String): ByteArray {
        val r = http.get("${baseUrl.trimEnd('/')}/$name")
        if (r.status != 200) r.fail()
        return r.body
    }

    override fun manifest(): ByteArray = fetch("manifest.bin")

    override fun filterPartition(index: Int, sha256: ByteArray): ByteArray = partition(sha256)

    override fun keyTablePartition(index: Int, sha256: ByteArray): ByteArray = partition(sha256)

    private fun partition(sha256: ByteArray): ByteArray {
        require(sha256.size == 32) { "a partition hash is 32 octets" }
        return fetch("partitions/${sha256.toHex()}.bin")
    }
}
