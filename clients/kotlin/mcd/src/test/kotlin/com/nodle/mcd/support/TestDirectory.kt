package com.nodle.mcd.support

import com.nodle.mcd.crypto.Aead
import com.nodle.mcd.crypto.Ed25519
import com.nodle.mcd.internal.sha256
import com.nodle.mcd.internal.u16
import com.nodle.mcd.internal.u32
import com.nodle.mcd.internal.u64
import com.nodle.mcd.l1.Entry
import com.nodle.mcd.l1.Filter
import com.nodle.mcd.l1.KeyTable
import com.nodle.mcd.l1.OprfOutput
import java.security.SecureRandom

/**
 * A minimal builder of signed L1 artifacts, for tests only. It places each user in its primary
 * buckets and never evicts, so it suits sparse tables. The normative builder is `mcd-builder`.
 */
class TestDirectory(
    val log2m: Int = 4,
    val epoch: ULong = 1u,
    val keyEpoch: UInt = 0u,
    val oprfPublicKey: ByteArray,
    val logPublicKey: ByteArray = oprfPublicKey,
    val prevManifestHash: ByteArray = ByteArray(32),
    val signingSeed: ByteArray = ByteArray(32) { 7 },
    val phoneMetadataVersion: String = "9.0.43",
) {
    private val m = 1 shl log2m
    private val filter = Array(m) { mutableListOf<UInt>() }
    private val table = Array(m) { mutableListOf<ByteArray>() }

    val verifyingKey: ByteArray get() = Ed25519.publicKey(signingSeed)

    /** Adds a user. With [withRecord] false, only the filter holds it: an unresolvable lookup. */
    fun add(out: OprfOutput, entry: Entry, withRecord: Boolean = true): TestDirectory {
        val (i1, _, tag) = Filter.locate(out, log2m)
        filter[i1.toInt()].add(tag)
        if (withRecord) {
            val (h1, _) = KeyTable.slots(out, log2m)
            val key = KeyTable.recordKey(out, epoch)
            table[h1.toInt()].add(Aead.seal(key, ByteArray(12), ByteArray(0), entry.pubkey + u32(entry.generation)))
        }
        check(filter[i1.toInt()].size <= 3) { "bucket full: use a larger log2m" }
        return this
    }

    fun filterPartitions(): List<ByteArray> =
        listOf(filter.fold(ByteArray(0)) { acc, b -> acc + Filter.encodeBucket(b + List(3 - b.size) { 0u }) })

    fun keyTablePartitions(): List<ByteArray> {
        val rnd = SecureRandom()
        return listOf(
            table.fold(ByteArray(0)) { acc, b ->
                acc + b.fold(ByteArray(0), ByteArray::plus) + ByteArray((3 - b.size) * KeyTable.RECORD_LEN).also(rnd::nextBytes)
            },
        )
    }

    /** The signed manifest over [filter] and [keyTable], each one partition. */
    fun manifest(filter: List<ByteArray> = filterPartitions(), keyTable: List<ByteArray> = keyTablePartitions()): ByteArray {
        fun block(slotLen: Int, parts: List<ByteArray>) =
            byteArrayOf(log2m.toByte(), 3) + u16(slotLen) + byteArrayOf(log2m.toByte()) + u32(1u) + sha256(parts.single())
        fun str(s: String) = s.encodeToByteArray().let { u16(it.size) + it }
        val body = "MCDM".encodeToByteArray() + byteArrayOf(1, 1) + u64(epoch) + prevManifestHash + u32(keyEpoch) +
            oprfPublicKey + logPublicKey + u16(0) + str("https://directory.test") + str(phoneMetadataVersion) +
            block(4, filter) + block(52, keyTable)
        return body + Ed25519.sign(signingSeed, "nodle/mcd/l1/v1/manifest".encodeToByteArray() + body)
    }
}
