package com.nodle.mcd.l1

import com.nodle.mcd.internal.readU32
import com.nodle.mcd.internal.readU64
import com.nodle.mcd.internal.sha256
import com.nodle.mcd.internal.u32

/** Partial-key cuckoo filter derivations and bucket codec (docs/03 section 2). */
internal object Filter {
    const val TAG_LEN = 4
    const val BUCKET_LEN = BUCKET_SLOTS * TAG_LEN
    private val ALT_LABEL = "nodle/mcd/l1/v1/alt".encodeToByteArray()

    /** `m - 1` for `m = 2^log2m`. */
    fun mask(log2m: Int): ULong {
        require(log2m in 0..32)
        return (1uL shl log2m) - 1uL
    }

    /** `u32_be(out[8..12])`, with 0 replaced by 1 so no item reads as an empty slot. */
    fun tag(out: OprfOutput): UInt = out.bytes.readU32(8).let { if (it == 0u) 1u else it }

    /** `u64_be(out[0..8]) mod m`. */
    fun primaryBucket(out: OprfOutput, log2m: Int): ULong = out.bytes.readU64(0) and mask(log2m)

    /** `i XOR (u64_be(SHA-256(label || u32(tag))[0..8]) mod m)`. An involution for a fixed tag. */
    fun altBucket(i: ULong, tag: UInt, log2m: Int): ULong =
        (i xor sha256(ALT_LABEL, u32(tag)).readU64(0)) and mask(log2m)

    /** `(i1, i2, tag)`. */
    fun locate(out: OprfOutput, log2m: Int): Triple<ULong, ULong, UInt> {
        val t = tag(out)
        val i1 = primaryBucket(out, log2m)
        return Triple(i1, altBucket(i1, t, log2m), t)
    }

    /** Decodes a bucket in any slot order. */
    fun decodeBucket(bytes: ByteArray): List<UInt> {
        require(bytes.size == BUCKET_LEN) { "malformed filter bucket" }
        return List(BUCKET_SLOTS) { bytes.readU32(it * TAG_LEN) }
    }

    /** Canonical encoding: occupied tags ascending, then zero padding. */
    fun encodeBucket(tags: List<UInt>): ByteArray {
        require(tags.size == BUCKET_SLOTS)
        val sorted = tags.filter { it != 0u }.sorted() + tags.filter { it == 0u }
        return sorted.fold(ByteArray(0)) { acc, t -> acc + u32(t) }
    }

    /** Whether `tag` is stored in the encoded bucket at `bytes[at until at + BUCKET_LEN]`. */
    fun bucketContains(bytes: ByteArray, at: Int, tag: UInt): Boolean =
        (0 until BUCKET_SLOTS).any { bytes.readU32(at + it * TAG_LEN) == tag }
}

/** Slots per bucket in both artifacts (architecture section 4.1). */
internal const val BUCKET_SLOTS = 3
