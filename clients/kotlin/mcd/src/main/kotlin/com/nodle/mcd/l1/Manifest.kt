package com.nodle.mcd.l1

import com.nodle.mcd.ArtifactException
import com.nodle.mcd.canon.Canonicalizer
import com.nodle.mcd.crypto.Ed25519
import com.nodle.mcd.internal.readU16
import com.nodle.mcd.internal.readU32
import com.nodle.mcd.internal.readU64
import com.nodle.mcd.internal.sha256

/** Shape and partition hashes of one artifact (docs/03 section 5, artifact block). */
public class ArtifactBlock internal constructor(
    public val log2m: Int,
    public val log2PartitionBuckets: Int,
    internal val partitionHashes: List<ByteArray>,
) {
    public val partitionCount: Int get() = partitionHashes.size

    /** The SHA-256 the manifest lists for partition [index]. */
    public fun partitionHash(index: Int): ByteArray = partitionHashes[index].copyOf()

    internal fun partitionLen(bucketLen: Int): Long = (1L shl log2PartitionBuckets) * bucketLen
}

/**
 * A verified L1 manifest (docs/03 section 5). `log_root` is reserved: parsed and ignored in phase 0.
 * Only [Manifest.verify] constructs one, so holding one means its signature verified.
 */
public class Manifest private constructor(
    public val epoch: ULong,
    prevManifestHash: ByteArray,
    public val keyEpoch: UInt,
    oprfPublicKey: ByteArray,
    logPublicKey: ByteArray,
    public val apiEndpoint: String,
    public val phoneMetadataVersion: String,
    public val filter: ArtifactBlock,
    public val keyTable: ArtifactBlock,
    bodyHash: ByteArray,
) {
    private val prev = prevManifestHash.copyOf()
    private val oprf = oprfPublicKey.copyOf()
    private val log = logPublicKey.copyOf()
    private val hash = bodyHash.copyOf()

    public val prevManifestHash: ByteArray get() = prev.copyOf()

    /** `k_epoch · B`: `POST /v1/evaluate` proofs under `key: epoch` verify against it. */
    public val oprfPublicKey: ByteArray get() = oprf.copyOf()

    /** `k_log · B`: proofs for the enrollment label verify against it (docs/03 section 7.1). */
    public val logPublicKey: ByteArray get() = log.copyOf()

    /** `SHA-256(body)`: the next manifest's `prev_manifest_hash`, and L2's `manifest_hash`. */
    public val bodyHash: ByteArray get() = hash.copyOf()

    /**
     * Whether the build pinned the same libphonenumber metadata as this client. A mismatch means the
     * two may canonicalize some numbers differently, so those lookups miss. The client still runs
     * lookups and reports the mismatch (docs/03 section 5).
     */
    public val phoneMetadataMatches: Boolean get() = phoneMetadataVersion == Canonicalizer.METADATA_VERSION

    /**
     * Checks that this manifest directly succeeds [prev]: a higher epoch and a matching chain hash.
     * A client resyncing across a gap deliberately skips this check (docs/03 section 5).
     */
    public fun checkSuccessorOf(prev: Manifest) {
        if (epoch <= prev.epoch) throw ArtifactException("manifest epoch does not increase")
        if (!this.prev.contentEquals(prev.hash)) throw ArtifactException("prev_manifest_hash does not match")
    }

    public companion object {
        private val MAGIC = "MCDM".encodeToByteArray()
        private const val FORMAT_VERSION = 1
        private const val SIG_SUITE_ED25519 = 1
        private val SIGN_LABEL = "nodle/mcd/l1/v1/manifest".encodeToByteArray()

        /** Parses a signed manifest and verifies it against the pinned Ed25519 key. */
        public fun verify(bytes: ByteArray, pinnedKey: ByteArray): Manifest {
            val r = Reader(bytes)
            if (!r.take(4).contentEquals(MAGIC)) throw ArtifactException("unsupported manifest magic")
            if (r.u8() != FORMAT_VERSION) throw ArtifactException("unsupported manifest version")
            if (r.u8() != SIG_SUITE_ED25519) throw ArtifactException("unsupported signature suite")
            val epoch = r.u64()
            val prev = r.take(32)
            val keyEpoch = r.u32()
            val oprf = r.take(32)
            val log = r.take(32)
            r.bytes16() // log_root: reserved, parsed and ignored in phase 0
            val api = r.string()
            val phone = r.string()
            val filter = r.block(Filter.TAG_LEN)
            val keyTable = r.block(KeyTable.RECORD_LEN)
            val bodyLen = r.at
            val sig = r.take(Ed25519.SIG_LEN)
            if (r.at != bytes.size) throw ArtifactException("trailing octets after the manifest signature")
            val body = bytes.copyOfRange(0, bodyLen)
            if (!Ed25519.verify(pinnedKey, SIGN_LABEL + body, sig)) {
                throw ArtifactException("manifest signature does not verify")
            }
            if (filter.log2m != keyTable.log2m) throw ArtifactException("artifact sizes differ")
            return Manifest(epoch, prev, keyEpoch, oprf, log, api, phone, filter, keyTable, sha256(body))
        }
    }

    private class Reader(val b: ByteArray) {
        var at = 0

        fun take(n: Int): ByteArray {
            if (n < 0 || n > b.size - at) throw ArtifactException("truncated manifest")
            return b.copyOfRange(at, at + n).also { at += n }
        }

        fun u8(): Int = take(1)[0].toInt() and 0xff

        fun u16(): Int = take(2).readU16(0)

        fun u32(): UInt = take(4).readU32(0)

        fun u64(): ULong = take(8).readU64(0)

        fun bytes16(): ByteArray = take(u16())

        fun string(): String {
            val raw = bytes16()
            val decoder = Charsets.UTF_8.newDecoder()
            return try {
                decoder.decode(java.nio.ByteBuffer.wrap(raw)).toString()
            } catch (_: java.nio.charset.CharacterCodingException) {
                throw ArtifactException("manifest string is not UTF-8")
            }
        }

        fun block(slotLen: Int): ArtifactBlock {
            val log2m = u8()
            if (u8() != BUCKET_SLOTS) throw ArtifactException("unsupported bucket size")
            if (u16() != slotLen) throw ArtifactException("unsupported slot length")
            val log2p = u8()
            val count = u32()
            if (log2m > 32 || log2p > log2m || count.toULong() != (1uL shl (log2m - log2p))) {
                throw ArtifactException("partition count inconsistent with log2_m")
            }
            // Bounded by the input length before allocating.
            if (count.toLong() > (b.size - at) / 32L) throw ArtifactException("truncated manifest")
            return ArtifactBlock(log2m, log2p, List(count.toInt()) { take(32) })
        }
    }
}
