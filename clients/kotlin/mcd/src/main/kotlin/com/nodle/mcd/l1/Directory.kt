package com.nodle.mcd.l1

import com.nodle.mcd.ArtifactException
import com.nodle.mcd.McdException
import com.nodle.mcd.internal.sha256
import com.nodle.mcd.l2.OwnView

/** The result of looking up one contact. */
public sealed interface Lookup {
    /** The filter does not contain the contact. */
    public data object NotMember : Lookup

    /**
     * The filter says member and no record in either slot opens (architecture section 4.4). Treat
     * as not discoverable, do not deposit, and count it: the fleet-wide rate is the signal.
     */
    public data object Unresolvable : Lookup

    public class Resolved(public val entry: Entry) : Lookup {
        override fun toString(): String = "Resolved(..)"
    }
}

/**
 * The self-record check (architecture section 4.4, tier 2): what one manifest's key table publishes
 * for the device's own number, against the key and generation the device enrolled. Until key
 * transparency exists it is the only way a client detects a substituted key.
 */
public enum class SelfCheck {
    /** The record carries the device's own key and generation. Lookups are open for this manifest. */
    MATCH,

    /**
     * The own number is not in the filter, or no record opens. Expected in builds made before the
     * enrollment reached the directory. Later, it means the record was removed.
     */
    MISSING,

    /**
     * The record carries a generation below the device's. Expected in builds made before a rotation
     * reached the directory. Later, it means the directory publishes a retired key.
     */
    STALE_GENERATION,

    /** The record carries another key at the device's generation or later: the key was substituted. */
    SUBSTITUTED,
}

/**
 * [Directory.lookup] or [Directory.ownView], or an L2 step that must deposit without an [OwnView],
 * before [Directory.checkSelf] returned [SelfCheck.MATCH] for that manifest.
 */
public class SelfCheckRequiredException :
    McdException("lookups and deposits need a matching self-record check for this manifest")

/** What one matching [Directory.checkSelf] authorizes, until the next check on that directory. */
internal class SelfCheckGrant {
    @Volatile
    var revoked = false
}

/**
 * Both artifacts of one manifest, verified: the manifest's signature against the pinned key, and
 * every partition against the manifest's hashes. Lookups are then answered locally.
 */
public class Directory private constructor(
    public val manifest: Manifest,
    private val filter: List<ByteArray>,
    private val keyTable: List<ByteArray>,
) {
    private val log2m: Int get() = manifest.filter.log2m

    /** Set only while the last [checkSelf] matched. Every view handed out holds it. */
    @Volatile
    private var grant: SelfCheckGrant? = null

    /** Whether the filter holds the contact. */
    public fun contains(out: OprfOutput): Boolean {
        val (i1, i2, tag) = Filter.locate(out, log2m)
        return bucketContains(i1, tag) || bucketContains(i2, tag)
    }

    /**
     * Runs the self-record check for this manifest and opens [lookup] only on [SelfCheck.MATCH].
     * [own] is the device's own number evaluated under this manifest's `key_epoch` (the artifacts
     * are built under `k_epoch`, never `k_log`, docs/03 section 1). [enrolled] is the discovery key
     * and generation the device holds. Run it after every manifest update, before any lookup.
     */
    public fun checkSelf(own: OprfOutput, enrolled: Entry): SelfCheck {
        val result = when (val l = resolve(own)) {
            Lookup.NotMember, Lookup.Unresolvable -> SelfCheck.MISSING
            is Lookup.Resolved -> when {
                l.entry == enrolled -> SelfCheck.MATCH
                l.entry.generation < enrolled.generation -> SelfCheck.STALE_GENERATION
                else -> SelfCheck.SUBSTITUTED
            }
        }
        // Any check revokes the views issued before it, so a failing one stops them from depositing.
        grant?.revoked = true
        grant = if (result == SelfCheck.MATCH) SelfCheckGrant() else null
        return result
    }

    /**
     * Looks a contact up. Throws [SelfCheckRequiredException] until [checkSelf] matched for this
     * manifest, so no peer key, and therefore no pair or introduction, comes from a directory that
     * publishes something else for the device itself.
     */
    public fun lookup(out: OprfOutput): Lookup {
        if (grant == null) throw SelfCheckRequiredException()
        return resolve(out)
    }

    /**
     * What this client deposits at L2 under this manifest: its connection material [value] and this
     * manifest's epoch and body hash. Throws [SelfCheckRequiredException] until [checkSelf] matched
     * for this manifest, so no `sync` carries a view of a directory that publishes something else
     * for the device itself, whichever manifest its peer keys came from. The view is revoked by
     * the next [checkSelf] on this directory, whatever its result: take a new one after it.
     */
    public fun ownView(value: ByteArray): OwnView {
        val g = grant ?: throw SelfCheckRequiredException()
        return OwnView(value, manifest.epoch, manifest.bodyHash, g)
    }

    /** The lookup itself, unchecked: for [checkSelf] and the known-answer tests. */
    internal fun resolve(out: OprfOutput): Lookup {
        if (!contains(out)) return Lookup.NotMember
        val key = KeyTable.recordKey(out, manifest.epoch)
        val (h1, h2) = KeyTable.slots(out, log2m)
        val entry = openIn(key, h1) ?: if (h2 != h1) openIn(key, h2) else null
        return entry?.let { Lookup.Resolved(it) } ?: Lookup.Unresolvable
    }

    private fun bucketContains(i: ULong, tag: UInt): Boolean {
        val (part, at) = locate(manifest.filter, Filter.BUCKET_LEN, i)
        return Filter.bucketContains(filter[part], at, tag)
    }

    private fun openIn(key: ByteArray, i: ULong): Entry? {
        val (part, at) = locate(manifest.keyTable, KeyTable.BUCKET_LEN, i)
        return KeyTable.openInBucket(key, keyTable[part], at)
    }

    public companion object {
        /** Verifies [manifest] against [pinnedKey] and both artifacts' partitions against it. */
        public fun open(
            manifest: ByteArray,
            pinnedKey: ByteArray,
            filter: List<ByteArray>,
            keyTable: List<ByteArray>,
        ): Directory = open(Manifest.verify(manifest, pinnedKey), filter, keyTable)

        /**
         * Checks both artifacts' partitions against an already verified manifest. The partitions are
         * kept by reference, since a key table runs to tens of megabytes: do not modify them after.
         */
        public fun open(manifest: Manifest, filter: List<ByteArray>, keyTable: List<ByteArray>): Directory {
            checkPartitions(manifest.filter, Filter.BUCKET_LEN, filter)
            checkPartitions(manifest.keyTable, KeyTable.BUCKET_LEN, keyTable)
            return Directory(manifest, filter, keyTable)
        }

        private fun checkPartitions(block: ArtifactBlock, bucketLen: Int, parts: List<ByteArray>) {
            if (parts.size != block.partitionCount) throw ArtifactException("partition count")
            parts.forEachIndexed { j, p ->
                if (p.size.toLong() != block.partitionLen(bucketLen)) throw ArtifactException("partition length")
                if (!sha256(p).contentEquals(block.partitionHashes[j])) throw ArtifactException("partition hash mismatch")
            }
        }

        /** Bucket `i` lives in partition `i >> p` at offset `(i mod 2^p) * bucket_len`. */
        private fun locate(block: ArtifactBlock, bucketLen: Int, i: ULong): Pair<Int, Int> {
            val p = block.log2PartitionBuckets
            val within = (i and ((1uL shl p) - 1uL)).toInt()
            return Pair((i shr p).toInt(), within * bucketLen)
        }
    }
}
