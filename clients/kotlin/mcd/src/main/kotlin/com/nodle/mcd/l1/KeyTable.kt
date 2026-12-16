package com.nodle.mcd.l1

import com.nodle.mcd.crypto.Aead
import com.nodle.mcd.crypto.Ristretto
import com.nodle.mcd.crypto.hkdfSha256
import com.nodle.mcd.internal.readU32
import com.nodle.mcd.internal.readU64
import com.nodle.mcd.internal.u64

/**
 * A discovery public key and its generation, as published. Never formatted: a discovery key next
 * to a request shows which contact the caller resolved (AGENTS.md "Never log").
 */
public class Entry(pubkey: ByteArray, public val generation: UInt) {
    private val key = pubkey.copyOf()

    /** The 32-octet compressed ristretto255 public key. */
    public val pubkey: ByteArray get() = key.copyOf()

    override fun equals(other: Any?): Boolean =
        other is Entry && other.generation == generation && other.key.contentEquals(key)

    override fun hashCode(): Int = 31 * key.contentHashCode() + generation.hashCode()

    override fun toString(): String = "Entry(..)"
}

/** Encrypted key-table derivations and record codec (docs/03 section 3). */
internal object KeyTable {
    const val PLAINTEXT_LEN = 36
    const val RECORD_LEN = PLAINTEXT_LEN + Aead.TAG_LEN
    const val BUCKET_LEN = BUCKET_SLOTS * RECORD_LEN
    private val RECORD_LABEL = "nodle/mcd/l1/v1/record".encodeToByteArray()

    // The all-zero nonce is deliberate: the record key is unique per (user, epoch), so a key seals
    // one plaintext as long as no epoch is built twice (docs/03 section 3).
    private val NONCE = ByteArray(Aead.NONCE_LEN)

    /** `(u64_be(out[16..24]) mod m, u64_be(out[24..32]) mod m)`. */
    fun slots(out: OprfOutput, log2m: Int): Pair<ULong, ULong> {
        val m = Filter.mask(log2m)
        return Pair(out.bytes.readU64(16) and m, out.bytes.readU64(24) and m)
    }

    /** `HKDF-SHA-256(salt = u64(epoch), ikm = out, info = label)`. */
    fun recordKey(out: OprfOutput, epoch: ULong): ByteArray = hkdfSha256(out.bytes, u64(epoch), RECORD_LABEL)

    /**
     * Opens one record. Null for anything that does not authenticate, and for an authenticated
     * record whose key is not a canonical, non-identity point (architecture section 5.1, rule 3).
     */
    fun open(key: ByteArray, record: ByteArray): Entry? {
        if (record.size != RECORD_LEN) return null
        val pt = Aead.open(key, NONCE, ByteArray(0), record) ?: return null
        val pubkey = pt.copyOfRange(0, 32)
        if (!Ristretto.isValidNonIdentity(pubkey)) return null
        return Entry(pubkey, pt.readU32(32))
    }

    /** Trial-decrypts every record of the bucket at `bytes[at until at + BUCKET_LEN]`. */
    fun openInBucket(key: ByteArray, bytes: ByteArray, at: Int): Entry? =
        (0 until BUCKET_SLOTS).firstNotNullOfOrNull {
            val start = at + it * RECORD_LEN
            open(key, bytes.copyOfRange(start, start + RECORD_LEN))
        }
}
