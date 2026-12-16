package com.nodle.mcd.l2

import com.nodle.mcd.E164
import com.nodle.mcd.McdException
import com.nodle.mcd.crypto.Ristretto
import com.nodle.mcd.crypto.hkdfSha256
import com.nodle.mcd.internal.constantTimeEquals
import com.nodle.mcd.internal.isAllZero
import com.nodle.mcd.internal.toHex
import com.nodle.mcd.internal.u32
import com.nodle.mcd.l1.Entry

/** Why a pair could not be derived (docs/02 section 1). Carries no number, key or `idx`. */
public class PairException(public val reason: Reason) : McdException("pair not derived: ${reason.code}") {
    public enum class Reason(public val code: String) {
        INVALID_E164("invalid_e164"),
        INVALID_PRIVATE_KEY("invalid_private_key"),
        INVALID_PUBLIC_KEY("invalid_public_key"),
        IDENTITY_SHARED_SECRET("identity_shared_secret"),

        /** Your own number in your own address book: derive nothing, deposit nothing. */
        SELF_PAIR("self_pair"),
    }
}

/** A validated discovery private key `x`: canonical and non-zero. Never formatted. */
public class PrivateKey(bytes: ByteArray) {
    internal val scalar: ByteArray = bytes.copyOf()

    init {
        if (!Ristretto.isCanonicalScalar(scalar) || scalar.isAllZero()) {
            throw PairException(PairException.Reason.INVALID_PRIVATE_KEY)
        }
    }

    /** `X_pub = x · B`, compressed. */
    public fun publicKey(): ByteArray = Ristretto.mulBase(scalar)!! // a non-zero scalar never yields the identity

    override fun toString(): String = "PrivateKey(..)"
}

/** One side of a pair as published: canonical number and key-table entry. Never formatted. */
public class Party(public val e164: String, public val entry: Entry) {
    override fun toString(): String = "Party(..)"
}

/** Which half of the pair a client is: 0 for `lo`, 1 for `hi`. */
public enum class Side(public val wire: Int) {
    LO(0),
    HI(1),
    ;

    public val peer: Side get() = if (this == LO) HI else LO
}

/**
 * Everything a client derives for one pair (docs/02 section 4). Never formatted: `idx` must never
 * reach a log, and the keys are secrets (AGENTS.md "Never log").
 */
public class Pair internal constructor(
    internal val idx: ByteArray,
    internal val kLo: ByteArray,
    internal val kHi: ByteArray,
    public val side: Side,
) {
    internal fun key(of: Side): ByteArray = if (of == Side.LO) kLo else kHi

    /** `idx` as the 64 lowercase hex characters the rendezvous accepts. */
    internal fun idxHex(): String = idx.toHex()

    override fun equals(other: Any?): Boolean =
        other is Pair && other.side == side && other.idx.constantTimeEquals(idx)

    override fun hashCode(): Int = idx.contentHashCode()

    override fun toString(): String = "Pair(..)"

    public companion object {
        private val CTX_DOMAIN = "nodle/mcd/l2/v1".encodeToByteArray()
        private val IDX_LABEL = "nodle/mcd/l2/v1/idx".encodeToByteArray()
        private val ENV0_LABEL = "nodle/mcd/l2/v1/env0".encodeToByteArray()
        private val ENV1_LABEL = "nodle/mcd/l2/v1/env1".encodeToByteArray()

        /**
         * Derives the pair between [own] (holding [x]) and [peer]. Validates both parties, refuses a
         * self-pair, and computes `idx`, `k_lo`, `k_hi` and [own]'s side.
         */
        public fun derive(x: PrivateKey, own: Party, peer: Party): Pair {
            validate(own)
            validate(peer)
            if (own.e164 == peer.e164) throw PairException(PairException.Reason.SELF_PAIR)
            val s = sharedSecret(x, peer.entry.pubkey)
            val (lo, hi) = order(own, peer)
            val c = ctx(lo, hi)
            return Pair(
                idx = hkdfSha256(s, null, IDX_LABEL + c),
                kLo = hkdfSha256(s, null, ENV0_LABEL + c),
                kHi = hkdfSha256(s, null, ENV1_LABEL + c),
                side = if (own.e164 == lo.e164) Side.LO else Side.HI,
            )
        }

        internal fun validate(p: Party) {
            if (!E164.isValid(p.e164)) throw PairException(PairException.Reason.INVALID_E164)
            if (!Ristretto.isValidNonIdentity(p.entry.pubkey)) throw PairException(PairException.Reason.INVALID_PUBLIC_KEY)
        }

        /** `S = x · peer_pub`. libsodium refuses an identity result, which docs/02 section 2 requires. */
        internal fun sharedSecret(x: PrivateKey, peerPub: ByteArray): ByteArray {
            if (!Ristretto.isValidNonIdentity(peerPub)) throw PairException(PairException.Reason.INVALID_PUBLIC_KEY)
            return Ristretto.mul(x.scalar, peerPub) ?: throw PairException(PairException.Reason.IDENTITY_SHARED_SECRET)
        }

        /** Byte-wise lexicographic order over the ASCII E.164 strings, `+` included (rule 2). */
        internal fun order(a: Party, b: Party): kotlin.Pair<Party, Party> =
            if (compareBytes(a.e164.encodeToByteArray(), b.e164.encodeToByteArray()) <= 0) a to b else b to a

        /** `"nodle/mcd/l2/v1" || lp(lo) || lp(hi) || lo_pub || hi_pub || u32(gen_lo) || u32(gen_hi)`. */
        internal fun ctx(lo: Party, hi: Party): ByteArray {
            val l = lo.e164.encodeToByteArray()
            val h = hi.e164.encodeToByteArray()
            return CTX_DOMAIN + byteArrayOf(l.size.toByte()) + l + byteArrayOf(h.size.toByte()) + h +
                lo.entry.pubkey + hi.entry.pubkey + u32(lo.entry.generation) + u32(hi.entry.generation)
        }

        private fun compareBytes(a: ByteArray, b: ByteArray): Int {
            for (i in 0 until minOf(a.size, b.size)) {
                val d = (a[i].toInt() and 0xff) - (b[i].toInt() and 0xff)
                if (d != 0) return d
            }
            return a.size - b.size
        }
    }
}
