package com.nodle.mcd.l1

import com.nodle.mcd.McdException
import com.nodle.mcd.crypto.Ed25519
import com.nodle.mcd.crypto.Ristretto
import com.nodle.mcd.internal.sha256
import com.nodle.mcd.internal.readU32
import com.nodle.mcd.internal.u32

/** How a generation was authorized (docs/03 section 7.2). */
public enum class EnrollKind(public val code: Int, public val wire: String) {
    ROOT(1, "root"),
    REROOT(2, "reroot"),
    ROTATE(3, "rotate"),
    ;

    public companion object {
        public fun fromCode(code: Int): EnrollKind =
            entries.firstOrNull { it.code == code } ?: throw EnrollmentException(EnrollmentException.Reason.UNSUPPORTED_KIND)
    }
}

/** Why a link was refused. Carries no key, label or number. */
public class EnrollmentException(public val reason: Reason) : McdException("enrollment link rejected: ${reason.code}") {
    public enum class Reason(public val code: String) {
        UNSUPPORTED_SUITE("unsupported_suite"),
        UNSUPPORTED_KIND("unsupported_kind"),
        INVALID_DISCOVERY_KEY("invalid_discovery_key"),
        INVALID_ENROLL_KEY("invalid_enroll_key"),
        KIND_MISMATCH("kind_mismatch"),
        WRONG_GENERATION("wrong_generation"),
        WRONG_PREV("wrong_prev"),
        BAD_SIGNATURE("bad_signature"),
    }
}

/** The signed fields of one generation, everything except `label`. Never formatted. */
public class EnrollLink(
    public val suite: Int,
    public val kind: EnrollKind,
    public val generation: UInt,
    prev: ByteArray,
    discoveryKey: ByteArray,
    enrollKey: ByteArray,
) {
    internal val prev = prev.copyOf()
    internal val discoveryKey = discoveryKey.copyOf()
    internal val enrollKey = enrollKey.copyOf()

    init {
        require(this.prev.size == 32 && this.discoveryKey.size == 32 && this.enrollKey.size == 32)
    }

    override fun toString(): String = "EnrollLink(..)"
}

/** A generation as stored: its link and signature. */
public class EnrollRecord(public val link: EnrollLink, sig: ByteArray) {
    internal val sig = sig.copyOf()

    init {
        require(this.sig.size == Ed25519.SIG_LEN)
    }

    override fun toString(): String = "EnrollRecord(..)"

    /**
     * A device-local encoding, for keeping the current record that the next rotation extends:
     * `suite || kind || u32(generation) || prev || discovery_key || enroll_key || sig`, 166 octets.
     * Not a wire format: the service rebuilds the signed message itself (docs/03 section 7.3).
     */
    public fun encode(): ByteArray =
        byteArrayOf(link.suite.toByte(), link.kind.code.toByte()) + u32(link.generation) +
            link.prev + link.discoveryKey + link.enrollKey + sig

    public companion object {
        public const val ENCODED_LEN: Int = 2 + 4 + 32 + 32 + 32 + 64

        /** Reads [encode]'s output back. Refuses any other length or an unknown kind. */
        public fun decode(bytes: ByteArray): EnrollRecord {
            require(bytes.size == ENCODED_LEN) { "an encoded record is $ENCODED_LEN octets" }
            val link = EnrollLink(
                suite = bytes[0].toInt() and 0xff,
                kind = EnrollKind.fromCode(bytes[1].toInt() and 0xff),
                generation = bytes.readU32(2),
                prev = bytes.copyOfRange(6, 38),
                discoveryKey = bytes.copyOfRange(38, 70),
                enrollKey = bytes.copyOfRange(70, 102),
            )
            return EnrollRecord(link, bytes.copyOfRange(102, 166))
        }
    }
}

/** The enrollment chain (docs/03 section 7): label, signed message, grant commitment and link rules. */
public object Enrollment {
    /** Suite 1: Ed25519 (RFC 8032, pure). */
    public const val SUITE_ED25519: Int = 1
    public const val MSG_LEN: Int = 156

    private val MSG_LABEL = "nodle/mcd/l1/v1/enroll".encodeToByteArray()
    private val LOG_LABEL = "nodle/mcd/l1/v1/log-label".encodeToByteArray()
    private val GRANT_LABEL = "nodle/mcd/l1/v1/grant".encodeToByteArray()

    /** `SHA-256("nodle/mcd/l1/v1/log-label" || out_log)`. */
    public fun label(outLog: OprfOutput): ByteArray = sha256(LOG_LABEL, outLog.bytes)

    /** The 156-octet signed message (docs/03 section 7.2). */
    public fun message(label: ByteArray, link: EnrollLink): ByteArray {
        require(label.size == 32)
        return MSG_LABEL + byteArrayOf(link.suite.toByte(), link.kind.code.toByte()) + label +
            u32(link.generation) + link.prev + link.discoveryKey + link.enrollKey
    }

    /** `SHA-256(msg || sig)`: the `prev` of the record that extends this one. */
    public fun recordHash(label: ByteArray, record: EnrollRecord): ByteArray =
        sha256(message(label, record.link), record.sig)

    /** `prev` for a record extending [current], or zeros for a root. */
    public fun nextPrev(label: ByteArray, current: EnrollRecord?): ByteArray =
        current?.let { recordHash(label, it) } ?: ByteArray(32)

    /**
     * The grant's `pk` before base64url: a commitment to both public keys (docs/03 section 7.3),
     * sent to trust-relay as `discoveryPubkeySha256`.
     */
    public fun grantCommitment(suite: Int, discoveryKey: ByteArray, enrollKey: ByteArray): ByteArray {
        require(discoveryKey.size == 32 && enrollKey.size == 32)
        return sha256(GRANT_LABEL, byteArrayOf(suite.toByte()), discoveryKey, enrollKey)
    }

    /** A canonical Ed25519 encoding that is not of small order. */
    public fun isValidEnrollKey(key: ByteArray): Boolean = Ed25519.isValidKey(key)

    /** docs/03 section 7.3's verification rule for suite 1. */
    public fun verify(signer: ByteArray, msg: ByteArray, sig: ByteArray): Boolean = Ed25519.verify(signer, msg, sig)

    /**
     * Checks that [link], signed by [sig], may follow [current] for the number whose label is
     * [label] (docs/03 section 7.3, the grant aside), in the order `mcd-core` checks it.
     */
    public fun checkLink(label: ByteArray, current: EnrollRecord?, link: EnrollLink, sig: ByteArray) {
        fun fail(r: EnrollmentException.Reason): Nothing = throw EnrollmentException(r)
        if (link.suite != SUITE_ED25519) fail(EnrollmentException.Reason.UNSUPPORTED_SUITE)
        if (!Ristretto.isValidNonIdentity(link.discoveryKey)) fail(EnrollmentException.Reason.INVALID_DISCOVERY_KEY)
        if (!isValidEnrollKey(link.enrollKey)) fail(EnrollmentException.Reason.INVALID_ENROLL_KEY)
        val signer = when {
            link.kind == EnrollKind.ROOT && current == null -> link.enrollKey
            link.kind == EnrollKind.REROOT && current != null -> link.enrollKey
            link.kind == EnrollKind.ROTATE && current != null -> current.link.enrollKey
            else -> fail(EnrollmentException.Reason.KIND_MISMATCH)
        }
        val expected = if (current == null) 0u else current.link.generation + 1u
        if ((current != null && current.link.generation == UInt.MAX_VALUE) || link.generation != expected) {
            fail(EnrollmentException.Reason.WRONG_GENERATION)
        }
        if (!link.prev.contentEquals(nextPrev(label, current))) fail(EnrollmentException.Reason.WRONG_PREV)
        if (!verify(signer, message(label, link), sig)) fail(EnrollmentException.Reason.BAD_SIGNATURE)
    }
}
