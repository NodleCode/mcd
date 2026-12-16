package com.nodle.mcd.l2

import com.nodle.mcd.internal.constantTimeEquals
import com.nodle.mcd.internal.readU32
import com.nodle.mcd.internal.readU64
import com.nodle.mcd.internal.u32
import com.nodle.mcd.internal.u64

/** A decoded deposit payload (docs/02 section 5). [value] is connection material, never formatted. */
public class Payload(
    public val day: UInt,
    public val fieldTag: Int,
    public val ack: Boolean,
    public val manifestEpoch: ULong,
    manifestHash: ByteArray,
    value: ByteArray,
) {
    private val hash = manifestHash.copyOf()
    private val v = value.copyOf()

    init {
        require(hash.size == 32) { "manifest hash is 32 octets" }
    }

    public val manifestHash: ByteArray get() = hash.copyOf()
    public val value: ByteArray get() = v.copyOf()

    /** Encodes with suite `0x01`, `ack` as the only flag bit and an all-zero extension area. */
    public fun encode(): ByteArray {
        require(fieldTag in 1..255) { "field tag 0x00 is invalid" }
        require(v.size <= MAX_VALUE_LEN) { "payload value longer than $MAX_VALUE_LEN octets" }
        val p = ByteArray(LEN)
        p[0] = SUITE_V1.toByte()
        u32(day).copyInto(p, 1)
        p[5] = fieldTag.toByte()
        p[6] = if (ack) FLAG_ACK.toByte() else 0
        u64(manifestEpoch).copyInto(p, 7)
        hash.copyInto(p, 15)
        p[47] = v.size.toByte()
        v.copyInto(p, HEADER_LEN)
        return p
    }

    override fun equals(other: Any?): Boolean =
        other is Payload && other.day == day && other.fieldTag == fieldTag && other.ack == ack &&
            other.manifestEpoch == manifestEpoch && other.hash.contentEquals(hash) && other.v.constantTimeEquals(v)

    override fun hashCode(): Int = hash.contentHashCode() * 31 + day.hashCode()

    override fun toString(): String = "Payload(day=$day, fieldTag=$fieldTag, ack=$ack, manifestEpoch=$manifestEpoch, ..)"

    public companion object {
        /** 256 minus the 12-octet nonce and the 16-octet tag. */
        public const val LEN: Int = 228
        public const val HEADER_LEN: Int = 48
        public const val MAX_VALUE_LEN: Int = LEN - HEADER_LEN
        public const val SUITE_V1: Int = 0x01
        public const val FIELD_CONNECTION: Int = 0x01
        public const val FLAG_ACK: Int = 0x01

        /** Decodes leniently: unknown flag bits and the extension area are ignored. */
        internal fun decode(p: ByteArray): Decoded {
            require(p.size == LEN)
            val valueLen = p[47].toInt() and 0xff
            if ((p[0].toInt() and 0xff) != SUITE_V1 || valueLen > MAX_VALUE_LEN) return Decoded.Malformed
            if ((p[5].toInt() and 0xff) != FIELD_CONNECTION) return Decoded.UnknownFieldTag
            return Decoded.Ok(
                Payload(
                    day = p.readU32(1),
                    fieldTag = p[5].toInt() and 0xff,
                    ack = (p[6].toInt() and FLAG_ACK) != 0,
                    manifestEpoch = p.readU64(7),
                    manifestHash = p.copyOfRange(15, 47),
                    value = p.copyOfRange(HEADER_LEN, HEADER_LEN + valueLen),
                ),
            )
        }
    }

    /** What a receiver gets from a plaintext it authenticated. */
    internal sealed interface Decoded {
        class Ok(val payload: Payload) : Decoded

        /** A field tag this version does not know. Skip the record and count it as a failed open. */
        data object UnknownFieldTag : Decoded

        /** An unknown suite or `value_len > 180`. Counted as a failed open. */
        data object Malformed : Decoded
    }
}
