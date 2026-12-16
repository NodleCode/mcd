package com.nodle.mcd.l1

import com.nodle.mcd.E164
import com.nodle.mcd.internal.constantTimeEquals

/**
 * The 64-octet RFC 9497 `Finalize` output for one number. Everything in both artifacts is keyed
 * by it, so it is as sensitive as the number itself and is never formatted.
 */
public class OprfOutput internal constructor(internal val bytes: ByteArray) {
    init {
        require(bytes.size == 64)
    }

    override fun equals(other: Any?): Boolean = other is OprfOutput && other.bytes.constantTimeEquals(bytes)

    override fun hashCode(): Int = bytes.contentHashCode()

    override fun toString(): String = "OprfOutput(..)"

    /**
     * The 64 octets, for the device-only store that keeps evaluated outputs across days so quota is
     * never spent twice on a number. Encrypt at rest: it is as sensitive as the number.
     */
    public fun toByteArray(): ByteArray = bytes.copyOf()

    public companion object {
        private val INPUT_LABEL = "nodle/mcd/l1/v1/".encodeToByteArray()

        /** An output read back from the device-only store. Only a [DirectoryClient] evaluation makes one. */
        public fun fromByteArray(bytes: ByteArray): OprfOutput = OprfOutput(bytes.copyOf())

        /** `"nodle/mcd/l1/v1/" || E164` (docs/03 section 1). */
        internal fun input(e164: String): ByteArray {
            require(E164.isValid(e164)) { "not a canonical E.164 number" }
            return INPUT_LABEL + e164.encodeToByteArray()
        }
    }
}
