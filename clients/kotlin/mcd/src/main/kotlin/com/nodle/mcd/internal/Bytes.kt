package com.nodle.mcd.internal

import java.security.MessageDigest

/** Big-endian `u16`, `u32` and `u64` encodings (docs/02 and docs/03: all integers are big-endian). */
internal fun u16(v: Int): ByteArray = byteArrayOf((v ushr 8).toByte(), v.toByte())

internal fun u32(v: UInt): ByteArray = ByteArray(4) { (v shr (24 - 8 * it)).toByte() }

internal fun u64(v: ULong): ByteArray = ByteArray(8) { (v shr (56 - 8 * it)).toByte() }

internal fun ByteArray.readU16(at: Int): Int = ((this[at].toInt() and 0xff) shl 8) or (this[at + 1].toInt() and 0xff)

internal fun ByteArray.readU32(at: Int): UInt {
    var v = 0u
    for (i in 0 until 4) v = (v shl 8) or (this[at + i].toUInt() and 0xffu)
    return v
}

internal fun ByteArray.readU64(at: Int): ULong {
    var v = 0uL
    for (i in 0 until 8) v = (v shl 8) or (this[at + i].toULong() and 0xffuL)
    return v
}

internal fun sha256(vararg parts: ByteArray): ByteArray = digest("SHA-256", parts)

internal fun sha512(vararg parts: ByteArray): ByteArray = digest("SHA-512", parts)

private fun digest(alg: String, parts: Array<out ByteArray>): ByteArray {
    val md = MessageDigest.getInstance(alg)
    parts.forEach(md::update)
    return md.digest()
}

/** Lowercase hex, the only spelling the rendezvous accepts for `idx` and envelopes. */
internal fun ByteArray.toHex(): String = toHexString()

/** Constant-time equality for values that may be secret (AGENTS.md "Secrets"). */
internal fun ByteArray.constantTimeEquals(other: ByteArray): Boolean = MessageDigest.isEqual(this, other)

internal fun ByteArray.isAllZero(): Boolean = fold(0) { acc, b -> acc or b.toInt() } == 0
