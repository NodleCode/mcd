package com.nodle.mcd.crypto

import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.generators.HKDFBytesGenerator
import org.bouncycastle.crypto.params.HKDFParameters

/** HKDF-SHA-256 (RFC 5869) from BouncyCastle. A null `salt` is RFC 5869's 32 zero octets. */
internal fun hkdfSha256(ikm: ByteArray, salt: ByteArray?, info: ByteArray, length: Int = 32): ByteArray {
    val gen = HKDFBytesGenerator(SHA256Digest())
    gen.init(HKDFParameters(ikm, salt, info))
    return ByteArray(length).also { gen.generateBytes(it, 0, length) }
}
