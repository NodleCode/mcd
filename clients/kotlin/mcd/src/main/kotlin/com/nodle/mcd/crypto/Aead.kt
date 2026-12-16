package com.nodle.mcd.crypto

import com.ionspin.kotlin.crypto.aead.AuthenticatedEncryptionWithAssociatedData

/** ChaCha20-Poly1305 (RFC 8439, the IETF variant with a 12-octet nonce) over libsodium. */
internal object Aead {
    const val NONCE_LEN = 12
    const val TAG_LEN = 16

    fun seal(key: ByteArray, nonce: ByteArray, ad: ByteArray, plaintext: ByteArray): ByteArray {
        require(key.size == 32 && nonce.size == NONCE_LEN)
        Sodium.ensure()
        return AuthenticatedEncryptionWithAssociatedData.chaCha20Poly1305IetfEncrypt(
            plaintext.asUByteArray(),
            ad.asUByteArray(),
            nonce.asUByteArray(),
            key.asUByteArray(),
        ).asByteArray()
    }

    /** The plaintext, or null when the ciphertext does not authenticate. */
    fun open(key: ByteArray, nonce: ByteArray, ad: ByteArray, ciphertext: ByteArray): ByteArray? {
        require(key.size == 32 && nonce.size == NONCE_LEN)
        if (ciphertext.size < TAG_LEN) return null
        Sodium.ensure()
        return try {
            AuthenticatedEncryptionWithAssociatedData.chaCha20Poly1305IetfDecrypt(
                ciphertext.asUByteArray(),
                ad.asUByteArray(),
                nonce.asUByteArray(),
                key.asUByteArray(),
            ).asByteArray()
        } catch (_: Exception) {
            null
        }
    }
}
