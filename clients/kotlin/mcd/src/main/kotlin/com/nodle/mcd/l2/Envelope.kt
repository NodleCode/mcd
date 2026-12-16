package com.nodle.mcd.l2

import com.nodle.mcd.crypto.Aead
import java.security.SecureRandom

/** The result of opening a peer's envelope. Failure is an ordinary outcome, never an exception. */
public sealed interface Opened {
    public class Ok(public val payload: Payload) : Opened {
        override fun toString(): String = "Ok($payload)"
    }

    /**
     * Authenticated, but a field tag this version does not know. Skip it, and count it as a failed
     * open until a suite that uses the tag ships (architecture section 5.4).
     */
    public data object Skipped : Opened

    /**
     * Wrong length, failed authentication, unknown suite or `value_len > 180`. Treat the index as
     * unmatched, show nothing, and count it (architecture section 5.2).
     */
    public data object FailedToOpen : Opened
}

/** The 256-octet sealed envelope (docs/02 section 7). */
public object Envelope {
    /** `V1_ENVELOPE_BYTES` (architecture section 5.2). */
    public const val LEN: Int = Aead.NONCE_LEN + Payload.LEN + Aead.TAG_LEN

    private val random = SecureRandom()

    /** `idx || u8(side)`, the side being the sender's. */
    private fun ad(idx: ByteArray, side: Side): ByteArray = idx + byteArrayOf(side.wire.toByte())

    /**
     * Seals an encoded payload as this client's side of [pair]. The nonce is fresh from a CSPRNG on
     * every call: the key lasts as long as the pair, so a repeated nonce breaks ChaCha20-Poly1305.
     */
    public fun seal(pair: Pair, plaintext: ByteArray): ByteArray =
        seal(pair, ByteArray(Aead.NONCE_LEN).also(random::nextBytes), plaintext)

    /** [seal] with a caller-chosen nonce, for known-answer tests only. */
    internal fun seal(pair: Pair, nonce: ByteArray, plaintext: ByteArray): ByteArray =
        sealRaw(pair.key(pair.side), pair.idx, pair.side, nonce, plaintext)

    internal fun sealRaw(key: ByteArray, idx: ByteArray, side: Side, nonce: ByteArray, plaintext: ByteArray): ByteArray {
        require(plaintext.size == Payload.LEN && nonce.size == Aead.NONCE_LEN)
        return nonce + Aead.seal(key, nonce, ad(idx, side), plaintext)
    }

    /** The plaintext of an envelope sealed by [side] under [key], or null. */
    internal fun openRaw(key: ByteArray, idx: ByteArray, side: Side, envelope: ByteArray): ByteArray? {
        if (envelope.size != LEN) return null
        val nonce = envelope.copyOfRange(0, Aead.NONCE_LEN)
        val ct = envelope.copyOfRange(Aead.NONCE_LEN, LEN)
        return Aead.open(key, nonce, ad(idx, side), ct)
    }

    /** Opens the peer's envelope at [pair]. */
    public fun open(pair: Pair, envelope: ByteArray): Opened {
        val peer = pair.side.peer
        val pt = openRaw(pair.key(peer), pair.idx, peer, envelope) ?: return Opened.FailedToOpen
        return when (val d = Payload.decode(pt)) {
            is Payload.Decoded.Ok -> Opened.Ok(d.payload)
            Payload.Decoded.UnknownFieldTag -> Opened.Skipped
            Payload.Decoded.Malformed -> Opened.FailedToOpen
        }
    }
}
