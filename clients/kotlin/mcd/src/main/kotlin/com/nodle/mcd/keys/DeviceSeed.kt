package com.nodle.mcd.keys

import com.nodle.mcd.crypto.Ed25519
import com.nodle.mcd.crypto.Ristretto
import com.nodle.mcd.crypto.hkdfSha256
import com.nodle.mcd.http.b64url
import com.nodle.mcd.internal.isAllZero
import com.nodle.mcd.internal.u32
import com.nodle.mcd.l1.Enrollment
import com.nodle.mcd.l2.PrivateKey
import java.security.SecureRandom

/**
 * The account seed: one secret on the device, yielding a sequence of key pairs, each a discovery
 * key `x` and an enrollment signer `sk_enroll`, by domain-separated derivation (architecture
 * section 3). It is stored only sealed under a non-exportable hardware key ([SeedVault]) and never
 * logged.
 *
 * The derivation is frozen in docs/03 section 8 and gated on `harness/vectors/device-kat.json`:
 *
 * ```
 * x_i         = reduce_mod_l(HKDF-SHA-256(ikm = seed, info = "nodle/mcd/device/v1/x" || u32(i), L = 64))
 * enroll_seed = HKDF-SHA-256(ikm = seed, info = "nodle/mcd/device/v1/enroll" || u32(i), L = 32)
 * ```
 *
 * `i` is a **key index local to this seed**, not the published generation: 0 for the seed's first
 * enrollment, whether a root or a re-root, and one more for each rotation after it. A device that
 * lost its seed re-roots at a generation only `POST /v1/enroll/head` reveals, under a grant that must
 * already commit to the new keys, so the keys cannot depend on that generation. Keep the index with
 * the seed; [indexOf] recovers it from the published key when only the seed was transferred.
 */
public class DeviceSeed(bytes: ByteArray) {
    private val seed = bytes.copyOf()

    init {
        require(seed.size == LEN) { "a seed is $LEN octets" }
    }

    /** The key pair at [index]. */
    public fun keys(index: UInt): SeedKeys {
        val wide = hkdfSha256(seed, null, X_LABEL + u32(index), 64)
        val x = Ristretto.reduce(wide)
        // A zero scalar has probability 2^-252. Refusing it keeps x a valid key by construction.
        check(!x.isAllZero()) { "derived a zero scalar" }
        return SeedKeys(index, PrivateKey(x), hkdfSha256(seed, null, ENROLL_LABEL + u32(index)))
    }

    /**
     * The index whose discovery key is [discoveryKey], searching `0..maxIndex`, or null. A device that
     * received the seed by direct transfer but not its index finds it from its own published key.
     */
    public fun indexOf(discoveryKey: ByteArray, maxIndex: UInt): UInt? =
        (0u..maxIndex).firstOrNull { keys(it).discoveryKey.contentEquals(discoveryKey) }

    /** The raw seed, for sealing in a [SeedVault] or a direct device-to-device transfer only. */
    public fun export(): ByteArray = seed.copyOf()

    override fun toString(): String = "DeviceSeed(..)"

    public companion object {
        public const val LEN: Int = 32
        private val X_LABEL = "nodle/mcd/device/v1/x".encodeToByteArray()
        private val ENROLL_LABEL = "nodle/mcd/device/v1/enroll".encodeToByteArray()

        public fun generate(random: SecureRandom = SecureRandom()): DeviceSeed =
            DeviceSeed(ByteArray(LEN).also(random::nextBytes))
    }
}

/** One key pair of a seed. Which generation it enrolls as is the chain's business. Never formatted. */
public class SeedKeys internal constructor(
    /** The seed's key index this pair was derived at. */
    public val index: UInt,
    /** `x`, the discovery private key. */
    public val discoveryPrivateKey: PrivateKey,
    private val enrollSeed: ByteArray,
) {
    /** `X_pub`, published in the key table. */
    public val discoveryKey: ByteArray = discoveryPrivateKey.publicKey()

    /** The Ed25519 public key of this pair's `sk_enroll`. */
    public val enrollKey: ByteArray = Ed25519.publicKey(enrollSeed)

    /**
     * The grant's key commitment, base64url, sent to trust-relay as `discoveryPubkeySha256`
     * (docs/03 section 7.3). It covers both public keys and no generation, so a re-root grant can be
     * obtained before the generation is known.
     */
    public fun grantCommitment(): String =
        b64url(Enrollment.grantCommitment(Enrollment.SUITE_ED25519, discoveryKey, enrollKey))

    internal fun sign(msg: ByteArray): ByteArray = Ed25519.sign(enrollSeed, msg)

    override fun toString(): String = "SeedKeys(index=$index, ..)"
}
