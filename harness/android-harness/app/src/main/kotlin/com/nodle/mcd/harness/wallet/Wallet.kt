package com.nodle.mcd.harness.wallet

import com.nodle.mcd.client.WalletSigner
import org.bouncycastle.asn1.x9.X9IntegerConverter
import org.bouncycastle.crypto.digests.KeccakDigest
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.ec.CustomNamedCurves
import org.bouncycastle.crypto.params.ECDomainParameters
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import org.bouncycastle.math.ec.ECAlgorithms
import org.bouncycastle.math.ec.ECPoint
import java.math.BigInteger
import java.security.SecureRandom

/**
 * The harness's own Ethereum account, used only to sign trust-relay's SIWE session (TOKEN-SPEC
 * section 2). It is not a Nodle wallet and holds nothing. An app passes its own wallet instead.
 *
 * Android Keystore has no secp256k1, so the key is sealed under a hardware key, like the seed.
 */
class Wallet private constructor(private val sk: BigInteger) {
    private val pub: ECPoint = CURVE.g.multiply(sk).normalize()

    /** The EIP-55 checksummed address, as SIWE requires. */
    val address: String = checksumAddress(keccak256(pub.getEncoded(false).copyOfRange(1, 65)).copyOfRange(12, 32))

    /** The 32-octet private key, for the sealed state only. */
    fun export(): ByteArray = fixed32(sk)

    /**
     * An EIP-191 `personal_sign` signature: `0x || r || s || v`, 65 octets as hex, with a low `s`
     * and `v` of 27 or 28, as trust-relay recovers it (`services/siwe/eoa.rs`).
     */
    fun signPersonal(message: String): String {
        val hash = eip191Hash(message)
        val signer = ECDSASigner(HMacDSAKCalculator(SHA256Digest()))
        signer.init(true, ECPrivateKeyParameters(sk, CURVE))
        val (r, s0) = signer.generateSignature(hash).let { it[0] to it[1] }
        val s = if (s0 > HALF_N) CURVE.n - s0 else s0
        val v = (0..1).first { recover(it, r, s, hash) == pub } + 27
        return "0x" + (fixed32(r) + fixed32(s) + byteArrayOf(v.toByte())).toHexString()
    }

    override fun toString(): String = "Wallet(..)"

    companion object {
        private val CURVE = CustomNamedCurves.getByName("secp256k1").let { ECDomainParameters(it.curve, it.g, it.n, it.h) }
        private val HALF_N = CURVE.n.shiftRight(1)

        fun generate(random: SecureRandom = SecureRandom()): Wallet {
            while (true) {
                val k = BigInteger(256, random)
                if (k.signum() > 0 && k < CURVE.n) return Wallet(k)
            }
        }

        fun fromBytes(bytes: ByteArray): Wallet {
            require(bytes.size == 32)
            val k = BigInteger(1, bytes)
            require(k.signum() > 0 && k < CURVE.n) { "not a secp256k1 private key" }
            return Wallet(k)
        }

        fun keccak256(data: ByteArray): ByteArray =
            KeccakDigest(256).run {
                update(data, 0, data.size)
                ByteArray(32).also { doFinal(it, 0) }
            }

        /** `keccak256("\x19Ethereum Signed Message:\n" || len || message)`, length in decimal octets. */
        fun eip191Hash(message: String): ByteArray {
            val m = message.encodeToByteArray()
            return keccak256("\u0019Ethereum Signed Message:\n${m.size}".encodeToByteArray() + m)
        }

        /** EIP-55: a hex digit is upper case where the keccak of the lowercase address has a nibble >= 8. */
        fun checksumAddress(address20: ByteArray): String {
            val hex = address20.toHexString()
            val h = keccak256(hex.encodeToByteArray())
            return "0x" + hex.mapIndexed { i, c ->
                val nibble = (h[i / 2].toInt() shr (if (i % 2 == 0) 4 else 0)) and 0xf
                if (c.isLetter() && nibble >= 8) c.uppercaseChar() else c
            }.joinToString("")
        }

        /** The public key that signed [hash] with `(r, s)` under recovery id [recId] (SEC 1 section 4.1.6). */
        internal fun recover(recId: Int, r: BigInteger, s: BigInteger, hash: ByteArray): ECPoint? {
            val enc = X9IntegerConverter().integerToBytes(r, 32)
            val rPoint = runCatching { CURVE.curve.decodePoint(byteArrayOf((0x02 + (recId and 1)).toByte()) + enc) }.getOrNull()
                ?: return null
            if (!rPoint.multiply(CURVE.n).isInfinity) return null
            val e = BigInteger(1, hash)
            val rInv = r.modInverse(CURVE.n)
            val q = ECAlgorithms.sumOfTwoMultiplies(
                CURVE.g, rInv.multiply(e.negate().mod(CURVE.n)).mod(CURVE.n),
                rPoint, rInv.multiply(s).mod(CURVE.n),
            ).normalize()
            return if (q.isInfinity) null else q
        }

        private fun fixed32(n: BigInteger): ByteArray = X9IntegerConverter().integerToBytes(n, 32)
    }
}

/**
 * The wallet as the client's [WalletSigner]. In an app this is the app's own wallet (decision D1);
 * the harness and the scripted checks have only this throwaway one.
 */
fun Wallet.asSigner(): WalletSigner = object : WalletSigner {
    override val address: String = this@asSigner.address

    override suspend fun signPersonal(message: String): String = this@asSigner.signPersonal(message)
}
