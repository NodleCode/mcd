package com.nodle.mcd.privacypass

import com.nodle.mcd.McdException
import com.nodle.mcd.http.HttpTransport
import com.nodle.mcd.http.JSON_HEADERS
import com.nodle.mcd.http.b64url
import com.nodle.mcd.http.errorBody
import com.nodle.mcd.http.fail
import com.nodle.mcd.http.json
import com.nodle.mcd.http.unb64url
import com.nodle.mcd.internal.sha256
import com.nodle.mcd.internal.u16
import kotlinx.serialization.SerialName
import kotlinx.serialization.Serializable
import org.bouncycastle.asn1.x509.SubjectPublicKeyInfo
import org.bouncycastle.crypto.CryptoException
import org.bouncycastle.crypto.params.RSABlindSignatureParameters
import org.bouncycastle.crypto.params.RSAKeyParameters
import org.bouncycastle.crypto.signers.RSABlindSignatureClient
import org.bouncycastle.crypto.util.PublicKeyFactory
import java.security.SecureRandom

/**
 * The `TokenChallenge` (RFC 9577) every L2 token is minted against: type `0x0002`, an empty
 * `redemption_context` so tokens can be minted ahead, and the two bare hosts frozen in architecture
 * section 5.2. Production is `trust-relay.nodle.com` and `rendezvous.nodle.com`.
 */
public class TokenChallenge(public val issuerName: String, public val originInfo: String) {
    init {
        // Each name is written with a u16 length, so a longer one would not encode.
        for (n in listOf(issuerName, originInfo)) {
            require(n.isNotEmpty() && n.length <= MAX_NAME_LEN && n.all { it.code < 128 }) { "a challenge name is 1 to $MAX_NAME_LEN ASCII octets" }
        }
    }

    /** `u16(type) || u16(len) issuer_name || u8(0) || u16(len) origin_info`. */
    public fun encode(): ByteArray {
        val issuer = issuerName.encodeToByteArray()
        val origin = originInfo.encodeToByteArray()
        return u16(PrivacyPassIssuer.TOKEN_TYPE) + u16(issuer.size) + issuer + byteArrayOf(0) + u16(origin.size) + origin
    }

    /** `SHA-256(TokenChallenge)`, which the origin compares against its accepted set. */
    public fun digest(): ByteArray = sha256(encode())

    public companion object {
        public const val MAX_NAME_LEN: Int = 0xFFFF

        public val PRODUCTION: TokenChallenge = TokenChallenge("trust-relay.nodle.com", "rendezvous.nodle.com")
    }
}

/** One `token-type: 2` key from the issuer directory, an RSASSA-PSS SPKI. */
public class IssuerKey(spki: ByteArray, public val notBefore: Long) {
    internal val spki = spki.copyOf()
    internal val rsa: RSAKeyParameters

    /** `SHA-256(SPKI)`, the full id a token carries. */
    public val tokenKeyId: ByteArray get() = sha256(spki)

    /** The id's last octet, which a `TokenRequest` carries so the issuer picks the key. */
    public val truncatedTokenKeyId: Int get() = sha256(spki)[31].toInt() and 0xff

    init {
        val key = try {
            PublicKeyFactory.createKey(SubjectPublicKeyInfo.getInstance(this.spki))
        } catch (_: Exception) {
            throw PrivacyPassException("issuer key is not an RSA SPKI")
        }
        rsa = (key as? RSAKeyParameters)?.takeIf { !it.isPrivate && it.modulus.bitLength() == 8 * PrivacyPassIssuer.NK }
            ?: throw PrivacyPassException("issuer key is not a 2048-bit RSA public key")
    }
}

/** `GET /.well-known/private-token-issuer-directory` (RFC 9578), type `0x0002` keys only. */
public class IssuerDirectory(public val issuerRequestUri: String, public val keys: List<IssuerKey>) {
    /** The key to blind under: the latest `not-before`. The issuer also signs under the previous one. */
    public fun current(): IssuerKey = keys.maxByOrNull { it.notBefore } ?: throw PrivacyPassException("no type 2 key")

    public companion object {
        public fun parse(body: ByteArray): IssuerDirectory {
            val d = runCatching { json.decodeFromString(DirectoryBody.serializer(), body.decodeToString()) }
                .getOrElse { throw PrivacyPassException("malformed issuer directory") }
            val keys = d.tokenKeys.filter { it.tokenType == PrivacyPassIssuer.TOKEN_TYPE }.map {
                IssuerKey(unb64url(it.tokenKey) ?: throw PrivacyPassException("malformed token-key"), it.notBefore)
            }
            if (keys.isEmpty()) throw PrivacyPassException("no type 2 key")
            return IssuerDirectory(d.issuerRequestUri, keys)
        }
    }
}

/** Issuance or a response failed in a way the client can name. Never carries a token or nonce. */
public class PrivacyPassException(message: String) : McdException(message)

/** The issuer refused for lack of allotment this epoch. [remaining] is what it still allows, if stated. */
public class AllotmentExceededException(public val remaining: Long?) : McdException("privacy pass allotment exceeded")

/**
 * The client half of RFC 9578 issuance protocol 2 (blind RSA, 2048-bit) against trust-relay's
 * batched `POST /v1/privacy-pass/token-request` (TOKEN-SPEC section 9.1). Blinding and finalizing
 * use BouncyCastle's RFC 9474 `RSABSSA-SHA384-PSS-Deterministic`, the variant RFC 9578 requires:
 * the library default, Randomized, yields tokens every origin refuses (stack doc section 2).
 *
 * [bearer] is the wallet-profile access token of a phone-verified wallet, which trust-relay gates
 * issuance on. Tokens are unlinkable to it once finalized. Never log a token or its nonce.
 *
 * [issuerBaseUrl] is trust-relay's public origin, the one place trusted with that bearer: the
 * directory is fetched from it, and [issue] sends the bearer only to an `issuer-request-uri` on the
 * same origin, over HTTPS. [allowInsecureHttp] admits plain HTTP for local services only.
 */
public class PrivacyPassIssuer(
    private val http: HttpTransport,
    private val bearer: () -> String,
    issuerBaseUrl: String,
    private val challenge: TokenChallenge = TokenChallenge.PRODUCTION,
    private val random: SecureRandom = SecureRandom(),
    private val allowInsecureHttp: Boolean = false,
) {
    private val base = issuerBaseUrl.trimEnd('/')
    private val origin: String = originOf(base)

    /** Fetches the issuer directory from the issuer's origin. */
    public fun directory(): IssuerDirectory {
        val r = http.get("$base/.well-known/private-token-issuer-directory")
        if (r.status != 200) r.fail()
        return IssuerDirectory.parse(r.body)
    }

    /** `scheme://host:port`, lower case with the default port filled in. Refuses HTTP unless allowed. */
    private fun originOf(url: String): String {
        val u = runCatching { java.net.URI(url) }.getOrNull()
        val scheme = u?.scheme?.lowercase()
        val host = u?.host?.lowercase()
        if (u == null || host == null || (scheme != "https" && !(scheme == "http" && allowInsecureHttp))) {
            throw PrivacyPassException("issuer URL must be HTTPS")
        }
        val port = if (u.port != -1) u.port else if (scheme == "https") 443 else 80
        return "$scheme://$host:$port"
    }

    /**
     * Mints up to [count] tokens under [key] in one request. trust-relay signs the first
     * `issued` requests and may answer `issued: 0` (refresh jitter or a spent epoch) with an
     * empty `tokenResponses` list — that is success with nothing minted, matching Swift.
     * Size [count] to the epoch's remaining allotment when known.
     */
    public fun issue(directory: IssuerDirectory, count: Int, key: IssuerKey = directory.current()): List<ByteArray> {
        require(count in 1..MAX_BATCH)
        // Checked before the bearer is read: a directory may only point issuance at its own issuer.
        if (originOf(directory.issuerRequestUri) != origin) {
            throw PrivacyPassException("issuer-request-uri is not on the issuer's origin")
        }
        val digest = challenge.digest()
        val client = RSABlindSignatureClient(RSABlindSignatureParameters.RSABSSA_SHA384_PSS_DETERMINISTIC, key.rsa, random)
        val pending = List(count) {
            val nonce = ByteArray(NONCE_LEN).also(random::nextBytes)
            val input = tokenInput(nonce, digest, key.tokenKeyId)
            nonce to client.blind(input)
        }
        val requests = pending.map { (_, b) ->
            b64url(u16(TOKEN_TYPE) + byteArrayOf(key.truncatedTokenKeyId.toByte()) + b.blindedMessage)
        }
        val body = json.encodeToString(TokenRequestBody.serializer(), TokenRequestBody(requests)).encodeToByteArray()
        val r = http.post(directory.issuerRequestUri, JSON_HEADERS + ("Authorization" to "Bearer ${bearer()}"), body)
        if (r.status == 429) throw AllotmentExceededException(errorBody(r).remaining)
        if (r.status != 200) r.fail()
        val resp = runCatching { json.decodeFromString(TokenResponseBody.serializer(), r.body.decodeToString()) }
            .getOrElse { throw PrivacyPassException("malformed token response") }
        // trust-relay returns `issued` signatures for a prefix of the request. Reject only when
        // the arrays disagree with each other or overshoot what we asked for (Swift's rule).
        val issued = resp.issued ?: resp.tokenResponses.size.toLong()
        if (resp.tokenResponses.size.toLong() != issued || resp.tokenResponses.size > count) {
            throw PrivacyPassException("token response count differs")
        }
        return pending.zip(resp.tokenResponses) { (nonce, blinded), sigB64 ->
            val sig = unb64url(sigB64)?.takeIf { it.size == NK } ?: throw PrivacyPassException("malformed blind signature")
            // finalize verifies the unblinded signature, so a response under another key fails here.
            val authenticator = try {
                client.finalize(blinded, sig)
            } catch (_: CryptoException) {
                throw PrivacyPassException("blind signature does not verify")
            }
            tokenInput(nonce, digest, key.tokenKeyId) + authenticator
        }
    }

    public companion object {
        public const val TOKEN_TYPE: Int = 0x0002
        public const val NK: Int = 256
        public const val NONCE_LEN: Int = 32

        /** `token_type (2) || nonce (32) || challenge_digest (32) || token_key_id (32) || authenticator (256)`. */
        public const val TOKEN_LEN: Int = 2 + NONCE_LEN + 32 + 32 + NK

        /**
         * One request's size. A client mints its whole batch for a key in one request: trust-relay
         * admits six issuance requests an hour per IP and per wallet, and a fixed single request
         * shows the issuer nothing about the client. 512 requests are about 180 KB, well under
         * trust-relay's 2 MiB body limit.
         */
        public const val MAX_BATCH: Int = 512

        internal fun tokenInput(nonce: ByteArray, challengeDigest: ByteArray, tokenKeyId: ByteArray): ByteArray =
            u16(TOKEN_TYPE) + nonce + challengeDigest + tokenKeyId
    }
}

@Serializable
internal class DirectoryBody(
    @SerialName("issuer-request-uri") val issuerRequestUri: String,
    @SerialName("token-keys") val tokenKeys: List<DirectoryKey>,
)

@Serializable
internal class DirectoryKey(
    @SerialName("token-type") val tokenType: Int,
    @SerialName("token-key") val tokenKey: String,
    @SerialName("not-before") val notBefore: Long = 0,
)

@Serializable
internal class TokenRequestBody(val tokenRequests: List<String>)

@Serializable
internal class TokenResponseBody(
    val tokenResponses: List<String>,
    val issued: Long? = null,
)
