package com.nodle.mcd.trustrelay

import com.nodle.mcd.client.WalletSigner
import com.nodle.mcd.http.HttpException
import com.nodle.mcd.http.HttpResponse
import com.nodle.mcd.http.HttpTransport
import kotlinx.serialization.KSerializer
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import java.time.Instant
import java.time.temporal.ChronoUnit

/** An access token and its refresh token. Neither is ever logged or shown. */
public class Session(public val accessToken: String, public val expiresAtMillis: Long, public val refreshToken: String?) {
    override fun toString(): String = "Session(..)"
}

/** Where the SIWE message must point: trust-relay's `[auth]` `domain`, `uri` and `chain_id`. */
public data class SiweConfig(val domain: String, val uri: String, val chainId: Long)

/** EIP-4361 Sign-In with Ethereum, as trust-relay parses it: no statement, the fields it checks. */
public object Siwe {
    public fun message(domain: String, address: String, uri: String, chainId: Long, nonce: String, issuedAt: String): String =
        "$domain wants you to sign in with your Ethereum account:\n$address\n\n\n" +
            "URI: $uri\nVersion: 1\nChain ID: $chainId\nNonce: $nonce\nIssued At: $issuedAt"
}

/**
 * The trust-relay calls MCD makes (TOKEN-SPEC sections 2, 9.1 and 11). Identity is trust-relay's,
 * and MCD implements none of it.
 *
 * - A wallet-profile session for phone verification, the enrollment grant and Privacy Pass issuance.
 * - A pairwise session for `mcd-directory` (scope `mcd:oprf`), which is phone-gated.
 * - Phone verification, the cohort revoke and the enrollment grant, each spending one fresh Firebase
 *   ID token: an ID token buys exactly one of them (section 11).
 *
 * Every call but [session] blocks: run them off the main thread.
 */
public class TrustRelayClient(baseUrl: String, private val http: HttpTransport, private val siwe: SiweConfig) {
    private val base = baseUrl.trimEnd('/')
    private val json = Json { ignoreUnknownKeys = true; explicitNulls = false }
    private val headers = mapOf("Content-Type" to "application/json", "Accept" to "application/json")

    /** A SIWE session. [audience] null is the wallet profile; `mcd-directory` is the pairwise one. */
    public suspend fun session(signer: WalletSigner, audience: String?, nowMillis: Long = System.currentTimeMillis()): Session {
        val nonce = decode(NonceResponse.serializer(), http.get("$base/v1/auth/nonce", headers)).nonce
        val issuedAt = Instant.ofEpochMilli(nowMillis).truncatedTo(ChronoUnit.SECONDS).toString()
        val message = Siwe.message(siwe.domain, signer.address, siwe.uri, siwe.chainId, nonce, issuedAt)
        val body = SessionRequest(message, signer.signPersonal(message), audience)
        val r = post("/v1/auth/session", null, json.encodeToString(SessionRequest.serializer(), body))
        val s = decode(SessionResponse.serializer(), r)
        return Session(s.accessToken, nowMillis + s.expiresIn * 1000L, s.refreshToken)
    }

    /** Rotates a refresh family. The profile (wallet or pairwise) is the one chosen at session time. */
    public fun refresh(refreshToken: String, nowMillis: Long = System.currentTimeMillis()): Session {
        val r = post("/v1/auth/session/refresh", null, json.encodeToString(RefreshRequest.serializer(), RefreshRequest(refreshToken)))
        val s = decode(RefreshResponse.serializer(), r)
        return Session(s.accessToken, nowMillis + s.expiresIn * 1000L, s.refreshToken)
    }

    /** A single-use challenge bound to the wallet, for one phone operation. */
    public fun phoneChallenge(walletBearer: String): String =
        decode(ChallengeResponse.serializer(), post("/v1/verify/challenge", walletBearer, "{}")).challenge

    /** Binds the wallet to the verified number. Returns the fresh wallet access token. */
    public fun verifyPhone(walletBearer: String, idToken: String, challenge: String): String {
        val body = json.encodeToString(PhoneRequest.serializer(), PhoneRequest(idToken, challenge))
        return decode(PhoneVerifyResponse.serializer(), post("/v1/verify/phone", walletBearer, body)).accessToken
    }

    /** Evicts every other wallet from this number's cohort (`POST /v1/verify/phone/revoke`). */
    public fun revokeOtherWallets(walletBearer: String, idToken: String, challenge: String) {
        val body = json.encodeToString(PhoneRequest.serializer(), PhoneRequest(idToken, challenge))
        val r = post("/v1/verify/phone/revoke", walletBearer, body)
        if (r.status !in 200..299) throw HttpException(r.status, reasonCode(r.body))
    }

    /**
     * A single-use enrollment grant, `kind` `root`, `reroot` or `delete`. [commitment] is
     * `SeedKeys.grantCommitment()`, and null for `delete`, which commits to no key and must not send
     * one (TOKEN-SPEC section 11). The grant carries the number, so it is passed straight to the
     * enrollment call and never stored or shown.
     */
    public fun enrollmentGrant(walletBearer: String, idToken: String, challenge: String, commitment: String?, kind: String): String {
        val body = json.encodeToString(GrantRequest.serializer(), GrantRequest(idToken, challenge, commitment, kind))
        return decode(GrantResponse.serializer(), post("/v1/verify/phone/enrollment-grant", walletBearer, body)).grant
    }

    private fun post(path: String, bearer: String?, body: String): HttpResponse {
        val h = if (bearer == null) headers else headers + ("Authorization" to "Bearer $bearer")
        return http.post("$base$path", h, body.encodeToByteArray())
    }

    private fun <T> decode(s: KSerializer<T>, r: HttpResponse): T {
        if (r.status !in 200..299) throw HttpException(r.status, reasonCode(r.body))
        return runCatching { json.decodeFromString(s, r.body.decodeToString()) }
            .getOrElse { throw HttpException(r.status, "malformed_response") }
    }

    /** Only a plain reason code survives: never an echoed token or number. */
    private fun reasonCode(body: ByteArray): String? =
        runCatching { json.decodeFromString(ErrorBody.serializer(), body.decodeToString()).error }.getOrNull()
            ?.takeIf { Regex("(?=.{1,40}$)[a-z]+(_[a-z]+)*").matches(it) }
}

@Serializable private class NonceResponse(val nonce: String)

@Serializable private class SessionRequest(val message: String, val signature: String, val audience: String? = null)

@Serializable private class SessionResponse(val accessToken: String, val expiresIn: Long, val refreshToken: String? = null)

@Serializable private class RefreshRequest(val refreshToken: String)

@Serializable private class RefreshResponse(val accessToken: String, val expiresIn: Long, val refreshToken: String)

@Serializable private class ChallengeResponse(val challenge: String)

@Serializable private class PhoneRequest(val idToken: String, val challenge: String)

@Serializable private class PhoneVerifyResponse(val accessToken: String)

@Serializable private class GrantRequest(val idToken: String, val challenge: String, val discoveryPubkeySha256: String? = null, val kind: String)

@Serializable private class GrantResponse(val grant: String)

@Serializable private class ErrorBody(val error: String? = null)

/**
 * Reads one claim of a grant without verifying it: the directory verifies. The client only checks
 * that it is about to spend a grant on its own number.
 */
public object GrantClaims {
    public fun phoneNumber(jwt: String): String? = runCatching {
        val parts = jwt.split('.')
        require(parts.size == 3)
        val payload = java.util.Base64.getUrlDecoder().decode(parts[1]).decodeToString()
        Json.parseToJsonElement(payload).jsonObject["phone_number"]?.jsonPrimitive?.content
    }.getOrNull()
}
