package com.nodle.mcd.staging

import com.nodle.mcd.harness.wallet.Wallet
import com.nodle.mcd.harness.wallet.asSigner
import com.nodle.mcd.http.HttpException
import com.nodle.mcd.http.HttpTransport
import com.nodle.mcd.l2.PrivacyPassTokens
import com.nodle.mcd.privacypass.AllotmentExceededException
import com.nodle.mcd.privacypass.PrivacyPassIssuer
import com.nodle.mcd.trustrelay.TrustRelayClient
import kotlinx.coroutines.runBlocking
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json
import java.io.File
import java.nio.file.FileAlreadyExistsException
import java.nio.file.Files
import java.nio.file.Path
import java.nio.file.attribute.PosixFilePermissions

private val json = Json { ignoreUnknownKeys = true }

@Serializable private class SendCodeRequest(val phoneNumber: String, val recaptchaToken: String)

@Serializable private class SendCodeResponse(val sessionInfo: String)

@Serializable private class SignInRequest(val sessionInfo: String, val code: String)

@Serializable private class SignInResponse(val idToken: String)

/**
 * A Firebase ID token for a number configured as a **test phone number** in the Firebase project,
 * through the Identity Toolkit REST API. Test numbers get no SMS and take their fixed code, and the
 * backend accepts any reCAPTCHA token for them. Never point this at a real number.
 */
fun firebaseIdToken(http: HttpTransport, cfg: Config): String {
    val base = "https://identitytoolkit.googleapis.com/v1"
    val headers = mapOf("Content-Type" to "application/json", "X-Goog-Api-Key" to cfg.firebaseApiKey)
    val send = http.post(
        "$base/accounts:sendVerificationCode",
        headers,
        json.encodeToString(SendCodeRequest.serializer(), SendCodeRequest(cfg.testPhone, "driver")).encodeToByteArray(),
    )
    if (send.status != 200) throw HttpException(send.status, "firebase_send_code")
    val session = json.decodeFromString(SendCodeResponse.serializer(), send.body.decodeToString()).sessionInfo
    val signIn = http.post(
        "$base/accounts:signInWithPhoneNumber",
        headers,
        json.encodeToString(SignInRequest.serializer(), SignInRequest(session, cfg.testCode)).encodeToByteArray(),
    )
    if (signIn.status != 200) throw HttpException(signIn.status, "firebase_sign_in")
    return json.decodeFromString(SignInResponse.serializer(), signIn.body.decodeToString()).idToken
}

/**
 * The driver's throwaway wallet, kept in [file] (owner-only) and reused: trust-relay caps the live
 * wallets per number (`phone_cohort_full`), and re-verifying a wallet already bound to the number
 * takes no new slot. It holds nothing and only ever signs staging SIWE sessions.
 */
internal fun loadOrCreateWallet(file: File): kotlin.Pair<Wallet, Boolean> {
    val path = file.toPath()
    if (Files.exists(path)) return readWallet(path) to true
    val w = Wallet.generate()
    Files.createDirectories(path.toAbsolutePath().parent)
    // Written whole to an owner-only temporary file, then published with a hard link, which fails if
    // the name exists: no run ever sees a partial key, and of two concurrent creators the loser
    // reuses the winner's wallet.
    val tmp = Files.createTempFile(path.toAbsolutePath().parent, ".wallet", ".tmp", OWNER_ONLY)
    try {
        Files.write(tmp, w.export())
        Files.createLink(path, tmp)
    } catch (_: FileAlreadyExistsException) {
        return readWallet(path) to true
    } finally {
        Files.deleteIfExists(tmp)
    }
    return w to false
}

/** Reads a saved wallet, first making it owner-only: a copied or restored key may have come back 0644. */
private fun readWallet(path: Path): Wallet {
    Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"))
    return Wallet.fromBytes(Files.readAllBytes(path))
}

private val OWNER_ONLY = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"))

/**
 * The driver's wallet, signed in to trust-relay and bound to the test number. [bearer] is the
 * wallet-profile access token after verification. Never printed.
 */
class VerifiedWallet(val relay: TrustRelayClient, val wallet: Wallet, val bearer: String) {
    override fun toString(): String = "VerifiedWallet(..)"

    companion object {
        fun signIn(http: HttpTransport, cfg: Config, say: (String) -> Unit): VerifiedWallet {
            val relay = TrustRelayClient(cfg.trustRelayUrl, http, cfg.siwe)
            val (wallet, reused) = loadOrCreateWallet(cfg.walletFile)
            val session = runBlocking { relay.session(wallet.asSigner(), audience = null) }
            val challenge = relay.phoneChallenge(session.accessToken)
            val verified = relay.verifyPhone(session.accessToken, firebaseIdToken(http, cfg), challenge)
            say("- trust-relay: ${if (reused) "the driver's saved" else "a new"} wallet signed in, test number verified")
            return VerifiedWallet(relay, wallet, verified)
        }
    }
}

/**
 * A pool of tokens minted up front by the driver's wallet, which the test number verified. Every
 * token handed out is kept (in memory only) for the telemetry scan. One token per `sync`, never reused
 * except by [Checks] on purpose.
 */
class TokenPool(private val issued: ArrayDeque<ByteArray>) : PrivacyPassTokens {
    val handedOut = mutableListOf<ByteArray>()

    override fun next(): ByteArray {
        val t = issued.removeFirstOrNull() ?: error("token pool empty: raise MCD_TOKENS")
        handedOut += t
        return t
    }

    val remaining: Int get() = issued.size

    override fun toString(): String = "TokenPool(remaining=$remaining)"

    companion object {
        /** Signs in, verifies the test number, and mints [count] tokens. Prints counts only. */
        fun mint(http: HttpTransport, cfg: Config, count: Int, say: (String) -> Unit): TokenPool {
            val verified = VerifiedWallet.signIn(http, cfg, say).bearer
            val issuer = PrivacyPassIssuer(http, { verified }, cfg.trustRelayUrl, cfg.challenge)
            val directory = issuer.directory()
            val out = ArrayDeque<ByteArray>()
            var want = count
            while (out.size < count) {
                try {
                    out.addAll(issuer.issue(directory, minOf(want, PrivacyPassIssuer.MAX_BATCH)))
                    want = count - out.size
                } catch (e: AllotmentExceededException) {
                    val left = e.remaining ?: 0
                    if (left <= 0) break
                    want = left.toInt()
                }
            }
            say("- issued ${out.size} of $count tokens in ${if (out.size == count) "full" else "part"}")
            if (out.isEmpty()) error("no tokens issued")
            return TokenPool(out)
        }
    }
}
