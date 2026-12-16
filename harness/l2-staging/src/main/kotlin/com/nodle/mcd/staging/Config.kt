package com.nodle.mcd.staging

import com.nodle.mcd.trustrelay.SiweConfig
import com.nodle.mcd.privacypass.TokenChallenge
import java.io.File
import java.net.URI

/**
 * Where the driver points, from the environment. The remaining defaults name a former staging
 * stack. The trust-relay URL, the Firebase values, the GCP project (unless `--skip-telemetry`) and,
 * with `--l1`, the artifacts URL and the build command have no default: they name a deployment or a
 * test phone number.
 */
class Config(
    val rendezvousUrl: String,
    val trustRelayUrl: String,
    val siwe: SiweConfig,
    /** SHA-256 of the `TokenChallenge` the rendezvous accepts (infra's `privacy_pass_challenge_digests`). */
    val expectedDigestHex: String,
    val firebaseApiKey: String,
    val testPhone: String,
    val testCode: String,
    val gcpProject: String,
    val rendezvousService: String,
    val telemetryWaitSecs: Long,
    val skipTelemetry: Boolean,
    /** Set with `--check4`: the shell command that empties the deposit store. Check 4 runs alone. */
    val flushCommand: String?,
    /** The driver's saved staging wallet key, outside the repository. */
    val walletFile: File,
    /** `--l1`: run the L1 checks instead of L2's. */
    val l1: Boolean,
    /** Where `mcd-builder publish` writes: `manifest.bin` and `partitions/{sha256}.bin`. */
    val artifactsUrl: String,
    /** The staging manifest's Ed25519 key, pinned. Public. */
    val manifestKeyHex: String,
    /** Runs one builder publication and waits for it. */
    val buildCommand: String,
    val directoryService: String,
    /** The `mcd:oprf` daily limit of the test account's tier (unattested on staging). */
    val tierLimit: Long,
) {
    /** The bare hosts of both services, as the staging challenge names them. */
    val challenge: TokenChallenge get() = TokenChallenge(URI(trustRelayUrl).host, URI(rendezvousUrl).host)

    override fun toString(): String = "Config($rendezvousUrl, $trustRelayUrl)"

    companion object {
        fun fromEnv(args: Array<String>, env: Map<String, String> = System.getenv()): Config {
            fun v(k: String, d: String) = env[k]?.trim()?.ifEmpty { null } ?: d
            fun req(k: String) = env[k]?.trim()?.ifEmpty { null } ?: error("$k is required (see harness/l2-staging/README.md)")
            return Config(
                rendezvousUrl = v("MCD_RENDEZVOUS_URL", "https://rendezvous-staging.nodle.com"),
                trustRelayUrl = req("MCD_TRUST_RELAY_URL"),
                siwe = SiweConfig(
                    v("MCD_SIWE_DOMAIN", "staging.nodle.com"),
                    v("MCD_SIWE_URI", "https://staging.nodle.com"),
                    v("MCD_SIWE_CHAIN_ID", "324").toLong(),
                ),
                expectedDigestHex = v("MCD_EXPECTED_DIGEST", "3dd575261bbb1a2ebefa4e4df0a34c9f7c2a6706daa00651d20937c7e7d0e363"),
                firebaseApiKey = req("MCD_FIREBASE_API_KEY"),
                testPhone = req("MCD_FIREBASE_TEST_PHONE"),
                testCode = req("MCD_FIREBASE_TEST_CODE"),
                gcpProject = if ("--skip-telemetry" in args) v("MCD_GCP_PROJECT", "") else req("MCD_GCP_PROJECT"),
                rendezvousService = v("MCD_RENDEZVOUS_SERVICE", "whisper-connect-rendezvous"),
                telemetryWaitSecs = v("MCD_TELEMETRY_WAIT_SECS", "120").toLong(),
                skipTelemetry = "--skip-telemetry" in args,
                walletFile = File(v("MCD_WALLET_FILE", System.getProperty("user.home") + "/.mcd-l2-staging/wallet.key")),
                l1 = "--l1" in args,
                artifactsUrl = if ("--l1" in args) req("MCD_ARTIFACTS_URL") else v("MCD_ARTIFACTS_URL", ""),
                manifestKeyHex = v("MCD_MANIFEST_KEY", "fc961aee04d55b0ba735e0078a4adcd1541afc4abca5c1834c57e55b386bfaaa"),
                buildCommand = if ("--l1" in args) req("MCD_BUILD_CMD") else v("MCD_BUILD_CMD", ""),
                directoryService = v("MCD_DIRECTORY_SERVICE", "mcd-directory"),
                tierLimit = v("MCD_TIER_LIMIT", "5").toLong(),
                flushCommand = if ("--check4" in args) req("MCD_FLUSH_CMD") else null,
            )
        }
    }
}
