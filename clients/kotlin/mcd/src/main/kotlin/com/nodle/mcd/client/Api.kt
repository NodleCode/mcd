package com.nodle.mcd.client

import com.nodle.mcd.McdException
import com.nodle.mcd.http.HttpTransport
import com.nodle.mcd.keys.BlobStore
import com.nodle.mcd.keys.SeedVault

/**
 * Where the client points. [PRODUCTION] is Nodle's deployment (docs/integration/01-api-design.md
 * section 5). The L1 API endpoint is not configured: it comes from the signed manifest.
 */
public class McdConfig(
    public val trustRelayUrl: String,
    public val siweDomain: String,
    public val siweUri: String,
    public val siweChainId: Long,
    /** Where `manifest.bin` is, in `mcd-builder publish`'s bucket layout. */
    public val artifactsUrl: String,
    /** The manifest's Ed25519 key, 64 hex characters. Every manifest is verified against it. */
    public val manifestKeyHex: String,
    public val rendezvousUrl: String,
    /** The bare hosts of the Privacy Pass `TokenChallenge` (architecture section 5.2). */
    public val issuerName: String,
    public val originInfo: String,
    /** Plain HTTP for a local stack, in debug builds only. Every production URL is HTTPS. */
    public val allowInsecureHttp: Boolean = false,
    /** [ArtifactLayout.BUILD_DIRECTORY] only for a local stack serving `mcd-builder build` output. */
    public val artifactLayout: ArtifactLayout = ArtifactLayout.BUCKET,
    /**
     * A non-default [Cadence], such as `com.nodle.mcd:mcd-testing`'s `TestTiming`. It applies only in
     * a debug build verified on one of its numbers. Null, the daily cadence, in release apps.
     */
    public val cadence: Cadence? = null,
) {
    init {
        require(manifestKeyHex.length == 64 && manifestKeyHex.all { it in '0'..'9' || it in 'a'..'f' }) {
            "manifestKeyHex must be 64 lowercase hex characters"
        }
        for (url in listOf(trustRelayUrl, artifactsUrl, rendezvousUrl)) {
            require(url.startsWith("https://") || (allowInsecureHttp && url.startsWith("http://"))) { "URLs must be HTTPS" }
        }
    }

    public companion object {
        public val PRODUCTION: McdConfig = McdConfig(
            trustRelayUrl = "https://trust-relay.nodle.com",
            siweDomain = "nodle.com",
            siweUri = "https://nodle.com",
            siweChainId = 324,
            artifactsUrl = "https://storage.googleapis.com/nodle-network-production-mcd-l1-artifacts/l1/production/",
            manifestKeyHex = "d5f57939b6b49676887c66be764615f0df2113d6bb354f864f689941bc124989",
            rendezvousUrl = "https://rendezvous.nodle.com",
            issuerName = "trust-relay.nodle.com",
            originInfo = "rendezvous.nodle.com",
        )
    }
}

/** How the artifacts are laid out at [McdConfig.artifactsUrl]. */
public enum class ArtifactLayout {
    /** `mcd-builder publish`'s bucket: `manifest.bin` and `partitions/{sha256}.bin`. */
    BUCKET,

    /** A served `mcd-builder build` directory, for a local stack. */
    BUILD_DIRECTORY,
}

// ---- providers ----

public enum class PhonePurpose { VERIFY_NUMBER, ENROLL, REROOT, DELETE }

/** A fresh Firebase ID token and the canonical E.164 number it verified. Never logged. */
public class PhoneCredential(public val idToken: String, public val e164: String) {
    override fun toString(): String = "PhoneCredential(..)"
}

/** The user backed out of phone verification. */
public class PhoneVerificationCancelled : McdException("phone verification cancelled")

/**
 * The app's Firebase phone sign-in. trust-relay accepts an ID token within 300 s of its sign-in, and
 * each token buys one operation, so answer [PhonePurpose.ENROLL] right after
 * [PhonePurpose.VERIFY_NUMBER] with a forced refresh of the same sign-in while the window is open.
 */
public fun interface PhoneVerifier {
    /** Throws [PhoneVerificationCancelled] when the user backs out. */
    public suspend fun freshCredential(purpose: PhonePurpose): PhoneCredential
}

/** One address-book entry: the app's stable id and its numbers as written. */
public class McdContact(public val id: String, public val numbers: List<String>) {
    override fun toString(): String = "McdContact(..)"
}

public interface ContactsSource {
    /**
     * The address book now, read live. Null when there is no snapshot (no permission, or not
     * readable yet): nothing changes. An empty list means the user removed every number, and stops
     * every introduction not yet complete.
     */
    public suspend fun contacts(): List<McdContact>?

    /** ISO 3166 region for numbers written without a country code. */
    public fun defaultRegion(): String
}

/**
 * What a connected peer receives: the Paths L2 card (whisper-connect's `L2Profile`), reduced to
 * [wallet] and [ext] so it fits the envelope (decision D5).
 */
public class ContactCard(public val wallet: String, public val ext: Map<String, String> = emptyMap()) {
    override fun equals(other: Any?): Boolean = other is ContactCard && other.wallet == wallet && other.ext == ext

    override fun hashCode(): Int = wallet.hashCode() * 31 + ext.hashCode()

    override fun toString(): String = "ContactCard(..)"
}

public fun interface ContactCardSource {
    /** This user's card. Stable across calls. */
    public suspend fun ownCard(): ContactCard
}

/** Signs SIWE for trust-relay with the app's own externally owned account (decision D1). */
public interface WalletSigner {
    /** EIP-55 address. */
    public val address: String

    /** EIP-191 `personal_sign` of [message]: `0x` and 65 octets `r || s || v` as hex, `v` 27 or 28. */
    public suspend fun signPersonal(message: String): String
}

public fun interface McdClock {
    public fun nowMillis(): Long

    public companion object {
        public val SYSTEM: McdClock = McdClock { System.currentTimeMillis() }
    }
}

/** Whether the client's records open while the phone is locked (decision D4). */
public enum class StorageProtection {
    /** Default. Readable after the first unlock since boot, so background rounds run while locked. */
    BACKGROUND,

    /** Sealed whenever the phone is locked. Rounds run only while the app is in use. */
    LOCKED,
}

/**
 * The client's sealed records, kept outside every backup. [state], [sessions] and [tokens] seal
 * what they store; the client writes plaintext to them. Use the platform default (`McdAndroid`).
 */
public interface McdStorage {
    public val seed: SeedVault
    public val state: BlobStore
    public val sessions: BlobStore

    /**
     * The held Privacy Pass tokens, apart from [state] so a save does not rewrite them: they are
     * written when the batch changes, and a spend only moves a counter in [state]. Null keeps them
     * inside [state], as before 0.2.1.
     */
    public val tokens: BlobStore? get() = null
    public val protection: StorageProtection

    /** Re-seals every record under [protection]: the new set is written before the old is deleted. */
    public fun changeProtection(protection: StorageProtection)

    /** False while the records cannot open, for example a locked phone under [StorageProtection.LOCKED]. */
    public fun isAvailable(): Boolean = true
}

/** Counts only, since the last successful report (architecture section 5.4). */
public class FleetSignals(
    public val failedOpens: Long,
    public val viewMismatches: Long,
    public val unresolvable: Long,
    public val phoneMetadataMismatch: Boolean,
)

/**
 * Receives fleet counts. A report carries no account, device or installation id and no running
 * total, and travels apart from L1 at its own random time. None at launch (decision D6).
 */
public fun interface FleetSignalReporter {
    public suspend fun report(signals: FleetSignals)
}

public class McdProviders(
    public val phone: PhoneVerifier,
    public val contacts: ContactsSource,
    public val card: ContactCardSource,
    public val wallet: WalletSigner,
    public val storage: McdStorage,
    public val clock: McdClock = McdClock.SYSTEM,
    public val signals: FleetSignalReporter? = null,
    /**
     * For L1 and trust-relay, and for the rendezvous. Defaults to two separate hardened transports, so
     * a `sync` never rides a connection an identified request used. Tests pass fakes.
     */
    public val identifiedHttp: HttpTransport? = null,
    public val rendezvousHttp: HttpTransport? = null,
)

// ---- state ----

/**
 * When introductions step and rounds run. The client's built-in default is the daily cadence of
 * privacy rules 7 and 8. Another cadence (`com.nodle.mcd:mcd-testing`'s `TestTiming`, never in a
 * release app) applies only in a debug build ([McdClient.create]'s `debugBuild`) whose verified own
 * number is in [testNumbers]. Anywhere else the daily cadence runs. Whatever the cadence, an
 * introduction is never stepped in its lookup's session, and the self-check gate, match then leave,
 * the lost-response retry, tokens and quotas are unchanged.
 */
public interface Cadence {
    /** The own numbers this cadence is for. */
    public val testNumbers: Set<String>

    /** Whether [intro], outside its lookup's session, may take a step at [nowMillis]. */
    public fun isDue(intro: IntroTiming, nowMillis: Long): Boolean

    /** When the next round should run, from [nowMillis]. */
    public fun nextRoundAtMillis(nowMillis: Long): Long
}

/** What a [Cadence] reads of one introduction. */
public class IntroTiming internal constructor(
    /** The normal first deadline, two to fifteen minutes after the lookup, kept whatever the cadence. */
    public val dueAtMillis: Long,
    /** When the lookup created it. Null in records written before it was kept. */
    public val lookedUpAtMillis: Long?,
    /** The UTC day, and the time, of its last step that could sync. */
    public val lastStepDay: Long?,
    public val lastStepAtMillis: Long?,
)

/** The default: first sync at the normal deadline, one step per UTC day, rounds at a random second of the next UTC day. */
internal class DailyCadence(private val random: java.security.SecureRandom) : Cadence {
    override val testNumbers: Set<String> = emptySet()

    override fun isDue(intro: IntroTiming, nowMillis: Long): Boolean =
        nowMillis >= intro.dueAtMillis && intro.lastStepDay != nowMillis / Rules.DAY_MILLIS

    override fun nextRoundAtMillis(nowMillis: Long): Long = nowMillis + Rules.delayToNextWindow(nowMillis, random.nextInt(86_400))
}

public data class McdState(
    val enrollment: EnrollmentStatus,
    val discovery: DiscoveryStatus,
    /** By the app's contact id. Contacts with no usable number are absent. */
    val contacts: Map<String, ContactDiscovery>,
    val attention: List<ActionRequired>,
    val storageProtection: StorageProtection,
    /** A non-default [Cadence] is in force: a debug build, verified on one of its numbers. Show it. */
    val testTimingActive: Boolean = false,
) {
    override fun toString(): String = "McdState($enrollment, contacts=${contacts.size}, attention=$attention)"
}

public sealed interface EnrollmentStatus {
    public data object NotOptedIn : EnrollmentStatus
    public data object VerifyingPhone : EnrollmentStatus
    public data object Enrolling : EnrollmentStatus

    /** Enrolled. The own record is not in a published directory yet: no introductions until it is. */
    public data class AwaitingDirectory(val enrolledAtMillis: Long) : EnrollmentStatus
    public data class Active(val generation: Long) : EnrollmentStatus

    /** The own record is missing, stale or substituted in the current directory. Deposits stop. */
    public data class Paused(val reason: PauseReason) : EnrollmentStatus
    public data object Deleting : EnrollmentStatus
}

public enum class PauseReason { MISSING, STALE_GENERATION, SUBSTITUTED }

public data class DiscoveryStatus(
    val evaluated: Int,
    val pending: Int,
    val quotaRemainingToday: Long?,
    val quotaResetsAtMillis: Long?,
    val tokensRemaining: Int,
    val phoneMetadataMismatch: Boolean,
    val lastRoundDay: Long?,
)

/** One entry per distinct canonical number the contact holds. */
public data class ContactDiscovery(val matches: List<Match>)

/**
 * One canonical number's discovery. [matchId] is an opaque random id kept for the number, never
 * derived from it. A number two contacts share has one [matchId], under both contacts.
 */
public data class Match(val matchId: String, val status: ContactStatus)

public sealed interface ContactStatus {
    /** Waiting for today's or a later day's L1 quota. */
    public data object Checking : ContactStatus
    public data object NotOnNodle : ContactStatus

    /** On Nodle. Its introduction starts in a later session. */
    public data object OnNodle : ContactStatus

    /** Depositing daily until the peer answers, up to 90 days. */
    public data class Introducing(val sinceDay: Long) : ContactStatus

    /** The peer's envelope opened. [left] once both sides have confirmed and left the store. */
    public data class Connected(val card: ContactCard, val left: Boolean) : ContactStatus

    /** 90 days with no answer. */
    public data object NoAnswer : ContactStatus

    /** Listed in the directory but its key cannot be used. */
    public data object Unavailable : ContactStatus
}

public enum class ActionRequired {
    /** The number is enrolled by another install. Re-rooting disconnects it there: [McdClient.confirmReroot]. */
    CONFIRM_REROOT,

    /** trust-relay's 5-wallet cap for this number is full (`phone_cohort_full`): [McdClient.revokeOtherDevices]. */
    TOO_MANY_DEVICES,

    /** The phone record expired or was revoked (`phone_unverified`): [McdClient.verifyPhoneAgain]. */
    VERIFY_PHONE_AGAIN,

    /** The seed or state no longer opens on this device: [McdClient.reset]. */
    RESET_REQUIRED,

    /** trust-relay blocked this number or wallet. An operator decision. */
    BLOCKED,
}

public enum class Operation { OPT_IN, REROOT, DELETE, VERIFY_PHONE, REVOKE_OTHER_DEVICES, ROUND }

public sealed interface McdEvent {
    /** Each match id with the contact ids that hold its number. */
    public data class MatchesFound(val matches: Map<String, List<String>>) : McdEvent
    public data class Connected(val matchId: String, val contactIds: List<String>, val card: ContactCard) : McdEvent
    public data class QuotaExhausted(val pending: Int, val resetsAtMillis: Long) : McdEvent
    public data class TokensExhausted(val deferred: Int) : McdEvent
    public data class RateLimited(val operation: Operation) : McdEvent
    public data class ActionNeeded(val action: ActionRequired) : McdEvent
    public data class RoundCompleted(val summary: RoundSummary) : McdEvent
}

/** Counts from one round. */
public data class RoundSummary(
    val evaluated: Int = 0,
    val newMatches: Int = 0,
    val synced: Int = 0,
    val connected: Int = 0,
    val left: Int = 0,
    val lost: Int = 0,
    val deferred: Int = 0,
    val drops: Int = 0,
)

/** A refused call. [reason] is a fixed code; the message never carries a number, token or body. */
public class McdClientException(public val reason: Reason) : McdException("mcd: ${reason.name.lowercase()}") {
    public enum class Reason {
        NOT_OPTED_IN,
        ALREADY_OPTED_IN,
        REROOT_NOT_PENDING,
        UNKNOWN_MATCH,
        GRANT_FOR_ANOTHER_NUMBER,
        NUMBER_CHANGED,
        NOT_CANONICAL,
        RATE_LIMITED,
        TOO_MANY_DEVICES,
        PHONE_UNVERIFIED,
        BLOCKED,
        CARD_TOO_LARGE,

        /** The records are sealed: a locked device under [StorageProtection.LOCKED]. Try again later. */
        STORAGE_UNAVAILABLE,

        /** A record is damaged. Every call but [McdClient.reset] refuses until the reset. */
        RESET_REQUIRED,
    }
}
