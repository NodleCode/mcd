package com.nodle.mcd.client

import com.nodle.mcd.l2.IntroductionState
import com.nodle.mcd.l2.Payload
import kotlinx.serialization.Serializable
import kotlinx.serialization.json.Json

/**
 * Everything the client remembers between runs except session refresh tokens ([PersistedSessions]).
 * It holds the own number, OPRF outputs, unspent Privacy Pass tokens and peers' cards, so it lives
 * only in [McdStorage.state], sealed and outside every backup, and is never logged.
 */
@Serializable
internal class Persisted(
    var optedIn: Boolean = false,
    /** The verified own number, canonical E.164. */
    var ownE164: String? = null,
    /** The seed's key index of the enrolled keys. */
    var keyIndex: Long = 0,
    /** `EnrollRecord.encode()`, hex. */
    var enrollRecord: String? = null,
    var enrolledAtMillis: Long? = null,
    /** The number's `k_log` label, hex. `k_log` never rotates, so it is evaluated once. */
    var label: String? = null,
    var plan: EvaluationPlan = EvaluationPlan(),
    /** The last verified manifest, hex, so the next refresh checks the chain. */
    var manifest: String? = null,
    /** `SelfCheck` name for [manifest], null before the first check. */
    var selfCheck: String? = null,
    var phoneMetadataMismatch: Boolean = false,
    var metadataCountedEpoch: Long? = null,
    /** The address book as last read: contact id to its canonical numbers. */
    var contacts: MutableMap<String, List<String>> = mutableMapOf(),
    /** Canonical number to its opaque, random match id. */
    var matchIds: MutableMap<String, String> = mutableMapOf(),
    /** Canonical number to its last lookup: [LookupStatus] name. */
    var lookups: MutableMap<String, String> = mutableMapOf(),
    /** Numbers whose introduction the user cancelled. */
    var excluded: MutableSet<String> = mutableSetOf(),
    var introductions: MutableMap<String, IntroRecord> = mutableMapOf(),
    /** Introductions replaced or removed, kept until their `drop` is confirmed. */
    var retired: MutableList<RetiredIntro> = mutableListOf(),
    /** Drops a deletion could not complete: the opaque index and side only, no key. */
    var pendingDrops: MutableList<PendingDrop> = mutableListOf(),
    /**
     * The unspent tokens. With [McdStorage.tokens] they are kept there, as [TokenBatch] [tokenBatchId],
     * and only [tokensSpent] is in this record; without it, or in a record from before 0.2.1, here.
     */
    var tokens: MutableList<HeldToken> = mutableListOf(),
    /** The [TokenBatch] in [McdStorage.tokens] the unspent tokens are the tail of. */
    var tokenBatchId: String? = null,
    /** How many of that batch's tokens, from its head, are spent or expired. */
    var tokensSpent: Int = 0,
    /**
     * A batch being written: set by a save that also holds the tokens inline, before the batch is
     * stored. If the next save never landed, the batch is adopted when it has this id, and the
     * inline tokens are used when it does not.
     */
    var pendingTokenBatch: String? = null,
    /** The `not-before` of the issuer key whose batch is complete. */
    var tokensMintedForKey: Long? = null,
    var counters: Counters = Counters(),
    var attention: MutableSet<ActionRequired> = mutableSetOf(),
    var rerootPending: Boolean = false,
    var lastRoundDay: Long? = null,
    var nextRoundAtMillis: Long? = null,
    var nextReportAtMillis: Long? = null,
) {
    override fun toString(): String = "Persisted(..)"

    companion object {
        val json = Json { ignoreUnknownKeys = true; encodeDefaults = true }

        fun decode(bytes: ByteArray): Persisted = json.decodeFromString(serializer(), bytes.decodeToString())
    }

    fun encode(): ByteArray = json.encodeToString(serializer(), this).encodeToByteArray()

    /** This record without [tokens], which [McdStorage.tokens] holds. */
    fun encodeWithoutTokens(): ByteArray {
        val held = tokens
        tokens = mutableListOf()
        try {
            return encode()
        } finally {
            tokens = held
        }
    }
}

/** The held tokens as [McdStorage.tokens] stores them, written whole when they change other than by spending. */
@Serializable
internal class TokenBatch(val id: String, val tokens: List<HeldToken>) {
    override fun toString(): String = "TokenBatch(..)"

    fun encode(): ByteArray = Persisted.json.encodeToString(serializer(), this).encodeToByteArray()

    companion object {
        fun decode(bytes: ByteArray): TokenBatch = Persisted.json.decodeFromString(serializer(), bytes.decodeToString())
    }
}

internal enum class LookupStatus { RESOLVED, NOT_MEMBER, UNRESOLVABLE }

/** Outputs belong to the `k_epoch` in [keyEpoch]: a rotation makes them useless, so they are re-queued. */
@Serializable
internal class EvaluationPlan(
    var pending: MutableList<String> = mutableListOf(),
    var quotaDay: Long? = null,
    var quotaRemaining: Long? = null,
    var outputs: MutableMap<String, String> = mutableMapOf(),
    var keyEpoch: Long? = null,
)

/**
 * One contact's introduction: the key-table entry it was derived from, the D4 state, and the gates
 * of rule 7: the session that created it, never stepped in that session, and its first due time.
 */
@Serializable
internal class IntroRecord(
    val peerPubkey: String,
    val peerGeneration: Long,
    val state: IntroductionState,
    val createdSession: String,
    /** The normal first deadline, one to two days after the lookup, kept whatever the timing. */
    val dueAtMillis: Long,
    /** The UTC day of the last step that needed a token: at most one a day. */
    var lastStepDay: Long? = null,
    /** When that step ran, for a [Cadence] that steps more often than daily. */
    var lastStepAtMillis: Long? = null,
    /** When the lookup created it, for a [Cadence] that counts from the lookup. Null in older records. */
    val lookedUpAtMillis: Long? = null,
    /** The peer's key does not derive a pair (docs/02 section 1). */
    var unavailable: Boolean = false,
    /** The peer's value opened but is not a contact card: shown as unavailable. */
    var notACard: Boolean = false,
)

@Serializable
internal class RetiredIntro(val peerE164: String, val record: IntroRecord)

@Serializable
internal class PendingDrop(val idx: String, val side: Int, val expiresAtMillis: Long)

/** An unspent Privacy Pass token and the `not-before` of its key (TOKEN-SPEC section 12.3, step 5). */
@Serializable
internal class HeldToken(val token: String, val keyNotBefore: Long)

/** Fleet-signal counters: counts only, capped. */
@Serializable
internal class Counters(
    var unresolvable: Long = 0,
    var viewMismatches: Long = 0,
    var metadataMismatch: Boolean = false,
)

/** The refresh tokens of the two trust-relay sessions, kept apart so no state snapshot can roll one back. */
@Serializable
internal class PersistedSessions(var wallet: String? = null, var directory: String? = null) {
    override fun toString(): String = "PersistedSessions(..)"

    fun encode(): ByteArray = Persisted.json.encodeToString(serializer(), this).encodeToByteArray()

    companion object {
        fun decode(bytes: ByteArray): PersistedSessions = Persisted.json.decodeFromString(serializer(), bytes.decodeToString())
    }
}

/** The client's state rules, free of I/O so tests cover them directly. */
internal object Rules {
    /** trust-relay's `epoch_secs` (TOKEN-SPEC section 12.1). */
    const val ISSUER_EPOCH_SECS = 604_800L
    const val DAY_MILLIS = 86_400_000L

    /** First `sync` after L1 resolve: uniform random 2 to 15 minutes (architecture 7.2). */
    const val FIRST_DUE_MIN_MS = 120_000L
    const val FIRST_DUE_SPAN_MS = 780_000L

    const val FOREGROUND_DRAIN_JITTER_MIN_MS = 90_000L
    const val FOREGROUND_DRAIN_JITTER_SPAN_MS = 60_000L
    const val BACKGROUND_DRAIN_MIN_MS = 2 * 3_600_000L
    const val BACKGROUND_DRAIN_SPAN_MS = 2 * 3_600_000L

    /** How long an undeliverable drop is retried: the rendezvous expires a side 7 days after its last write. */
    const val PENDING_DROP_MILLIS = 8 * DAY_MILLIS
    const val COUNTER_CAP = 1_000_000L

    /** Puts the own number at the head of the plan unless it is already evaluated: the self-check. */
    fun queueOwnFirst(s: Persisted) {
        val own = s.ownE164 ?: return
        if (own !in s.plan.outputs && s.plan.pending.firstOrNull() != own) {
            s.plan.pending.remove(own)
            s.plan.pending.add(0, own)
        }
    }

    /** Under a new `k_epoch` every evaluated number goes back to the head of the plan. Returns how many. */
    fun requeueForKeyEpoch(s: Persisted, keyEpoch: Long): Int {
        val p = s.plan
        var moved = 0
        if (p.keyEpoch != null && p.keyEpoch != keyEpoch && p.outputs.isNotEmpty()) {
            val stale = p.outputs.keys.toList()
            p.outputs.clear()
            p.pending.removeAll(stale)
            p.pending.addAll(0, stale)
            moved = stale.size
        }
        p.keyEpoch = keyEpoch
        queueOwnFirst(s)
        return moved
    }

    /** Drops tokens whose key the origin no longer accepts: `now >= not-before + 2 epochs`. */
    fun dropExpired(s: Persisted, nowSeconds: Long): Int {
        val before = s.tokens.size
        s.tokens.removeAll { nowSeconds >= it.keyNotBefore + 2 * ISSUER_EPOCH_SECS }
        return before - s.tokens.size
    }

    /** A view kept because the peer was ahead is compared once this client verifies that epoch. True on a mismatch. */
    fun compareKeptView(state: IntroductionState, epoch: ULong, hash: ByteArray): Boolean {
        if (state.peerViewEpoch != epoch) return false
        val differs = !state.peerViewHash.contentEquals(hash)
        state.peerViewEpoch = null
        state.peerViewHash = null
        return differs
    }

    /** Whether a state still has, or may have, our side stored at its `idx`. */
    fun needsDrop(st: IntroductionState): Boolean =
        st.dropPending || (st.status == IntroductionState.Status.ACTIVE && st.firstDepositDay != null)

    /** Work that needs no token: a pending `drop`, or the 90-day cap's. */
    fun tokenFree(st: IntroductionState, today: Long): Boolean {
        val first = st.firstDepositDay
        return st.dropPending ||
            (st.status == IntroductionState.Status.ACTIVE && first != null && today >= first.toLong() + com.nodle.mcd.l2.Introduction.UNREQUITED_CAP_DAYS)
    }

    /** Milliseconds from [nowMillis] to [secondOfDay] of the next UTC day (guide 05, rule 8). */
    fun delayToNextWindow(nowMillis: Long, secondOfDay: Int): Long {
        require(secondOfDay in 0 until 86_400)
        val nextDay = (nowMillis / DAY_MILLIS + 1) * DAY_MILLIS
        return nextDay + secondOfDay * 1000L - nowMillis
    }

    /** A new introduction's first step: uniform random 2 to 15 minutes after the lookup (rule 7). */
    fun firstDueDelay(randomExtraMillis: Long): Long {
        require(randomExtraMillis in 0 until FIRST_DUE_SPAN_MS)
        return FIRST_DUE_MIN_MS + randomExtraMillis
    }

    fun cap(v: Long): Long = v.coerceAtMost(COUNTER_CAP)

    /** Whether [intro] may take a token step in a new session at [nowMillis] (same-session ban excluded). */
    fun introDueForStep(intro: IntroRecord, nowMillis: Long): Boolean {
        if (intro.unavailable) return false
        if (intro.state.status != IntroductionState.Status.ACTIVE) return false
        if (tokenFree(intro.state, nowMillis / DAY_MILLIS)) return false
        if (intro.lastStepDay == nowMillis / DAY_MILLIS) return false
        return nowMillis >= intro.dueAtMillis
    }

    fun hasPendingDueL2Work(s: Persisted, nowMillis: Long): Boolean =
        s.introductions.values.any { introDueForStep(it, nowMillis) }

    /** Due introductions, in-progress syncs, or pending `drop`s still to send. */
    fun hasPendingL2Work(s: Persisted, nowMillis: Long): Boolean {
        if (s.pendingDrops.isNotEmpty()) return true
        val today = nowMillis / DAY_MILLIS
        for (rec in s.introductions.values) {
            if (rec.unavailable) continue
            when (rec.state.status) {
                IntroductionState.Status.LEFT,
                IntroductionState.Status.GAVE_UP,
                IntroductionState.Status.REMOVED,
                -> continue
                else -> Unit
            }
            if (needsDrop(rec.state)) return true
            if (rec.state.firstDepositDay != null && rec.state.status == IntroductionState.Status.ACTIVE) return true
            if (rec.lastStepDay != today) return true
            if (rec.state.peerValue != null) return true
        }
        return false
    }

    fun earliestFutureDueAtMillis(s: Persisted, nowMillis: Long): Long? {
        val today = nowMillis / DAY_MILLIS
        return s.introductions.values
            .filter { !it.unavailable && it.state.status == IntroductionState.Status.ACTIVE }
            .filter { !tokenFree(it.state, today) && it.lastStepDay != today && it.dueAtMillis > nowMillis }
            .minOfOrNull { it.dueAtMillis }
    }

    fun hasSpendableTokens(s: Persisted, nowSeconds: Long): Boolean {
        dropExpired(s, nowSeconds)
        return s.tokens.isNotEmpty()
    }

    fun scheduleDailyNextRoundAt(
        s: Persisted,
        nowMillis: Long,
        random: java.util.Random,
        truncatedL2Drain: Boolean,
    ): Long {
        earliestFutureDueAtMillis(s, nowMillis)?.let { return it }
        if (hasPendingDueL2Work(s, nowMillis)) {
            if (truncatedL2Drain && hasSpendableTokens(s, nowMillis / 1000)) {
                val extra = (random.nextLong() and Long.MAX_VALUE) % BACKGROUND_DRAIN_SPAN_MS
                return nowMillis + BACKGROUND_DRAIN_MIN_MS + extra
            }
            earliestFutureDueAtMillis(s, nowMillis)?.let { return it }
            if (hasSpendableTokens(s, nowMillis / 1000)) {
                val extra = (random.nextLong() and Long.MAX_VALUE) % FOREGROUND_DRAIN_JITTER_SPAN_MS
                return nowMillis + FOREGROUND_DRAIN_JITTER_MIN_MS + extra
            }
            return nowMillis + delayToNextWindow(nowMillis, random.nextInt(86_400))
        }
        if (hasPendingL2Work(s, nowMillis)) {
            // Pending drops / in-progress intros that already stepped today: sparse BG drain.
            val extra = (random.nextLong() and Long.MAX_VALUE) % BACKGROUND_DRAIN_SPAN_MS
            return nowMillis + BACKGROUND_DRAIN_MIN_MS + extra
        }
        return nowMillis + delayToNextWindow(nowMillis, random.nextInt(86_400))
    }
}

/** The Paths L2 card as JSON, `wallet` and `ext` only (decision D5). */
internal object CardCodec {
    @Serializable
    private class Wire(val wallet: String, val ext: Map<String, String> = emptyMap())

    private val json = Json { ignoreUnknownKeys = true; encodeDefaults = false }

    fun encode(card: ContactCard): ByteArray {
        require(card.wallet.isNotEmpty()) { "the card needs a wallet" }
        val b = json.encodeToString(Wire.serializer(), Wire(card.wallet, card.ext)).encodeToByteArray()
        if (b.size > Payload.MAX_VALUE_LEN) throw McdClientException(McdClientException.Reason.CARD_TOO_LARGE)
        return b
    }

    /** Null when [bytes] is not a card: the envelope then counts as a failed open. */
    fun decode(bytes: ByteArray): ContactCard? = runCatching {
        json.decodeFromString(Wire.serializer(), bytes.decodeToString()).takeIf { it.wallet.isNotEmpty() }?.let { ContactCard(it.wallet, it.ext) }
    }.getOrNull()
}
