package com.nodle.mcd.l2

import com.nodle.mcd.l1.Directory
import com.nodle.mcd.l1.Manifest
import com.nodle.mcd.l1.SelfCheckGrant
import com.nodle.mcd.l1.SelfCheckRequiredException
import kotlinx.serialization.Serializable
import kotlin.random.Random

/**
 * One contact's introduction at one `idx`: what the client must remember between daily syncs. It
 * holds the peer's connection material once opened, so it stays on the device, encrypted, and moves
 * only by direct transfer, never through a cloud backup (architecture section 5.4). Never logged.
 */
@Serializable
public class IntroductionState(
    /** The first UTC day this client may `sync`: after the L1 lookup that produced the pair. */
    public val notBeforeDay: UInt,
    public var status: Status = Status.ACTIVE,
    /** The day of the first deposit, from which the 90-day unrequited cap counts. */
    public var firstDepositDay: UInt? = null,
    /** The peer's connection material, once its envelope opened and its day was accepted. */
    public var peerValue: ByteArray? = null,
    /** Whether the last `sync` whose response arrived stored an envelope carrying `ack`. */
    public var ownAckStored: Boolean = false,
    public var seenPeerAck: Boolean = false,
    public var highestPeerDay: UInt? = null,
    /** The peer's directory view from a newer manifest than ours: compare once we verify that epoch. */
    public var peerViewEpoch: ULong? = null,
    public var peerViewHash: ByteArray? = null,
    /**
     * A `drop` decided but not confirmed. Set before the request, so a failed `drop` is retried by
     * the next [Introduction.step] or [Introduction.remove] without another `sync`.
     */
    public var dropPending: Boolean = false,
    /**
     * Peer envelopes that completed no introduction, not yet handed to [FailedOpenReporter]: a
     * failure to open, a field tag this version does not use, or a rejected day. Counts only.
     */
    public var failedOpens: Long = 0,
) {
    public enum class Status { ACTIVE, LEFT, GAVE_UP, REMOVED }

    override fun toString(): String = "IntroductionState(status=$status, opened=${peerValue != null}, ..)"
}

/**
 * What this client sends inside every envelope: its connection material and directory view. Only
 * [Directory.ownView] makes one, after the self-record check matched for that manifest
 * (architecture section 4.4, tier 2), and the next check on that directory revokes it.
 */
public class OwnView internal constructor(
    value: ByteArray,
    public val manifestEpoch: ULong,
    manifestHash: ByteArray,
    /** Null only for [unchecked] views. */
    private val grant: SelfCheckGrant?,
) {
    internal val value = value.copyOf()
    internal val manifestHash = manifestHash.copyOf()

    init {
        require(this.value.size <= Payload.MAX_VALUE_LEN && this.manifestHash.size == 32)
    }

    /** Whether no later self-record check on its directory has revoked this view. */
    public val isValid: Boolean get() = grant?.revoked != true

    /** Whether this view is for exactly [manifest], body hash included, not only its epoch. */
    public fun isFor(manifest: Manifest): Boolean =
        manifestEpoch == manifest.epoch && manifestHash.contentEquals(manifest.bodyHash)

    override fun toString(): String = "OwnView(manifestEpoch=$manifestEpoch, ..)"

    public companion object {
        /**
         * A view no self-record check vouches for. Only for scripted checks against a rendezvous,
         * whose throwaway pairs have no directory behind them. Never in an app.
         */
        @UncheckedOwnView
        public fun unchecked(value: ByteArray, manifestEpoch: ULong, manifestHash: ByteArray): OwnView =
            OwnView(value, manifestEpoch, manifestHash, null)
    }
}

/** Marks [OwnView.unchecked], which skips the self-record check. Callers must opt in. */
@RequiresOptIn("builds an OwnView without a self-record check: scripted rendezvous checks only")
@Retention(AnnotationRetention.BINARY)
@Target(AnnotationTarget.FUNCTION)
public annotation class UncheckedOwnView

/** What one daily step did. Counters feed the fleet-wide signals of architecture section 5.2. */
public class SyncReport internal constructor(
    public val outcome: Outcome,
    /**
     * Envelopes that completed no introduction in this step, also added to
     * [IntroductionState.failedOpens]: a failure to open, an unknown field tag or a rejected day
     * (too old, too new, rollback). Count them, show nothing.
     */
    public val failedOpens: Int = 0,
    /** The peer's manifest hash differs from ours at the same epoch. An unverified signal, counted only. */
    public val viewMismatch: Boolean = false,
    /** `sync` requests sent, each spending one token. Two when the first response was lost. */
    public val syncs: Int = 0,
) {
    public enum class Outcome {
        /** Before [IntroductionState.notBeforeDay], or no longer active. Nothing sent. */
        NOT_DUE,

        /** Deposited and read. Keep re-asserting daily. */
        SYNCED,

        /** Both responses lost. The next daily step tries again. */
        LOST,

        /** Left on the first sighting of the peer's `ack`, with our own `ack` already stored. */
        LEFT_ON_FIRST_ACK,

        /** Left on finding the peer side empty after having seen its `ack`. */
        LEFT_AFTER_PEER_LEFT,

        /** The 90-day unrequited cap passed: dropped and stopped. */
        GAVE_UP,

        /** A `drop` that failed earlier was retried and succeeded. Nothing else was sent. */
        DROP_RETRIED,
    }

    override fun toString(): String = "SyncReport($outcome, failedOpens=$failedOpens, syncs=$syncs)"
}

/**
 * Match then leave (architecture section 5.2, D4), for one pair. Call [step] once per daily sync
 * cadence at a randomised time, never in the session of the L1 lookup that produced the pair, and
 * persist [state] after every call, whether it returned or threw. [persist] saves [state] on the
 * device and returns once it is durable: it runs before every `drop`, so a crash after a committed
 * `drop` can never restore a state that resumes syncing.
 *
 * - Each side sets `ack` once it has opened the peer's envelope.
 * - Only the peer's `ack` lets a side leave: on the `sync` that **first** shows it, if our own `ack`
 *   was stored before that `sync`, or later on finding the peer side empty after having seen it.
 * - An empty peer side alone is never a reason to leave. Re-assert, under the 90-day cap.
 * - A lost response is retried once, after [RETRY_WAIT_MILLIS] plus up to [RETRY_JITTER_MILLIS], with
 *   a fresh envelope and token, so a stored `ack` the client never learned of cannot keep both phones
 *   re-asserting until the cap. The wait lets the lost write land before the retry: behind the load
 *   balancer, two requests close together often arrive out of order.
 *
 * The rules match `harness/sim`'s `FirstAck` client with `--retry`, which the fault-injecting
 * simulation measured.
 */
public class Introduction(
    private val pair: Pair,
    public val state: IntroductionState,
    private val rendezvous: RendezvousClient,
    /** Blocks before the one retry of a lost `sync`. Tests pass one that does not sleep. */
    private val waitBeforeRetry: () -> Unit = ::sleepBeforeRetry,
    private val persist: (IntroductionState) -> Unit,
) {
    /**
     * One daily step at [nowSeconds], with this client's current [view] from [Directory.ownView].
     * Without a view only the token-free work runs, a pending `drop` or the 90-day cap's, so a
     * manifest whose self-record check failed still lets the client leave. A step that would
     * deposit without a view, or with one a later check revoked, throws [SelfCheckRequiredException].
     */
    public fun step(nowSeconds: Long, view: OwnView?): SyncReport {
        val today = Epoch.dayOf(nowSeconds)
        if (state.dropPending) {
            confirmDrop()
            return SyncReport(SyncReport.Outcome.DROP_RETRIED)
        }
        if (state.status != IntroductionState.Status.ACTIVE || today < state.notBeforeDay) {
            return SyncReport(SyncReport.Outcome.NOT_DUE)
        }
        val first = state.firstDepositDay
        if (first != null && today.toLong() >= first.toLong() + UNREQUITED_CAP_DAYS) {
            finish(IntroductionState.Status.GAVE_UP)
            return SyncReport(SyncReport.Outcome.GAVE_UP)
        }
        if (view == null || !view.isValid) throw SelfCheckRequiredException()

        val ack = state.peerValue != null
        val ackWasStored = state.ownAckStored
        var syncs = 0
        var response: SyncResponse.Envelopes? = null
        while (syncs < 2 && response == null) {
            if (syncs > 0) waitBeforeRetry()
            val payload = Payload(today, Payload.FIELD_CONNECTION, ack, view.manifestEpoch, view.manifestHash, view.value)
            // The token first: with none left nothing is sent, so no deposit day may be recorded.
            val token = rendezvous.nextToken()
            // Recorded before sending: a write may commit behind a lost response or an error status,
            // and then the cap must count from it and a later remove() must drop it.
            if (state.firstDepositDay == null) state.firstDepositDay = today
            val r = rendezvous.sync(pair, Envelope.seal(pair, payload.encode()), token)
            syncs += 1
            response = r as? SyncResponse.Envelopes
        }
        if (response == null) return SyncReport(SyncReport.Outcome.LOST, syncs = syncs)
        state.ownAckStored = ack

        var failed = 0
        var mismatch = false
        var leave: SyncReport.Outcome? = null
        if (response.envelopes.isEmpty() && state.seenPeerAck && state.peerValue != null) {
            leave = SyncReport.Outcome.LEFT_AFTER_PEER_LEFT
        }
        for (e in response.envelopes) {
            when (val o = Envelope.open(pair, e)) {
                is Opened.Ok -> {
                    val p = o.payload
                    if (Epoch.check(p.day, today, state.highestPeerDay) != Epoch.Check.ACCEPTED) {
                        failed += 1
                        continue
                    }
                    state.highestPeerDay = p.day
                    if (state.peerValue == null) state.peerValue = p.value
                    mismatch = mismatch || compareView(p, view)
                    if (p.ack) {
                        // Only the first sighting carries the inference that the peer read our ack.
                        if (ackWasStored && !state.seenPeerAck) leave = SyncReport.Outcome.LEFT_ON_FIRST_ACK
                        state.seenPeerAck = true
                    }
                }
                // No suite uses another field tag yet, so a peer that sends one is probing.
                Opened.Skipped, Opened.FailedToOpen -> failed += 1
            }
        }
        state.failedOpens += failed
        if (leave != null) finish(IntroductionState.Status.LEFT)
        return SyncReport(leave ?: SyncReport.Outcome.SYNCED, failed, mismatch, syncs)
    }

    /**
     * The user removed the contact, or a rotation retired this index: stop re-asserting and drop
     * our side if we ever deposited. After the introduction there is nothing left to remove.
     */
    public fun remove() {
        when {
            state.dropPending -> confirmDrop()
            state.status != IntroductionState.Status.ACTIVE -> Unit
            state.firstDepositDay != null -> finish(IntroductionState.Status.REMOVED)
            else -> state.status = IntroductionState.Status.REMOVED
        }
    }

    /**
     * Ends the introduction with [status], persisting the `drop` before sending it: if the request
     * fails or the process dies, the saved state already says so, and the next call retries it.
     * `drop` is idempotent.
     */
    private fun finish(status: IntroductionState.Status) {
        state.status = status
        state.dropPending = true
        confirmDrop()
    }

    /** Persists before every attempt, retries included: a save that threw earlier is retried too. */
    private fun confirmDrop() {
        persist(state)
        rendezvous.drop(pair)
        state.dropPending = false
    }

    /**
     * Compares a peer view kept from a newer epoch once this client verifies that manifest (docs/02
     * section 6). True on a mismatch, which is counted, never acted on.
     */
    public fun compareKeptView(manifestEpoch: ULong, manifestHash: ByteArray): Boolean {
        if (state.peerViewEpoch != manifestEpoch) return false
        val differs = !state.peerViewHash.contentEquals(manifestHash)
        state.peerViewEpoch = null
        state.peerViewHash = null
        return differs
    }

    private fun compareView(p: Payload, view: OwnView): Boolean = when {
        p.manifestEpoch == view.manifestEpoch -> !p.manifestHash.contentEquals(view.manifestHash)
        p.manifestEpoch > view.manifestEpoch -> {
            state.peerViewEpoch = p.manifestEpoch
            state.peerViewHash = p.manifestHash
            false
        }
        // Sender behind: the client keeps no hash history here, so there is nothing to compare.
        else -> false
    }

    public companion object {
        /** Unanswered deposits stop and drop after this many days (architecture open question 4). */
        public const val UNREQUITED_CAP_DAYS: Long = 90

        /**
         * The wait before retrying a lost `sync`, plus a uniform jitter of up to
         * [RETRY_JITTER_MILLIS]. The slowest delivery measured through the load balancer was 970 ms,
         * so the lost write almost always lands first (architecture section 5.2).
         */
        public const val RETRY_WAIT_MILLIS: Long = 2_000
        public const val RETRY_JITTER_MILLIS: Long = 500

        private fun sleepBeforeRetry() {
            Thread.sleep(RETRY_WAIT_MILLIS + Random.nextLong(RETRY_JITTER_MILLIS + 1))
        }

        /**
         * Hands [reporter] the failed opens counted across [states] since the last report, then
         * clears them. Nothing is cleared if [reporter] throws. Persist [states] afterwards.
         */
        public fun reportFailedOpens(states: Iterable<IntroductionState>, reporter: FailedOpenReporter) {
            val count = states.sumOf { it.failedOpens }
            if (count == 0L) return
            reporter.report(count)
            states.forEach { it.failedOpens = 0 }
        }
    }
}

/**
 * How this device's failed-open count reaches the operator. The channel is a product decision still
 * open (architecture section 5.4), so the app supplies it. A report must carry no account, device
 * or installation identifier and no running total, or the count becomes one.
 */
public fun interface FailedOpenReporter {
    /** [count] failed opens on this device since the last report, summed over its introductions. */
    public fun report(count: Long)
}
