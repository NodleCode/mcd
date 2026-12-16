package com.nodle.mcd.client

import com.nodle.mcd.E164
import com.nodle.mcd.McdException
import com.nodle.mcd.canon.Canonical
import com.nodle.mcd.canon.Canonicalizer
import com.nodle.mcd.client.McdClientException.Reason
import com.nodle.mcd.http.HttpException
import com.nodle.mcd.http.HttpTransport
import com.nodle.mcd.http.UrlConnectionTransport
import com.nodle.mcd.keys.DeviceSeed
import com.nodle.mcd.keys.SeedKeys
import com.nodle.mcd.l1.ArtifactSource
import com.nodle.mcd.l1.BucketArtifactSource
import com.nodle.mcd.l1.Directory
import com.nodle.mcd.l1.DirectoryClient
import com.nodle.mcd.l1.EnrollRecord
import com.nodle.mcd.l1.Enrollment
import com.nodle.mcd.l1.EnrollmentClient
import com.nodle.mcd.l1.Entry
import com.nodle.mcd.l1.EvaluationInterruptedException
import com.nodle.mcd.l1.HttpArtifactSource
import com.nodle.mcd.l1.Lookup
import com.nodle.mcd.l1.Manifest
import com.nodle.mcd.l1.OprfKey
import com.nodle.mcd.l1.OprfOutput
import com.nodle.mcd.l1.QuotaState
import com.nodle.mcd.l1.SelfCheck
import com.nodle.mcd.l1.SelfCheckRequiredException
import com.nodle.mcd.l2.Epoch
import com.nodle.mcd.l2.Introduction
import com.nodle.mcd.l2.IntroductionState
import com.nodle.mcd.l2.OwnView
import com.nodle.mcd.l2.Pair
import com.nodle.mcd.l2.PairException
import com.nodle.mcd.l2.Party
import com.nodle.mcd.l2.PrivacyPassTokens
import com.nodle.mcd.l2.RendezvousClient
import com.nodle.mcd.l2.SyncReport
import com.nodle.mcd.privacypass.AllotmentExceededException
import com.nodle.mcd.privacypass.PrivacyPassIssuer
import com.nodle.mcd.privacypass.TokenChallenge
import com.nodle.mcd.trustrelay.GrantClaims
import com.nodle.mcd.trustrelay.Session
import com.nodle.mcd.trustrelay.SiweConfig
import com.nodle.mcd.trustrelay.TrustRelayClient
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableSharedFlow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharedFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asSharedFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.security.SecureRandom
import java.util.UUID

/**
 * Mutual contact discovery for an app: one instance per process, created once and shared by the UI
 * and background work (docs/integration/01-api-design.md). Every protocol rule lives here; the app
 * supplies identity, contacts, its card, storage and scheduling through [McdProviders].
 *
 * State-changing calls run one at a time. Each saves after every step, so a call killed by the OS or
 * cancelled resumes from what was saved when it is made again. Nothing here logs.
 */
public class McdClient internal constructor(
    private val config: McdConfig,
    private val providers: McdProviders,
    private val random: SecureRandom,
    private val minter: TokenMinter,
    /** Blocks before the one retry of a lost `sync`. Tests pass one that does not sleep. */
    private val waitBeforeRetry: (() -> Unit)?,
    /** A debuggable build. A non-default [McdConfig.cadence] applies only when true. */
    private val debugBuild: Boolean = false,
) {
    private val identified: HttpTransport = providers.identifiedHttp ?: UrlConnectionTransport()

    // Its own transport, so a `sync` never shares a connection with an identified request (rule 7).
    private val rendezvousHttp: HttpTransport = providers.rendezvousHttp ?: UrlConnectionTransport()
    private val trustRelay = TrustRelayClient(config.trustRelayUrl, identified, SiweConfig(config.siweDomain, config.siweUri, config.siweChainId))
    private val pinnedKey = config.manifestKeyHex.hexToByteArray()
    private val storage get() = providers.storage
    private val mutex = Mutex()

    private val _state = MutableStateFlow(snapshot(null, null))
    private val _events = MutableSharedFlow<McdEvent>(extraBufferCapacity = 64)

    /** The UI state. The source of truth: events are hints. */
    public val state: StateFlow<McdState> = _state.asStateFlow()

    /** One-shot events. A listener that was not collecting finds the same facts in [state]. */
    public val events: SharedFlow<McdEvent> = _events.asSharedFlow()

    // In memory only.
    private var walletSession: Session? = null
    private var directorySession: Session? = null
    private var transient: EnrollmentStatus? = null
    private var unopenable = false

    /** The view from the last matching self-record check, for its exact manifest only. */
    private var view: OwnView? = null

    /** The state the running call loaded: calls run one at a time. */
    private var working: Persisted? = null

    @Volatile private var nextRound: Long? = null

    /** Whether any state has been read, so a null [nextRound] means "nothing to do". */
    @Volatile private var stateKnown = false

    @Volatile private var nextReport: Long? = null

    /** The cadence in force when it is not the daily one, from the last published state. */
    @Volatile private var testCadenceInForce: Cadence? = null

    private val daily = DailyCadence(random)

    init {
        // Damage never escapes create: it is checked here and surfaced as RESET_REQUIRED. A locked
        // device under LOCKED protection is not damage, and is checked again on each call.
        if (storage.isAvailable()) runCatching { loadSessions(); publish(load()) }
    }

    // ---- user actions ----

    /**
     * Verifies the phone if the wallet has no live phone record, then enrolls the root. When the
     * number is enrolled by another install, [ActionRequired.CONFIRM_REROOT] is raised instead.
     */
    public suspend fun optIn(): Unit = op {
        val s = load()
        if (s.enrollRecord != null) throw McdClientException(Reason.ALREADY_OPTED_IN)
        s.optedIn = true
        save(s)
        try {
            transient = EnrollmentStatus.VerifyingPhone
            publish(s)
            walletBearer(Operation.OPT_IN)
            if (!directorySessionMints(Operation.OPT_IN)) {
                val cred = credential(PhonePurpose.VERIFY_NUMBER, s)
                verifyWith(cred, Operation.OPT_IN)
                directoryBearer(Operation.OPT_IN)
            }
            transient = EnrollmentStatus.Enrolling
            publish(s)
            val manifest = heldOrFetchManifest(s)
            // The ENROLL credential gives the own number when verification was skipped.
            var enrollCred: PhoneCredential? = null
            if (s.ownE164 == null) enrollCred = credential(PhonePurpose.ENROLL, s)
            val label = label(s, manifest)
            val keys = seed().keys(s.keyIndex.toUInt())
            val cred = enrollCred ?: credential(PhonePurpose.ENROLL, s)
            val grant = grant(cred, keys.grantCommitment(), "root", Operation.OPT_IN)
            val record = try {
                EnrollmentClient(manifest.apiEndpoint, identified).root(s.ownE164!!, label, keys, grant)
            } catch (e: HttpException) {
                if (e.status == 409 && e.code == "kind_mismatch") {
                    s.rerootPending = true
                    attention(s, ActionRequired.CONFIRM_REROOT)
                    save(s)
                    return@op
                }
                throw e
            }
            enrolled(s, record, manifest)
        } finally {
            transient = null
            publish(s)
        }
    }

    /** Re-roots after [ActionRequired.CONFIRM_REROOT]: the other install stops discovering. */
    public suspend fun confirmReroot(): Unit = op {
        val s = load()
        if (!s.rerootPending) throw McdClientException(Reason.REROOT_NOT_PENDING)
        val manifest = heldOrFetchManifest(s)
        val cred = credential(PhonePurpose.REROOT, s)
        val label = label(s, manifest)
        val keys = seed().keys(s.keyIndex.toUInt())
        val grant = grant(cred, keys.grantCommitment(), "reroot", Operation.REROOT)
        val ec = EnrollmentClient(manifest.apiEndpoint, identified)
        val record = ec.reroot(s.ownE164!!, label, ec.head(grant), keys, grant)
        enrolled(s, record, manifest)
    }

    /**
     * Stops the introduction for [matchId] and drops its deposit. The number is excluded from later
     * automatic introductions. A failed `drop` is retried by later rounds.
     */
    public suspend fun cancelIntroduction(matchId: String): Unit = op {
        val s = load()
        val e164 = s.matchIds.entries.firstOrNull { it.value == matchId }?.key ?: throw McdClientException(Reason.UNKNOWN_MATCH)
        s.excluded += e164
        val rec = s.introductions[e164]
        if (rec != null && rec.state.status == IntroductionState.Status.ACTIVE) {
            runCatching { introduction(s, e164, rec, dropsOnly())?.remove() }
            if (Rules.needsDrop(rec.state)) s.retired += RetiredIntro(e164, rec)
            s.introductions.remove(e164)
        }
        save(s)
    }

    /**
     * Leaves discovery (docs/03 section 7.4): a `delete` grant, every deposit withdrawn while the keys
     * still derive its index, the enrollment deleted, then every local record. The wallet stays bound
     * to the number at trust-relay: that record is the app's (decision D1).
     */
    public suspend fun deleteMyData(): Unit = op {
        val s = load()
        if (!s.optedIn && s.enrollRecord == null) throw McdClientException(Reason.NOT_OPTED_IN)
        transient = EnrollmentStatus.Deleting
        publish(s)
        try {
            if (s.enrollRecord != null) {
                val cred = credential(PhonePurpose.DELETE, s)
                val grant = grant(cred, null, "delete", Operation.DELETE)
                val manifest = heldOrFetchManifest(s)
                val now = now()
                val holding = s.introductions.entries.map { it.key to it.value } + s.retired.map { it.peerE164 to it.record }
                val drops = dropsOnly()
                for ((e164, rec) in holding) {
                    if (!Rules.needsDrop(rec.state)) continue
                    val pair = runCatching { pair(s, e164, rec) }.getOrNull() ?: continue
                    runCatching { Introduction(pair, rec.state, drops, persist = { save(s) }).remove() }
                    if (Rules.needsDrop(rec.state)) s.pendingDrops += PendingDrop(pair.idxHex(), pair.side.wire, now + Rules.PENDING_DROP_MILLIS)
                    save(s)
                }
                EnrollmentClient(manifest.apiEndpoint, identified).delete(grant)
            }
            wipe(s.pendingDrops)
        } finally {
            transient = null
            publish(load())
        }
    }

    // ---- recovery ----

    /** Re-verifies the number after [ActionRequired.VERIFY_PHONE_AGAIN]. The enrollment is untouched. */
    public suspend fun verifyPhoneAgain(): Unit = op {
        val s = load()
        val cred = credential(PhonePurpose.VERIFY_NUMBER, s)
        verifyWith(cred, Operation.VERIFY_PHONE)
        directorySession = null
        directoryBearer(Operation.VERIFY_PHONE)
        s.attention -= ActionRequired.VERIFY_PHONE_AGAIN
        save(s)
    }

    /**
     * Evicts every other wallet verified with this number (`/v1/verify/phone/revoke`), after
     * [ActionRequired.TOO_MANY_DEVICES]. The app warns the user first.
     */
    public suspend fun revokeOtherDevices(): Unit = op {
        val s = load()
        val cred = credential(PhonePurpose.VERIFY_NUMBER, s)
        val bearer = walletBearer(Operation.REVOKE_OTHER_DEVICES)
        trustRelayCall(Operation.REVOKE_OTHER_DEVICES) {
            trustRelay.revokeOtherWallets(bearer, cred.idToken, trustRelay.phoneChallenge(bearer))
        }
        s.attention -= ActionRequired.TOO_MANY_DEVICES
        save(s)
    }

    /**
     * Deletes every local record after [ActionRequired.RESET_REQUIRED], keeping only failed drops
     * when the state still opens. Nothing on a server changes: the next [optIn] re-roots.
     */
    public suspend fun reset(): Unit = op(allowedWhenDamaged = true) {
        val keep = runCatching { storage.state.read()?.let(Persisted::decode)?.pendingDrops }.getOrNull() ?: mutableListOf()
        wipe(keep)
        unopenable = false
        publish(load())
    }

    /** Re-seals every record under [protection] (decision D4). */
    public suspend fun setStorageProtection(protection: StorageProtection): Unit = op {
        storage.changeProtection(protection)
        publish(load())
    }

    // ---- lifecycle ----

    /** Runs today's round if it has not run, else re-reads the contacts and drains due L2 work. */
    public suspend fun onForeground(): Unit = op {
        if (!storage.isAvailable()) return@op
        val s = load()
        if (s.enrollRecord != null && (s.lastRoundDay != today() || testCadence(s) != null)) {
            round(s)
        } else if (s.enrollRecord != null) {
            syncContacts(s)
            if (Rules.hasPendingDueL2Work(s, now())) {
                l2Drain(s)
            } else {
                save(s)
            }
        }
    }

    /**
     * The daily round (guide 05): contacts, directory, evaluation within the quota, self-check,
     * lookups, tokens, then one step per due introduction. Each step's failure is left to the next
     * round. Returns nothing when the records are sealed (a locked phone under [StorageProtection.LOCKED]).
     */
    public suspend fun runDailyRound(): RoundSummary = op {
        if (!storage.isAvailable()) return@op RoundSummary()
        round(load())
    }

    /**
     * Bounded L2 follow-up for background wakes after today's round already ran: tokens and
     * introduction steps only (no directory evaluate / lookups). Prefer this over
     * [runDailyRound] when [nextRoundAtMillis] was set for a first-due or drain deadline.
     */
    public suspend fun drainDueL2(): Unit = op {
        if (!storage.isAvailable()) return@op
        val s = load()
        if (s.enrollRecord == null) return@op
        if (s.lastRoundDay != today() && testCadence(s) == null) {
            round(s)
            return@op
        }
        l2Drain(s)
    }

    /** When the next round should run, a random second of the next UTC day. Null when none is needed. */
    public fun nextRoundAtMillis(): Long? {
        // Unknown (a cold, locked or damaged store) is not "opted out": try again in a future window.
        if (!stateKnown) return nextWindow()
        val at = nextRound ?: return null
        // Under a non-default cadence, never later than its own next round, whatever was stored.
        testCadenceInForce?.let { return minOf(if (at > now()) at else Long.MAX_VALUE, it.nextRoundAtMillis(now())) }
        // A round that was skipped or failed left this behind: the next one goes in a future window.
        return if (at > now()) at else nextWindow()
    }

    /** A uniformly random second of the next UTC day, computed without opening any record. */
    private fun nextWindow(): Long = now() + Rules.delayToNextWindow(now(), random.nextInt(86_400))

    /**
     * Sends the fleet counts, if a reporter is configured and its random time has come. Run it in its
     * own background run, never in one that talks to the directory or trust-relay (section 4.6).
     */
    public suspend fun runSignalReport(): Unit = op {
        val reporter = providers.signals ?: return@op
        if (!storage.isAvailable()) return@op
        val s = load()
        val due = s.nextReportAtMillis ?: return@op
        if (now() < due) return@op
        val states = s.introductions.values.map { it.state } + s.retired.map { it.record.state }
        val c = s.counters
        try {
            reporter.report(FleetSignals(states.sumOf { it.failedOpens }, c.viewMismatches, c.unresolvable, c.metadataMismatch))
        } catch (e: Exception) {
            // Kept, and retried at a new random time, never at once.
            s.nextReportAtMillis = nextWindow()
            save(s)
            throw e
        }
        states.forEach { it.failedOpens = 0 }
        s.counters = Counters()
        s.nextReportAtMillis = null
        save(s)
    }

    /** When [runSignalReport] should run. Null without a reporter or counts. */
    public fun nextSignalReportAtMillis(): Long? {
        if (providers.signals == null) return null
        val at = nextReport ?: return null
        return if (at > now()) at else nextWindow()
    }

    // ---- the round ----

    private suspend fun round(s: Persisted): RoundSummary {
        val session = randomId()
        val tally = Tally()
        retryPendingDrops(s, tally)
        if (s.enrollRecord == null) {
            s.lastRoundDay = today()
            scheduleNext(s)
            save(s)
            return tally.summary()
        }
        val card = CardCodec.encode(providers.card.ownCard())
        step { syncContacts(s) }
        save(s)
        val dir = step { refreshDirectory(s) }
        save(s)
        if (dir != null) {
            step { evaluateToday(s, dir.manifest, tally) }
            save(s)
            step { selfCheck(s, dir, card) }
            save(s)
            if (view != null) step { lookups(s, dir, session, tally) }
            save(s)
        }
        step { replenishTokens(s) }
        save(s)
        step { introductionsRound(s, session, dir?.manifest, tally) }
        s.lastRoundDay = today()
        scheduleNext(s, truncatedL2Drain = tally.deferred > 0)
        save(s)
        val summary = tally.summary()
        _events.tryEmit(McdEvent.RoundCompleted(summary))
        return summary
    }

    /** One round step: a failure is left to the next round, except one the user must resolve, which is raised. */
    private inline fun <T> step(block: () -> T): T? = try {
        block()
    } catch (e: McdClientException) {
        if (e.reason == Reason.CARD_TOO_LARGE || e.reason == Reason.RESET_REQUIRED) throw e
        null
    } catch (e: kotlinx.coroutines.CancellationException) {
        throw e
    } catch (_: Exception) {
        null
    }

    private suspend fun l2Drain(s: Persisted) {
        val session = randomId()
        val tally = Tally()
        retryPendingDrops(s, tally)
        // After a same-day restart the in-memory self-check view is gone; rebuild it before
        // stepping introductions that need a deposit.
        if (view == null) {
            val card = runCatching { CardCodec.encode(providers.card.ownCard()) }.getOrNull()
            val dir = step { refreshDirectory(s) }
            if (dir != null && card != null) step { selfCheck(s, dir, card) }
            save(s)
        }
        step { replenishTokens(s) }
        save(s)
        val manifest = s.manifest?.let { runCatching { Manifest.verify(it.hexToByteArray(), pinnedKey) }.getOrNull() }
        step { introductionsRound(s, session, manifest, tally) }
        scheduleNext(s, truncatedL2Drain = tally.deferred > 0)
        save(s)
    }

    private fun scheduleNext(s: Persisted, truncatedL2Drain: Boolean = false) {
        val needed = s.enrollRecord != null || s.pendingDrops.isNotEmpty()
        val now = now()
        s.nextRoundAtMillis = if (!needed) {
            null
        } else if (testCadence(s) != null) {
            cadence(s).nextRoundAtMillis(now)
        } else {
            Rules.scheduleDailyNextRoundAt(s, now, random, truncatedL2Drain)
        }
        val counts = s.counters.unresolvable + s.counters.viewMismatches + s.introductions.values.sumOf { it.state.failedOpens }
        if (providers.signals != null && s.nextReportAtMillis == null && (counts > 0 || s.counters.metadataMismatch)) {
            s.nextReportAtMillis = now() + Rules.delayToNextWindow(now(), random.nextInt(86_400))
        }
    }

    private suspend fun syncContacts(s: Persisted) {
        val region = providers.contacts.defaultRegion()
        val canon = Canonicalizer()
        val own = s.ownE164
        // No snapshot changes nothing: a cold launch must not read as a book emptied of everyone.
        val snapshot = providers.contacts.contacts() ?: return
        val book = LinkedHashMap<String, List<String>>()
        for (c in snapshot) {
            val numbers = c.numbers.mapNotNull { (canon.canonicalize(it, region) as? Canonical.Accepted)?.e164 }
                .filter { it != own }.distinct()
            if (numbers.isNotEmpty()) book[c.id] = (book[c.id].orEmpty() + numbers).distinct()
        }
        val numbers = book.values.flatten().toSet()
        for (gone in s.matchIds.keys - numbers) {
            s.matchIds.remove(gone)
            s.lookups.remove(gone)
            s.excluded.remove(gone)
            s.plan.pending.remove(gone)
            s.plan.outputs.remove(gone)
            val rec = s.introductions.remove(gone) ?: continue
            // Before the introduction completes, removal stops it and drops; after, it stays local.
            if (Rules.needsDrop(rec.state)) {
                if (rec.state.status == IntroductionState.Status.ACTIVE) rec.state.status = IntroductionState.Status.REMOVED
                rec.state.dropPending = true
                s.retired += RetiredIntro(gone, rec)
            }
        }
        val known = s.plan.outputs.keys + s.plan.pending
        for (n in numbers) {
            s.matchIds.getOrPut(n) { randomId() }
            if (n !in known) s.plan.pending += n
        }
        Rules.queueOwnFirst(s)
        s.contacts = book
    }

    /**
     * Downloads and verifies the manifest and both artifacts, filter first, checking the chain. A new
     * `k_epoch` re-queues every evaluated number; peer views kept from a newer epoch are compared.
     */
    private fun refreshDirectory(s: Persisted): Directory {
        val held = s.manifest?.let { runCatching { Manifest.verify(it.hexToByteArray(), pinnedKey) }.getOrNull() }
        val counting = KeepingSource(artifacts())
        val dir = DirectoryClient(pinnedKey, counting, identified, { "" }).refresh(held)
        val m = dir.manifest
        if (held == null || m.epoch != held.epoch) {
            s.selfCheck = null
            view = null
        }
        s.manifest = counting.manifestBytes!!.toHexString()
        Rules.requeueForKeyEpoch(s, m.keyEpoch.toLong())
        val states = s.introductions.values.map { it.state } + s.retired.map { it.record.state }
        val mismatches = states.count { Rules.compareKeptView(it, m.epoch, m.bodyHash) }
        s.counters.viewMismatches = Rules.cap(s.counters.viewMismatches + mismatches)
        // docs/03 section 5: a different metadata release proceeds, and is reported.
        s.phoneMetadataMismatch = !m.phoneMetadataMatches
        if (s.phoneMetadataMismatch && s.metadataCountedEpoch != m.epoch.toLong()) {
            s.counters.metadataMismatch = true
            s.metadataCountedEpoch = m.epoch.toLong()
        }
        return dir
    }

    /** Spends today's quota on the plan, own number first. A later UTC day resumes where it stopped. */
    private suspend fun evaluateToday(s: Persisted, manifest: Manifest, tally: Tally) {
        Rules.queueOwnFirst(s)
        if (s.plan.pending.isEmpty()) return
        val result = evaluate(s, s.plan.pending, manifest, OprfKey.EPOCH, Operation.ROUND) ?: return
        result.outputs.forEach { (n, o) -> s.plan.outputs[n] = o.toByteArray().toHexString() }
        s.plan.pending = result.pending.toMutableList()
        s.plan.keyEpoch = manifest.keyEpoch.toLong()
        tally.evaluated += result.outputs.size
        if (result.quota.remaining == 0L && result.pending.isNotEmpty()) {
            _events.tryEmit(McdEvent.QuotaExhausted(result.pending.size, nextUtcDay()))
        }
    }

    /** An evaluation within the held quota, keeping a partial result. Null without a directory session. */
    private suspend fun evaluate(s: Persisted, numbers: List<String>, manifest: Manifest, key: OprfKey, op: Operation): com.nodle.mcd.l1.Evaluation? {
        val bearer = try {
            directoryBearer(op)
        } catch (e: McdClientException) {
            if (e.reason == Reason.PHONE_UNVERIFIED) return null
            throw e
        }
        val quota = s.plan.quotaDay?.let { QuotaState(it.toUInt(), s.plan.quotaRemaining) }
        val result = try {
            DirectoryClient(pinnedKey, artifacts(), identified, { bearer }).evaluate(numbers, manifest, now() / 1000, quota, key)
        } catch (e: EvaluationInterruptedException) {
            e.partial
        }
        s.plan.quotaDay = result.quota.day.toLong()
        s.plan.quotaRemaining = result.quota.remaining
        return result
    }

    private fun selfCheck(s: Persisted, dir: Directory, card: ByteArray) {
        view = null
        val record = s.enrollRecord?.let { EnrollRecord.decode(it.hexToByteArray()) } ?: return
        val out = s.ownE164?.let { s.plan.outputs[it] } ?: return
        val enrolled = Entry(seed().keys(s.keyIndex.toUInt()).discoveryKey, record.link.generation)
        val result = dir.checkSelf(OprfOutput.fromByteArray(out.hexToByteArray()), enrolled)
        s.selfCheck = result.name
        if (result == SelfCheck.MATCH) view = dir.ownView(card)
    }

    /**
     * Looks every evaluated number up. A resolved contact gets an introduction, never stepped in this
     * session and first due two to fifteen minutes later (rule 7). A contact at a new generation is a new
     * `idx`: its old introduction is retired and its deposit dropped.
     */
    private fun lookups(s: Persisted, dir: Directory, session: String, tally: Tally) {
        val now = now()
        val found = LinkedHashMap<String, List<String>>()
        for ((e164, hex) in s.plan.outputs) {
            if (e164 == s.ownE164) continue
            when (val l = dir.lookup(OprfOutput.fromByteArray(hex.hexToByteArray()))) {
                is Lookup.Resolved -> {
                    val firstTime = s.lookups[e164] != LookupStatus.RESOLVED.name
                    s.lookups[e164] = LookupStatus.RESOLVED.name
                    if (firstTime) s.matchIds[e164]?.let { found[it] = contactIdsOf(s, e164) }
                    if (e164 in s.excluded) continue
                    val prior = s.introductions[e164]
                    if (prior != null && prior.peerGeneration == l.entry.generation.toLong()) continue
                    if (prior != null && Rules.needsDrop(prior.state)) s.retired += RetiredIntro(e164, prior)
                    // The normal deadline is always kept for restarts under the daily cadence.
                    val normalDue = now + Rules.firstDueDelay((random.nextLong() and Long.MAX_VALUE) % Rules.FIRST_DUE_SPAN_MS)
                    val due = if (testCadence(s) != null) now else normalDue
                    s.introductions[e164] = IntroRecord(
                        l.entry.pubkey.toHexString(),
                        l.entry.generation.toLong(),
                        IntroductionState(notBeforeDay = Epoch.dayOf(due / 1000)),
                        createdSession = session,
                        dueAtMillis = normalDue,
                        lookedUpAtMillis = now,
                    )
                }
                Lookup.NotMember -> s.lookups[e164] = LookupStatus.NOT_MEMBER.name
                Lookup.Unresolvable -> {
                    if (s.lookups[e164] != LookupStatus.UNRESOLVABLE.name) s.counters.unresolvable = Rules.cap(s.counters.unresolvable + 1)
                    s.lookups[e164] = LookupStatus.UNRESOLVABLE.name
                }
            }
        }
        if (found.isNotEmpty()) {
            tally.newMatches += found.size
            _events.tryEmit(McdEvent.MatchesFound(found))
        }
    }

    /**
     * One fixed batch per issuer key, whatever the contact traffic (architecture open question 3).
     * Expired tokens are dropped first.
     */
    private suspend fun replenishTokens(s: Persisted) {
        Rules.dropExpired(s, now() / 1000)
        val bearer = walletBearer(Operation.ROUND)
        val key = minter.currentKey(bearer)
        if (s.tokensMintedForKey == key) return
        // The whole batch in one request, as on Swift: trust-relay rate-limits issuance requests
        // per hour, and one fixed request tells the issuer nothing. A smaller allotment it states
        // is honoured once. `issued: 0` (refresh jitter or a spent epoch) is success with nothing
        // minted — leave tokensMintedForKey unset so the next round asks again (Swift's rule).
        val tokens = try {
            minter.issue(bearer, key, TOKENS_PER_EPOCH)
        } catch (e: AllotmentExceededException) {
            val r = e.remaining?.takeIf { it in 1 until TOKENS_PER_EPOCH.toLong() } ?: return
            minter.issue(bearer, key, r.toInt())
        }
        if (tokens.isEmpty()) return
        s.tokens.addAll(tokens.map { HeldToken(it.toHexString(), key) })
        s.tokensMintedForKey = key
    }

    /**
     * Token-free work first (retired drops, pending drops, the 90-day cap), then introductions in
     * progress, then unmatched re-assertions. At most one step per introduction per UTC day, the one
     * retry of a lost response included, and never one created in this [session].
     */
    private fun introductionsRound(s: Persisted, session: String, manifest: Manifest?, tally: Tally) {
        val drops = dropsOnly()
        s.retired.removeAll { r ->
            runCatching { introduction(s, r.peerE164, r.record, drops)?.remove() }
            save(s)
            (!Rules.needsDrop(r.record.state)).also { if (it) tally.drops++ }
        }
        val today = today()
        val now = now()
        val current = view?.takeIf { v -> manifest != null && v.isFor(manifest) }
        val rendezvous = RendezvousClient(config.rendezvousUrl, rendezvousHttp, pool(s))
        val order = s.introductions.entries.sortedBy { (_, r) ->
            when {
                Rules.tokenFree(r.state, today) -> 0
                r.state.peerValue != null -> 1
                else -> 2
            }
        }.map { it.key }
        var outOfTokens = false
        val cadence = cadence(s)
        for (e164 in order) {
            var rec = s.introductions[e164] ?: continue
            if (rec.unavailable) continue
            val free = Rules.tokenFree(rec.state, today)
            if (!free) {
                if (rec.state.status != IntroductionState.Status.ACTIVE) continue
                if (rec.createdSession == session || !cadence.isDue(rec.timing(), now)) continue
                if (current == null || outOfTokens) continue
                // A test cadence follows its own first-sync time. An introduction created under the
                // daily cadence and never deposited holds nothing but its inner day gate, so it gets
                // a fresh state gated on today. dueAtMillis keeps the daily deadline for restarts.
                if (cadence !== daily && rec.state.firstDepositDay == null && rec.state.notBeforeDay.toLong() > today) {
                    rec = rec.gatedOn(today).also { s.introductions[e164] = it }
                }
                rec.lastStepDay = today
                rec.lastStepAtMillis = now
                save(s)
            }
            val pair = try {
                pair(s, e164, rec)
            } catch (_: PairException) {
                rec.unavailable = true
                save(s)
                continue
            }
            val before = rec.state.peerValue
            val report = try {
                introductionOf(pair, rec.state, rendezvous, s).step(now / 1000, current)
            } catch (_: TokensExhausted) {
                outOfTokens = true
                tally.deferred++
                continue
            } catch (_: SelfCheckRequiredException) {
                continue
            } catch (_: Exception) {
                continue
            } finally {
                save(s)
            }
            if (before == null && rec.state.peerValue != null) connected(s, e164, rec, tally)
            // A peer at our epoch with another body hash: counted, never acted on (docs/02 section 6).
            if (report.viewMismatch) s.counters.viewMismatches = Rules.cap(s.counters.viewMismatches + 1)
            when (report.outcome) {
                SyncReport.Outcome.SYNCED -> tally.synced++
                SyncReport.Outcome.LEFT_ON_FIRST_ACK, SyncReport.Outcome.LEFT_AFTER_PEER_LEFT -> tally.left++
                SyncReport.Outcome.LOST -> tally.lost++
                SyncReport.Outcome.DROP_RETRIED -> tally.drops++
                else -> Unit
            }
            save(s)
        }
        if (tally.deferred > 0) _events.tryEmit(McdEvent.TokensExhausted(tally.deferred))
    }

    /**
     * Announces a newly opened peer card. A value that is not a card is counted as a failed open and
     * the match shown as unavailable. The protocol still runs to its end (it acks and leaves), as
     * the Swift client does, so the peer cannot tell the two platforms apart.
     */
    private fun connected(s: Persisted, e164: String, rec: IntroRecord, tally: Tally) {
        val card = CardCodec.decode(rec.state.peerValue!!)
        if (card == null) {
            rec.state.failedOpens += 1
            rec.notACard = true
            return
        }
        tally.connected++
        s.matchIds[e164]?.let { _events.tryEmit(McdEvent.Connected(it, contactIdsOf(s, e164), card)) }
    }

    private fun retryPendingDrops(s: Persisted, tally: Tally) {
        if (s.pendingDrops.isEmpty()) return
        val now = now()
        val drops = dropsOnly()
        s.pendingDrops.removeAll { d ->
            now >= d.expiresAtMillis || runCatching { drops.drop(d.idx, d.side) }.isSuccess.also { if (it) tally.drops++ }
        }
        save(s)
    }

    // ---- enrollment helpers ----

    private suspend fun enrolled(s: Persisted, record: EnrollRecord, manifest: Manifest) {
        s.enrollRecord = record.encode().toHexString()
        s.enrolledAtMillis = now()
        s.rerootPending = false
        s.attention -= ActionRequired.CONFIRM_REROOT
        s.selfCheck = null
        Rules.queueOwnFirst(s)
        save(s)
        // The own output is the self-check's input: evaluate it now, one quota unit.
        val own = s.ownE164!!
        if (own !in s.plan.outputs) {
            evaluate(s, listOf(own), manifest, OprfKey.EPOCH, Operation.OPT_IN)?.outputs?.get(own)?.let {
                s.plan.outputs[own] = it.toByteArray().toHexString()
                s.plan.pending.remove(own)
                s.plan.keyEpoch = manifest.keyEpoch.toLong()
            }
        }
        scheduleNext(s)
        save(s)
    }

    /** The number's `k_log` label, evaluated once (one quota unit) and kept. */
    private suspend fun label(s: Persisted, manifest: Manifest): ByteArray {
        s.label?.let { return it.hexToByteArray() }
        val own = s.ownE164!!
        val out = evaluate(s, listOf(own), manifest, OprfKey.LOG, Operation.OPT_IN)?.outputs?.get(own)
            ?: throw McdClientException(Reason.RATE_LIMITED).also { _events.tryEmit(McdEvent.QuotaExhausted(1, nextUtcDay())) }
        return Enrollment.label(out).also { l -> s.label = l.toHexString(); save(s) }
    }

    private fun heldOrFetchManifest(s: Persisted): Manifest {
        s.manifest?.let { return Manifest.verify(it.hexToByteArray(), pinnedKey) }
        val bytes = artifacts().manifest()
        return Manifest.verify(bytes, pinnedKey).also { s.manifest = bytes.toHexString(); save(s) }
    }

    /** A fresh credential for [purpose], checked against the own number once it is known. */
    private suspend fun credential(purpose: PhonePurpose, s: Persisted): PhoneCredential {
        val cred = providers.phone.freshCredential(purpose)
        if (!E164.isValid(cred.e164)) throw McdClientException(Reason.NOT_CANONICAL)
        val own = s.ownE164
        if (own == null) {
            s.ownE164 = cred.e164
            Rules.queueOwnFirst(s)
            save(s)
        } else if (own != cred.e164) {
            throw McdClientException(Reason.NUMBER_CHANGED)
        }
        return cred
    }

    private suspend fun verifyWith(cred: PhoneCredential, op: Operation) {
        val bearer = walletBearer(op)
        val token = trustRelayCall(op) { trustRelay.verifyPhone(bearer, cred.idToken, trustRelay.phoneChallenge(bearer)) }
        walletSession = walletSession?.let { Session(token, it.expiresAtMillis, it.refreshToken) }
    }

    /** A grant for [kind], refused locally unless it carries the own number: it is spent on that number. */
    private suspend fun grant(cred: PhoneCredential, commitment: String?, kind: String, op: Operation): String {
        val bearer = walletBearer(op)
        val grant = trustRelayCall(op) { trustRelay.enrollmentGrant(bearer, cred.idToken, trustRelay.phoneChallenge(bearer), commitment, kind) }
        if (GrantClaims.phoneNumber(grant) != cred.e164) throw McdClientException(Reason.GRANT_FOR_ANOTHER_NUMBER)
        return grant
    }

    /** Maps trust-relay's refusals to state the user can act on. */
    private suspend fun <T> trustRelayCall(op: Operation, block: suspend () -> T): T = try {
        block()
    } catch (e: HttpException) {
        // The running call's own state, so the attention is saved with what it saves next.
        val s = working ?: runCatching { load() }.getOrNull()
        val reason = when (e.code) {
            "rate_limited", "quota_exceeded" -> Reason.RATE_LIMITED.also { _events.tryEmit(McdEvent.RateLimited(op)) }
            "phone_cohort_full" -> Reason.TOO_MANY_DEVICES.also { s?.let { attention(it, ActionRequired.TOO_MANY_DEVICES) } }
            // During opt-in an unverified wallet is expected: it is verified next.
            "phone_unverified" -> Reason.PHONE_UNVERIFIED.also { if (op != Operation.OPT_IN) s?.let { attention(it, ActionRequired.VERIFY_PHONE_AGAIN) } }
            "phone_blocked", "wallet_blocked" -> Reason.BLOCKED.also { s?.let { attention(it, ActionRequired.BLOCKED) } }
            else -> throw e
        }
        s?.let(::save)
        throw McdClientException(reason)
    }

    private fun attention(s: Persisted, a: ActionRequired) {
        if (s.attention.add(a)) _events.tryEmit(McdEvent.ActionNeeded(a))
    }

    // ---- sessions ----

    private suspend fun walletBearer(op: Operation): String = bearer(false, op)

    private suspend fun directoryBearer(op: Operation): String = bearer(true, op)

    /** True when the phone-gated pairwise session mints: the wallet has a live phone record. */
    private suspend fun directorySessionMints(op: Operation): Boolean = try {
        directoryBearer(op)
        true
    } catch (e: McdClientException) {
        if (e.reason != Reason.PHONE_UNVERIFIED) throw e
        false
    }

    /**
     * A valid access token: the cached one, a refreshed one, or a new SIWE session signed by the app's
     * wallet. A refresh token is saved at once in its own store: the old one is spent from then on.
     */
    private suspend fun bearer(directory: Boolean, op: Operation): String {
        val cur = if (directory) directorySession else walletSession
        if (cur != null && cur.expiresAtMillis - now() > 60_000) return cur.accessToken
        val stored = loadSessions()
        val refresh = if (directory) stored.directory else stored.wallet
        val fresh = refresh?.let { r ->
            try {
                trustRelay.refresh(r, now())
            } catch (_: HttpException) {
                null
            }
        } ?: trustRelayCall(op) { trustRelay.session(providers.wallet, if (directory) DIRECTORY_AUDIENCE else null, now()) }
        if (directory) stored.directory = fresh.refreshToken else stored.wallet = fresh.refreshToken
        storage.sessions.write(stored.encode())
        if (directory) directorySession = fresh else walletSession = fresh
        return fresh.accessToken
    }

    private fun loadSessions(): PersistedSessions =
        readRecord { storage.sessions.read()?.let(PersistedSessions::decode) ?: PersistedSessions() }

    // ---- L2 helpers ----

    private fun pair(s: Persisted, peerE164: String, r: IntroRecord): Pair {
        val keys = seed().keys(s.keyIndex.toUInt())
        val record = EnrollRecord.decode(s.enrollRecord!!.hexToByteArray())
        return pairWith(keys, Party(s.ownE164!!, Entry(keys.discoveryKey, record.link.generation)), peerE164, r)
    }

    private fun pairWith(keys: SeedKeys, own: Party, peerE164: String, r: IntroRecord): Pair =
        Pair.derive(keys.discoveryPrivateKey, own, Party(peerE164, Entry(r.peerPubkey.hexToByteArray(), r.peerGeneration.toUInt())))

    private fun introduction(s: Persisted, e164: String, rec: IntroRecord, rendezvous: RendezvousClient): Introduction? =
        runCatching { pair(s, e164, rec) }.getOrNull()?.let { introductionOf(it, rec.state, rendezvous, s) }

    /** [persist] saves the whole state before every `drop`, so a crash never restores a state that syncs again. */
    private fun introductionOf(pair: Pair, state: IntroductionState, rendezvous: RendezvousClient, s: Persisted): Introduction =
        if (waitBeforeRetry != null) {
            Introduction(pair, state, rendezvous, waitBeforeRetry = waitBeforeRetry, persist = { save(s) })
        } else {
            Introduction(pair, state, rendezvous, persist = { save(s) })
        }

    private fun dropsOnly() = RendezvousClient(config.rendezvousUrl, rendezvousHttp) { throw TokensExhausted() }

    /** Spends a token from durable state, saved before it is used: never handed out twice. */
    private fun pool(s: Persisted) = PrivacyPassTokens {
        Rules.dropExpired(s, now() / 1000)
        val t = s.tokens.removeFirstOrNull() ?: throw TokensExhausted()
        save(s)
        t.token.hexToByteArray()
    }

    private class TokensExhausted : McdException("no valid Privacy Pass token")

    // ---- storage and state ----

    private fun seed(): DeviceSeed = readRecord { storage.seed.loadOrCreate() }

    private fun load(): Persisted =
        readRecord { (storage.state.read()?.let(Persisted::decode) ?: Persisted()).also { restoreTokens(it); working = it } }

    /** What [McdStorage.tokens] holds, as last read or written, so a load reads it only when it changed. */
    private var storedBatch: TokenBatch? = null

    /**
     * Rebuilds [Persisted.tokens] from [McdStorage.tokens]: the named batch's tail after
     * [Persisted.tokensSpent]. A record that was writing a batch ([Persisted.pendingTokenBatch])
     * when the process stopped adopts that batch if it landed (all unspent: it was just written)
     * and otherwise keeps the tokens it holds inline. A record that names no batch (from before
     * 0.2.1, or fresh after a reset) keeps its inline tokens and ignores any batch left behind; a
     * named batch that is missing gives no tokens rather than a guess.
     */
    private fun restoreTokens(s: Persisted) {
        val store = storage.tokens ?: return
        val pending = s.pendingTokenBatch
        val id = s.tokenBatchId
        if (pending == null && id == null) return
        val batch = storedBatch?.takeIf { it.id == id || it.id == pending } ?: store.read()?.let(TokenBatch::decode)
        when {
            pending != null && batch?.id == pending -> {
                s.tokens = batch.tokens.toMutableList()
                s.tokenBatchId = pending
                s.tokensSpent = 0
                storedBatch = batch
            }
            pending != null -> {
                s.tokenBatchId = null
                s.tokensSpent = 0
                storedBatch = null
            }
            batch != null && batch.id == id -> {
                s.tokens = batch.tokens.drop(s.tokensSpent.coerceIn(0, batch.tokens.size)).toMutableList()
                storedBatch = batch
            }
            else -> {
                s.tokens = mutableListOf()
                s.tokenBatchId = null
                s.tokensSpent = 0
                storedBatch = null
            }
        }
        s.pendingTokenBatch = null
    }

    /**
     * Reads one sealed record. A locked device (LOCKED protection) is [Reason.STORAGE_UNAVAILABLE]
     * and changes nothing. A record that does not open or decode is damage: every call but [reset]
     * refuses with [Reason.RESET_REQUIRED] from then on.
     */
    private inline fun <T> readRecord(read: () -> T): T {
        if (!storage.isAvailable()) throw McdClientException(Reason.STORAGE_UNAVAILABLE)
        return try {
            read()
        } catch (e: Exception) {
            if (!storage.isAvailable()) throw McdClientException(Reason.STORAGE_UNAVAILABLE).also { it.initCause(e) }
            unopenable = true
            publish(null)
            throw McdClientException(Reason.RESET_REQUIRED).also { it.initCause(e) }
        }
    }

    /**
     * Saves [s]. With [McdStorage.tokens], the held tokens are written only when they are no longer
     * the tail of the stored batch (a new batch was minted, or the list changed otherwise), in three
     * writes: the state with the tokens inline and the new batch's id as pending, the batch, then
     * the state naming it. A crash anywhere leaves the tokens either inline or in a batch the state
     * names, so none is lost and none is reused (see [restoreTokens]). Spending or expiring from
     * the head only moves [Persisted.tokensSpent], so a save does not rewrite hundreds of tokens.
     * Tokens are only ever removed from the head, or appended, so being the tail is exact when the
     * first and last tokens are the batch's own objects at those places.
     */
    private fun save(s: Persisted) {
        val store = storage.tokens
        if (store == null) {
            storage.state.write(s.encode())
            publish(s)
            return
        }
        val batch = storedBatch?.tokens.orEmpty()
        val n = s.tokens.size
        val tail = n <= batch.size && (n == 0 || (s.tokens.first() === batch[batch.size - n] && s.tokens.last() === batch.last()))
        if (tail) {
            s.tokensSpent = batch.size - n
            s.tokenBatchId = storedBatch?.id
        } else {
            val fresh = TokenBatch(UUID.randomUUID().toString(), s.tokens.toList())
            s.pendingTokenBatch = fresh.id
            storage.state.write(s.encode())
            store.write(fresh.encode())
            storedBatch = fresh
            s.tokenBatchId = fresh.id
            s.tokensSpent = 0
        }
        s.pendingTokenBatch = null
        storage.state.write(s.encodeWithoutTokens())
        publish(s)
    }

    private fun wipe(keepDrops: List<PendingDrop>) {
        runCatching { storage.seed.delete() }
        runCatching { storage.sessions.delete() }
        runCatching { storage.tokens?.delete() }
        storedBatch = null
        walletSession = null
        directorySession = null
        view = null
        val fresh = Persisted(pendingDrops = keepDrops.toMutableList())
        scheduleNext(fresh)
        storage.state.write(fresh.encode())
    }

    private fun publish(s: Persisted?) {
        if (s != null) stateKnown = true
        if (s != null) testCadenceInForce = testCadence(s)
        nextRound = s?.nextRoundAtMillis
        nextReport = s?.nextReportAtMillis
        _state.value = snapshot(s, transient)
    }

    private fun snapshot(s: Persisted?, transient: EnrollmentStatus?): McdState {
        val protection = runCatching { storage.protection }.getOrDefault(StorageProtection.BACKGROUND)
        if (s == null) {
            val attention = if (unopenable) listOf(ActionRequired.RESET_REQUIRED) else emptyList()
            return McdState(EnrollmentStatus.NotOptedIn, DiscoveryStatus(0, 0, null, null, 0, false, null), emptyMap(), attention, protection)
        }
        val today = today()
        val enrollment = transient ?: when {
            s.enrollRecord == null -> EnrollmentStatus.NotOptedIn
            s.selfCheck == SelfCheck.MATCH.name -> EnrollmentStatus.Active(EnrollRecord.decode(s.enrollRecord!!.hexToByteArray()).link.generation.toLong())
            s.selfCheck == SelfCheck.SUBSTITUTED.name -> EnrollmentStatus.Paused(PauseReason.SUBSTITUTED)
            s.selfCheck != null && now() - (s.enrolledAtMillis ?: 0) > 2 * Rules.DAY_MILLIS ->
                EnrollmentStatus.Paused(if (s.selfCheck == SelfCheck.MISSING.name) PauseReason.MISSING else PauseReason.STALE_GENERATION)
            else -> EnrollmentStatus.AwaitingDirectory(s.enrolledAtMillis ?: 0)
        }
        val evaluated = s.plan.outputs.keys.count { it != s.ownE164 }
        val discovery = DiscoveryStatus(
            evaluated = evaluated,
            pending = s.plan.pending.count { it != s.ownE164 },
            quotaRemainingToday = s.plan.quotaRemaining.takeIf { s.plan.quotaDay == today },
            quotaResetsAtMillis = nextUtcDay(),
            tokensRemaining = s.tokens.size,
            phoneMetadataMismatch = s.phoneMetadataMismatch,
            lastRoundDay = s.lastRoundDay,
        )
        val contacts = s.contacts.mapValues { (_, numbers) ->
            ContactDiscovery(numbers.mapNotNull { n -> s.matchIds[n]?.let { Match(it, statusOf(s, n)) } })
        }
        val attention = (s.attention + if (unopenable) setOf(ActionRequired.RESET_REQUIRED) else emptySet()).toList()
        return McdState(enrollment, discovery, contacts, attention, protection, testCadence(s) != null)
    }

    /** [McdConfig.cadence], when it applies: a debug build verified on one of its numbers. */
    private fun testCadence(s: Persisted): Cadence? =
        config.cadence?.takeIf { debugBuild && s.ownE164 != null && s.ownE164 in it.testNumbers }

    /** The cadence in force: [testCadence], else the daily one. */
    private fun cadence(s: Persisted): Cadence = testCadence(s) ?: daily

    private fun IntroRecord.timing() = IntroTiming(dueAtMillis, lookedUpAtMillis, lastStepDay, lastStepAtMillis)

    private fun IntroRecord.gatedOn(day: Long) = IntroRecord(
        peerPubkey, peerGeneration, IntroductionState(notBeforeDay = day.toUInt()), createdSession, dueAtMillis,
        lastStepDay, lastStepAtMillis, lookedUpAtMillis, unavailable, notACard,
    )

    private fun statusOf(s: Persisted, e164: String): ContactStatus {
        val rec = s.introductions[e164]
        if (rec != null) {
            val st = rec.state
            if (rec.unavailable || rec.notACard) return ContactStatus.Unavailable
            st.peerValue?.let { v -> CardCodec.decode(v)?.let { return ContactStatus.Connected(it, st.status == IntroductionState.Status.LEFT) } }
            return when {
                st.status == IntroductionState.Status.GAVE_UP -> ContactStatus.NoAnswer
                st.status == IntroductionState.Status.ACTIVE && st.firstDepositDay != null -> ContactStatus.Introducing(st.firstDepositDay!!.toLong())
                else -> ContactStatus.OnNodle
            }
        }
        return when (s.lookups[e164]) {
            LookupStatus.RESOLVED.name -> ContactStatus.OnNodle
            LookupStatus.NOT_MEMBER.name -> ContactStatus.NotOnNodle
            LookupStatus.UNRESOLVABLE.name -> ContactStatus.Unavailable
            else -> ContactStatus.Checking
        }
    }

    private fun contactIdsOf(s: Persisted, e164: String): List<String> = s.contacts.filterValues { e164 in it }.keys.toList()

    private fun artifacts(): ArtifactSource = when (config.artifactLayout) {
        ArtifactLayout.BUCKET -> BucketArtifactSource(config.artifactsUrl, identified)
        ArtifactLayout.BUILD_DIRECTORY -> HttpArtifactSource(config.artifactsUrl, identified)
    }

    private fun now(): Long = providers.clock.nowMillis()

    private fun today(): Long = now() / Rules.DAY_MILLIS

    private fun nextUtcDay(): Long = (today() + 1) * Rules.DAY_MILLIS

    private fun randomId(): String = ByteArray(16).also(random::nextBytes).toHexString()

    private suspend fun <T> op(allowedWhenDamaged: Boolean = false, block: suspend () -> T): T = withContext(Dispatchers.IO) {
        mutex.withLock {
            if (unopenable && !allowedWhenDamaged) throw McdClientException(Reason.RESET_REQUIRED)
            try {
                block()
            } finally {
                working = null
            }
        }
    }

    private class Tally {
        var evaluated = 0
        var newMatches = 0
        var synced = 0
        var connected = 0
        var left = 0
        var lost = 0
        var deferred = 0
        var drops = 0

        fun summary() = RoundSummary(evaluated, newMatches, synced, connected, left, lost, deferred, drops)
    }

    /** Keeps the manifest bytes it verified, for the next chain check. */
    private class KeepingSource(private val inner: ArtifactSource) : ArtifactSource {
        var manifestBytes: ByteArray? = null

        override fun manifest() = inner.manifest().also { manifestBytes = it }
        override fun filterPartition(index: Int, sha256: ByteArray) = inner.filterPartition(index, sha256)
        override fun keyTablePartition(index: Int, sha256: ByteArray) = inner.keyTablePartition(index, sha256)
    }

    public companion object {
        public const val DIRECTORY_AUDIENCE: String = "mcd-directory"

        /**
         * Minted once per issuer key, independent of how many syncs run, so the issuer cannot read
         * this client's workload. The same on every platform, so it cannot tell them apart either.
         */
        public const val TOKENS_PER_EPOCH: Int = 512

        /** [debugBuild]: the app is debuggable. Only then can a non-default [McdConfig.cadence] apply. */
        public fun create(config: McdConfig, providers: McdProviders, debugBuild: Boolean = false): McdClient =
            McdClient(config, providers, SecureRandom(), PrivacyPassMinter(providers.identifiedHttp ?: UrlConnectionTransport(), config), null, debugBuild)
    }
}

/** Privacy Pass issuance for the current issuer key, one request at a time. */
internal interface TokenMinter {
    /** The `not-before` of the issuer key tokens are minted under now. */
    fun currentKey(bearer: String): Long

    /** [count] tokens under [key] in one request. Throws [AllotmentExceededException]. */
    fun issue(bearer: String, key: Long, count: Int): List<ByteArray>
}

internal class PrivacyPassMinter(private val http: HttpTransport, private val config: McdConfig) : TokenMinter {
    private var directory: com.nodle.mcd.privacypass.IssuerDirectory? = null

    private fun issuer(bearer: String) = PrivacyPassIssuer(
        http, { bearer }, config.trustRelayUrl, TokenChallenge(config.issuerName, config.originInfo),
        allowInsecureHttp = config.allowInsecureHttp && config.trustRelayUrl.startsWith("http://"),
    )

    override fun currentKey(bearer: String): Long = issuer(bearer).directory().also { directory = it }.current().notBefore

    override fun issue(bearer: String, key: Long, count: Int): List<ByteArray> {
        val d = directory ?: issuer(bearer).directory().also { directory = it }
        val k = d.keys.singleOrNull { it.notBefore == key } ?: throw com.nodle.mcd.privacypass.PrivacyPassException("issuer key changed")
        return issuer(bearer).issue(d, count, k)
    }
}
