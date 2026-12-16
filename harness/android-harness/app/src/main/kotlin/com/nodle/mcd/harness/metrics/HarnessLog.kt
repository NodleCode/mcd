package com.nodle.mcd.harness.metrics

import com.nodle.mcd.client.McdClientException
import com.nodle.mcd.client.McdEvent
import java.time.Instant
import java.time.temporal.ChronoUnit

/**
 * The harness's only log: an in-memory ring shown on screen. It never reaches logcat, a crash
 * report or analytics. Its API takes a fixed [Event] and numbers, so no phone number, key, token,
 * nonce or `idx` can be passed to it (AGENTS.md "Never log").
 */
object HarnessLog {
    enum class Event(val text: String) {
        OPTED_IN("opt-in finished"),
        REROOTED("re-rooted"),
        DELETED("deleted my data"),
        RESET("local records reset"),
        TEST_TIMING_OFF("test timing does not apply: round loop off"),
        PHONE_VERIFIED("phone verified again"),
        DEVICES_REVOKED("other wallets on this number revoked"),
        PROTECTION("storage protection changed: 0 background, 1 locked"),
        SEED_KEPT("seed kept across launches"),
        SEED_MISSING("no seed stored"),
        MATCHES_FOUND("matches found"),
        CONNECTED("introduction opened: a card arrived"),
        QUOTA_SPENT("today's quota is spent, pending"),
        TOKENS_EXHAUSTED("no valid token left: steps deferred"),
        RATE_LIMITED("rate limited, operation"),
        ACTION_NEEDED("action needed, code"),
        ROUND("round: evaluated, new matches, synced, connected, left, lost, deferred, drops"),
        SCHEDULED("daily round scheduled"),
        FAILED("failed with HTTP status"),
        FAILED_LOCAL("failed"),
    }

    /** A client event, as counts and codes only: no number, card, id or token. */
    fun event(e: McdEvent) {
        when (e) {
            is McdEvent.MatchesFound -> log(Event.MATCHES_FOUND, e.matches.size.toLong())
            is McdEvent.Connected -> log(Event.CONNECTED)
            is McdEvent.QuotaExhausted -> log(Event.QUOTA_SPENT, e.pending.toLong())
            is McdEvent.TokensExhausted -> log(Event.TOKENS_EXHAUSTED, e.deferred.toLong())
            is McdEvent.RateLimited -> log(Event.RATE_LIMITED, e.operation.ordinal.toLong())
            is McdEvent.ActionNeeded -> log(Event.ACTION_NEEDED, e.action.ordinal.toLong())
            is McdEvent.RoundCompleted -> with(e.summary) {
                log(Event.ROUND, evaluated.toLong(), newMatches.toLong(), synced.toLong(), connected.toLong(), left.toLong(), lost.toLong(), deferred.toLong(), drops.toLong())
            }
        }
    }

    private const val MAX = 200
    private val lines = ArrayDeque<String>()

    @Synchronized
    fun log(event: Event, vararg values: Long) {
        val v = if (values.isEmpty()) "" else " " + values.joinToString(" ")
        lines.addLast("${Instant.now().truncatedTo(ChronoUnit.SECONDS)} ${event.text}$v")
        while (lines.size > MAX) lines.removeFirst()
    }

    /** A failure, by exception class and fixed reason code only: free text could carry what a server shaped. */
    fun failure(t: Throwable) {
        val status = (t as? com.nodle.mcd.http.HttpException)?.status
        if (status != null) log(Event.FAILED, status.toLong()) else log(Event.FAILED_LOCAL)
        val reason = (t as? McdClientException)?.reason?.name?.let { " $it" }.orEmpty()
        synchronized(this) { lines.addLast("  ${t.javaClass.simpleName}$reason") }
    }

    @Synchronized
    fun snapshot(): List<String> = lines.toList()
}

/**
 * The stack doc section 8 numbers, measured on this device: durations in milliseconds, octets and
 * counts. Kept in memory and shown on screen; nothing leaves the device.
 */
object Measurements {
    private val values = LinkedHashMap<String, String>()

    @Synchronized
    fun record(name: String, value: String) {
        values[name] = value
    }

    inline fun <T> timed(name: String, per: Int = 1, block: () -> T): T {
        val start = System.nanoTime()
        val r = block()
        val ms = (System.nanoTime() - start) / 1e6
        record(
            name,
            if (per > 1) String.format(java.util.Locale.ROOT, "%.1f ms total, %.3f ms each over %d", ms, ms / per, per)
            else String.format(java.util.Locale.ROOT, "%.1f ms", ms),
        )
        return r
    }

    @Synchronized
    fun snapshot(): Map<String, String> = LinkedHashMap(values)
}
