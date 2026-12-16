package com.nodle.mcd.testing

import com.nodle.mcd.client.Cadence
import com.nodle.mcd.client.IntroTiming

/**
 * A faster [Cadence] for end-to-end tests on production, so two phones go from opt-in to connected
 * and left in minutes. Add this module with `debugImplementation` only: it must never ship in a
 * release app. Even when present, the client applies it only in a debug build whose verified own
 * number is in [testNumbers], the Firebase test numbers reserved for app testing.
 *
 * While it applies, a new introduction may be stepped [firstSyncDelayMillis] after its lookup, but
 * still never in the session that created it, and each introduction takes one step per
 * [stepIntervalMillis] instead of one per UTC day.
 */
public class TestTiming(
    override val testNumbers: Set<String>,
    public val stepIntervalMillis: Long = 30_000,
    public val firstSyncDelayMillis: Long = 0,
) : Cadence {
    init {
        require(stepIntervalMillis > 0 && firstSyncDelayMillis >= 0)
    }

    override fun isDue(intro: IntroTiming, nowMillis: Long): Boolean {
        // Counted from the lookup when known, else the normal deadline.
        val first = intro.lookedUpAtMillis?.let { it + firstSyncDelayMillis } ?: intro.dueAtMillis
        return nowMillis >= first && (intro.lastStepAtMillis?.let { nowMillis - it >= stepIntervalMillis } ?: true)
    }

    override fun nextRoundAtMillis(nowMillis: Long): Long = nowMillis + stepIntervalMillis
}
