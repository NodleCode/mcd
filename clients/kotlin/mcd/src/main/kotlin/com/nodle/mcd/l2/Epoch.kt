package com.nodle.mcd.l2

/** Re-assertion epoch checks (docs/02 section 8). */
public object Epoch {
    public const val MAX_DAYS_BEHIND: Long = 21
    public const val MAX_DAYS_AHEAD: Long = 1

    /** Whole UTC days since 1970-01-01: `floor(unix_seconds / 86400)`. */
    public fun dayOf(unixSeconds: Long): UInt {
        require(unixSeconds >= 0)
        return (unixSeconds / 86_400).toUInt()
    }

    public enum class Check { ACCEPTED, TOO_OLD, TOO_NEW, ROLLBACK }

    /**
     * Judges [day] against the receiver's [today] and the highest day already accepted from this
     * peer at this index. An equal day is accepted: it is how a same-day `ack` arrives.
     */
    public fun check(day: UInt, today: UInt, highestAccepted: UInt?): Check {
        val behind = today.toLong() - day.toLong()
        return when {
            behind > MAX_DAYS_BEHIND -> Check.TOO_OLD
            -behind > MAX_DAYS_AHEAD -> Check.TOO_NEW
            highestAccepted != null && day < highestAccepted -> Check.ROLLBACK
            else -> Check.ACCEPTED
        }
    }
}
