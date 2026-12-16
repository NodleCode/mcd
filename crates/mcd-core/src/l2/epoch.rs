//! Re-assertion epoch checks (spec section 8).

/// An envelope more than this many days behind the receiver completes no introduction.
pub const MAX_DAYS_BEHIND: i64 = 21;
/// An envelope more than this many days ahead of the receiver completes no introduction.
pub const MAX_DAYS_AHEAD: i64 = 1;

/// Whole UTC days since 1970-01-01: `floor(unix_seconds / 86400)`.
pub fn day_of(unix_seconds: u64) -> u32 {
    // u64 seconds / 86400 stays below 2^32 until the year 11,761,191.
    (unix_seconds / 86_400) as u32
}

/// Whether an opened envelope's `day` counts toward an introduction.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DayCheck {
    Accepted,
    /// More than 21 days behind the receiver's day.
    TooOld,
    /// More than one day ahead of the receiver's day.
    TooNew,
    /// Lower than a `day` already accepted from this peer at this index.
    Rollback,
}

/// Judges `day` against the receiver's `today` and the highest `day` already accepted at this
/// index. An equal `day` is accepted: it is how a same-day `ack` arrives.
pub fn check_day(day: u32, today: u32, highest_accepted: Option<u32>) -> DayCheck {
    let behind = i64::from(today) - i64::from(day);
    if behind > MAX_DAYS_BEHIND {
        DayCheck::TooOld
    } else if -behind > MAX_DAYS_AHEAD {
        DayCheck::TooNew
    } else if highest_accepted.is_some_and(|h| day < h) {
        DayCheck::Rollback
    } else {
        DayCheck::Accepted
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_window_edges() {
        let t = 20_417;
        assert_eq!(check_day(t - 21, t, None), DayCheck::Accepted);
        assert_eq!(check_day(t - 22, t, None), DayCheck::TooOld);
        assert_eq!(check_day(t + 1, t, None), DayCheck::Accepted);
        assert_eq!(check_day(t + 2, t, None), DayCheck::TooNew);
        assert_eq!(check_day(t, t, Some(t)), DayCheck::Accepted);
        assert_eq!(check_day(t - 1, t, Some(t)), DayCheck::Rollback);
        assert_eq!(check_day(0, u32::MAX, None), DayCheck::TooOld);
        assert_eq!(check_day(u32::MAX, 0, None), DayCheck::TooNew);
    }

    #[test]
    fn test_day_of() {
        assert_eq!(day_of(0), 0);
        assert_eq!(day_of(86_399), 0);
        assert_eq!(day_of(86_400), 1);
    }
}
