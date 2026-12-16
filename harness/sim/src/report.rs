//! What a run measured, and what it found wrong. Counts only: no number, key or `idx` reaches the
//! report (AGENTS.md "Never log").

use core::fmt;

use crate::population::Tier;

/// Violations kept verbatim. The rest are counted.
const KEPT: usize = 20;

/// Protocol properties that failed. A clean run has none.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Violations {
    pub count: usize,
    pub first: Vec<String>,
}

impl Violations {
    pub fn push(&mut self, what: String) {
        self.count += 1;
        if self.first.len() < KEPT {
            self.first.push(what);
        }
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }
}

/// L1 discovery across every client.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct L1Stats {
    pub log2_m: u8,
    /// OPRF elements evaluated, self-checks included.
    pub elements: u64,
    pub resolved: u64,
    pub not_member: u64,
    /// Filter members with no record that opens (architecture section 4.4).
    pub unresolvable: u64,
}

/// OPRF cost per user in one tier, against its daily limit (architecture section 8.1).
#[derive(Debug, Clone, PartialEq)]
pub struct TierStats {
    pub tier: Tier,
    pub users: usize,
    pub mean_elements: f64,
    pub max_elements: usize,
    /// Days to evaluate the whole book plus the self-check at the tier's daily limit.
    pub mean_days: f64,
    pub max_days: u32,
}

/// The store and the traffic at the end of one simulated day.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DayStats {
    pub day: u32,
    pub records: usize,
    pub indexes: usize,
    pub syncs: u64,
    pub drops: u64,
}

/// An event that can break the inference behind D4's first leave branch (architecture section 5.2):
/// that the peer read our `ack` in the `sync` that wrote its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Cause {
    /// A record lived out `V1_TTL_SECS` without a `sync`.
    Expiry,
    /// `Rendezvous::flush` dropped every record.
    Flush,
    /// A `sync` committed and its response never reached the client.
    Lost,
}

impl Cause {
    pub const ALL: [Cause; 3] = [Cause::Expiry, Cause::Flush, Cause::Lost];

    pub fn name(self) -> &'static str {
        match self {
            Cause::Expiry => "expiry",
            Cause::Flush => "flush",
            Cause::Lost => "lost response",
        }
    }
}

/// Matched pairs that did not both leave, for one cause.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Unsettled {
    pub pairs: usize,
    /// `sync` requests, so Privacy Pass tokens, spent at those pairs' indexes for nothing: by a
    /// stranded side after its peer left, or by both stuck sides after each saw the other's `ack`.
    pub tokens: u64,
}

/// What the injected faults did. All zero, and not printed, in a run without faults.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FaultStats {
    pub configured: bool,
    /// Client-days without a `sync`.
    pub missed_days: u64,
    pub flushes: usize,
    pub lost_responses: u64,
    /// `--retry` syncs sent after a lost response.
    pub retries: u64,
    /// Records at a contact's index that lived out the TTL.
    pub expiries: u64,
    /// One side left and the other never saw its `ack`, indexed by [`Cause::ALL`]. A pair counts
    /// under the latest fault in the window from the leaver's first `ack` to its `drop`.
    pub stranded: [Unsettled; 3],
    /// Of the stranded pairs, how many the leaver left by D4's first branch (first sighting of the
    /// peer's `ack`) and by its second (an empty peer side after the `ack`).
    pub stranded_by_branch: [usize; 2],
    /// Stranded sides that reached the 90-day cap and dropped, and those still re-asserting.
    pub stranded_gave_up: usize,
    pub stranded_asserting: usize,
    /// Both sides opened the other's envelope and neither left, indexed by [`Cause::ALL`].
    pub stuck: [Unsettled; 3],
}

impl FaultStats {
    pub fn stranded_pairs(&self) -> usize {
        self.stranded.iter().map(|s| s.pairs).sum()
    }

    pub fn stuck_pairs(&self) -> usize {
        self.stuck.iter().map(|s| s.pairs).sum()
    }
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Report {
    pub users: usize,
    pub l1: L1Stats,
    pub tiers: Vec<TierStats>,
    /// Unordered pairs that list each other.
    pub mutual_pairs: usize,
    /// Directed contacts the other side does not list back.
    pub one_sided: usize,
    pub removed_pairs: usize,
    /// Mutual pairs where both sides opened the other's envelope.
    pub matched_pairs: usize,
    /// Mutual pairs too close to the end of the run to have settled, or whose scheduled removal
    /// falls after it.
    pub pending_pairs: usize,
    /// Mutual pairs whose sides became ready 90 or more days apart, so the earlier side's deposit
    /// hit the unrequited cap before the later side's first. Open question 4 retries them on the
    /// monthly re-check, which the sim does not model.
    pub capped_pairs: usize,
    /// One-sided deposits that reached the unrequited cap and dropped.
    pub gave_up: usize,
    /// One-sided deposits still stored at the end.
    pub unrequited_in_store: usize,
    /// Per matched pair: days from the second side's first possible deposit until both had left,
    /// sorted.
    pub days_to_leave: Vec<u32>,
    /// `sync` requests, so Privacy Pass tokens, both sides of those pairs spent at their index,
    /// retries included.
    pub match_tokens: u64,
    pub syncs_per_user: Vec<u64>,
    pub drops_per_user: Vec<u64>,
    pub days: Vec<DayStats>,
    pub failed_opens: u64,
    pub skipped_envelopes: u64,
    pub rejected_days: u64,
    pub rejected_requests: u64,
    pub faults: FaultStats,
    pub violations: Violations,
}

fn mean(v: &[u64]) -> f64 {
    v.iter().sum::<u64>() as f64 / v.len().max(1) as f64
}

impl Report {
    /// The most `sync` requests in any `window` consecutive days. Every `sync` redeems one Privacy
    /// Pass token, and the spent-token set keeps a nonce for two issuer epochs plus an hour
    /// (architecture section 9.1), so a 14-day window is a lower bound on its peak size: the
    /// extra hour adds that hour's redemptions on top.
    pub fn peak_syncs(&self, window: usize) -> u64 {
        let syncs: Vec<u64> = self.days.iter().map(|d| d.syncs).collect();
        syncs
            .windows(window.min(syncs.len()).max(1))
            .map(|w| w.iter().sum())
            .max()
            .unwrap_or(0)
    }

    pub fn peak_occupancy(&self) -> usize {
        self.days.iter().map(|d| d.records).max().unwrap_or(0)
    }
}

impl fmt::Display for Report {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self.users.max(1) as f64;
        writeln!(f, "users: {}", self.users)?;
        writeln!(
            f,
            "L1: log2_m {}, {} elements, {} resolved, {} not members, {} unresolvable",
            self.l1.log2_m,
            self.l1.elements,
            self.l1.resolved,
            self.l1.not_member,
            self.l1.unresolvable
        )?;
        writeln!(f, "\nOPRF elements per user against the daily tier limits:")?;
        writeln!(
            f,
            "| tier | users | limit | mean elements | max elements | mean days | max days |"
        )?;
        writeln!(f, "|---|---|---|---|---|---|---|")?;
        for t in &self.tiers {
            writeln!(
                f,
                "| {} | {} | {} | {:.1} | {} | {:.1} | {} |",
                t.tier.name(),
                t.users,
                t.tier.daily_limit(),
                t.mean_elements,
                t.max_elements,
                t.mean_days,
                t.max_days
            )?;
        }

        writeln!(f, "\nPairs:")?;
        writeln!(f, "- mutual: {}", self.mutual_pairs)?;
        writeln!(f, "- matched and left: {}", self.matched_pairs)?;
        writeln!(f, "- removed before the match: {}", self.removed_pairs)?;
        writeln!(f, "- still settling at the end: {}", self.pending_pairs)?;
        writeln!(
            f,
            "- missed at the 90-day cap, no re-check modelled: {}",
            self.capped_pairs
        )?;
        writeln!(f, "- one-sided contacts: {}", self.one_sided)?;
        writeln!(f, "- one-sided, gave up at the cap: {}", self.gave_up)?;
        writeln!(f, "- one-sided, still stored: {}", self.unrequited_in_store)?;
        if let (Some(lo), Some(hi)) = (self.days_to_leave.first(), self.days_to_leave.last()) {
            let med = self.days_to_leave[self.days_to_leave.len() / 2];
            writeln!(
                f,
                "- days from the second side's first deposit to both gone: min {lo}, median {med}, max {hi}"
            )?;
            writeln!(
                f,
                "- tokens per pair matched and left: {:.2}",
                self.match_tokens as f64 / self.days_to_leave.len() as f64
            )?;
        }

        let max_syncs = self.syncs_per_user.iter().max().copied().unwrap_or(0);
        let max_drops = self.drops_per_user.iter().max().copied().unwrap_or(0);
        let days = self.days.len().max(1) as f64;
        writeln!(f, "\nRequests per user over {} days:", self.days.len())?;
        writeln!(
            f,
            "- sync: mean {:.1}, max {max_syncs}, mean per day {:.2}",
            mean(&self.syncs_per_user),
            mean(&self.syncs_per_user) / days
        )?;
        writeln!(
            f,
            "- drop: mean {:.1}, max {max_drops}",
            mean(&self.drops_per_user)
        )?;
        writeln!(
            f,
            "- Privacy Pass tokens, busiest 7 days: {:.1} per user",
            self.peak_syncs(7) as f64 / n
        )?;
        writeln!(
            f,
            "- spent-token set, at least (busiest 14 days, before the extra hour): {} nonces",
            self.peak_syncs(14)
        )?;
        writeln!(
            f,
            "- failed opens {}, skipped envelopes {}, rejected epochs {}, rejected requests {}",
            self.failed_opens, self.skipped_envelopes, self.rejected_days, self.rejected_requests
        )?;

        writeln!(
            f,
            "\nStore occupancy (peak {} records):",
            self.peak_occupancy()
        )?;
        writeln!(f, "| day | records | indexes | syncs | drops |")?;
        writeln!(f, "|---|---|---|---|---|")?;
        let step = if self.days.len() > 30 { 7 } else { 1 };
        for (i, d) in self.days.iter().enumerate() {
            if i % step == 0 || i + 1 == self.days.len() {
                writeln!(
                    f,
                    "| {} | {} | {} | {} | {} |",
                    d.day, d.records, d.indexes, d.syncs, d.drops
                )?;
            }
        }

        if self.faults.configured {
            let x = &self.faults;
            writeln!(
                f,
                "\nFaults: {} missed client-days, {} flushes, {} lost responses ({} retried), {} \
                 expired records",
                x.missed_days, x.flushes, x.lost_responses, x.retries, x.expiries
            )?;
            writeln!(f, "| cause | stranded | tokens | stuck | tokens |")?;
            writeln!(f, "|---|---|---|---|---|")?;
            for (i, c) in Cause::ALL.iter().enumerate() {
                writeln!(
                    f,
                    "| {} | {} | {} | {} | {} |",
                    c.name(),
                    x.stranded[i].pairs,
                    x.stranded[i].tokens,
                    x.stuck[i].pairs,
                    x.stuck[i].tokens
                )?;
            }
            writeln!(
                f,
                "- stranded by branch 1 {}, by branch 2 {}; stranded side dropped at the cap {}, \
                 still re-asserting {}",
                x.stranded_by_branch[0],
                x.stranded_by_branch[1],
                x.stranded_gave_up,
                x.stranded_asserting
            )?;
        }

        if self.violations.is_empty() {
            write!(f, "\nAll protocol properties hold.")
        } else {
            writeln!(f, "\n{} violations:", self.violations.count)?;
            for v in &self.violations.first {
                writeln!(f, "- {v}")?;
            }
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_violations_keep_the_first_twenty() {
        let mut v = Violations::default();
        assert!(v.is_empty());
        for i in 0..25 {
            v.push(format!("v{i}"));
        }
        assert_eq!(v.count, 25);
        assert_eq!(v.first.len(), KEPT);
        let r = Report {
            violations: v,
            ..Report::default()
        };
        let s = r.to_string();
        assert!(s.contains("25 violations") && s.contains("- v19") && !s.contains("- v20"));
    }

    #[test]
    fn test_peak_syncs_slides_a_window() {
        let r = Report {
            days: [3, 1, 4, 1, 5]
                .iter()
                .enumerate()
                .map(|(i, &s)| DayStats {
                    day: i as u32,
                    syncs: s,
                    ..DayStats::default()
                })
                .collect(),
            ..Report::default()
        };
        assert_eq!(r.peak_syncs(2), 6);
        assert_eq!(r.peak_syncs(14), 14);
        assert_eq!(Report::default().peak_syncs(7), 0);
        assert_eq!(Report::default().peak_occupancy(), 0);
    }
}
