//! Fault injection: only an expiry, a flush or a lost response
//! strands a D4 peer, and none of them lets a one-sided contact match.
//!
//! Each run is CI-sized and seeded. Device and strong users resolve their books on day 0, so every
//! introduction starts on day 1 and a stranded side reaches the 90-day cap inside 100 days.

use mcd_sim::report::{Cause, FaultStats};
use mcd_sim::{Config, LeaveRule, Report, run};

fn faulty(edit: impl FnOnce(&mut Config)) -> Report {
    let mut c = Config::ci();
    c.shape.tier_weights = [0, 0, 1, 1];
    c.removal = 0.0;
    edit(&mut c);
    let r = run(&c).unwrap();
    assert!(r.violations.is_empty(), "{r}");
    assert!(r.faults.configured);
    r
}

/// Stranded pairs, per cause in `Cause::ALL` order.
fn stranded(f: &FaultStats) -> [usize; 3] {
    f.stranded.map(|s| s.pairs)
}

/// Every stranded side holds the leaver's envelope (a violation otherwise) and has either dropped
/// at the cap or is still inside it.
fn assert_stranded_sides_accounted(r: &Report) {
    let f = &r.faults;
    assert_eq!(
        f.stranded_gave_up + f.stranded_asserting,
        f.stranded_pairs()
    );
    assert_eq!(
        f.stranded_by_branch.iter().sum::<usize>(),
        f.stranded_pairs()
    );
}

#[test]
fn test_no_faults_strand_nothing() {
    let r = run(&Config::ci()).unwrap();
    assert!(r.violations.is_empty(), "{r}");
    assert_eq!(r.faults, FaultStats::default());
    assert!(!r.to_string().contains("Faults:"));
}

#[test]
fn test_missed_days_under_the_ttl_never_strand() {
    // Default tiers and removals: gaps of up to five days, everywhere in the run.
    let r = faulty(|c| {
        *c = Config::ci();
        c.faults.skip = 0.5;
    });
    assert!(r.faults.missed_days > 1_000, "{r}");
    assert_eq!(r.faults.expiries, 0, "{r}");
    assert_eq!(r.faults.stranded_pairs() + r.faults.stuck_pairs(), 0, "{r}");
    assert!(r.removed_pairs > 0 && r.matched_pairs > 100, "{r}");
    // They only make the match slower.
    assert!(*r.days_to_leave.last().unwrap() > 4, "{r}");
}

#[test]
fn test_outages_strand_only_through_expiry() {
    let r = faulty(|c| c.faults.outage = 0.03);
    assert!(r.faults.expiries > 0, "{r}");
    let [expiry, flush, lost] = stranded(&r.faults);
    assert!(expiry > 0 && flush == 0 && lost == 0, "{r}");
    assert_eq!(r.faults.stuck_pairs(), 0, "{r}");
    assert!(r.faults.stranded[Cause::Expiry as usize].tokens > 0, "{r}");
    assert!(r.faults.stranded_gave_up > 0, "{r}");
    assert_stranded_sides_accounted(&r);
}

#[test]
fn test_a_flush_mid_introduction_strands_only_through_the_flush() {
    let r = faulty(|c| c.faults.flush_days = [3, 4, 5].into());
    assert_eq!(r.faults.flushes, 3);
    assert_eq!(r.faults.expiries, 0, "{r}");
    let [expiry, flush, lost] = stranded(&r.faults);
    assert!(expiry == 0 && flush > 0 && lost == 0, "{r}");
    // Both branches strand: the first when the leaver's record was flushed before the peer
    // wrote, the second when the peer's was flushed and the leaver read the empty side.
    assert!(r.faults.stranded_by_branch.iter().all(|&n| n > 0), "{r}");
    // Every stranded side re-asserts until the cap, and then drops.
    assert_eq!(r.faults.stranded_gave_up, flush, "{r}");
    assert!(r.faults.stranded[Cause::Flush as usize].tokens > 80 * flush as u64);
    assert_eq!(r.days.last().unwrap().records, 0);
    assert_stranded_sides_accounted(&r);
}

#[test]
fn test_lost_responses_strand_and_stick_only_through_the_loss() {
    let r = faulty(|c| c.faults.lost = 0.05);
    assert!(r.faults.lost_responses > 0);
    let [expiry, flush, lost] = stranded(&r.faults);
    assert!(expiry == 0 && flush == 0 && lost > 0, "{r}");
    // A lost response is the one fault that can also leave both sides holding each other's ack
    // with neither able to leave.
    let stuck = r.faults.stuck.map(|s| s.pairs);
    assert!(stuck[0] == 0 && stuck[1] == 0 && stuck[2] > 0, "{r}");
    assert_stranded_sides_accounted(&r);
}

#[test]
fn test_no_fault_lets_a_one_sided_contact_match() {
    let mut c = Config::ci();
    c.faults.skip = 0.2;
    c.faults.outage = 0.03;
    c.faults.flush_days = [2, 9, 40].into();
    c.faults.lost = 0.05;
    let r = run(&c).unwrap();
    // A one-sided contact that opened an envelope is a violation.
    assert!(r.violations.is_empty(), "{r}");
    assert!(r.one_sided > 0 && r.removed_pairs > 0, "{r}");
    assert!(stranded(&r.faults).iter().all(|&n| n > 0), "{r}");
    assert_stranded_sides_accounted(&r);
    assert_eq!(r, run(&c).unwrap());
}

#[test]
fn test_a_fault_outside_the_window_excuses_no_stranding() {
    // Leaving on any ack strands peers within days of the introduction. A flush long after it is
    // outside every attribution window, so those strands stay violations.
    let mut c = Config::ci();
    c.days = 60;
    c.removal = 0.0;
    c.leave_rule = LeaveRule::AnyAck;
    c.faults.flush_days = [50].into();
    let r = run(&c).unwrap();
    assert!(!r.violations.is_empty());
    assert_eq!(r.faults.stranded_pairs(), 0, "{r}");
    assert!(
        r.violations
            .first
            .iter()
            .all(|v| v.ends_with("matched but did not leave")),
        "{r}"
    );
}

#[test]
fn test_losing_every_response_misses_every_pair_at_the_cap() {
    // Both sides re-assert daily and never see the other, so the cap fires with no expiry.
    let r = faulty(|c| c.faults.lost = 1.0);
    assert_eq!(r.faults.expiries, 0, "{r}");
    assert_eq!(r.capped_pairs, r.mutual_pairs, "{r}");
    assert_eq!(r.matched_pairs, 0, "{r}");
}

#[test]
fn test_an_outage_past_the_horizon_keeps_the_client_offline() {
    let r = faulty(|c| {
        c.days = 5;
        c.faults.outage = 1.0;
        c.faults.outage_days = u32::MAX;
    });
    // Every client syncs on day 0 and never again.
    assert_eq!(r.faults.missed_days, 4 * r.users as u64, "{r}");
}
