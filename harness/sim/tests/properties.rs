//! The CI-sized run, and the protocol properties it must show.

use mcd_sim::population::Tier;
use mcd_sim::{Config, LeaveRule, run};

#[test]
fn test_ci_run_holds_every_property() {
    let r = run(&Config::ci()).unwrap();
    assert!(r.violations.is_empty(), "{r}");
    // Every scenario the assertions cover actually occurred.
    assert!(r.matched_pairs > 100, "{r}");
    assert!(r.removed_pairs > 0, "{r}");
    assert!(r.one_sided > 0 && r.gave_up == r.one_sided, "{r}");
    assert!(r.l1.not_member > 0, "{r}");
    assert_eq!(r.pending_pairs, 0);
    assert_eq!(r.matched_pairs + r.removed_pairs, r.mutual_pairs);
    // About three sync cadences after the second deposit (architecture section 5.2).
    assert!(*r.days_to_leave.last().unwrap() <= 4, "{r}");
    assert_eq!(
        (
            r.failed_opens,
            r.skipped_envelopes,
            r.rejected_days,
            r.rejected_requests
        ),
        (0, 0, 0, 0)
    );
    // After the 90-day cap nothing is left in the store.
    assert_eq!(r.days.last().unwrap().records, 0);
    // Every tier's discovery takes ceil((book + 1) / limit) days.
    for t in &r.tiers {
        assert!(t.users > 0);
        let want = t.max_elements.div_ceil(t.tier.daily_limit()) as u32;
        assert_eq!(t.max_days, want, "{:?}", t.tier);
    }
    let unattested = r.tiers.iter().find(|t| t.tier == Tier::Unattested).unwrap();
    assert!(unattested.max_days > 1);
}

#[test]
fn test_runs_are_deterministic_from_the_seed() {
    let mut c = Config::ci();
    c.shape.users = 40;
    c.days = 12;
    assert_eq!(run(&c).unwrap(), run(&c).unwrap());
    let a = run(&c).unwrap();
    c.seed = 2;
    assert_ne!(a, run(&c).unwrap());
}

#[test]
fn test_leaving_on_any_ack_strands_matched_peers() {
    let mut c = Config::ci();
    c.days = 20;
    c.removal = 0.0;
    c.leave_rule = LeaveRule::AnyAck;
    let r = run(&c).unwrap();
    assert!(!r.violations.is_empty());
    assert!(
        r.violations
            .first
            .iter()
            .all(|v| v.ends_with("matched but did not leave")),
        "{r}"
    );
}

#[test]
fn test_a_short_run_leaves_late_pairs_pending() {
    let mut c = Config::ci();
    c.shape.users = 40;
    c.shape.tier_weights = [1, 0, 0, 0];
    c.days = 5;
    let r = run(&c).unwrap();
    assert!(r.violations.is_empty(), "{r}");
    assert!(r.pending_pairs > 0);
    assert!(r.days.last().unwrap().records > 0);
}

#[test]
fn test_a_removal_after_the_last_day_is_pending() {
    let mut c = Config::ci();
    c.shape.users = 40;
    c.shape.tier_weights = [1, 0, 0, 0];
    c.removal = 1.0;
    // Removals fall on the remover's ready day plus one, so day 2 at the earliest.
    c.days = 2;
    let r = run(&c).unwrap();
    assert!(r.violations.is_empty(), "{r}");
    assert_eq!(r.removed_pairs, 0);
    assert!(r.pending_pairs > 0);
}

#[test]
fn test_sides_ready_90_days_apart_miss_at_the_cap() {
    // Two unattested users with long books, one listing the other late enough that the earlier
    // side gives up first. Seed 21 is one such draw.
    let mut c = Config::ci();
    c.seed = 21;
    c.shape.users = 2;
    c.shape.contacts = 1;
    c.shape.mutual = 1.0;
    c.shape.unregistered = 600;
    c.shape.tier_weights = [1, 0, 0, 0];
    c.removal = 0.0;
    c.days = 200;
    let r = run(&c).unwrap();
    assert!(r.violations.is_empty(), "{r}");
    assert_eq!((r.mutual_pairs, r.capped_pairs, r.matched_pairs), (1, 1, 0));
}
