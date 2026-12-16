//! The opt-in clients: `--leave-rule wait` and `--retry`, measured
//! against the default `first` client on the fault model of `tests/faults.rs`.
//!
//! Each run is CI-sized and seeded, with device and strong users only and no removals, so every
//! introduction starts on day 1.

use mcd_sim::report::Cause;
use mcd_sim::{Config, LeaveRule, Report, run};

fn variant(rule: LeaveRule, retry: bool, edit: impl FnOnce(&mut Config)) -> Report {
    let mut c = Config::ci();
    c.shape.tier_weights = [0, 0, 1, 1];
    c.removal = 0.0;
    c.leave_rule = rule;
    c.retry = retry;
    edit(&mut c);
    let r = run(&c).unwrap();
    assert!(r.violations.is_empty(), "{r}");
    r
}

fn tokens_per_match(r: &Report) -> f64 {
    r.match_tokens as f64 / r.days_to_leave.len() as f64
}

fn median(r: &Report) -> u32 {
    r.days_to_leave[r.days_to_leave.len() / 2]
}

#[test]
fn test_wait_costs_about_one_sync_per_side_and_two_days_on_healthy_pairs() {
    let first = variant(LeaveRule::FirstAck, false, |_| {});
    let wait = variant(LeaveRule::Wait, false, |_| {});
    assert_eq!(wait.matched_pairs, wait.mutual_pairs);
    assert_eq!(wait.days_to_leave.len(), wait.matched_pairs);
    let extra = tokens_per_match(&wait) - tokens_per_match(&first);
    assert!((2.0..3.5).contains(&extra), "{extra}");
    assert_eq!(median(&wait), median(&first) + 2);
    assert!(*wait.days_to_leave.last().unwrap() <= 6, "{wait}");
    assert_eq!(wait.days.last().unwrap().records, 0);
}

#[test]
fn test_wait_cuts_flush_strands_but_does_not_end_them() {
    let edit = |c: &mut Config| c.faults.flush_days = [3, 4, 5].into();
    let first = variant(LeaveRule::FirstAck, false, edit);
    let wait = variant(LeaveRule::Wait, false, edit);
    let flush = |r: &Report| r.faults.stranded[Cause::Flush as usize];
    // Three flushes on consecutive days can still defeat both of the peer's reads.
    assert!(flush(&wait).pairs > 0, "{wait}");
    assert!(flush(&wait).pairs * 4 < flush(&first).pairs * 3, "{wait}");
    assert!(flush(&wait).tokens < flush(&first).tokens);
    assert_eq!(wait.faults.stranded_pairs(), flush(&wait).pairs);
}

#[test]
fn test_wait_does_not_cover_an_outage_past_the_ttl() {
    let edit = |c: &mut Config| c.faults.outage = 0.03;
    let first = variant(LeaveRule::FirstAck, false, edit);
    let wait = variant(LeaveRule::Wait, false, edit);
    let expiry = |r: &Report| r.faults.stranded[Cause::Expiry as usize].pairs;
    // An expired peer looks gone on every sync until it returns, so two empty reads prove nothing
    // more than one.
    assert!(
        expiry(&wait) > 0 && expiry(&wait) + 5 >= expiry(&first),
        "{wait}"
    );
    assert_eq!(wait.faults.stranded_by_branch[0], 0, "{wait}");
}

#[test]
fn test_wait_ends_the_stuck_deadlock() {
    let edit = |c: &mut Config| c.faults.lost = 0.05;
    let first = variant(LeaveRule::FirstAck, false, edit);
    let wait = variant(LeaveRule::Wait, false, edit);
    assert!(first.faults.stuck_pairs() > 0, "{first}");
    // A side that missed the first sighting still leaves once the peer writes again.
    assert_eq!(wait.faults.stuck_pairs(), 0, "{wait}");
    assert!(wait.faults.stranded_pairs() < first.faults.stranded_pairs());
}

#[test]
fn test_retry_changes_nothing_without_a_lost_response() {
    for edit in [
        (|_: &mut Config| {}) as fn(&mut Config),
        |c| c.faults.flush_days = [3, 4, 5].into(),
        |c| c.faults.outage = 0.03,
    ] {
        let plain = variant(LeaveRule::FirstAck, false, edit);
        let retry = variant(LeaveRule::FirstAck, true, edit);
        assert_eq!(plain, retry);
        assert_eq!(retry.faults.retries, 0);
    }
}

#[test]
fn test_retry_clears_lost_response_strands_and_stuck_pairs() {
    let edit = |c: &mut Config| c.faults.lost = 0.01;
    let first = variant(LeaveRule::FirstAck, false, edit);
    let retry = variant(LeaveRule::FirstAck, true, edit);
    assert!(first.faults.stranded_pairs() + first.faults.stuck_pairs() > 0);
    assert!(retry.faults.retries > 0);
    assert_eq!(
        retry.faults.stranded_pairs() + retry.faults.stuck_pairs(),
        0,
        "{retry}"
    );
    // A retry costs a token only when a response was lost.
    assert!(retry.faults.retries <= retry.faults.lost_responses);
    assert!(tokens_per_match(&retry) < tokens_per_match(&first) + 0.1);
    assert!(retry.to_string().contains("retried"));
}

#[test]
fn test_wait_with_retry_settles_every_pair_under_loss() {
    let r = variant(LeaveRule::Wait, true, |c| c.faults.lost = 0.05);
    assert!(r.faults.retries > 0);
    assert_eq!(r.faults.stranded_pairs() + r.faults.stuck_pairs(), 0, "{r}");
    assert_eq!(r.matched_pairs, r.mutual_pairs);
}

#[test]
fn test_a_short_run_leaves_healthy_wait_pairs_pending() {
    // Wait pairs leave up to six days after the second side is ready, so a run that ends before
    // then must call them pending. A healthy pair judged early has one side gone and counts as
    // matched without having left.
    // Seed 1 at seven days has such a pair.
    for days in 2..=9 {
        let r = variant(LeaveRule::Wait, false, |c| c.days = days);
        assert_eq!(
            r.matched_pairs + r.pending_pairs,
            r.mutual_pairs,
            "{days}: {r}"
        );
        assert_eq!(r.days_to_leave.len(), r.matched_pairs, "{days}: {r}");
    }
}

#[test]
fn test_retry_under_flush_and_loss_stays_attributable() {
    // A retry shares its sync's second, so every flush falls before both or after both.
    let r = variant(LeaveRule::Wait, true, |c| {
        c.faults.flush_days = [3, 4, 5].into();
        c.faults.lost = 0.05;
    });
    assert!(r.faults.retries > 0 && r.faults.flushes == 3);
    assert_eq!(r.faults.stuck_pairs(), 0, "{r}");
}
