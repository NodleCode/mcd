//! Command line: flags over [`Config::ci`], run, report.

use crate::{Config, LeaveRule};

pub const USAGE: &str = "usage: mcd-sim [--seed N] [--users N] [--contacts N] [--mutual P] \
[--unregistered N] [--tiers W,W,W,W] [--removal P] [--days N] [--leave-rule first|any|wait] \
[--retry] [--skip P] [--outage P] [--outage-days N] [--flush D,D,...] [--lost P]

Defaults are the CI run. --tiers weights unattested, basic, device and strong users. Probabilities
are in [0, 1]. Faults are off by default: after each day it syncs, a client misses 1 to 5 days with
probability --skip, or --outage-days days (default 10) with probability --outage. --flush empties
the store on each listed day. --lost loses the response of a committed sync. --leave-rule wait
leaves only after two syncs that each show the peer read our ack or has gone. --retry sends one more
sync right after a lost response. The exit status is non-zero when a protocol property fails.";

fn number<T: core::str::FromStr>(flag: &str, v: &str) -> Result<T, String> {
    v.parse().map_err(|_| format!("{flag}: not a valid value"))
}

fn probability(flag: &str, v: &str) -> Result<f64, String> {
    let p: f64 = number(flag, v)?;
    if (0.0..=1.0).contains(&p) {
        Ok(p)
    } else {
        Err(format!("{flag}: not in [0, 1]"))
    }
}

/// Parses flags over the CI defaults.
pub fn parse_args(args: &[String]) -> Result<Config, String> {
    let mut c = Config::ci();
    let mut it = args.iter();
    while let Some(flag) = it.next() {
        if flag == "--help" || flag == "-h" {
            return Err(USAGE.into());
        }
        if flag == "--retry" {
            c.retry = true;
            continue;
        }
        let v = it
            .next()
            .ok_or_else(|| format!("{flag} needs a value\n\n{USAGE}"))?;
        match flag.as_str() {
            "--seed" => c.seed = number(flag, v)?,
            "--users" => c.shape.users = number(flag, v)?,
            "--contacts" => c.shape.contacts = number(flag, v)?,
            "--mutual" => c.shape.mutual = probability(flag, v)?,
            "--unregistered" => c.shape.unregistered = number(flag, v)?,
            "--removal" => c.removal = probability(flag, v)?,
            "--days" => c.days = number(flag, v)?,
            "--leave-rule" => {
                c.leave_rule = match v.as_str() {
                    "first" => LeaveRule::FirstAck,
                    "any" => LeaveRule::AnyAck,
                    "wait" => LeaveRule::Wait,
                    _ => return Err(format!("{flag}: expected first, any or wait")),
                }
            }
            "--skip" => c.faults.skip = probability(flag, v)?,
            "--outage" => c.faults.outage = probability(flag, v)?,
            "--outage-days" => c.faults.outage_days = number(flag, v)?,
            "--lost" => c.faults.lost = probability(flag, v)?,
            "--flush" => {
                c.faults.flush_days = v
                    .split(',')
                    .map(|x| number(flag, x))
                    .collect::<Result<_, _>>()?;
            }
            "--tiers" => {
                let w: Vec<u32> = v
                    .split(',')
                    .map(|x| number(flag, x))
                    .collect::<Result<_, _>>()?;
                c.shape.tier_weights = w
                    .try_into()
                    .map_err(|_| format!("{flag}: expected four weights"))?;
            }
            other => return Err(format!("unknown flag {other}\n\n{USAGE}")),
        }
    }
    Ok(c)
}

/// Parses, runs, and returns the report and whether every property held.
pub fn run(args: &[String]) -> Result<(crate::Report, bool), String> {
    let cfg = parse_args(args)?;
    let report = crate::run(&cfg).map_err(|e| e.to_string())?;
    let clean = report.violations.is_empty();
    Ok((report, clean))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(s: &str) -> Vec<String> {
        s.split_whitespace().map(String::from).collect()
    }

    #[test]
    fn test_flags_override_the_ci_defaults() {
        let c = parse_args(&args(
            "--seed 9 --users 30 --contacts 3 --mutual 0.5 --unregistered 1 --tiers 0,0,1,1 \
             --removal 0 --days 12 --leave-rule any --skip 0.1 --outage 0.02 --outage-days 8 \
             --flush 3,40 --lost 0.05",
        ))
        .unwrap();
        assert_eq!(c.seed, 9);
        assert_eq!(c.shape.users, 30);
        assert_eq!(c.shape.contacts, 3);
        assert_eq!(c.shape.mutual, 0.5);
        assert_eq!(c.shape.unregistered, 1);
        assert_eq!(c.shape.tier_weights, [0, 0, 1, 1]);
        assert_eq!(c.removal, 0.0);
        assert_eq!(c.days, 12);
        assert_eq!(c.leave_rule, LeaveRule::AnyAck);
        assert_eq!(
            c.faults,
            crate::Faults {
                skip: 0.1,
                outage: 0.02,
                outage_days: 8,
                flush_days: [3, 40].into(),
                lost: 0.05,
            }
        );
        assert_eq!(
            parse_args(&args("--leave-rule first")).unwrap().leave_rule,
            LeaveRule::FirstAck
        );
        let c = parse_args(&args("--retry --leave-rule wait")).unwrap();
        assert_eq!((c.leave_rule, c.retry), (LeaveRule::Wait, true));
        assert_eq!(parse_args(&[]).unwrap(), Config::ci());
    }

    #[test]
    fn test_bad_flags_are_refused() {
        for bad in [
            "--users",
            "--users x",
            "--mutual 2",
            "--tiers 1,2,3",
            "--tiers 1,a,3,4",
            "--bogus 1",
            "--leave-rule never",
            "--lost 1.5",
            "--flush 3,x",
            "--outage-days -1",
            "--help",
        ] {
            assert!(parse_args(&args(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn test_a_tiny_run_is_clean() {
        let (report, clean) =
            run(&args("--users 12 --contacts 2 --days 10 --tiers 0,0,0,1")).unwrap();
        assert!(clean, "{report}");
        assert_eq!(report.users, 12);
        let (report, clean) = run(&args(
            "--users 12 --contacts 2 --days 10 --tiers 0,0,0,1 --skip 0.5 --flush 2 --lost 0.1",
        ))
        .unwrap();
        assert!(clean, "{report}");
        assert!(report.to_string().contains("Faults:"));
    }
}
