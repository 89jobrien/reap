//! Pure selection and policy. No I/O: process data arrives through the ports
//! defined here, and the infra layer implements them.

use std::collections::HashMap;

/// Categories of process reap knows how to close.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Claude,
    RustAnalyzer,
    Cargo,
}

/// One row of the process table.
#[derive(Clone, Debug)]
pub struct Proc {
    pub pid: u32,
    pub ppid: u32,
    pub rss_kb: u64,
    pub age_secs: u64,
    pub argv0: String,
    pub args: String,
}

impl Proc {
    pub fn category(&self) -> Option<Kind> {
        let a = self.argv0.as_str();
        if a == "claude" {
            Some(Kind::Claude)
        } else if a.starts_with("rust-analyzer") {
            Some(Kind::RustAnalyzer)
        } else if a == "cargo" || a == "rustc" {
            Some(Kind::Cargo)
        } else {
            None
        }
    }
}

/// Port: where the process table comes from.
pub trait ProcessSource {
    fn snapshot(&self) -> Result<Vec<Proc>, String>;
}

/// Port: how a process is asked to exit.
pub trait Signaller {
    fn terminate(&self, pid: u32) -> Result<(), String>;
}

/// Category and minimum-age selection. `kind: None` matches every category.
#[derive(Clone, Copy, Debug, Default)]
pub struct Filter {
    pub kind: Option<Kind>,
    pub min_age_secs: u64,
}

impl Filter {
    pub fn matches(&self, p: &Proc) -> bool {
        let kind_ok = match self.kind {
            Some(k) => p.category() == Some(k),
            None => p.category().is_some(),
        };
        kind_ok && p.age_secs >= self.min_age_secs
    }
}

/// Matching processes, largest resident memory first.
pub fn select<'a>(procs: &'a [Proc], filter: &Filter) -> Vec<&'a Proc> {
    let mut out: Vec<&Proc> = procs.iter().filter(|p| filter.matches(p)).collect();
    out.sort_by_key(|a| std::cmp::Reverse(a.rss_kb));
    out
}

/// What a close would do, before any signal is sent.
#[derive(Debug)]
pub struct ClosePlan<'a> {
    /// Processes that will be signalled, largest first.
    pub targets: Vec<&'a Proc>,
    /// Matched processes refused because they are reap or one of its ancestors.
    pub protected: Vec<&'a Proc>,
    /// Explicit PIDs that do not appear in the process table.
    pub missing: Vec<u32>,
}

/// Plans a close. A process is a target if it matches `filter` or its PID is
/// in `pids`. Protected processes are never targets.
pub fn plan_close<'a>(
    procs: &'a [Proc],
    filter: Option<&Filter>,
    pids: &[u32],
    self_pid: u32,
) -> ClosePlan<'a> {
    let protected = protected_set(procs, self_pid);

    let mut matched: Vec<&Proc> = procs
        .iter()
        .filter(|p| pids.contains(&p.pid) || filter.is_some_and(|f| f.matches(p)))
        .collect();
    matched.sort_by_key(|a| std::cmp::Reverse(a.rss_kb));

    let (protected_hits, targets): (Vec<&Proc>, Vec<&Proc>) = matched
        .into_iter()
        .partition(|p| protected.contains(&p.pid));

    let missing = pids
        .iter()
        .copied()
        .filter(|pid| !procs.iter().any(|p| p.pid == *pid))
        .collect();

    ClosePlan {
        targets,
        protected: protected_hits,
        missing,
    }
}

/// `self_pid` and its ancestors. Closing any of them would kill the session
/// that is running reap.
pub fn protected_set(procs: &[Proc], self_pid: u32) -> Vec<u32> {
    let parents: HashMap<u32, u32> = procs.iter().map(|p| (p.pid, p.ppid)).collect();
    let mut out = vec![self_pid];
    let mut cur = self_pid;
    for _ in 0..64 {
        match parents.get(&cur) {
            Some(&ppid) if ppid > 1 && !out.contains(&ppid) => {
                out.push(ppid);
                cur = ppid;
            }
            _ => break,
        }
    }
    out
}

/// Parses durations like 90s, 30m, 12h, 3d. A bare number means seconds.
pub fn parse_duration(s: &str) -> Result<u64, String> {
    let (num, mult) = match s.chars().last() {
        Some('s') => (&s[..s.len() - 1], 1),
        Some('m') => (&s[..s.len() - 1], 60),
        Some('h') => (&s[..s.len() - 1], 3_600),
        Some('d') => (&s[..s.len() - 1], 86_400),
        _ => (s, 1),
    };
    let invalid = || format!("invalid duration: {s}");
    num.parse::<u64>()
        .map_err(|_| invalid())
        .and_then(|n| n.checked_mul(mult).ok_or_else(invalid))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn proc_(pid: u32, ppid: u32, argv0: &str, rss_kb: u64, age_secs: u64) -> Proc {
        Proc {
            pid,
            ppid,
            rss_kb,
            age_secs,
            argv0: argv0.into(),
            args: argv0.into(),
        }
    }

    #[test]
    fn filter_applies_kind_and_age() {
        let procs = vec![
            proc_(1, 0, "claude", 10, 100_000),
            proc_(2, 1, "claude", 10, 60),
            proc_(3, 1, "cargo", 10, 100_000),
        ];
        let f = Filter {
            kind: Some(Kind::Claude),
            min_age_secs: 3_600,
        };
        let ids: Vec<u32> = select(&procs, &f).iter().map(|p| p.pid).collect();
        assert_eq!(ids, vec![1]);
    }

    #[test]
    fn plan_skips_protected_and_reports_missing() {
        // 100 = reap, 50 = its parent claude session, 60 and 70 unrelated.
        let procs = vec![
            proc_(100, 50, "reap", 1, 0),
            proc_(50, 1, "claude", 300, 9_000),
            proc_(60, 1, "claude", 200, 9_000),
            proc_(70, 1, "rust-analyzer", 100, 9_000),
        ];
        let f = Filter {
            kind: Some(Kind::Claude),
            min_age_secs: 0,
        };
        let plan = plan_close(&procs, Some(&f), &[70, 999], 100);

        let targets: Vec<u32> = plan.targets.iter().map(|p| p.pid).collect();
        assert_eq!(targets, vec![60, 70]);
        let protected: Vec<u32> = plan.protected.iter().map(|p| p.pid).collect();
        assert_eq!(protected, vec![50]);
        assert_eq!(plan.missing, vec![999]);
    }

    #[test]
    fn duration_parses_units() {
        assert_eq!(parse_duration("90"), Ok(90));
        assert_eq!(parse_duration("30m"), Ok(1_800));
        assert_eq!(parse_duration("12h"), Ok(43_200));
        assert_eq!(parse_duration("3d"), Ok(259_200));
        assert!(parse_duration("abc").is_err());
        assert!(parse_duration("18446744073709551616").is_err());
        assert!(parse_duration("18446744073709551615d").is_err());
        assert_eq!(parse_duration("18446744073709551615"), Ok(u64::MAX));
    }
}
