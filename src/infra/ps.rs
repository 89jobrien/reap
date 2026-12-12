//! `ProcessSource` backed by `ps`.

use crate::domain::{Error, Proc, ProcessSource};
use std::process::Command;

pub struct PsSource;

impl ProcessSource for PsSource {
    fn snapshot(&self) -> Result<Vec<Proc>, Error> {
        let out = Command::new("ps")
            .args(["-Ao", "pid=,ppid=,rss=,etime=,uid=,tty=,args="])
            .output()
            .map_err(|e| Error::Snapshot(format!("failed to run ps: {e}")))?;
        if !out.status.success() {
            return Err(Error::Snapshot("ps exited with an error".into()));
        }
        Ok(String::from_utf8_lossy(&out.stdout)
            .lines()
            .filter_map(parse_line)
            .collect())
    }
}

/// Parses one row of `ps -Ao pid=,ppid=,rss=,etime=,args=` output.
pub fn parse_line(line: &str) -> Option<Proc> {
    let mut rest = line;
    let pid = take(&mut rest).parse::<u32>().ok()?;
    let ppid = take(&mut rest).parse::<u32>().ok()?;
    let rss_kb = take(&mut rest).parse::<u64>().ok()?;
    // Invalid etime is not silently treated as age 0; skip the row.
    let age_secs = parse_etime(take(&mut rest))?;
    let uid = take(&mut rest).parse::<u32>().ok()?;
    let tty = take(&mut rest).to_string();
    let args = rest.trim().to_string();
    let argv0 = args
        .split_whitespace()
        .next()
        .unwrap_or("")
        .rsplit('/')
        .next()
        .unwrap_or("")
        .to_string();
    Some(Proc {
        pid,
        ppid,
        uid,
        tty,
        rss_kb,
        age_secs,
        argv0,
        args,
    })
}

/// Pops the next whitespace-delimited token off `rest`.
fn take<'a>(rest: &mut &'a str) -> &'a str {
    let s = rest.trim_start();
    let end = s.find(char::is_whitespace).unwrap_or(s.len());
    let (tok, tail) = s.split_at(end);
    *rest = tail;
    tok
}

/// Parses ps etime: [[dd-]hh:]mm:ss.
pub fn parse_etime(s: &str) -> Option<u64> {
    let (days, hms) = match s.split_once('-') {
        Some((d, r)) => (d.parse::<u64>().ok()?, r),
        None => (0, s),
    };
    let parts: Vec<u64> = hms
        .split(':')
        .map(|p| p.parse::<u64>().ok())
        .collect::<Option<_>>()?;
    etime_secs(days, &parts)
}

/// [[dd-]hh:]mm:ss folded into seconds with checked arithmetic.
fn etime_secs(days: u64, parts: &[u64]) -> Option<u64> {
    let mut secs = 0u64;
    for &part in parts {
        secs = secs.checked_mul(60)?.checked_add(part)?;
    }
    days.checked_mul(86_400)?.checked_add(secs)
}

#[cfg(kani)]
mod proofs {
    use super::*;

    #[kani::proof]
    fn etime_fold_never_wraps() {
        let p0: u64 = kani::any();
        let p1: u64 = kani::any();
        if let Some(secs) = etime_secs(0, &[p0, p1]) {
            // Any Some result is the exact mathematical value: no overflow
            // was silently wrapped by the checked fold.
            assert_eq!(u128::from(secs), u128::from(p0) * 60 + u128::from(p1));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn etime_parses_all_forms() {
        assert_eq!(parse_etime("12:34"), Some(754));
        assert_eq!(parse_etime("01:02:03"), Some(3_723));
        assert_eq!(parse_etime("1-02:03:04"), Some(93_784));
    }

    #[test]
    fn take_splits_tokens() {
        let mut s = "  12  345 rest of args";
        assert_eq!(take(&mut s), "12");
        assert_eq!(take(&mut s), "345");
        assert_eq!(s.trim(), "rest of args");
    }

    #[test]
    fn parse_line_reads_ps_row() {
        let p = parse_line(
            "  123     1  2048 01:02:03    501 ttys003 /opt/homebrew/bin/claude --resume x",
        )
        .expect("row should parse");
        assert_eq!(p.pid, 123);
        assert_eq!(p.ppid, 1);
        assert_eq!(p.uid, 501);
        assert_eq!(p.tty, "ttys003");
        assert_eq!(p.rss_kb, 2048);
        assert_eq!(p.age_secs, 3_723);
        assert_eq!(p.argv0, "claude");
    }

    #[test]
    fn invalid_etime_skips_row() {
        assert!(parse_line("  123     1  2048 not-a-time claude").is_none());
    }

    #[test]
    fn etime_overflow_is_rejected_not_wrapped() {
        // 1844674407370955161 * 60 exceeds u64::MAX in the mm:ss fold.
        assert_eq!(parse_etime("1844674407370955161:5"), None);
        // 213503982334602 * 86_400 exceeds u64::MAX in the days scale.
        assert_eq!(parse_etime("213503982334602-0:00:00"), None);
    }

    #[test]
    fn etime_roundtrips_generated_values() {
        let cases = [
            (0u64, 0u64, 0u64, 0u64),
            (0, 1, 2, 3),
            (1, 0, 0, 0),
            (7, 23, 59, 58),
        ];
        for (d, h, m, s) in cases {
            let expected = d * 86_400 + h * 3_600 + m * 60 + s;
            let hms = format!("{h}:{m:02}:{s:02}");
            if d == 0 {
                assert_eq!(parse_etime(&hms), Some(expected));
            }
            assert_eq!(parse_etime(&format!("{d}-{hms}")), Some(expected));
        }
    }
}
