//! Terminal rendering: process tables and trees as plain text.

use crate::domain::{Candidate, ClosePlan, Kind, Lineage, Proc, Subtree};
use std::collections::HashSet;

/// Header plus one row per process.
pub fn processes(procs: &[&Proc]) -> String {
    let mut out = table_header();
    out.push('\n');
    for p in procs {
        out.push_str(&row(p));
        out.push('\n');
    }
    out
}

/// Header plus one tree per matched root.
pub fn tree(lineage: &Lineage, forest: &[Subtree]) -> String {
    let mut out = table_header();
    out.push('\n');
    for subtree in forest {
        out.push_str(&row(subtree.root));
        out.push('\n');
        let included: HashSet<u32> = std::iter::once(subtree.root.pid)
            .chain(subtree.descendants.iter().map(|p| p.pid))
            .collect();
        children(lineage, &included, subtree.root.pid, "", &mut out);
    }
    out
}

/// Summary line for a set of processes.
pub fn total(procs: &[&Proc], label: &str) -> String {
    let total: u64 = procs.iter().map(|p| p.rss_kb).sum();
    format!("{} processes, {} MB {label}", procs.len(), total / 1024)
}

/// Roots and descendants as one flat list.
pub fn flatten<'a>(forest: &[Subtree<'a>]) -> Vec<&'a Proc> {
    let mut out = Vec::new();
    for subtree in forest {
        out.push(subtree.root);
        out.extend_from_slice(&subtree.descendants);
    }
    out
}

/// JSON array of process rows.
pub fn processes_json(procs: &[&Proc]) -> String {
    let rows: Vec<String> = procs.iter().map(|p| process_json(p)).collect();
    format!("[{}]", rows.join(","))
}

/// JSON object describing a close plan.
pub fn plan_json(plan: &ClosePlan) -> String {
    let roots: Vec<String> = plan
        .roots
        .iter()
        .map(|s| {
            let descendants: Vec<String> =
                s.descendants.iter().map(|p| p.pid.to_string()).collect();
            format!(
                "{{\"pid\":{},\"descendants\":[{}]}}",
                s.root.pid,
                descendants.join(",")
            )
        })
        .collect();
    let protected: Vec<String> = plan
        .protected
        .iter()
        .map(|r| {
            format!(
                "{{\"pid\":{},\"guard\":{}}}",
                r.proc.pid,
                json_string(r.guard.slug())
            )
        })
        .collect();
    let missing: Vec<String> = plan.missing.iter().map(|pid| pid.to_string()).collect();
    format!(
        "{{\"roots\":[{}],\"protected\":[{}],\"missing\":[{}]}}",
        roots.join(","),
        protected.join(","),
        missing.join(",")
    )
}

/// JSON array of scored candidates.
pub fn candidates_json(cands: &[Candidate]) -> String {
    let rows: Vec<String> = cands
        .iter()
        .map(|c| {
            let signals: Vec<String> = c
                .signals
                .iter()
                .map(|s| {
                    format!(
                        "{{\"name\":{},\"weight\":{}}}",
                        json_string(s.name),
                        s.weight
                    )
                })
                .collect();
            format!(
                "{{\"pid\":{},\"score\":{},\"signals\":[{}],\"args\":{}}}",
                c.proc.pid,
                c.score,
                signals.join(","),
                json_string(&c.proc.args)
            )
        })
        .collect();
    format!("[{}]", rows.join(","))
}

/// Table of scored candidates with their reasons.
pub fn candidates(cands: &[Candidate]) -> String {
    let mut out = format!(
        "{:>7}  {:>6}  {:>6}  {:>5}  {:<44}  {}\n",
        "PID", "AGE", "RSS_MB", "SCORE", "SIGNALS", "COMMAND"
    );
    for c in cands {
        let signals: Vec<&str> = c.signals.iter().map(|s| s.name).collect();
        let args: String = c.proc.args.chars().take(70).collect();
        out.push_str(&format!(
            "{:>7}  {:>6}  {:>6}  {:>5.1}  {:<44}  {}\n",
            c.proc.pid,
            humanize(c.proc.age_secs),
            c.proc.rss_kb / 1024,
            c.score,
            signals.join(","),
            args
        ));
    }
    out
}

fn process_json(p: &Proc) -> String {
    let kind = match p.category() {
        Some(Kind::Claude) => "\"claude\"",
        Some(Kind::RustAnalyzer) => "\"rust-analyzer\"",
        Some(Kind::Cargo) => "\"cargo\"",
        None => "null",
    };
    format!(
        "{{\"pid\":{},\"ppid\":{},\"uid\":{},\"kind\":{},\"rss_kb\":{},\"age_secs\":{},\"args\":{}}}",
        p.pid,
        p.ppid,
        p.uid,
        kind,
        p.rss_kb,
        p.age_secs,
        json_string(&p.args)
    )
}

fn json_string(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn table_header() -> String {
    format!(
        "{:>7}  {:>6}  {:>6}  {:<13}  ARGS",
        "PID", "AGE", "RSS_MB", "KIND"
    )
}

fn row(p: &Proc) -> String {
    let kind = match p.category() {
        Some(Kind::Claude) => "claude",
        Some(Kind::RustAnalyzer) => "rust-analyzer",
        Some(Kind::Cargo) => "cargo",
        None => "-",
    };
    let args: String = p.args.chars().take(70).collect();
    format!(
        "{:>7}  {:>6}  {:>6}  {:<13}  {}",
        p.pid,
        humanize(p.age_secs),
        p.rss_kb / 1024,
        kind,
        args
    )
}

fn children(lineage: &Lineage, included: &HashSet<u32>, pid: u32, prefix: &str, out: &mut String) {
    let mut kids: Vec<&Proc> = lineage
        .children(pid)
        .filter(|c| included.contains(&c.pid))
        .collect();
    kids.sort_by_key(|c| std::cmp::Reverse(c.rss_kb));
    for (i, kid) in kids.iter().enumerate() {
        let last = i + 1 == kids.len();
        let branch = if last { "└─ " } else { "├─ " };
        out.push_str(prefix);
        out.push_str(branch);
        out.push_str(&row(kid));
        out.push('\n');
        let next = format!("{prefix}{}", if last { "   " } else { "│  " });
        children(lineage, included, kid.pid, &next, out);
    }
}

fn humanize(secs: u64) -> String {
    let (d, h, m) = (secs / 86_400, (secs % 86_400) / 3_600, (secs % 3_600) / 60);
    if d > 0 {
        format!("{d}d{h}h")
    } else if h > 0 {
        format!("{h}h{m}m")
    } else {
        format!("{m}m")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::domain::{Candidate, ClosePlan, Filter, Guard, Refusal, Signal, select_tree};

    fn proc_(pid: u32, ppid: u32, argv0: &str, rss_kb: u64, age_secs: u64) -> Proc {
        Proc {
            pid,
            ppid,
            uid: 501,
            tty: "ttys000".into(),
            rss_kb,
            age_secs,
            argv0: argv0.into(),
            args: argv0.into(),
        }
    }

    #[test]
    fn tree_draws_connectors_for_included_children() {
        let procs = vec![
            proc_(10, 1, "claude", 2_000, 9_000),
            proc_(11, 10, "rust-analyzer", 3_000, 9_000),
            proc_(12, 11, "rust-analyzer-proc-macro-srv", 500, 9_000),
            proc_(13, 10, "cargo", 1_000, 9_000),
        ];
        let lineage = Lineage::new(&procs);
        let filter = Filter {
            kind: Some(Kind::Claude),
            min_age_secs: 0,
        };
        let forest = select_tree(&lineage, &filter);
        let rendered = tree(&lineage, &forest);
        let lines: Vec<&str> = rendered.lines().collect();
        assert!(lines[0].contains("PID"));
        assert!(lines[1].starts_with("     10"), "{:?}", lines[1]);
        // 11 has the larger RSS so it is the first child; 12 hangs below it.
        assert!(lines[2].starts_with("├─ "), "{:?}", lines[2]);
        assert!(lines[3].starts_with("│  └─ "), "{:?}", lines[3]);
        assert!(lines[4].starts_with("└─ "), "{:?}", lines[4]);
    }

    #[test]
    fn tree_does_not_repeat_nested_roots() {
        let procs = vec![
            proc_(10, 1, "claude", 2_000, 9_000),
            proc_(11, 10, "node", 3_000, 9_000),
            proc_(13, 10, "cargo", 1_000, 9_000),
        ];
        let lineage = Lineage::new(&procs);
        let filter = Filter::default();
        let forest = select_tree(&lineage, &filter);
        assert_eq!(forest.len(), 2);
        assert_eq!(forest[0].root.pid, 10);
        let first: Vec<u32> = forest[0].descendants.iter().map(|p| p.pid).collect();
        assert_eq!(first, vec![11]);
        assert_eq!(forest[1].root.pid, 13);
        let rendered = tree(&lineage, &forest);
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(rendered.matches(" 13 ").count(), 1, "{rendered}");
        assert!(lines[3].starts_with("     13"), "{:?}", lines[3]);
    }

    #[test]
    fn humanize_covers_all_units() {
        assert_eq!(humanize(0), "0m");
        assert_eq!(humanize(59), "0m");
        assert_eq!(humanize(3_600), "1h0m");
        assert_eq!(humanize(90_000), "1d1h");
    }

    #[test]
    fn total_sums_kb_and_labels() {
        let a = proc_(1, 0, "claude", 1_024, 0);
        let b = proc_(2, 0, "cargo", 2_048, 0);
        let rows = vec![&a, &b];
        assert_eq!(total(&rows, "to free"), "2 processes, 3 MB to free");
    }

    #[test]
    fn flatten_keeps_root_before_descendants() {
        let root = proc_(1, 0, "claude", 1, 0);
        let child = proc_(2, 1, "cargo", 1, 0);
        let forest = vec![Subtree {
            root: &root,
            descendants: vec![&child],
        }];
        let ids: Vec<u32> = flatten(&forest).iter().map(|p| p.pid).collect();
        assert_eq!(ids, vec![1, 2]);
    }

    #[test]
    fn processes_renders_header_and_one_row_per_process() {
        let p = proc_(123, 1, "claude", 2_048, 3_723);
        let rendered = processes(&[&p]);
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("PID"));
        assert!(lines[1].starts_with("    123"), "{:?}", lines[1]);
        assert_eq!(processes(&[]).lines().count(), 1);
    }

    #[test]
    fn json_string_escapes_specials() {
        assert_eq!(json_string("a\"b\\c\nd\te"), "\"a\\\"b\\\\c\\nd\\te\"");
        assert_eq!(json_string("\u{0001}"), "\"\\u0001\"");
    }

    #[test]
    fn processes_json_emits_one_object_per_process() {
        let p = proc_(10, 1, "claude", 2_048, 90);
        assert_eq!(
            processes_json(&[&p]),
            "[{\"pid\":10,\"ppid\":1,\"uid\":501,\"kind\":\"claude\",\"rss_kb\":2048,\"age_secs\":90,\"args\":\"claude\"}]"
        );
        assert_eq!(processes_json(&[]), "[]");
    }

    #[test]
    fn plan_json_describes_roots_protected_and_missing() {
        let p = proc_(10, 1, "claude", 2_000, 0);
        let child = proc_(11, 10, "cargo", 1, 0);
        let refused = proc_(50, 1, "postgres", 1, 0);
        let plan = ClosePlan {
            roots: vec![Subtree {
                root: &p,
                descendants: vec![&child],
            }],
            protected: vec![Refusal {
                proc: &refused,
                guard: Guard::CriticalService,
            }],
            missing: vec![999],
        };
        assert_eq!(
            plan_json(&plan),
            "{\"roots\":[{\"pid\":10,\"descendants\":[11]}],\"protected\":[{\"pid\":50,\"guard\":\"critical-service\"}],\"missing\":[999]}"
        );
    }

    #[test]
    fn candidates_render_signals_and_json() {
        let p = proc_(10, 1, "vite", 2_048, 90_000);
        let cands = vec![Candidate {
            proc: &p,
            score: 9.5,
            signals: vec![
                Signal {
                    name: "vite",
                    weight: 5.0,
                },
                Signal {
                    name: "orphaned",
                    weight: 3.0,
                },
                Signal {
                    name: "no-tty",
                    weight: 1.5,
                },
            ],
        }];
        let table = candidates(&cands);
        assert!(table.contains("SCORE"));
        let row = table.lines().nth(1).unwrap();
        assert!(row.contains("vite,orphaned,no-tty"), "{row}");
        assert_eq!(
            candidates_json(&cands),
            "[{\"pid\":10,\"score\":9.5,\"signals\":[{\"name\":\"vite\",\"weight\":5},{\"name\":\"orphaned\",\"weight\":3},{\"name\":\"no-tty\",\"weight\":1.5}],\"args\":\"vite\"}]"
        );
    }
}
