//! Presentation and composition root: parses arguments, wires the infra
//! adapters into the domain, and prints results.

mod domain;
mod infra;

use clap::{Parser, Subcommand, ValueEnum};
use domain::{
    ClosePlan, Filter, Kind, Lineage, Proc, ProcessSource, Signaller, Subtree, parse_duration,
    plan_close, select, select_tree,
};
use infra::kill::KillSignaller;
use infra::ps::PsSource;
use std::collections::HashSet;

/// List and close memory-hungry dev processes.
#[derive(Parser)]
#[command(name = "reap", version, about)]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Show matching processes, largest resident memory first.
    List {
        /// Restrict to one category (default: all categories).
        #[arg(long, value_enum)]
        kind: Option<KindArg>,
        /// Only processes running at least this long (e.g. 12h, 3d, 90m).
        #[arg(long)]
        older_than: Option<String>,
        /// Show matches as trees with their descendants.
        #[arg(long)]
        tree: bool,
    },
    /// Close matching processes (SIGTERM, then SIGKILL after 3s).
    /// Dry run unless --yes is passed.
    Close {
        /// Close every process in this category.
        #[arg(long, value_enum)]
        kind: Option<KindArg>,
        /// Only processes running at least this long (e.g. 12h, 3d).
        #[arg(long)]
        older_than: Option<String>,
        /// Close specific PIDs (comma-separated). Combines with the filters.
        #[arg(long, value_delimiter = ',')]
        pid: Vec<u32>,
        /// Also close every descendant of each match.
        #[arg(long)]
        tree: bool,
        /// Actually send signals. Without this, only prints the plan.
        #[arg(long)]
        yes: bool,
    },
}

/// CLI spelling of `domain::Kind`.
#[derive(Clone, Copy, ValueEnum)]
enum KindArg {
    /// Claude Code CLI sessions.
    Claude,
    /// rust-analyzer and its proc-macro servers.
    RustAnalyzer,
    /// cargo and rustc invocations.
    Cargo,
}

impl From<KindArg> for Kind {
    fn from(k: KindArg) -> Self {
        match k {
            KindArg::Claude => Kind::Claude,
            KindArg::RustAnalyzer => Kind::RustAnalyzer,
            KindArg::Cargo => Kind::Cargo,
        }
    }
}

fn main() {
    let cli = Cli::parse();
    let source = PsSource;
    let signaller = KillSignaller::default();

    let result = match cli.cmd {
        Cmd::List {
            kind,
            older_than,
            tree,
        } => filter_from(kind, older_than.as_deref()).and_then(|f| list(&source, f, tree)),
        Cmd::Close {
            kind,
            older_than,
            pid,
            tree,
            yes,
        } => {
            let filter = if kind.is_some() || older_than.is_some() {
                filter_from(kind, older_than.as_deref()).map(Some)
            } else {
                Ok(None)
            };
            filter.and_then(|f| close(&source, &signaller, f, &pid, tree, yes, std::process::id()))
        }
    };

    if let Err(e) = result {
        eprintln!("reap: {e}");
        std::process::exit(1);
    }
}

fn filter_from(kind: Option<KindArg>, older_than: Option<&str>) -> Result<Filter, String> {
    Ok(Filter {
        kind: kind.map(Kind::from),
        min_age_secs: older_than.map(parse_duration).transpose()?.unwrap_or(0),
    })
}

fn list(source: &dyn ProcessSource, filter: Filter, tree: bool) -> Result<(), String> {
    let procs = source.snapshot().map_err(|e| e.to_string())?;
    let lineage = Lineage::new(&procs);
    if tree {
        let forest = select_tree(&lineage, &filter);
        if forest.is_empty() {
            println!("no matching processes");
            return Ok(());
        }
        print!("{}", render_tree(&lineage, &forest));
        print_total(&flatten(&forest), "total");
        return Ok(());
    }
    let selected = select(&lineage, &filter);
    if selected.is_empty() {
        println!("no matching processes");
        return Ok(());
    }
    print_table(&selected);
    print_total(&selected, "total");
    Ok(())
}

fn close(
    source: &dyn ProcessSource,
    signaller: &dyn Signaller,
    filter: Option<Filter>,
    pids: &[u32],
    tree: bool,
    yes: bool,
    self_pid: u32,
) -> Result<(), String> {
    if filter.is_none() && pids.is_empty() {
        return Err("refusing to close everything: pass --kind, --older-than, or --pid".into());
    }

    let procs = source.snapshot().map_err(|e| e.to_string())?;
    let lineage = Lineage::new(&procs);
    let plan = plan_close(&lineage, filter.as_ref(), pids, self_pid, tree);

    for pid in &plan.missing {
        eprintln!("pid {pid} not found, skipping");
    }
    for p in &plan.protected {
        eprintln!("skipping {} (this reap process or its ancestor)", p.pid);
    }
    if plan.roots.is_empty() {
        println!("nothing to close");
        return Ok(());
    }

    if tree {
        print!("{}", render_tree(&lineage, &plan.roots));
    } else {
        let rows: Vec<&Proc> = plan.roots.iter().map(|s| s.root).collect();
        print_table(&rows);
    }
    print_total(&flatten(&plan.roots), "to free");

    if !yes {
        println!("dry run; re-run with --yes to send signals");
        return Ok(());
    }

    for outcome in signaller.terminate_all(&close_order(&plan)) {
        match outcome.result {
            Ok(()) => println!("closed {}", outcome.pid),
            Err(e) => eprintln!("{e}"),
        }
    }
    Ok(())
}

fn print_total(procs: &[&Proc], label: &str) {
    let total: u64 = procs.iter().map(|p| p.rss_kb).sum();
    println!("\n{} processes, {} MB {label}", procs.len(), total / 1024);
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

fn render_row(p: &Proc) -> String {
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

fn table_header() -> String {
    format!(
        "{:>7}  {:>6}  {:>6}  {:<13}  ARGS",
        "PID", "AGE", "RSS_MB", "KIND"
    )
}

fn print_table(procs: &[&Proc]) {
    println!("{}", table_header());
    for p in procs {
        println!("{}", render_row(p));
    }
}

fn render_tree(lineage: &Lineage, forest: &[Subtree]) -> String {
    let mut out = table_header();
    out.push('\n');
    for subtree in forest {
        out.push_str(&render_row(subtree.root));
        out.push('\n');
        let included: HashSet<u32> = std::iter::once(subtree.root.pid)
            .chain(subtree.descendants.iter().map(|p| p.pid))
            .collect();
        render_children(lineage, &included, subtree.root.pid, "", &mut out);
    }
    out
}

fn render_children(
    lineage: &Lineage,
    included: &HashSet<u32>,
    pid: u32,
    prefix: &str,
    out: &mut String,
) {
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
        out.push_str(&render_row(kid));
        out.push('\n');
        let next = format!("{prefix}{}", if last { "   " } else { "│  " });
        render_children(lineage, included, kid.pid, &next, out);
    }
}

fn flatten<'a>(forest: &[Subtree<'a>]) -> Vec<&'a Proc> {
    let mut out = Vec::new();
    for subtree in forest {
        out.push(subtree.root);
        out.extend_from_slice(&subtree.descendants);
    }
    out
}

/// Signal order: every descendant before its root, roots in plan order.
fn close_order(plan: &ClosePlan) -> Vec<u32> {
    let mut pids = Vec::new();
    for subtree in &plan.roots {
        pids.extend(subtree.descendants.iter().rev().map(|p| p.pid));
        pids.push(subtree.root.pid);
    }
    pids
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct FakeSource(Vec<Proc>);

    impl ProcessSource for FakeSource {
        fn snapshot(&self) -> Result<Vec<Proc>, domain::Error> {
            Ok(self.0.clone())
        }
    }

    struct FakeSignaller {
        signalled: RefCell<Vec<u32>>,
    }

    impl FakeSignaller {
        fn new() -> Self {
            Self {
                signalled: RefCell::new(Vec::new()),
            }
        }

        fn signalled(&self) -> Vec<u32> {
            self.signalled.borrow().clone()
        }
    }

    impl Signaller for FakeSignaller {
        fn terminate_all(&self, pids: &[u32]) -> Vec<domain::SignalOutcome> {
            self.signalled.borrow_mut().extend_from_slice(pids);
            pids.iter()
                .map(|&pid| domain::SignalOutcome {
                    pid,
                    result: Ok(()),
                })
                .collect()
        }
    }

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

    fn procs() -> Vec<Proc> {
        vec![
            proc_(100, 50, "reap", 1, 0),       // self
            proc_(50, 1, "claude", 300, 9_000), // protected ancestor
            proc_(60, 1, "claude", 200, 9_000),
            proc_(70, 1, "claude", 100, 9_000),
        ]
    }

    fn claude_filter() -> Option<Filter> {
        Some(Filter {
            kind: Some(Kind::Claude),
            min_age_secs: 0,
        })
    }

    #[test]
    fn close_refuses_without_filter_or_pid() {
        let src = FakeSource(procs());
        let sig = FakeSignaller::new();
        let err = close(&src, &sig, None, &[], false, true, 100).unwrap_err();
        assert!(err.contains("refusing"));
        assert!(sig.signalled().is_empty());
    }

    #[test]
    fn close_dry_run_sends_nothing() {
        let src = FakeSource(procs());
        let sig = FakeSignaller::new();
        close(&src, &sig, claude_filter(), &[70, 999], false, false, 100).unwrap();
        assert!(sig.signalled().is_empty());
    }

    #[test]
    fn close_yes_signals_targets_in_order_and_skips_protected_missing() {
        let src = FakeSource(procs());
        let sig = FakeSignaller::new();
        close(&src, &sig, claude_filter(), &[70, 999], false, true, 100).unwrap();
        // largest first; pid 70 via filter+pid deduped; protected 50 + missing 999 skipped
        assert_eq!(sig.signalled(), vec![60, 70]);
    }

    #[test]
    fn close_nothing_to_close_sends_nothing() {
        let src = FakeSource(vec![proc_(100, 1, "reap", 1, 0)]);
        let sig = FakeSignaller::new();
        close(&src, &sig, claude_filter(), &[999], false, true, 100).unwrap();
        assert!(sig.signalled().is_empty());
    }

    #[test]
    fn close_tree_signals_descendants_before_their_root() {
        let src = FakeSource(vec![
            proc_(100, 1, "reap", 1, 0),
            proc_(60, 1, "claude", 200, 9_000),
            proc_(61, 60, "cargo", 300, 60),
            proc_(62, 1, "claude", 100, 9_000),
        ]);
        let sig = FakeSignaller::new();
        close(&src, &sig, claude_filter(), &[], true, true, 100).unwrap();
        // Roots by RSS: 60 then 62. Child 61 goes before its root 60.
        assert_eq!(sig.signalled(), vec![61, 60, 62]);
    }

    #[test]
    fn render_tree_draws_connectors_for_included_children() {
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
        let rendered = render_tree(&lineage, &forest);
        let lines: Vec<&str> = rendered.lines().collect();
        assert!(lines[0].contains("PID"));
        assert!(lines[1].starts_with("     10"), "{:?}", lines[1]);
        // 11 has the larger RSS so it is the first child; 12 hangs below it.
        assert!(lines[2].starts_with("├─ "), "{:?}", lines[2]);
        assert!(lines[3].starts_with("│  └─ "), "{:?}", lines[3]);
        assert!(lines[4].starts_with("└─ "), "{:?}", lines[4]);
    }

    #[test]
    fn render_tree_does_not_repeat_nested_roots() {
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
        let rendered = render_tree(&lineage, &forest);
        let lines: Vec<&str> = rendered.lines().collect();
        assert_eq!(rendered.matches(" 13 ").count(), 1, "{rendered}");
        assert!(lines[3].starts_with("     13"), "{:?}", lines[3]);
    }
}
