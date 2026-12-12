//! Presentation and composition root: parses arguments, wires the infra
//! adapters into the domain, and prints results.

use clap::{Parser, Subcommand, ValueEnum};
use reap::domain::{
    Candidate, Filter, Kind, Lineage, Policy, Proc, ProcessSource, Signaller, parse_duration,
    plan_close, scan, select, select_orphans, select_tree,
};
use reap::infra::kill::KillSignaller;
use reap::infra::ps::PsSource;
use reap::infra::render;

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
        /// Only processes whose parent is init or missing (detached leftovers).
        #[arg(long, conflicts_with = "tree")]
        orphans: bool,
        /// Print machine-readable JSON instead of a table.
        #[arg(long, conflicts_with = "tree")]
        json: bool,
    },
    /// Score dev processes that look stale, best first.
    Scan {
        /// Include candidates below the staleness threshold.
        #[arg(long)]
        all: bool,
        /// Print machine-readable JSON instead of a table.
        #[arg(long)]
        json: bool,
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
        /// Confirm each process individually (implies asking before signalling).
        #[arg(long, conflicts_with = "yes")]
        pick: bool,
        /// Print the plan as JSON instead of signalling.
        #[arg(long, conflicts_with = "yes")]
        json: bool,
        /// Select stale dev processes by score (see `reap scan`).
        #[arg(long)]
        stale: bool,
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
            orphans,
            json,
        } => filter_from(kind, older_than.as_deref())
            .and_then(|f| list(&source, f, tree, orphans, json)),
        Cmd::Scan { all, json } => scan_cmd(&source, all, json),
        Cmd::Close {
            kind,
            older_than,
            pid,
            tree,
            yes,
            pick,
            json,
            stale,
        } => {
            let filter = if kind.is_some() || older_than.is_some() {
                filter_from(kind, older_than.as_deref()).map(Some)
            } else {
                Ok(None)
            };
            filter.and_then(|filter| {
                let mut stdin_confirmer = StdinConfirmer;
                let confirmer: Option<&mut dyn Confirmer> = if pick {
                    Some(&mut stdin_confirmer)
                } else {
                    None
                };
                close(
                    &source,
                    &signaller,
                    &CloseOptions {
                        filter,
                        pids: pid,
                        tree,
                        yes,
                        json,
                        stale,
                        self_pid: std::process::id(),
                    },
                    confirmer,
                )
            })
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

fn list(
    source: &dyn ProcessSource,
    filter: Filter,
    tree: bool,
    orphans: bool,
    json: bool,
) -> Result<(), String> {
    let procs = source.snapshot().map_err(|e| e.to_string())?;
    let lineage = Lineage::new(&procs);
    if tree {
        let forest = select_tree(&lineage, &filter);
        if forest.is_empty() {
            println!("no matching processes");
            return Ok(());
        }
        print!("{}", render::tree(&lineage, &forest));
        println!("\n{}", render::total(&render::flatten(&forest), "total"));
        return Ok(());
    }
    let selected = if orphans {
        select_orphans(&lineage, &filter)
    } else {
        select(&lineage, &filter)
    };
    if json {
        println!("{}", render::processes_json(&selected));
        return Ok(());
    }
    if selected.is_empty() {
        println!("no matching processes");
        return Ok(());
    }
    print!("{}", render::processes(&selected));
    println!("\n{}", render::total(&selected, "total"));
    Ok(())
}

fn scan_cmd(source: &dyn ProcessSource, all: bool, json: bool) -> Result<(), String> {
    let procs = source.snapshot().map_err(|e| e.to_string())?;
    let lineage = Lineage::new(&procs);
    let policy = Policy::default();
    let candidates: Vec<Candidate> = scan(&lineage, &policy)
        .into_iter()
        .filter(|c| all || policy.is_stale(c))
        .collect();
    if json {
        println!("{}", render::candidates_json(&candidates));
        return Ok(());
    }
    if candidates.is_empty() {
        println!("no stale dev processes");
        return Ok(());
    }
    print!("{}", render::candidates(&candidates));
    let total: u64 = candidates.iter().map(|c| c.proc.rss_kb).sum();
    println!(
        "\n{} candidates, {} MB recoverable",
        candidates.len(),
        total / 1024
    );
    Ok(())
}

/// Everything a close invocation needs beyond its adapters.
struct CloseOptions {
    filter: Option<Filter>,
    pids: Vec<u32>,
    tree: bool,
    yes: bool,
    json: bool,
    stale: bool,
    self_pid: u32,
}

/// Asks whether a planned process should be closed.
trait Confirmer {
    fn confirm(&mut self, p: &Proc) -> bool;
}

struct StdinConfirmer;

impl Confirmer for StdinConfirmer {
    fn confirm(&mut self, p: &Proc) -> bool {
        use std::io::Write;
        print!("close {}? [y/N] ", p.pid);
        let _ = std::io::stdout().flush();
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).is_err() {
            return false;
        }
        matches!(line.trim().to_ascii_lowercase().as_str(), "y" | "yes")
    }
}

fn close(
    source: &dyn ProcessSource,
    signaller: &dyn Signaller,
    opts: &CloseOptions,
    confirmer: Option<&mut dyn Confirmer>,
) -> Result<(), String> {
    if opts.filter.is_none() && opts.pids.is_empty() && !opts.stale {
        return Err(
            "refusing to close everything: pass --kind, --older-than, --pid, or --stale".into(),
        );
    }

    let procs = source.snapshot().map_err(|e| e.to_string())?;
    let lineage = Lineage::new(&procs);
    let mut pids = opts.pids.clone();
    if opts.stale {
        let policy = Policy::default();
        pids.extend(
            scan(&lineage, &policy)
                .into_iter()
                .filter(|c| policy.is_stale(c))
                .map(|c| c.proc.pid),
        );
    }
    let mut plan = plan_close(
        &lineage,
        opts.filter.as_ref(),
        &pids,
        opts.self_pid,
        opts.tree,
    );

    let picked = confirmer.is_some();
    if let Some(confirmer) = confirmer {
        plan.roots
            .retain_mut(|subtree| confirmer.confirm(subtree.root));
        if plan.roots.is_empty() {
            println!("nothing selected");
            return Ok(());
        }
    }

    if opts.json {
        println!("{}", render::plan_json(&plan));
        return Ok(());
    }

    for pid in &plan.missing {
        eprintln!("pid {pid} not found, skipping");
    }
    for p in &plan.protected {
        eprintln!("skipping {} ({})", p.proc.pid, p.guard.describe());
    }
    if plan.roots.is_empty() {
        println!("nothing to close");
        return Ok(());
    }

    if opts.tree {
        print!("{}", render::tree(&lineage, &plan.roots));
    } else {
        let rows: Vec<&Proc> = plan.roots.iter().map(|s| s.root).collect();
        print!("{}", render::processes(&rows));
    }
    println!(
        "\n{}",
        render::total(&render::flatten(&plan.roots), "to free")
    );

    if !opts.yes && !picked {
        println!("dry run; re-run with --yes to send signals");
        return Ok(());
    }

    for outcome in signaller.terminate_all(&plan.signal_order()) {
        match outcome.result {
            Ok(()) => println!("closed {}", outcome.pid),
            Err(e) => eprintln!("{e}"),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;

    struct FakeSource(Vec<Proc>);

    impl ProcessSource for FakeSource {
        fn snapshot(&self) -> Result<Vec<Proc>, reap::domain::Error> {
            Ok(self.0.clone())
        }
    }

    struct FakeSignaller {
        signalled: RefCell<Vec<u32>>,
    }

    struct FakeConfirmer {
        answers: Vec<bool>,
        asked: RefCell<Vec<u32>>,
    }

    impl Confirmer for FakeConfirmer {
        fn confirm(&mut self, p: &Proc) -> bool {
            self.asked.borrow_mut().push(p.pid);
            if self.answers.is_empty() {
                false
            } else {
                self.answers.remove(0)
            }
        }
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
        fn terminate_all(&self, pids: &[u32]) -> Vec<reap::domain::SignalOutcome> {
            self.signalled.borrow_mut().extend_from_slice(pids);
            pids.iter()
                .map(|&pid| reap::domain::SignalOutcome {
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
            uid: 501,
            tty: "ttys000".into(),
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

    fn close_opts(filter: Option<Filter>, pids: &[u32], tree: bool, yes: bool) -> CloseOptions {
        CloseOptions {
            filter,
            pids: pids.to_vec(),
            tree,
            yes,
            json: false,
            stale: false,
            self_pid: 100,
        }
    }

    #[test]
    fn close_refuses_without_filter_or_pid() {
        let src = FakeSource(procs());
        let sig = FakeSignaller::new();
        let err = close(&src, &sig, &close_opts(None, &[], false, true), None).unwrap_err();
        assert!(err.contains("refusing"));
        assert!(sig.signalled().is_empty());
    }

    #[test]
    fn close_dry_run_sends_nothing() {
        let src = FakeSource(procs());
        let sig = FakeSignaller::new();
        close(
            &src,
            &sig,
            &close_opts(claude_filter(), &[70, 999], false, false),
            None,
        )
        .unwrap();
        assert!(sig.signalled().is_empty());
    }

    #[test]
    fn close_yes_signals_targets_in_order_and_skips_protected_missing() {
        let src = FakeSource(procs());
        let sig = FakeSignaller::new();
        close(
            &src,
            &sig,
            &close_opts(claude_filter(), &[70, 999], false, true),
            None,
        )
        .unwrap();
        // largest first; pid 70 via filter+pid deduped; protected 50 + missing 999 skipped
        assert_eq!(sig.signalled(), vec![60, 70]);
    }

    #[test]
    fn close_nothing_to_close_sends_nothing() {
        let src = FakeSource(vec![proc_(100, 1, "reap", 1, 0)]);
        let sig = FakeSignaller::new();
        close(
            &src,
            &sig,
            &close_opts(claude_filter(), &[999], false, true),
            None,
        )
        .unwrap();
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
        close(
            &src,
            &sig,
            &close_opts(claude_filter(), &[], true, true),
            None,
        )
        .unwrap();
        // Roots by RSS: 60 then 62. Child 61 goes before its root 60.
        assert_eq!(sig.signalled(), vec![61, 60, 62]);
    }

    #[test]
    fn close_pick_keeps_only_confirmed_roots_and_signals_them() {
        let src = FakeSource(procs());
        let sig = FakeSignaller::new();
        let mut confirmer = FakeConfirmer {
            answers: vec![false, true],
            asked: RefCell::new(Vec::new()),
        };
        close(
            &src,
            &sig,
            &close_opts(claude_filter(), &[], false, false),
            Some(&mut confirmer),
        )
        .unwrap();
        // Roots by RSS: 60 then 70. 60 is declined; 70 is confirmed and
        // signalled even though --yes was not passed.
        assert_eq!(*confirmer.asked.borrow(), vec![60, 70]);
        assert_eq!(sig.signalled(), vec![70]);
    }

    #[test]
    fn close_stale_targets_scored_candidates_only() {
        let src = FakeSource(vec![
            proc_(100, 1, "reap", 1, 0),
            Proc {
                tty: "??".into(),
                ..proc_(60, 1, "vite", 200, 172_800)
            },
            proc_(70, 1, "claude", 100, 9_000),
        ]);
        let sig = FakeSignaller::new();
        let opts = CloseOptions {
            stale: true,
            ..close_opts(None, &[], false, true)
        };
        close(&src, &sig, &opts, None).unwrap();
        // Only the scored stale vite process; claude has no dev-context signals.
        assert_eq!(sig.signalled(), vec![60]);
    }

    #[test]
    fn filter_from_maps_kind_and_duration() {
        let f = filter_from(Some(KindArg::Claude), Some("12h")).unwrap();
        assert_eq!(f.kind, Some(Kind::Claude));
        assert_eq!(f.min_age_secs, 43_200);
        assert!(filter_from(None, Some("nope")).is_err());
    }
}
