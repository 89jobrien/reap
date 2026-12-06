//! Presentation and composition root: parses arguments, wires the infra
//! adapters into the domain, and prints results.

mod domain;
mod infra;

use clap::{Parser, Subcommand, ValueEnum};
use domain::{Filter, Kind, Proc, ProcessSource, Signaller, parse_duration, plan_close, select};
use infra::kill::KillSignaller;
use infra::ps::PsSource;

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
        Cmd::List { kind, older_than } => {
            filter_from(kind, older_than.as_deref()).and_then(|f| list(&source, f))
        }
        Cmd::Close {
            kind,
            older_than,
            pid,
            yes,
        } => {
            let filter = if kind.is_some() || older_than.is_some() {
                filter_from(kind, older_than.as_deref()).map(Some)
            } else {
                Ok(None)
            };
            filter.and_then(|f| close(&source, &signaller, f, &pid, yes))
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

fn list(source: &dyn ProcessSource, filter: Filter) -> Result<(), String> {
    let procs = source.snapshot()?;
    let selected = select(&procs, &filter);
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
    yes: bool,
) -> Result<(), String> {
    if filter.is_none() && pids.is_empty() {
        return Err("refusing to close everything: pass --kind, --older-than, or --pid".into());
    }

    let procs = source.snapshot()?;
    let plan = plan_close(&procs, filter.as_ref(), pids, std::process::id());

    for pid in &plan.missing {
        eprintln!("pid {pid} not found, skipping");
    }
    for p in &plan.protected {
        eprintln!("skipping {} (this reap process or its ancestor)", p.pid);
    }
    if plan.targets.is_empty() {
        println!("nothing to close");
        return Ok(());
    }

    print_table(&plan.targets);
    print_total(&plan.targets, "to free");

    if !yes {
        println!("dry run; re-run with --yes to send signals");
        return Ok(());
    }

    for p in &plan.targets {
        match signaller.terminate(p.pid) {
            Ok(()) => println!("closed {}", p.pid),
            Err(e) => eprintln!("failed {}: {e}", p.pid),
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

fn print_table(procs: &[&Proc]) {
    println!(
        "{:>7}  {:>6}  {:>6}  {:<13}  ARGS",
        "PID", "AGE", "RSS_MB", "KIND"
    );
    for p in procs {
        let kind = match p.category() {
            Some(Kind::Claude) => "claude",
            Some(Kind::RustAnalyzer) => "rust-analyzer",
            Some(Kind::Cargo) => "cargo",
            None => "-",
        };
        let args: String = p.args.chars().take(70).collect();
        println!(
            "{:>7}  {:>6}  {:>6}  {:<13}  {}",
            p.pid,
            humanize(p.age_secs),
            p.rss_kb / 1024,
            kind,
            args
        );
    }
}
