//! Pure selection and policy. No I/O: process data arrives through the ports
//! defined here, and the infra layer implements them.

use std::collections::{HashMap, HashSet};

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
    pub uid: u32,
    pub tty: String,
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
    /// A point-in-time view of every process. Parent PIDs may refer to
    /// processes that have already exited or are absent from the table.
    fn snapshot(&self) -> Result<Vec<Proc>, Error>;
}

/// Errors surfaced by the domain ports.
#[derive(Debug)]
pub enum Error {
    /// The process table could not be read.
    Snapshot(String),
    /// A process could not be signalled.
    Signal { pid: u32, reason: String },
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Snapshot(reason) => write!(f, "failed to read process table: {reason}"),
            Self::Signal { pid, reason } => write!(f, "failed to close pid {pid}: {reason}"),
        }
    }
}

impl std::error::Error for Error {}

/// One process's outcome from a batched termination, in input order.
#[derive(Debug)]
pub struct SignalOutcome {
    pub pid: u32,
    pub result: Result<(), Error>,
}

/// Port: how a set of processes is asked to exit.
pub trait Signaller {
    /// Sends SIGTERM to every PID, waits one grace window, then SIGKILLs survivors.
    /// Returns one outcome per input PID, in input order.
    fn terminate_all(&self, pids: &[u32]) -> Vec<SignalOutcome>;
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

/// Indexed parent/child view over one process snapshot.
pub struct Lineage<'a> {
    procs: &'a [Proc],
    by_pid: HashMap<u32, usize>,
    children: HashMap<u32, Vec<usize>>,
}

impl<'a> Lineage<'a> {
    pub fn new(procs: &'a [Proc]) -> Self {
        let by_pid = procs.iter().enumerate().map(|(i, p)| (p.pid, i)).collect();
        let mut children: HashMap<u32, Vec<usize>> = HashMap::new();
        for (i, p) in procs.iter().enumerate() {
            children.entry(p.ppid).or_default().push(i);
        }
        Self {
            procs,
            by_pid,
            children,
        }
    }

    pub fn get(&self, pid: u32) -> Option<&'a Proc> {
        self.by_pid.get(&pid).map(|&i| &self.procs[i])
    }

    pub fn children(&self, pid: u32) -> impl Iterator<Item = &'a Proc> + '_ {
        let procs = self.procs;
        self.children
            .get(&pid)
            .into_iter()
            .flatten()
            .map(move |&i| &procs[i])
    }

    /// Every descendant of `pid`, parents before children. Cycle-safe.
    pub fn descendants(&self, pid: u32) -> Vec<&'a Proc> {
        let mut out = Vec::new();
        let mut seen = HashSet::from([pid]);
        self.walk_descendants(pid, &mut seen, &mut out);
        out
    }

    fn walk_descendants(&self, pid: u32, seen: &mut HashSet<u32>, out: &mut Vec<&'a Proc>) {
        for child in self.children(pid) {
            if seen.insert(child.pid) {
                out.push(child);
                self.walk_descendants(child.pid, seen, out);
            }
        }
    }

    /// Closest ancestor of `pid` that is in `roots`.
    fn nearest_root(&self, pid: u32, roots: &HashSet<u32>) -> Option<u32> {
        let mut cur = pid;
        for _ in 0..64 {
            let parent = self.get(cur)?.ppid;
            if roots.contains(&parent) {
                return Some(parent);
            }
            if parent <= 1 {
                return None;
            }
            cur = parent;
        }
        None
    }

    /// `pid` and its ancestors, nearest first. Stops at init and on cycles.
    pub fn ancestors(&self, pid: u32) -> Vec<u32> {
        let mut out = vec![pid];
        let mut cur = pid;
        for _ in 0..64 {
            match self.get(cur) {
                Some(p) if p.ppid > 1 && !out.contains(&p.ppid) => {
                    out.push(p.ppid);
                    cur = p.ppid;
                }
                _ => break,
            }
        }
        out
    }

    /// True when the parent is init or absent from the snapshot.
    pub fn is_orphan(&self, pid: u32) -> bool {
        match self.get(pid) {
            Some(p) => p.pid != 1 && (p.ppid <= 1 || !self.by_pid.contains_key(&p.ppid)),
            None => false,
        }
    }

    /// Processes whose parent is init or missing from the snapshot.
    pub fn orphans(&self) -> Vec<&'a Proc> {
        self.procs
            .iter()
            .filter(|p| self.is_orphan(p.pid))
            .collect()
    }
}

/// Matching processes, largest resident memory first.
pub fn select<'a>(lineage: &Lineage<'a>, filter: &Filter) -> Vec<&'a Proc> {
    let mut out: Vec<&Proc> = lineage.procs.iter().filter(|p| filter.matches(p)).collect();
    out.sort_by_key(|a| std::cmp::Reverse(a.rss_kb));
    out
}

/// Orphaned processes matching `filter`, largest resident memory first.
pub fn select_orphans<'a>(lineage: &Lineage<'a>, filter: &Filter) -> Vec<&'a Proc> {
    let detached: HashSet<u32> = lineage.orphans().iter().map(|p| p.pid).collect();
    select(lineage, filter)
        .into_iter()
        .filter(|p| detached.contains(&p.pid))
        .collect()
}

/// One heuristic that contributed to a candidate's score.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Signal {
    pub name: &'static str,
    pub weight: f64,
}

/// A process that looks like a stale dev process, with the reasons why.
#[derive(Debug)]
pub struct Candidate<'a> {
    pub proc: &'a Proc,
    pub score: f64,
    pub signals: Vec<Signal>,
}

/// Thresholds for stale-process scoring.
#[derive(Clone, Copy, Debug)]
pub struct Policy {
    pub threshold: f64,
    pub min_age_secs: u64,
}

impl Default for Policy {
    fn default() -> Self {
        Self {
            threshold: 6.0,
            min_age_secs: 300,
        }
    }
}

impl Policy {
    pub fn is_stale(&self, c: &Candidate) -> bool {
        c.score >= self.threshold
    }
}

/// Scores one process. Empty when it has no dev context, so a random old
/// daemon is never flagged.
pub fn score(lineage: &Lineage, p: &Proc) -> Vec<Signal> {
    let pattern = dev_pattern(&p.args);
    let node_modules = p.args.contains("/node_modules/");
    if pattern.is_none() && !node_modules {
        return Vec::new();
    }

    let mut signals = Vec::new();
    if let Some(name) = pattern {
        signals.push(Signal { name, weight: 5.0 });
    }
    if node_modules {
        signals.push(Signal {
            name: "node-modules",
            weight: 2.0,
        });
    }
    let orphaned = lineage.is_orphan(p.pid);
    if orphaned {
        signals.push(Signal {
            name: "orphaned",
            weight: 3.0,
        });
    }
    if no_tty(p) {
        signals.push(Signal {
            name: "no-tty",
            weight: 1.5,
        });
    }
    if orphaned && p.age_secs > 4 * 3_600 {
        signals.push(Signal {
            name: "age-4h-orphan",
            weight: 2.0,
        });
    }
    if orphaned && p.age_secs > 24 * 3_600 {
        signals.push(Signal {
            name: "age-24h-orphan",
            weight: 3.0,
        });
    }
    if p.age_secs > 7 * 86_400 {
        signals.push(Signal {
            name: "age-7d",
            weight: 5.0,
        });
    }
    signals
}

/// Scored dev processes at least `policy.min_age_secs` old, best first.
/// Guarded infrastructure is never a candidate.
pub fn scan<'a>(lineage: &Lineage<'a>, policy: &Policy) -> Vec<Candidate<'a>> {
    let mut out: Vec<Candidate> = lineage
        .procs
        .iter()
        .filter(|p| p.age_secs >= policy.min_age_secs && guard(p).is_none())
        .filter_map(|p| {
            let signals = score(lineage, p);
            if signals.is_empty() {
                None
            } else {
                let score = signals.iter().map(|s| s.weight).sum();
                Some(Candidate {
                    proc: p,
                    score,
                    signals,
                })
            }
        })
        .collect();
    out.sort_by(|a, b| {
        b.score
            .partial_cmp(&a.score)
            .unwrap_or(std::cmp::Ordering::Equal)
    });
    out
}

fn no_tty(p: &Proc) -> bool {
    matches!(p.tty.as_str(), "" | "-" | "?" | "??")
}

/// Recognized dev tool in a command line, most specific patterns first.
fn dev_pattern(args: &str) -> Option<&'static str> {
    const PATTERNS: &[(&str, &str)] = &[
        ("next dev", "next-dev"),
        ("vitest", "vitest"),
        ("vite", "vite"),
        ("jest", "jest"),
        ("webpack serve", "webpack"),
        ("nodemon", "nodemon"),
        ("storybook", "storybook"),
        ("expo start", "expo"),
        ("remix dev", "remix"),
        ("astro dev", "astro"),
        ("nuxt dev", "nuxt"),
        ("tsx watch", "tsx"),
        ("concurrently", "concurrently"),
        ("npm run dev", "npm-dev"),
        ("pnpm run dev", "pnpm-dev"),
        ("yarn dev", "yarn-dev"),
        ("bun run dev", "bun-dev"),
        ("npm test", "npm-test"),
        ("pnpm test", "pnpm-test"),
        ("yarn test", "yarn-test"),
        ("cargo watch", "cargo-watch"),
        ("cargo test", "cargo-test"),
        ("pytest", "pytest"),
        ("uvicorn", "uvicorn"),
        ("flask run", "flask"),
        ("runserver", "django"),
        ("go test", "go-test"),
        ("go run", "go-run"),
        ("chrome-headless-shell", "chrome-headless"),
        ("playwright", "playwright"),
        ("puppeteer", "puppeteer"),
    ];
    let hay = args.to_ascii_lowercase();
    PATTERNS
        .iter()
        .find(|(needle, _)| hay.contains(*needle))
        .map(|&(_, name)| name)
}

/// One matched process and the processes assigned to it.
#[derive(Debug)]
pub struct Subtree<'a> {
    pub root: &'a Proc,
    /// Parents before children. A process that is itself a match is not repeated.
    pub descendants: Vec<&'a Proc>,
}

/// Groups matches into subtrees. Each process belongs to its nearest matched
/// ancestor; a match always starts its own subtree.
pub fn forest<'a>(lineage: &Lineage<'a>, matched: &[&'a Proc]) -> Vec<Subtree<'a>> {
    let roots: HashSet<u32> = matched.iter().map(|p| p.pid).collect();
    let mut emitted: HashSet<u32> = HashSet::new();
    let mut out = Vec::new();
    for &root in matched {
        if !emitted.insert(root.pid) {
            continue;
        }
        let descendants = lineage
            .descendants(root.pid)
            .into_iter()
            .filter(|d| {
                !roots.contains(&d.pid) && lineage.nearest_root(d.pid, &roots) == Some(root.pid)
            })
            .collect();
        out.push(Subtree { root, descendants });
    }
    out
}

/// Matching processes grouped into display subtrees.
pub fn select_tree<'a>(lineage: &Lineage<'a>, filter: &Filter) -> Vec<Subtree<'a>> {
    forest(lineage, &select(lineage, filter))
}

/// What a close would do, before any signal is sent.
#[derive(Debug)]
pub struct ClosePlan<'a> {
    /// Direct matches, largest resident memory first.
    pub roots: Vec<Subtree<'a>>,
    /// Processes refused by protection, in plan order.
    pub protected: Vec<Refusal<'a>>,
    /// Explicit PIDs that do not appear in the process table.
    pub missing: Vec<u32>,
}

/// Why a process is never signalled.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Guard {
    /// reap itself or one of its ancestors.
    SelfOrAncestor,
    /// Owned by root or a system user.
    SystemUser,
    /// Executable lives under a system or application path.
    SystemPath,
    /// Infrastructure whose death would disrupt the machine or session.
    CriticalService,
}

impl Guard {
    pub fn describe(self) -> &'static str {
        match self {
            Self::SelfOrAncestor => "this reap process or its ancestor",
            Self::SystemUser => "system user",
            Self::SystemPath => "system path",
            Self::CriticalService => "critical service",
        }
    }

    /// Stable machine-readable name for JSON output.
    pub fn slug(self) -> &'static str {
        match self {
            Self::SelfOrAncestor => "self-or-ancestor",
            Self::SystemUser => "system-user",
            Self::SystemPath => "system-path",
            Self::CriticalService => "critical-service",
        }
    }
}

/// One process refused by a close, with the reason.
#[derive(Debug)]
pub struct Refusal<'a> {
    pub proc: &'a Proc,
    pub guard: Guard,
}

/// Infrastructure guard for a single process, independent of matching.
/// Guards apply to targets only; processes that die with a target tree are
/// governed by their root.
pub fn guard(p: &Proc) -> Option<Guard> {
    if p.uid < 500 {
        return Some(Guard::SystemUser);
    }
    if is_system_path(&p.args) {
        return Some(Guard::SystemPath);
    }
    if is_critical_service(&p.argv0) {
        return Some(Guard::CriticalService);
    }
    None
}

fn is_system_path(args: &str) -> bool {
    const PREFIXES: &[&str] = &[
        "/System/",
        "/usr/bin/",
        "/usr/sbin/",
        "/sbin/",
        "/usr/libexec/",
        "/Applications/",
    ];
    let exe = args.split_whitespace().next().unwrap_or("");
    PREFIXES.iter().any(|prefix| exe.starts_with(prefix))
}

fn is_critical_service(name: &str) -> bool {
    const NAMES: &[&str] = &[
        "launchd",
        "systemd",
        "dockerd",
        "containerd",
        "postgres",
        "redis-server",
        "mongod",
        "mysqld",
        "pm2",
        "supervisord",
        "tmux",
        "screen",
        "vim",
        "nvim",
        "emacs",
        "sshd",
        "ssh-agent",
        "gpg-agent",
        "login",
        "zsh",
        "bash",
        "nu",
    ];
    NAMES.contains(&name)
}

impl<'a> ClosePlan<'a> {
    /// Signal order: every descendant before its root, roots in plan order.
    pub fn signal_order(&self) -> Vec<u32> {
        let mut pids = Vec::new();
        for subtree in &self.roots {
            pids.extend(subtree.descendants.iter().rev().map(|p| p.pid));
            pids.push(subtree.root.pid);
        }
        pids
    }
}

/// Plans a close. A process is a root if it matches `filter` or its PID is in
/// `pids`. With `cascade`, every descendant of a root is included too.
/// Reap, its ancestors, and guarded infrastructure are never targets.
pub fn plan_close<'a>(
    lineage: &Lineage<'a>,
    filter: Option<&Filter>,
    pids: &[u32],
    self_pid: u32,
    cascade: bool,
) -> ClosePlan<'a> {
    let own_chain = lineage.ancestors(self_pid);

    let mut matched: Vec<&Proc> = lineage
        .procs
        .iter()
        .filter(|p| pids.contains(&p.pid) || filter.is_some_and(|f| f.matches(p)))
        .collect();
    matched.sort_by_key(|a| std::cmp::Reverse(a.rss_kb));

    let mut protected: Vec<Refusal> = Vec::new();
    let mut roots: Vec<&Proc> = Vec::new();
    for p in matched {
        let reason = if own_chain.contains(&p.pid) {
            Some(Guard::SelfOrAncestor)
        } else {
            guard(p)
        };
        match reason {
            Some(guard) => protected.push(Refusal { proc: p, guard }),
            None => roots.push(p),
        }
    }

    let mut subtrees = if cascade {
        forest(lineage, &roots)
    } else {
        roots
            .into_iter()
            .map(|root| Subtree {
                root,
                descendants: Vec::new(),
            })
            .collect()
    };

    if cascade {
        for subtree in &mut subtrees {
            let descendants = std::mem::take(&mut subtree.descendants);
            let mut kept = Vec::with_capacity(descendants.len());
            for d in descendants {
                if own_chain.contains(&d.pid) {
                    protected.push(Refusal {
                        proc: d,
                        guard: Guard::SelfOrAncestor,
                    });
                } else {
                    kept.push(d);
                }
            }
            subtree.descendants = kept;
        }
    }

    let missing = pids
        .iter()
        .copied()
        .filter(|pid| lineage.get(*pid).is_none())
        .collect();

    ClosePlan {
        roots: subtrees,
        protected,
        missing,
    }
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
            uid: 501,
            tty: "ttys000".into(),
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
        let lineage = Lineage::new(&procs);
        let f = Filter {
            kind: Some(Kind::Claude),
            min_age_secs: 3_600,
        };
        let ids: Vec<u32> = select(&lineage, &f).iter().map(|p| p.pid).collect();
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
        let lineage = Lineage::new(&procs);
        let f = Filter {
            kind: Some(Kind::Claude),
            min_age_secs: 0,
        };
        let plan = plan_close(&lineage, Some(&f), &[70, 999], 100, false);
        let roots: Vec<u32> = plan.roots.iter().map(|s| s.root.pid).collect();
        assert_eq!(roots, vec![60, 70]);
        let protected: Vec<u32> = plan.protected.iter().map(|r| r.proc.pid).collect();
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

    #[test]
    fn lineage_children_follow_snapshot_order() {
        let procs = vec![
            proc_(1, 0, "launchd", 1, 0),
            proc_(10, 1, "claude", 1, 0),
            proc_(11, 10, "cargo", 1, 0),
            proc_(12, 10, "rust-analyzer", 1, 0),
        ];
        let lineage = Lineage::new(&procs);
        assert_eq!(lineage.get(10).map(|p| p.pid), Some(10));
        assert_eq!(
            lineage.children(10).map(|p| p.pid).collect::<Vec<_>>(),
            vec![11, 12]
        );
        assert!(lineage.get(99).is_none());
    }

    #[test]
    fn lineage_descendants_are_parents_before_children() {
        let procs = vec![
            proc_(1, 0, "launchd", 1, 0),
            proc_(10, 1, "claude", 1, 0),
            proc_(11, 10, "cargo", 1, 0),
            proc_(12, 11, "rustc", 1, 0),
            proc_(13, 10, "rust-analyzer", 1, 0),
        ];
        let lineage = Lineage::new(&procs);
        let ids: Vec<u32> = lineage.descendants(10).iter().map(|p| p.pid).collect();
        assert_eq!(ids, vec![11, 12, 13]);
    }

    #[test]
    fn lineage_descendants_survive_a_parent_cycle() {
        let procs = vec![proc_(2, 3, "a", 1, 0), proc_(3, 2, "b", 1, 0)];
        let lineage = Lineage::new(&procs);
        let ids: Vec<u32> = lineage.descendants(2).iter().map(|p| p.pid).collect();
        assert_eq!(ids, vec![3]);
    }

    #[test]
    fn forest_assigns_each_process_to_its_nearest_match() {
        let procs = vec![
            proc_(10, 1, "claude", 200, 0),
            proc_(11, 10, "cargo", 100, 0),
            proc_(12, 11, "rustc", 50, 0),
            proc_(13, 10, "claude", 150, 0),
        ];
        let lineage = Lineage::new(&procs);
        let matched = vec![lineage.get(10).unwrap(), lineage.get(13).unwrap()];
        let subtrees = forest(&lineage, &matched);
        assert_eq!(subtrees.len(), 2);
        assert_eq!(subtrees[0].root.pid, 10);
        let first: Vec<u32> = subtrees[0].descendants.iter().map(|p| p.pid).collect();
        assert_eq!(first, vec![11, 12]);
        assert_eq!(subtrees[1].root.pid, 13);
        assert!(subtrees[1].descendants.is_empty());
    }

    #[test]
    fn forest_emits_a_duplicate_match_once() {
        let procs = vec![proc_(10, 1, "claude", 1, 0)];
        let lineage = Lineage::new(&procs);
        let p = lineage.get(10).unwrap();
        assert_eq!(forest(&lineage, &[p, p]).len(), 1);
    }

    #[test]
    fn lineage_ancestors_stop_at_init() {
        let procs = vec![
            proc_(1, 0, "launchd", 1, 0),
            proc_(10, 1, "claude", 1, 0),
            proc_(20, 10, "cargo", 1, 0),
            proc_(30, 20, "reap", 1, 0),
        ];
        let lineage = Lineage::new(&procs);
        assert_eq!(lineage.ancestors(30), vec![30, 20, 10]);
    }

    #[test]
    fn lineage_ancestors_survive_a_parent_cycle() {
        let procs = vec![proc_(2, 3, "a", 1, 0), proc_(3, 2, "b", 1, 0)];
        let lineage = Lineage::new(&procs);
        assert_eq!(lineage.ancestors(2), vec![2, 3]);
    }

    #[test]
    fn lineage_orphans_are_init_or_missing_parents() {
        let procs = vec![
            proc_(1, 0, "launchd", 1, 0),
            proc_(10, 1, "claude", 1, 0),
            proc_(11, 10, "cargo", 1, 0),
            proc_(12, 999, "detached", 1, 0),
        ];
        let lineage = Lineage::new(&procs);
        let ids: Vec<u32> = lineage.orphans().iter().map(|p| p.pid).collect();
        assert_eq!(ids, vec![10, 12]);
    }

    #[test]
    fn plan_cascade_includes_descendants_and_ignores_the_filter() {
        let procs = vec![
            proc_(10, 1, "claude", 200, 9_000),
            proc_(11, 10, "cargo", 300, 60),
        ];
        let lineage = Lineage::new(&procs);
        let f = Filter {
            kind: Some(Kind::Claude),
            min_age_secs: 3_600,
        };

        let flat = plan_close(&lineage, Some(&f), &[], 1, false);
        assert_eq!(flat.roots.len(), 1);
        assert!(flat.roots[0].descendants.is_empty());

        let tree = plan_close(&lineage, Some(&f), &[], 1, true);
        assert_eq!(tree.roots.len(), 1);
        let ids: Vec<u32> = tree.roots[0].descendants.iter().map(|p| p.pid).collect();
        assert_eq!(ids, vec![11]);
    }

    #[test]
    fn plan_pid_roots_cascade_too() {
        let procs = vec![
            proc_(10, 1, "claude", 200, 0),
            proc_(11, 10, "node", 300, 0),
        ];
        let lineage = Lineage::new(&procs);
        let plan = plan_close(&lineage, None, &[10], 1, true);
        assert_eq!(plan.roots[0].root.pid, 10);
        let ids: Vec<u32> = plan.roots[0].descendants.iter().map(|p| p.pid).collect();
        assert_eq!(ids, vec![11]);
    }

    #[test]
    fn signal_order_is_leaves_first() {
        let procs = vec![
            proc_(10, 1, "claude", 200, 0),
            proc_(11, 10, "cargo", 100, 0),
            proc_(12, 11, "rustc", 50, 0),
            proc_(20, 1, "claude", 300, 0),
        ];
        let lineage = Lineage::new(&procs);
        let f = Filter {
            kind: Some(Kind::Claude),
            min_age_secs: 0,
        };
        let plan = plan_close(&lineage, Some(&f), &[], 1, true);
        // Roots by RSS: 20, then 10; 10's descendants are signalled in reverse.
        assert_eq!(plan.signal_order(), vec![20, 12, 11, 10]);
    }

    #[test]
    fn forest_partition_is_exclusive_on_generated_tables() {
        // Deterministic LCG instead of proptest: the dependency lockfile is
        // frozen here, so generated cases must not need a new dev-dependency.
        let mut seed = 0x9e37_79b9_u32;
        let mut next = move || {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            seed
        };
        for _ in 0..200 {
            let n = 2 + next() % 30;
            let mut procs = Vec::new();
            for pid in 1..=n {
                let ppid = if pid == 1 { 0 } else { 1 + next() % (pid - 1) };
                let kind = if next() % 3 == 0 { "claude" } else { "cargo" };
                let rss = u64::from(next() % 500);
                procs.push(proc_(pid, ppid, kind, rss, 0));
            }
            let lineage = Lineage::new(&procs);
            let matched: Vec<&Proc> = procs.iter().filter(|p| p.pid % 3 != 0).collect();
            let subtrees = forest(&lineage, &matched);
            let mut seen = HashSet::new();
            for subtree in &subtrees {
                assert!(seen.insert(subtree.root.pid), "root repeated");
                for d in &subtree.descendants {
                    assert!(seen.insert(d.pid), "pid {} assigned twice", d.pid);
                }
            }
            let root_ids: HashSet<u32> = subtrees.iter().map(|s| s.root.pid).collect();
            let matched_ids: HashSet<u32> = matched.iter().map(|p| p.pid).collect();
            assert_eq!(root_ids, matched_ids);
        }
    }

    #[test]
    fn duration_roundtrips_generated_values() {
        for n in (0..=1_000u64).chain([u64::MAX / 2, u64::MAX]) {
            assert_eq!(parse_duration(&n.to_string()), Ok(n));
            assert_eq!(parse_duration(&format!("{n}s")), Ok(n));
        }
    }

    #[test]
    fn plan_never_targets_protected_on_generated_tables() {
        let mut seed = 0x1234_5678_u32;
        let mut next = move || {
            seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            seed
        };
        for _ in 0..200 {
            let n = 2 + next() % 30;
            let mut procs = Vec::new();
            for pid in 1..=n {
                let ppid = if pid == 1 { 0 } else { 1 + next() % (pid - 1) };
                let kind = if next() % 3 == 0 { "claude" } else { "cargo" };
                let rss = u64::from(next() % 500);
                procs.push(proc_(pid, ppid, kind, rss, u64::from(next() % 100)));
            }
            let lineage = Lineage::new(&procs);
            let self_pid = 1 + next() % n;
            let protected = lineage.ancestors(self_pid);
            let other = 1 + next() % n;
            let plan = plan_close(&lineage, None, &[self_pid, other], self_pid, true);
            for pid in plan.signal_order() {
                assert!(!protected.contains(&pid), "protected pid {pid} planned");
            }
        }
    }

    #[test]
    fn signal_order_lists_descendants_before_their_roots() {
        let procs = vec![
            proc_(10, 1, "claude", 200, 0),
            proc_(11, 10, "cargo", 100, 0),
            proc_(12, 11, "rustc", 50, 0),
            proc_(20, 1, "claude", 300, 0),
            proc_(21, 20, "cargo", 150, 0),
        ];
        let lineage = Lineage::new(&procs);
        let f = Filter {
            kind: Some(Kind::Claude),
            min_age_secs: 0,
        };
        let plan = plan_close(&lineage, Some(&f), &[], 1, true);
        let order = plan.signal_order();
        // Roots by RSS: 20 then 10; each subtree's descendants are reversed.
        assert_eq!(order, vec![21, 20, 12, 11, 10]);
        let mut planned: Vec<u32> = Vec::new();
        for subtree in &plan.roots {
            planned.push(subtree.root.pid);
            planned.extend(subtree.descendants.iter().map(|p| p.pid));
        }
        let mut sorted_order = order;
        sorted_order.sort_unstable();
        planned.sort_unstable();
        assert_eq!(sorted_order, planned);
    }

    #[test]
    fn filter_without_kind_requires_a_category() {
        let procs = vec![proc_(1, 0, "claude", 10, 0), proc_(2, 1, "node", 10, 0)];
        let lineage = Lineage::new(&procs);
        let ids: Vec<u32> = select(&lineage, &Filter::default())
            .iter()
            .map(|p| p.pid)
            .collect();
        assert_eq!(ids, vec![1]);
    }

    #[test]
    fn select_orphans_keeps_only_detached_processes() {
        let procs = vec![
            proc_(10, 1, "claude", 1, 0),
            proc_(11, 10, "cargo", 1, 0),
            proc_(12, 999, "claude", 1, 0),
        ];
        let lineage = Lineage::new(&procs);
        let f = Filter {
            kind: Some(Kind::Claude),
            min_age_secs: 0,
        };
        let ids: Vec<u32> = select_orphans(&lineage, &f).iter().map(|p| p.pid).collect();
        assert_eq!(ids, vec![10, 12]);
    }

    #[test]
    fn guard_protects_system_users_paths_and_services() {
        assert_eq!(guard(&proc_(1, 0, "claude", 1, 0)), None);

        let root_owned = Proc {
            uid: 0,
            ..proc_(2, 1, "claude", 1, 0)
        };
        assert_eq!(guard(&root_owned), Some(Guard::SystemUser));

        let mut system_tool = proc_(3, 1, "claude", 1, 0);
        system_tool.args = "/usr/bin/claude --resume".into();
        assert_eq!(guard(&system_tool), Some(Guard::SystemPath));

        assert_eq!(
            guard(&proc_(4, 1, "postgres", 1, 0)),
            Some(Guard::CriticalService)
        );
        assert_eq!(Guard::CriticalService.slug(), "critical-service");
    }

    #[test]
    fn plan_refuses_guarded_processes() {
        let procs = vec![
            proc_(10, 1, "claude", 200, 0),
            Proc {
                uid: 0,
                ..proc_(11, 10, "claude", 100, 0)
            },
        ];
        let lineage = Lineage::new(&procs);
        let plan = plan_close(&lineage, None, &[10, 11], 1, false);
        assert_eq!(plan.roots.len(), 1);
        assert_eq!(plan.roots[0].root.pid, 10);
        assert_eq!(plan.protected.len(), 1);
        assert_eq!(plan.protected[0].proc.pid, 11);
        assert_eq!(plan.protected[0].guard, Guard::SystemUser);
    }

    #[test]
    fn score_needs_dev_context() {
        let procs = vec![proc_(1, 0, "launchd", 1, 90_000)];
        let lineage = Lineage::new(&procs);
        assert!(score(&lineage, lineage.get(1).unwrap()).is_empty());
    }

    #[test]
    fn scan_scores_dev_processes_with_reasons() {
        let procs = vec![
            proc_(1, 0, "launchd", 1, 0),
            Proc {
                tty: "??".into(),
                ..proc_(10, 1, "vite", 500, 90_000)
            },
            proc_(11, 1, "postgres", 100, 90_000),
            proc_(12, 1, "vite", 100, 60),
        ];
        let lineage = Lineage::new(&procs);
        let policy = Policy::default();
        let cands = scan(&lineage, &policy);
        assert_eq!(cands.len(), 1);
        assert_eq!(cands[0].proc.pid, 10);
        let names: Vec<&str> = cands[0].signals.iter().map(|s| s.name).collect();
        assert_eq!(
            names,
            vec![
                "vite",
                "orphaned",
                "no-tty",
                "age-4h-orphan",
                "age-24h-orphan"
            ]
        );
        assert!((cands[0].score - 14.5).abs() < f64::EPSILON);
        assert!(policy.is_stale(&cands[0]));
    }
}
