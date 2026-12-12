//! End-to-end tests against the built binary.

use std::process::{Command, Output};

fn reap(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_reap"))
        .args(args)
        .output()
        .expect("reap should run")
}

#[test]
fn list_succeeds() {
    let out = reap(&["list"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        stdout.contains("PID") || stdout.contains("no matching processes"),
        "{stdout}"
    );
}

#[test]
fn list_tree_and_orphans_succeed() {
    assert!(reap(&["list", "--tree"]).status.success());
    assert!(reap(&["list", "--orphans"]).status.success());
}

#[test]
fn close_without_selector_refuses() {
    let out = reap(&["close", "--yes"]);
    assert!(!out.status.success());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("refusing"), "{stderr}");
}

#[test]
fn close_unknown_pid_is_a_safe_no_op() {
    // 4_000_000_000 exceeds every OS PID limit, so this can never signal anything.
    let out = reap(&["close", "--pid", "4000000000"]);
    assert!(out.status.success());
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("nothing to close"), "{stdout}");
}

#[test]
fn scan_and_json_outputs_succeed() {
    assert!(reap(&["scan"]).status.success());
    assert!(reap(&["scan", "--all", "--json"]).status.success());
    assert!(reap(&["list", "--json"]).status.success());
    // Dry run by default: safe even when stale processes exist.
    assert!(reap(&["close", "--stale"]).status.success());
}
