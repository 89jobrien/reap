//! Integration: the ps adapter against the real process table.

use reap::domain::ProcessSource;
use reap::infra::ps::PsSource;

#[test]
fn snapshot_contains_this_process() {
    let procs = PsSource.snapshot().expect("ps snapshot should succeed");
    assert!(
        procs.iter().any(|p| p.pid == std::process::id()),
        "snapshot should contain the test process"
    );
}
