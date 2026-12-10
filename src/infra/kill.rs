//! `Signaller` backed by the `kill` command: SIGTERM, then SIGKILL after a grace period.

use crate::domain::{Error, SignalOutcome, Signaller};
use std::process::Command;
use std::time::{Duration, Instant};

pub struct KillSignaller {
    grace: Duration,
}

impl KillSignaller {
    pub fn new(grace: Duration) -> Self {
        Self { grace }
    }
}

impl Default for KillSignaller {
    fn default() -> Self {
        Self::new(Duration::from_secs(3))
    }
}

impl Signaller for KillSignaller {
    fn terminate_all(&self, pids: &[u32]) -> Vec<SignalOutcome> {
        let mut outcomes: Vec<Result<(), Error>> =
            pids.iter().map(|&pid| send(pid, "TERM")).collect();

        let deadline = Instant::now() + self.grace;
        while Instant::now() < deadline {
            let any_alive = pids
                .iter()
                .zip(outcomes.iter())
                .any(|(&pid, res)| res.is_ok() && alive(pid));
            if !any_alive {
                break;
            }
            std::thread::sleep(Duration::from_millis(100));
        }

        for (&pid, res) in pids.iter().zip(outcomes.iter_mut()) {
            if res.is_err() || !alive(pid) {
                continue;
            }
            *res = send(pid, "KILL").and_then(|()| {
                if alive(pid) {
                    Err(Error::Signal {
                        pid,
                        reason: "still alive after SIGKILL".into(),
                    })
                } else {
                    Ok(())
                }
            });
        }

        pids.iter()
            .copied()
            .zip(outcomes)
            .map(|(pid, result)| SignalOutcome { pid, result })
            .collect()
    }
}

fn send(pid: u32, sig: &str) -> Result<(), Error> {
    let out = Command::new("kill")
        .arg(format!("-{sig}"))
        .arg(pid.to_string())
        .output()
        .map_err(|e| Error::Signal {
            pid,
            reason: format!("failed to run kill: {e}"),
        })?;
    if out.status.success() || is_no_such_process(&out.stderr) {
        Ok(())
    } else {
        Err(Error::Signal {
            pid,
            reason: format!("kill -{sig} exited with {}", out.status),
        })
    }
}

// kill exits nonzero when the target is already gone; that is success for us.
fn is_no_such_process(stderr: &[u8]) -> bool {
    let s = String::from_utf8_lossy(stderr).to_ascii_lowercase();
    s.contains("no such process") || s.contains("no such pid")
}

/// True when `pid` exists and is not a zombie awaiting its parent.
fn alive(pid: u32) -> bool {
    let out = match Command::new("ps")
        .args(["-o", "stat=", "-p", &pid.to_string()])
        .output()
    {
        Ok(out) => out,
        Err(_) => return false,
    };
    let stat = String::from_utf8_lossy(&out.stdout);
    let stat = stat.trim();
    !stat.is_empty() && !stat.starts_with('Z')
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_batch_is_a_no_op() {
        let signaller = KillSignaller::new(Duration::from_millis(1));
        assert!(signaller.terminate_all(&[]).is_empty());
    }

    #[test]
    fn terminates_a_sleeping_child() {
        let mut child = Command::new("sleep")
            .arg("30")
            .spawn()
            .expect("spawn sleep");
        let pid = child.id();
        let signaller = KillSignaller::new(Duration::from_secs(3));
        let results = signaller.terminate_all(&[pid]);
        assert_eq!(results.len(), 1);
        assert_eq!(results[0].pid, pid);
        assert!(results[0].result.is_ok(), "{:?}", results[0].result);
        // sleep dies on SIGTERM; its zombie is reaped here.
        assert!(!child.wait().expect("wait").success());
    }

    #[test]
    fn zombie_pid_reports_ok() {
        let mut child = Command::new("sleep").arg("0").spawn().expect("spawn sleep");
        let pid = child.id();
        // Let the child exit; it stays a zombie under this test until reaped,
        // so the PID cannot be reused while we signal it.
        std::thread::sleep(Duration::from_millis(200));
        let signaller = KillSignaller::new(Duration::from_millis(10));
        let results = signaller.terminate_all(&[pid]);
        assert!(results[0].result.is_ok());
        let _ = child.wait();
    }

    #[test]
    fn no_such_process_messages_are_recognized() {
        assert!(is_no_such_process(b"kill: 123: No such process"));
        assert!(is_no_such_process(b"kill: No such pid"));
        assert!(!is_no_such_process(b"kill: Operation not permitted"));
    }
}
