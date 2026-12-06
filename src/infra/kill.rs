//! `Signaller` backed by the `kill` command: SIGTERM, then SIGKILL after a grace period.

use crate::domain::Signaller;
use std::process::Command;
use std::time::{Duration, Instant};

pub struct KillSignaller {
    pub grace: Duration,
}

impl Default for KillSignaller {
    fn default() -> Self {
        Self {
            grace: Duration::from_secs(3),
        }
    }
}

impl Signaller for KillSignaller {
    fn terminate(&self, pid: u32) -> Result<(), String> {
        send(pid, "TERM")?;
        let deadline = Instant::now() + self.grace;
        while Instant::now() < deadline {
            if !alive(pid) {
                return Ok(());
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        send(pid, "KILL")
    }
}

fn send(pid: u32, sig: &str) -> Result<(), String> {
    let status = Command::new("kill")
        .arg(format!("-{sig}"))
        .arg(pid.to_string())
        .status()
        .map_err(|e| format!("failed to run kill: {e}"))?;
    if status.success() {
        Ok(())
    } else {
        Err(format!("kill -{sig} exited with {status}"))
    }
}

fn alive(pid: u32) -> bool {
    Command::new("kill")
        .arg("-0")
        .arg(pid.to_string())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}
