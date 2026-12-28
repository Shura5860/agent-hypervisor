use std::time::Duration;

use ahv_core::{AhvError, OomKillStrategy, SessionId, TelemetryEvent};
use rsb_sandbox::sys::rustix::process::{Pid, Signal, kill_process};

use crate::cgroup::MemoryPressure;
use crate::tracker::TrackedProcess;

#[derive(Debug, Clone)]
pub struct WatchdogConfig {
    pub session_id: SessionId,
    pub memory_high_bytes: u64,
    pub memory_max_bytes: u64,
    pub strategy: OomKillStrategy,
    pub poll_interval: Duration,
    pub kill_cooldown: Duration,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatchdogAction {
    None,
    KillChild { pid: u32, rss_bytes: u64 },
    KillSession { total_rss_bytes: u64 },
}

#[derive(Debug, Clone, Default)]
pub struct WatchdogStats {
    pub peak_rss_bytes: u64,
    pub peak_pids: usize,
    pub last_psi: Option<MemoryPressure>,
    pub psi_event_driven: bool,
    pub psi_wakeups: usize,
    pub events: Vec<TelemetryEvent>,
}

const PSI_SOME_AVG10_THRESHOLD: f64 = 10.0;

/// Pure decision function for memory-pressure watchdog actions.
pub fn evaluate_memory_pressure(
    total_rss_bytes: u64,
    psi: Option<MemoryPressure>,
    cfg: &WatchdogConfig,
    heaviest_child: Option<&TrackedProcess>,
) -> WatchdogAction {
    let psi_early_threshold = cfg.memory_high_bytes.saturating_mul(85) / 100;
    let psi_triggered = psi.is_some_and(|p| p.some_avg10 >= PSI_SOME_AVG10_THRESHOLD)
        && total_rss_bytes >= psi_early_threshold;
    let triggered = total_rss_bytes >= cfg.memory_high_bytes || psi_triggered;

    if !triggered {
        return WatchdogAction::None;
    }

    match cfg.strategy {
        OomKillStrategy::HeaviestChildFirst => {
            if let Some(child) = heaviest_child {
                WatchdogAction::KillChild {
                    pid: child.pid,
                    rss_bytes: child.rss_bytes,
                }
            } else if total_rss_bytes >= cfg.memory_max_bytes {
                WatchdogAction::KillSession { total_rss_bytes }
            } else {
                WatchdogAction::None
            }
        }
        OomKillStrategy::SessionGroup => WatchdogAction::KillSession { total_rss_bytes },
    }
}

pub fn send_sigkill(pid: u32) -> Result<(), AhvError> {
    let Some(target) = Pid::from_raw(pid as i32) else {
        return Err(AhvError::Runtime(format!("invalid PID {pid} for SIGKILL")));
    };
    kill_process(target, Signal::KILL)
        .map_err(|err| AhvError::Runtime(format!("failed to send SIGKILL to pid {pid}: {err}")))
}

#[cfg(test)]
mod tests {
    use std::process::Command;
    use std::thread;

    use super::*;
    use crate::tracker::{ProcessTracker, ProcfsTracker};

    fn test_cfg(strategy: OomKillStrategy) -> WatchdogConfig {
        WatchdogConfig {
            session_id: SessionId::new(),
            memory_high_bytes: 1000,
            memory_max_bytes: 2000,
            strategy,
            poll_interval: Duration::from_millis(50),
            kill_cooldown: Duration::from_millis(200),
        }
    }

    fn sample_child() -> TrackedProcess {
        TrackedProcess {
            pid: 4242,
            ppid: 1000,
            rss_bytes: 700,
            open_fds: 4,
        }
    }

    #[test]
    fn no_action_below_threshold() {
        let cfg = test_cfg(OomKillStrategy::HeaviestChildFirst);
        let child = sample_child();
        assert_eq!(
            evaluate_memory_pressure(500, None, &cfg, Some(&child)),
            WatchdogAction::None
        );
    }

    #[test]
    fn kills_heaviest_child_above_memory_high() {
        let cfg = test_cfg(OomKillStrategy::HeaviestChildFirst);
        let child = sample_child();
        assert_eq!(
            evaluate_memory_pressure(1000, None, &cfg, Some(&child)),
            WatchdogAction::KillChild {
                pid: 4242,
                rss_bytes: 700,
            }
        );
    }

    #[test]
    fn no_action_between_high_and_max_without_child() {
        let cfg = test_cfg(OomKillStrategy::HeaviestChildFirst);
        assert_eq!(
            evaluate_memory_pressure(1500, None, &cfg, None),
            WatchdogAction::None
        );
    }

    #[test]
    fn kills_session_at_memory_max_without_child() {
        let cfg = test_cfg(OomKillStrategy::HeaviestChildFirst);
        assert_eq!(
            evaluate_memory_pressure(2000, None, &cfg, None),
            WatchdogAction::KillSession {
                total_rss_bytes: 2000,
            }
        );
    }

    #[test]
    fn kills_session_under_session_group_strategy() {
        let cfg = test_cfg(OomKillStrategy::SessionGroup);
        let child = sample_child();
        assert_eq!(
            evaluate_memory_pressure(1200, None, &cfg, Some(&child)),
            WatchdogAction::KillSession {
                total_rss_bytes: 1200,
            }
        );
    }

    #[test]
    fn psi_triggers_early_at_90_percent() {
        let cfg = test_cfg(OomKillStrategy::HeaviestChildFirst);
        let child = sample_child();
        let psi = Some(MemoryPressure {
            some_avg10: 10.0,
            full_avg10: 2.0,
        });
        assert_eq!(
            evaluate_memory_pressure(900, psi, &cfg, Some(&child)),
            WatchdogAction::KillChild {
                pid: 4242,
                rss_bytes: 700,
            }
        );
    }

    #[test]
    fn finds_and_sigkills_real_child_process() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "sleep 30"])
            .spawn()
            .expect("failed to spawn sleep child");

        let child_pid = child.id();
        thread::sleep(Duration::from_millis(50));

        let tracker = ProcfsTracker;
        let tree = tracker
            .snapshot_tree(std::process::id())
            .expect("snapshot_tree failed");
        assert!(
            tree.iter().any(|p| p.pid == child_pid),
            "spawned child pid {child_pid} should appear in process tree"
        );

        let heaviest = tracker
            .heaviest_child(std::process::id())
            .expect("heaviest_child failed")
            .expect("expected at least one child process");

        send_sigkill(child_pid).expect("send_sigkill failed");
        let _ = heaviest;

        let status = child.wait().expect("failed to wait on killed child");
        assert!(!status.success(), "SIGKILLed child must not succeed");
    }
}
