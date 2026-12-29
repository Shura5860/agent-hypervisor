pub mod cgroup;
#[cfg(feature = "ebpf")]
pub mod ebpf_tracker;
pub mod net_jail;
pub mod sandbox;
pub mod tracker;
pub mod watchdog;

use std::fs::File;
use std::io::Read;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicI32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use ahv_core::{
    AhvError, Policy, ProcessNodeSnapshot, SessionId, SessionSnapshot, TelemetryEvent,
    now_unix_secs, remove_session_snapshot, write_session_snapshot,
};
use rsb_sandbox::sys::pidfd::PidFd;
use rsb_sandbox::sys::rustix::event::{PollFd, PollFlags, Timespec, poll};
use rsb_sandbox::sys::rustix::fd::BorrowedFd;
use rsb_sandbox::sys::rustix::io::Errno;
use rsb_sandbox::sys::rustix::process::{Pid, WaitOptions, waitpid};

pub use cgroup::{
    AdaptiveCgroupController, CgroupBackend, CgroupController, MemoryPressure,
    detect_cgroup_backend, format_psi_trigger, parse_psi_memory_pressure,
};
pub use net_jail::{
    LANDLOCK_NET_MIN_ABI, apply_tcp_port_jail, apply_udp_raw_seccomp_block,
    probe_landlock_net_abi, udp_seccomp_supported,
};
pub use sandbox::{ParsedPathRule, RunOptions, SandboxAdapter, parse_allowed_path};
pub use tracker::{ProcessTracker, ProcfsTracker, TrackedProcess, TrackerTier, select_tracker};
pub use watchdog::{
    WatchdogAction, WatchdogConfig, WatchdogStats, evaluate_memory_pressure, send_sigkill,
};

const DEFAULT_POLL_INTERVAL: Duration = Duration::from_millis(50);
const DEFAULT_KILL_COOLDOWN: Duration = Duration::from_millis(200);
const PSI_STALL_THRESHOLD_US: u64 = 50_000;
const PSI_WINDOW_US: u64 = 1_000_000;
const SIGINT_NUM: i32 = 2;
const SIGTERM_NUM: i32 = 15;

static TERMINATION_SIGNAL: AtomicI32 = AtomicI32::new(0);

extern "C" fn handle_termination_signal(sig: i32) {
    TERMINATION_SIGNAL.store(sig, Ordering::SeqCst);
}

unsafe extern "C" {
    fn signal(signum: i32, handler: usize) -> usize;
}

struct SignalGuard {
    prev_sigint: usize,
    prev_sigterm: usize,
}

impl SignalGuard {
    fn install() -> Self {
        TERMINATION_SIGNAL.store(0, Ordering::SeqCst);
        let handler = handle_termination_signal as *const () as usize;
        // SAFETY: `handle_termination_signal` is async-signal-safe (only an atomic store).
        let prev_sigint = unsafe { signal(SIGINT_NUM, handler) };
        let prev_sigterm = unsafe { signal(SIGTERM_NUM, handler) };
        Self {
            prev_sigint,
            prev_sigterm,
        }
    }
}

impl Drop for SignalGuard {
    fn drop(&mut self) {
        // SAFETY: Restores the exact previous dispositions returned by `signal`.
        unsafe {
            signal(SIGINT_NUM, self.prev_sigint);
            signal(SIGTERM_NUM, self.prev_sigterm);
        }
        TERMINATION_SIGNAL.store(0, Ordering::SeqCst);
    }
}

struct PollOutcome {
    exited: bool,
    psi_triggered: bool,
}

fn poll_pidfd_and_psi(
    pidfd: &PidFd,
    psi_fd: Option<&File>,
    timeout_ms: i32,
) -> Result<PollOutcome, AhvError> {
    // SAFETY: `pidfd` and `psi_fd` outlive the borrowed descriptors in `fds`.
    let pid_bfd = unsafe { BorrowedFd::borrow_raw(pidfd.as_raw_fd()) };
    let psi_bfd = psi_fd.map(|f| unsafe { BorrowedFd::borrow_raw(f.as_raw_fd()) });

    let mut fds = Vec::with_capacity(2);
    fds.push(PollFd::new(&pid_bfd, PollFlags::IN));
    if let Some(ref bfd) = psi_bfd {
        fds.push(PollFd::new(bfd, PollFlags::PRI));
    }

    let ms = timeout_ms.max(0) as u64;
    let ts = Timespec {
        tv_sec: (ms / 1000) as _,
        tv_nsec: ((ms % 1000) * 1_000_000) as _,
    };

    match poll(&mut fds, Some(&ts)) {
        Ok(_) => {
            let exited = fds[0]
                .revents()
                .intersects(PollFlags::IN | PollFlags::HUP | PollFlags::ERR);
            let psi_triggered = fds
                .get(1)
                .is_some_and(|p| p.revents().intersects(PollFlags::PRI));
            Ok(PollOutcome {
                exited,
                psi_triggered,
            })
        }
        Err(Errno::INTR) => Ok(PollOutcome {
            exited: false,
            psi_triggered: false,
        }),
        Err(err) => Err(AhvError::Runtime(format!(
            "poll on pidfd/psi failed: {err}"
        ))),
    }
}

#[derive(Debug, Clone)]
pub struct RunReport {
    pub session_id: SessionId,
    pub exit_code: Option<i32>,
    pub signal: Option<i32>,
    pub tracker_tier: TrackerTier,
    pub cgroup_backend: CgroupBackend,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub stats: WatchdogStats,
}

pub struct RuntimeSupervisor {
    pub session_id: SessionId,
    pub policy: Policy,
    pub tracker: Box<dyn ProcessTracker>,
    pub cgroup: AdaptiveCgroupController,
}

impl RuntimeSupervisor {
    pub fn from_policy(policy: Policy) -> Result<Self, AhvError> {
        policy.validate()?;
        let tracker = select_tracker(policy.runtime.require_ebpf)?;
        let cgroup = AdaptiveCgroupController::detect();
        Ok(Self {
            session_id: SessionId::new(),
            policy,
            tracker,
            cgroup,
        })
    }

    pub fn prepare_sandbox(
        &self,
        program: &str,
        args: &[String],
    ) -> Result<rsb_sandbox::SandboxBuilder, AhvError> {
        SandboxAdapter::build_for_policy(program, args, &self.policy.runtime)
    }

    pub fn run_command(&self, program: &str, args: &[String]) -> Result<RunReport, AhvError> {
        self.run_command_with_options(program, args, &RunOptions::default())
    }

    pub fn run_command_with_options(
        &self,
        program: &str,
        args: &[String],
        options: &RunOptions,
    ) -> Result<RunReport, AhvError> {
        self.cgroup
            .apply_limits(&self.session_id, &self.policy.runtime)?;

        let result = self.run_command_inner(program, args, options);
        if let Some(dir) = &options.state_dir {
            remove_session_snapshot(dir, &self.session_id);
        }
        let _ = self.cgroup.cleanup(&self.session_id);
        result
    }

    fn run_command_inner(
        &self,
        program: &str,
        args: &[String],
        options: &RunOptions,
    ) -> Result<RunReport, AhvError> {
        let prepared = SandboxAdapter::build_for_policy_with_options(
            program,
            args,
            &self.policy.runtime,
            options,
        )?
        .prepare()
        .map_err(|e| AhvError::Runtime(format!("sandbox prepare failed: {e}")))?;

        let mut spawned = prepared
            .spawn_piped()
            .map_err(|e| AhvError::Runtime(format!("sandbox spawn failed: {e}")))?;

        let root_pid = spawned.pid() as u32;
        if let Err(err) = self.cgroup.attach_pid(&self.session_id, root_pid) {
            if self.policy.runtime.strict_cgroups {
                let _ = spawned.kill_and_wait();
                return Err(err);
            }
            tracing::warn!(
                session_id = %self.session_id,
                pid = root_pid,
                error = %err,
                "failed to attach root pid to cgroup; continuing with watchdog fallback"
            );
        }

        let stdout_handle = spawned.stdout.take().map(|fd| {
            thread::spawn(move || {
                let mut file = File::from(fd);
                let mut buf = Vec::new();
                let _ = file.read_to_end(&mut buf);
                buf
            })
        });

        let stderr_handle = spawned.stderr.take().map(|fd| {
            thread::spawn(move || {
                let mut file = File::from(fd);
                let mut buf = Vec::new();
                let _ = file.read_to_end(&mut buf);
                buf
            })
        });

        let pidfd = spawned
            .pidfd()
            .map_err(|e| AhvError::Runtime(format!("failed to open pidfd for {root_pid}: {e}")))?;

        let watchdog_cfg = WatchdogConfig {
            session_id: self.session_id,
            memory_high_bytes: self.policy.runtime.memory_high_mb.saturating_mul(1024 * 1024),
            memory_max_bytes: self.policy.runtime.memory_max_mb.saturating_mul(1024 * 1024),
            strategy: self.policy.runtime.oom_kill_strategy,
            poll_interval: DEFAULT_POLL_INTERVAL,
            kill_cooldown: DEFAULT_KILL_COOLDOWN,
        };

        let psi_trigger =
            self.cgroup
                .open_psi_trigger(&self.session_id, PSI_STALL_THRESHOLD_US, PSI_WINDOW_US);

        let mut stats = WatchdogStats {
            psi_event_driven: psi_trigger.is_some(),
            ..WatchdogStats::default()
        };
        let mut last_kill: Option<Instant> = None;
        let mut killed_session = false;
        let mut interrupted_signal: Option<i32> = None;
        let mut reaped_status: Option<(Option<i32>, Option<i32>)> = None;
        let _signal_guard = SignalGuard::install();
        let poll_ms = watchdog_cfg.poll_interval.as_millis() as i32;
        let started_at_unix = now_unix_secs();

        if let Some(dir) = &options.state_dir {
            let _ = write_session_snapshot(
                dir,
                &SessionSnapshot {
                    session_id: self.session_id,
                    name: self.policy.session.name.clone(),
                    tenant_id: self.policy.session.tenant_id.clone(),
                    root_pid,
                    tracker_tier: self.tracker.tier().to_string(),
                    cgroup_backend: self.cgroup.backend().to_string(),
                    rss_bytes: 0,
                    peak_rss_bytes: 0,
                    pids: 1,
                    peak_pids: 1,
                    open_fds: 0,
                    oom_kills: 0,
                    a2a_proxy_addr: options.a2a_proxy_addr.clone(),
                    kv_guard_proxy_addr: options.kv_guard_proxy_addr.clone(),
                    started_at_unix,
                    updated_at_unix: started_at_unix,
                    processes: Vec::new(),
                },
            );
        }

        loop {
            let pending_sig = TERMINATION_SIGNAL.load(Ordering::SeqCst);
            if pending_sig != 0 {
                tracing::warn!(
                    session_id = %self.session_id,
                    signal = pending_sig,
                    "received termination signal; tearing down sandbox tree"
                );
                let _ = self.cgroup.kill_all(&self.session_id);
                let tree = self.tracker.snapshot_tree(root_pid).unwrap_or_default();
                for proc_node in &tree {
                    if proc_node.pid != root_pid {
                        let _ = send_sigkill(proc_node.pid);
                    }
                }
                let _ = spawned.kill_and_wait();
                interrupted_signal = Some(pending_sig);
                break;
            }

            let psi_triggered = match poll_pidfd_and_psi(&pidfd, psi_trigger.as_ref(), poll_ms) {
                Ok(outcome) => {
                    if outcome.exited {
                        break;
                    }
                    outcome.psi_triggered
                }
                Err(err) => {
                    tracing::warn!(
                        session_id = %self.session_id,
                        pid = root_pid,
                        error = %err,
                        "pidfd/psi poll error; breaking supervision loop"
                    );
                    break;
                }
            };

            let pending_sig = TERMINATION_SIGNAL.load(Ordering::SeqCst);
            if pending_sig != 0 {
                tracing::warn!(
                    session_id = %self.session_id,
                    signal = pending_sig,
                    "received termination signal; tearing down sandbox tree"
                );
                let _ = self.cgroup.kill_all(&self.session_id);
                let tree = self.tracker.snapshot_tree(root_pid).unwrap_or_default();
                for proc_node in &tree {
                    if proc_node.pid != root_pid {
                        let _ = send_sigkill(proc_node.pid);
                    }
                }
                let _ = spawned.kill_and_wait();
                interrupted_signal = Some(pending_sig);
                break;
            }

            if let Some(pid) = Pid::from_raw(root_pid as i32) {
                if let Ok(Some((_reaped, ws))) = waitpid(Some(pid), WaitOptions::NOHANG) {
                    reaped_status = Some((ws.exit_status(), ws.terminating_signal()));
                    break;
                }
            }

            if psi_triggered {
                stats.psi_wakeups = stats.psi_wakeups.saturating_add(1);
            }

            let tree = self.tracker.snapshot_tree(root_pid).unwrap_or_default();
            let pids_count = tree.len();
            let tree_rss_bytes: u64 = tree.iter().map(|p| p.rss_bytes).sum();
            let total_open_fds: usize = tree.iter().map(|p| p.open_fds).sum();
            // cgroup v2 `memory.current` excludes pages allocated before `attach_pid`,
            // so take the max of cgroup accounting and `/proc` tree RSS.
            let cgroup_rss = self
                .cgroup
                .memory_current_bytes(&self.session_id)
                .ok()
                .flatten()
                .unwrap_or(0);
            let total_rss_bytes = cgroup_rss.max(tree_rss_bytes);
            let mut psi = self
                .cgroup
                .read_memory_pressure(&self.session_id)
                .ok()
                .flatten();
            if psi_triggered {
                psi = Some(match psi {
                    Some(p) => MemoryPressure {
                        some_avg10: p.some_avg10.max(10.0),
                        full_avg10: p.full_avg10,
                    },
                    None => MemoryPressure {
                        some_avg10: 10.0,
                        full_avg10: 0.0,
                    },
                });
            }

            stats.peak_rss_bytes = stats.peak_rss_bytes.max(total_rss_bytes);
            stats.peak_pids = stats.peak_pids.max(pids_count);
            stats.last_psi = psi;

            let cooldown_ready =
                last_kill.is_none_or(|t| t.elapsed() >= watchdog_cfg.kill_cooldown);
            if cooldown_ready {
                let heaviest_child = tree
                    .iter()
                    .filter(|p| p.pid != root_pid)
                    .max_by_key(|p| p.rss_bytes);

                match evaluate_memory_pressure(total_rss_bytes, psi, &watchdog_cfg, heaviest_child)
                {
                    WatchdogAction::None => {}
                    WatchdogAction::KillChild { pid, rss_bytes } => {
                        match send_sigkill(pid) {
                            Ok(()) => {
                                stats.events.push(TelemetryEvent::OomChildKilled {
                                    session_id: self.session_id,
                                    pid,
                                    rss_bytes,
                                });
                            }
                            Err(err) => {
                                tracing::warn!(
                                    session_id = %self.session_id,
                                    pid,
                                    error = %err,
                                    "failed to SIGKILL heaviest child"
                                );
                            }
                        }
                        last_kill = Some(Instant::now());
                    }
                    WatchdogAction::KillSession { total_rss_bytes } => {
                        tracing::warn!(
                            session_id = %self.session_id,
                            total_rss_bytes,
                            "memory limit exceeded; terminating sandbox session"
                        );
                        let _ = spawned.kill_and_wait();
                        killed_session = true;
                        break;
                    }
                }
            }

            if let Some(dir) = &options.state_dir {
                let oom_kills = stats
                    .events
                    .iter()
                    .filter(|e| matches!(e, TelemetryEvent::OomChildKilled { .. }))
                    .count();
                let processes: Vec<ProcessNodeSnapshot> = tree
                    .iter()
                    .map(|p| {
                        let comm = std::fs::read_to_string(format!("/proc/{}/comm", p.pid))
                            .map(|s| s.trim().to_string())
                            .ok()
                            .filter(|s| !s.is_empty())
                            .unwrap_or_else(|| p.pid.to_string());
                        ProcessNodeSnapshot {
                            pid: p.pid,
                            ppid: p.ppid,
                            comm,
                            rss_bytes: p.rss_bytes,
                            open_fds: p.open_fds,
                        }
                    })
                    .collect();
                let _ = write_session_snapshot(
                    dir,
                    &SessionSnapshot {
                        session_id: self.session_id,
                        name: self.policy.session.name.clone(),
                        tenant_id: self.policy.session.tenant_id.clone(),
                        root_pid,
                        tracker_tier: self.tracker.tier().to_string(),
                        cgroup_backend: self.cgroup.backend().to_string(),
                        rss_bytes: total_rss_bytes,
                        peak_rss_bytes: stats.peak_rss_bytes,
                        pids: pids_count,
                        peak_pids: stats.peak_pids,
                        open_fds: total_open_fds,
                        oom_kills,
                        a2a_proxy_addr: options.a2a_proxy_addr.clone(),
                        kv_guard_proxy_addr: options.kv_guard_proxy_addr.clone(),
                        started_at_unix,
                        updated_at_unix: now_unix_secs(),
                        processes,
                    },
                );
            }
        }

        let (exit_code, signal) = if let Some(sig) = interrupted_signal {
            (None, Some(sig))
        } else if killed_session {
            (None, Some(9))
        } else {
            let parsed = if let Some(already) = reaped_status {
                already
            } else {
                let status = Pid::from_raw(root_pid as i32)
                    .and_then(|pid| waitpid(Some(pid), WaitOptions::empty()).ok().flatten());
                match status {
                    Some((_pid, ws)) => (ws.exit_status(), ws.terminating_signal()),
                    None => (None, None),
                }
            };
            // Process is already reaped; detach so SpawnedSandbox::drop does not signal a reused PID.
            let _ = spawned.detach();
            parsed
        };

        // Read kernel-tracked peak counters before `cleanup()` removes the session cgroup.
        if let Ok(Some(peak)) = self.cgroup.memory_peak_bytes(&self.session_id) {
            stats.peak_rss_bytes = stats.peak_rss_bytes.max(peak);
        }
        if let Ok(Some(pids)) = self.cgroup.pids_peak(&self.session_id) {
            stats.peak_pids = stats.peak_pids.max(pids);
        }
        stats.peak_pids = stats.peak_pids.max(1);

        let stdout = stdout_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        let stderr = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();

        Ok(RunReport {
            session_id: self.session_id,
            exit_code,
            signal,
            tracker_tier: self.tracker.tier(),
            cgroup_backend: self.cgroup.backend().clone(),
            stdout,
            stderr,
            stats,
        })
    }
}
