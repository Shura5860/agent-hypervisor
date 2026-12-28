use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::Path;
use std::sync::Mutex;

use ahv_core::AhvError;
use ahv_ebpf_common::{ProcessEvent, ProcessEventKind};
use aya::maps::{Array as BpfArray, HashMap as BpfHashMap, MapData, RingBuf};
use aya::programs::TracePoint;
use aya::{Ebpf, include_bytes_aligned};

use crate::tracker::{ProcessTracker, ProcfsTracker, TrackedProcess, TrackerTier};

const CAP_SYS_ADMIN_BIT: u64 = 1 << 21;
const CAP_PERFMON_BIT: u64 = 1 << 38;
const CAP_BPF_BIT: u64 = 1 << 39;
const SYS_PRCTL: usize = 157;
const PR_SET_DUMPABLE: usize = 4;
const MAX_EVENTS_PER_DRAIN: usize = 4_096;
pub const EXPECTED_FORK_CHILD_PID_OFFSET: usize = 48;
pub const SUPPORTED_FORK_OFFSETS: &[usize] = &[16, 20, 24, 28, 32, 36, 40, 44, 48, 52, 56];
const FORK_FORMAT_PATH: &str = "/sys/kernel/tracing/events/sched/sched_process_fork/format";

/// Restores `PR_SET_DUMPABLE=1` after loading/checking file-capability eBPF hooks.
/// Linux sets `dumpable=0` for `setcap` binaries, which otherwise blocks unprivileged
/// `CLONE_NEWUSER` `/proc/<child>/uid_map` writes with `EACCES`.
pub fn restore_dumpable() {
    unsafe {
        let _ = rsb_sandbox::sys::syscall5(SYS_PRCTL, PR_SET_DUMPABLE, 1, 0, 0, 0);
    }
}

/// Parses a tracefs `format` file to extract the byte offset of `field_name`.
pub fn parse_tracepoint_field_offset(format_text: &str, field_name: &str) -> Option<usize> {
    let needle = format!(" {field_name};");
    for line in format_text.lines() {
        let trimmed = line.trim();
        if !trimmed.starts_with("field:") || !trimmed.contains(&needle) {
            continue;
        }
        for part in trimmed.split(';') {
            let part = part.trim();
            if let Some(offset_str) = part.strip_prefix("offset:") {
                return offset_str.trim().parse::<usize>().ok();
            }
        }
    }
    None
}

/// Detects `sched_process_fork:child_pid` byte offset from tracefs for portability
/// across Linux 5.15–7.x+ kernels. Falls back to `48` if tracefs is unreadable.
pub fn detect_sched_process_fork_offset() -> Result<u32, AhvError> {
    let Ok(format_text) = fs::read_to_string(FORK_FORMAT_PATH) else {
        return Ok(EXPECTED_FORK_CHILD_PID_OFFSET as u32);
    };
    let Some(actual) = parse_tracepoint_field_offset(&format_text, "child_pid") else {
        return Ok(EXPECTED_FORK_CHILD_PID_OFFSET as u32);
    };
    if !SUPPORTED_FORK_OFFSETS.contains(&actual) {
        return Err(AhvError::Runtime(format!(
            "unsupported kernel ABI: sched_process_fork child_pid offset {actual} not in {SUPPORTED_FORK_OFFSETS:?}"
        )));
    }
    Ok(actual as u32)
}

/// Checks `/proc/self/status` `CapEff` for `(CAP_BPF && CAP_PERFMON) || CAP_SYS_ADMIN`.
pub fn has_ebpf_privileges() -> bool {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return false;
    };
    for line in status.lines() {
        if let Some(hex) = line.strip_prefix("CapEff:") {
            let Ok(caps) = u64::from_str_radix(hex.trim(), 16) else {
                return false;
            };
            let has_bpf_pair = (caps & CAP_BPF_BIT) != 0 && (caps & CAP_PERFMON_BIT) != 0;
            let has_sys_admin = (caps & CAP_SYS_ADMIN_BIT) != 0;
            return has_bpf_pair || has_sys_admin;
        }
    }
    false
}

struct EbpfState {
    ebpf: Ebpf,
    tracked_pids: HashSet<u32>,
    pid_parents: HashMap<u32, u32>,
    registered_roots: HashSet<u32>,
}

pub struct EbpfTracker {
    state: Mutex<EbpfState>,
}

impl EbpfTracker {
    pub fn try_new() -> Result<Self, AhvError> {
        if !has_ebpf_privileges() {
            return Err(AhvError::UnsupportedPrivilege(
                "CAP_BPF + CAP_PERFMON (or CAP_SYS_ADMIN) required for eBPF tracepoints"
                    .to_string(),
            ));
        }

        let fork_offset = detect_sched_process_fork_offset()?;

        let mut ebpf = Ebpf::load(include_bytes_aligned!(concat!(env!("OUT_DIR"), "/ahv-ebpf")))
            .map_err(|e| AhvError::Runtime(format!("failed to load eBPF bytecode: {e}")))?;

        if let Some(map) = ebpf.map_mut("FORK_OFFSETS") {
            let mut offsets: BpfArray<&mut MapData, u32> = BpfArray::try_from(map)
                .map_err(|e| AhvError::Runtime(format!("invalid FORK_OFFSETS map: {e}")))?;
            offsets
                .set(0, fork_offset, 0)
                .map_err(|e| AhvError::Runtime(format!("failed to write FORK_OFFSETS: {e}")))?;
        }

        for (prog_name, tp_name) in [
            ("sched_process_fork", "sched_process_fork"),
            ("sched_process_exec", "sched_process_exec"),
            ("sched_process_exit", "sched_process_exit"),
        ] {
            let program: &mut TracePoint = ebpf
                .program_mut(prog_name)
                .ok_or_else(|| {
                    AhvError::Runtime(format!("missing eBPF tracepoint program '{prog_name}'"))
                })?
                .try_into()
                .map_err(|e| {
                    AhvError::Runtime(format!("program '{prog_name}' is not a TracePoint: {e}"))
                })?;
            program
                .load()
                .map_err(|e| AhvError::Runtime(format!("failed to load '{prog_name}': {e}")))?;
            program.attach("sched", tp_name).map_err(|e| {
                AhvError::UnsupportedPrivilege(format!(
                    "failed to attach tracepoint sched:{tp_name}: {e}"
                ))
            })?;
        }

        restore_dumpable();

        Ok(Self {
            state: Mutex::new(EbpfState {
                ebpf,
                tracked_pids: HashSet::new(),
                pid_parents: HashMap::new(),
                registered_roots: HashSet::new(),
            }),
        })
    }

    fn drain_events(state: &mut EbpfState) {
        let Some(map) = state.ebpf.map_mut("EVENTS") else {
            return;
        };
        let Ok(mut ring_buf) = RingBuf::try_from(map) else {
            return;
        };

        let mut drained = 0usize;
        while drained < MAX_EVENTS_PER_DRAIN {
            let Some(item) = ring_buf.next() else {
                break;
            };
            drained += 1;
            if item.len() < core::mem::size_of::<ProcessEvent>() {
                continue;
            }
            let ev = unsafe { core::ptr::read_unaligned(item.as_ptr() as *const ProcessEvent) };
            match ev.kind {
                k if k == ProcessEventKind::Fork as u32 => {
                    state.tracked_pids.insert(ev.pid);
                    state.pid_parents.insert(ev.pid, ev.ppid);
                }
                k if k == ProcessEventKind::Exit as u32 => {
                    state.tracked_pids.remove(&ev.pid);
                    state.pid_parents.remove(&ev.pid);
                }
                _ => {}
            }
        }
    }

    fn ensure_root_registered(state: &mut EbpfState, root_pid: u32) -> Result<(), AhvError> {
        if state.registered_roots.contains(&root_pid) {
            return Ok(());
        }

        // Seed from procfs first so children spawned between `clone3` and the first
        // `snapshot_tree` call (e.g. PID-namespace init -> python3) are also tracked by eBPF.
        let mut initial_procs = ProcfsTracker
            .snapshot_tree(root_pid)
            .unwrap_or_default();
        if !initial_procs.iter().any(|p| p.pid == root_pid) {
            initial_procs.push(TrackedProcess {
                pid: root_pid,
                ppid: 0,
                rss_bytes: 0,
                open_fds: 0,
            });
        }

        let Some(map) = state.ebpf.map_mut("TRACKED_PIDS") else {
            return Err(AhvError::Runtime("missing TRACKED_PIDS eBPF map".to_string()));
        };
        let mut tracked: BpfHashMap<&mut MapData, u32, u32> = BpfHashMap::try_from(map)
            .map_err(|e| AhvError::Runtime(format!("invalid TRACKED_PIDS map: {e}")))?;
        for proc_info in initial_procs {
            tracked.insert(proc_info.pid, root_pid, 0).map_err(|e| {
                AhvError::Runtime(format!(
                    "failed to register pid {} (root {root_pid}): {e}",
                    proc_info.pid
                ))
            })?;
            state.tracked_pids.insert(proc_info.pid);
            state.pid_parents.insert(proc_info.pid, proc_info.ppid);
        }
        state.registered_roots.insert(root_pid);
        Ok(())
    }

    fn read_rss_bytes(pid: u32) -> u64 {
        let statm_path = format!("/proc/{pid}/statm");
        let Ok(content) = fs::read_to_string(statm_path) else {
            return 0;
        };
        content
            .split_whitespace()
            .nth(1)
            .and_then(|s| s.parse::<u64>().ok())
            .map(|pages| pages.saturating_mul(4096))
            .unwrap_or(0)
    }

    fn read_open_fds(pid: u32) -> usize {
        let fd_dir = Path::new("/proc").join(pid.to_string()).join("fd");
        fs::read_dir(fd_dir).map(|it| it.count()).unwrap_or(0)
    }
}

impl ProcessTracker for EbpfTracker {
    fn tier(&self) -> TrackerTier {
        TrackerTier::Ebpf
    }

    fn snapshot_tree(&self, root_pid: u32) -> Result<Vec<TrackedProcess>, AhvError> {
        let mut state = self.state.lock().unwrap_or_else(|e| e.into_inner());
        Self::ensure_root_registered(&mut state, root_pid)?;
        Self::drain_events(&mut state);

        let mut pids: Vec<u32> = state.tracked_pids.iter().copied().collect();
        pids.sort_unstable();

        let mut out = Vec::with_capacity(pids.len());
        let mut stale = Vec::new();
        for pid in pids {
            if !Path::new("/proc").join(pid.to_string()).exists() {
                stale.push(pid);
                continue;
            }
            out.push(TrackedProcess {
                pid,
                ppid: state
                    .pid_parents
                    .get(&pid)
                    .copied()
                    .unwrap_or(if pid == root_pid { 0 } else { root_pid }),
                rss_bytes: Self::read_rss_bytes(pid),
                open_fds: Self::read_open_fds(pid),
            });
        }
        for pid in stale {
            state.tracked_pids.remove(&pid);
            state.pid_parents.remove(&pid);
        }

        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_FORMAT: &str = "\
name: sched_process_fork
ID: 326
format:
\tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;
\tfield:char parent_comm[16];\toffset:8;\tsize:16;\tsigned:0;
\tfield:pid_t parent_pid;\toffset:24;\tsize:4;\tsigned:1;
\tfield:char child_comm[16];\toffset:32;\tsize:16;\tsigned:0;
\tfield:pid_t child_pid;\toffset:48;\tsize:4;\tsigned:1;
";

    #[test]
    fn parses_expected_fork_child_pid_offset() {
        assert_eq!(
            parse_tracepoint_field_offset(SAMPLE_FORMAT, "child_pid"),
            Some(EXPECTED_FORK_CHILD_PID_OFFSET)
        );
    }

    #[test]
    fn supports_linux_fork_offsets_including_20_and_48() {
        assert!(SUPPORTED_FORK_OFFSETS.contains(&20));
        assert!(SUPPORTED_FORK_OFFSETS.contains(&48));
        let shifted = SAMPLE_FORMAT.replace("offset:48;", "offset:20;");
        assert_eq!(parse_tracepoint_field_offset(&shifted, "child_pid"), Some(20));
        assert_eq!(parse_tracepoint_field_offset(SAMPLE_FORMAT, "missing_field"), None);
    }
}
