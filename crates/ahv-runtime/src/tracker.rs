use std::collections::VecDeque;
use std::fs;
use std::path::Path;

use ahv_core::AhvError;

const PAGE_SIZE_BYTES: u64 = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackerTier {
    Ebpf,
    CgroupProc,
    Procfs,
}

impl std::fmt::Display for TrackerTier {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ebpf => write!(f, "ebpf"),
            Self::CgroupProc => write!(f, "cgroup_proc"),
            Self::Procfs => write!(f, "procfs"),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedProcess {
    pub pid: u32,
    pub ppid: u32,
    pub rss_bytes: u64,
    pub open_fds: usize,
}

pub trait ProcessTracker: Send + Sync {
    fn tier(&self) -> TrackerTier;
    fn snapshot_tree(&self, root_pid: u32) -> Result<Vec<TrackedProcess>, AhvError>;

    fn heaviest_child(&self, root_pid: u32) -> Result<Option<TrackedProcess>, AhvError> {
        let mut tree = self.snapshot_tree(root_pid)?;
        tree.retain(|p| p.pid != root_pid);
        Ok(tree.into_iter().max_by_key(|p| p.rss_bytes))
    }
}

pub struct ProcfsTracker;

impl ProcfsTracker {
    fn read_children(pid: u32) -> Vec<u32> {
        let task_dir = format!("/proc/{pid}/task");
        let Ok(entries) = fs::read_dir(task_dir) else {
            return Vec::new();
        };

        let mut children = Vec::new();
        for entry in entries.flatten() {
            let children_path = entry.path().join("children");
            if let Ok(content) = fs::read_to_string(children_path) {
                for token in content.split_whitespace() {
                    if let Ok(child_pid) = token.parse::<u32>() {
                        children.push(child_pid);
                    }
                }
            }
        }
        children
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
            .map(|pages| pages.saturating_mul(PAGE_SIZE_BYTES))
            .unwrap_or(0)
    }

    fn read_open_fds(pid: u32) -> usize {
        let fd_dir = Path::new("/proc").join(pid.to_string()).join("fd");
        fs::read_dir(fd_dir).map(|it| it.count()).unwrap_or(0)
    }

    fn inspect(pid: u32, ppid: u32) -> TrackedProcess {
        TrackedProcess {
            pid,
            ppid,
            rss_bytes: Self::read_rss_bytes(pid),
            open_fds: Self::read_open_fds(pid),
        }
    }
}

impl ProcessTracker for ProcfsTracker {
    fn tier(&self) -> TrackerTier {
        TrackerTier::Procfs
    }

    fn snapshot_tree(&self, root_pid: u32) -> Result<Vec<TrackedProcess>, AhvError> {
        let root_proc = Path::new("/proc").join(root_pid.to_string());
        if !root_proc.exists() {
            return Err(AhvError::Runtime(format!(
                "root process {root_pid} does not exist in /proc"
            )));
        }

        let mut visited = vec![root_pid];
        let mut queue = VecDeque::new();
        let mut out = Vec::new();

        out.push(Self::inspect(root_pid, 0));
        queue.push_back(root_pid);

        while let Some(ppid) = queue.pop_front() {
            for child_pid in Self::read_children(ppid) {
                if !visited.contains(&child_pid) {
                    visited.push(child_pid);
                    out.push(Self::inspect(child_pid, ppid));
                    queue.push_back(child_pid);
                }
            }
        }

        Ok(out)
    }
}

pub fn select_tracker(require_ebpf: bool) -> Result<Box<dyn ProcessTracker>, AhvError> {
    #[cfg(feature = "ebpf")]
    {
        match crate::ebpf_tracker::EbpfTracker::try_new() {
            Ok(tracker) => return Ok(Box::new(tracker)),
            Err(err) => {
                crate::ebpf_tracker::restore_dumpable();
                if require_ebpf {
                    return Err(err);
                }
                eprintln!("  ebpf fallback reason: {err}");
                tracing::warn!(
                    error = %err,
                    "eBPF tracker unavailable; falling back to procfs tracker"
                );
            }
        }
    }

    #[cfg(not(feature = "ebpf"))]
    if require_ebpf {
        return Err(AhvError::UnsupportedPrivilege(
            "ebpf tracker requested, but ahv-runtime was built without the `ebpf` feature"
                .to_string(),
        ));
    }

    Ok(Box::new(ProcfsTracker))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn procfs_tracker_snapshots_self() {
        let pid = std::process::id();
        let tracker = ProcfsTracker;
        let tree = tracker.snapshot_tree(pid).expect("self snapshot must work");
        assert!(!tree.is_empty());
        assert_eq!(tree[0].pid, pid);
        assert!(tree[0].rss_bytes > 0);
    }

    #[test]
    fn select_tracker_fails_fast_when_ebpf_required() {
        let err = match select_tracker(true) {
            Ok(_) => panic!("require_ebpf=true must fail without ebpf"),
            Err(err) => err,
        };
        assert!(matches!(err, AhvError::UnsupportedPrivilege(_)));
    }
}
