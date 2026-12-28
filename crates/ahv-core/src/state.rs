use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::error::AhvError;
use crate::session::SessionId;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ProcessNodeSnapshot {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub rss_bytes: u64,
    pub open_fds: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct SessionSnapshot {
    pub session_id: SessionId,
    pub name: String,
    pub tenant_id: String,
    pub root_pid: u32,
    pub tracker_tier: String,
    pub cgroup_backend: String,
    pub rss_bytes: u64,
    pub peak_rss_bytes: u64,
    pub pids: usize,
    pub peak_pids: usize,
    pub open_fds: usize,
    pub oom_kills: usize,
    pub a2a_proxy_addr: Option<String>,
    pub kv_guard_proxy_addr: Option<String>,
    pub started_at_unix: u64,
    pub updated_at_unix: u64,
    #[serde(default)]
    pub processes: Vec<ProcessNodeSnapshot>,
}

pub fn now_unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn default_state_dir() -> PathBuf {
    if let Some(runtime_dir) = std::env::var_os("XDG_RUNTIME_DIR") {
        if !runtime_dir.is_empty() {
            return PathBuf::from(runtime_dir).join("ahv").join("sessions");
        }
    }
    std::env::temp_dir().join("ahv-sessions")
}

fn snapshot_path(dir: &Path, session_id: &SessionId) -> PathBuf {
    dir.join(format!("{session_id}.json"))
}

pub fn write_session_snapshot(dir: &Path, snap: &SessionSnapshot) -> Result<(), AhvError> {
    fs::create_dir_all(dir)?;
    let final_path = snapshot_path(dir, &snap.session_id);
    let tmp_path = dir.join(format!("{}.json.tmp", snap.session_id));
    let json = serde_json::to_vec(snap)
        .map_err(|e| AhvError::Runtime(format!("failed to serialize session snapshot: {e}")))?;
    fs::write(&tmp_path, json)?;
    fs::rename(&tmp_path, &final_path)?;
    Ok(())
}

pub fn remove_session_snapshot(dir: &Path, session_id: &SessionId) {
    let path = snapshot_path(dir, session_id);
    match fs::remove_file(path) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => {}
        Err(_) => {}
    }
}

pub fn list_active_sessions(dir: &Path) -> Result<Vec<SessionSnapshot>, AhvError> {
    if !dir.exists() {
        return Ok(Vec::new());
    }

    let mut sessions = Vec::new();
    for entry in fs::read_dir(dir)? {
        let Ok(entry) = entry else { continue };
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("json") {
            continue;
        }
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let Ok(snap) = serde_json::from_str::<SessionSnapshot>(&raw) else {
            let _ = fs::remove_file(&path);
            continue;
        };
        if !Path::new("/proc").join(snap.root_pid.to_string()).exists() {
            let _ = fs::remove_file(&path);
            continue;
        }
        sessions.push(snap);
    }

    sessions.sort_by_key(|s| s.started_at_unix);
    Ok(sessions)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_snapshot(root_pid: u32) -> SessionSnapshot {
        let now = now_unix_secs();
        SessionSnapshot {
            session_id: SessionId::new(),
            name: "test-agent".to_string(),
            tenant_id: "dev".to_string(),
            root_pid,
            tracker_tier: "procfs".to_string(),
            cgroup_backend: "rlimit_fallback".to_string(),
            rss_bytes: 1024,
            peak_rss_bytes: 2048,
            pids: 1,
            peak_pids: 2,
            open_fds: 8,
            oom_kills: 0,
            a2a_proxy_addr: Some("127.0.0.1:18080".to_string()),
            kv_guard_proxy_addr: None,
            started_at_unix: now,
            updated_at_unix: now,
            processes: Vec::new(),
        }
    }

    #[test]
    fn writes_lists_prunes_stale_and_removes_snapshots() {
        let dir = std::env::temp_dir().join(format!("ahv-state-test-{}", SessionId::new()));
        let live = sample_snapshot(std::process::id());
        let stale = sample_snapshot(u32::MAX);

        write_session_snapshot(&dir, &live).unwrap();
        write_session_snapshot(&dir, &stale).unwrap();

        let active = list_active_sessions(&dir).unwrap();
        assert_eq!(active.len(), 1);
        assert_eq!(active[0].session_id, live.session_id);
        assert!(!snapshot_path(&dir, &stale.session_id).exists());

        remove_session_snapshot(&dir, &live.session_id);
        assert!(list_active_sessions(&dir).unwrap().is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
