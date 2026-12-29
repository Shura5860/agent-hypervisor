use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::Duration;

use ahv_core::{AhvError, RuntimePolicy, SessionId};

/// Formats a Linux cgroup v2 PSI trigger payload (`some <stall_us> <window_us>\0`).
pub fn format_psi_trigger(stall_us: u64, window_us: u64) -> String {
    format!("some {stall_us} {window_us}\0")
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct MemoryPressure {
    pub some_avg10: f64,
    pub full_avg10: f64,
}

/// Parses Linux PSI `memory.pressure` contents (lines starting with `some` / `full`).
pub fn parse_psi_memory_pressure(content: &str) -> Option<MemoryPressure> {
    let mut some_avg10 = None;
    let mut full_avg10 = None;

    for line in content.lines() {
        let mut parts = line.split_whitespace();
        let kind = parts.next()?;
        for token in parts {
            if let Some(val) = token.strip_prefix("avg10=") {
                let parsed = val.parse::<f64>().ok()?;
                match kind {
                    "some" => some_avg10 = Some(parsed),
                    "full" => full_avg10 = Some(parsed),
                    _ => {}
                }
            }
        }
    }

    match (some_avg10, full_avg10) {
        (Some(s), Some(f)) => Some(MemoryPressure {
            some_avg10: s,
            full_avg10: f,
        }),
        _ => None,
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CgroupBackend {
    DelegatedUserSlice(PathBuf),
    DirectCgroupFs(PathBuf),
    RlimitFallback,
}

impl std::fmt::Display for CgroupBackend {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::DelegatedUserSlice(path) => {
                write!(f, "delegated_user_slice({})", path.display())
            }
            Self::DirectCgroupFs(path) => write!(f, "direct_cgroup_fs({})", path.display()),
            Self::RlimitFallback => write!(f, "rlimit_fallback"),
        }
    }
}

fn is_dir_writable(path: &Path) -> bool {
    let probe = path.join(".ahv-write-probe");
    match fs::create_dir(&probe) {
        Ok(()) => {
            let _ = fs::remove_dir(&probe);
            true
        }
        Err(_) => false,
    }
}

pub fn detect_cgroup_backend() -> CgroupBackend {
    if let Some(dir) = rsb_sandbox::find_writable_cgroup_v2_dir() {
        let is_direct_root = dir == Path::new("/sys/fs/cgroup");
        if is_direct_root {
            return CgroupBackend::DirectCgroupFs(dir);
        }
        return CgroupBackend::DelegatedUserSlice(dir);
    }

    if let Ok(cgroup_info) = fs::read_to_string("/proc/self/cgroup") {
        for line in cgroup_info.lines() {
            if let Some(rel) = line.strip_prefix("0::") {
                let candidate = Path::new("/sys/fs/cgroup").join(rel.trim_start_matches('/'));
                if candidate.is_dir() && is_dir_writable(&candidate) {
                    return CgroupBackend::DelegatedUserSlice(candidate);
                }
            }
        }
    }

    let root = Path::new("/sys/fs/cgroup");
    if root.is_dir() && is_dir_writable(root) {
        return CgroupBackend::DirectCgroupFs(root.to_path_buf());
    }

    CgroupBackend::RlimitFallback
}

pub trait CgroupController: Send + Sync {
    fn backend(&self) -> &CgroupBackend;
    fn apply_limits(&self, session: &SessionId, policy: &RuntimePolicy) -> Result<(), AhvError>;
    fn attach_pid(&self, session: &SessionId, pid: u32) -> Result<(), AhvError>;
    fn memory_current_bytes(&self, session: &SessionId) -> Result<Option<u64>, AhvError>;
    fn memory_peak_bytes(&self, session: &SessionId) -> Result<Option<u64>, AhvError>;
    fn pids_peak(&self, session: &SessionId) -> Result<Option<usize>, AhvError>;
    fn read_memory_pressure(
        &self,
        session: &SessionId,
    ) -> Result<Option<MemoryPressure>, AhvError>;
    fn kill_all(&self, _session: &SessionId) -> Result<bool, AhvError> {
        Ok(false)
    }
    fn cleanup(&self, session: &SessionId) -> Result<(), AhvError>;
}

pub struct AdaptiveCgroupController {
    backend: CgroupBackend,
}

impl AdaptiveCgroupController {
    pub fn detect() -> Self {
        Self {
            backend: detect_cgroup_backend(),
        }
    }

    pub fn with_backend(backend: CgroupBackend) -> Self {
        Self { backend }
    }

    /// Registers a Linux PSI `memory.pressure` trigger fd for `POLLPRI` event-driven wakeups.
    /// Returns `None` if cgroup v2 is inactive or the kernel/delegation rejects trigger registration.
    pub fn open_psi_trigger(
        &self,
        session: &SessionId,
        stall_us: u64,
        window_us: u64,
    ) -> Option<File> {
        let dir = self.session_dir(session)?;
        let path = dir.join("memory.pressure");
        let mut file = OpenOptions::new().read(true).write(true).open(path).ok()?;
        let trigger = format_psi_trigger(stall_us, window_us);
        file.write_all(trigger.as_bytes()).ok()?;
        Some(file)
    }

    fn session_dir(&self, session: &SessionId) -> Option<PathBuf> {
        match &self.backend {
            CgroupBackend::DelegatedUserSlice(base) | CgroupBackend::DirectCgroupFs(base) => {
                Some(base.join(format!("ahv-{session}")))
            }
            CgroupBackend::RlimitFallback => None,
        }
    }

    fn read_u64_control_file(
        &self,
        session: &SessionId,
        file_name: &str,
    ) -> Result<Option<u64>, AhvError> {
        let Some(dir) = self.session_dir(session) else {
            return Ok(None);
        };
        let path = dir.join(file_name);
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(path)?;
        let value = raw
            .trim()
            .parse::<u64>()
            .map_err(|e| AhvError::Runtime(format!("invalid {file_name} value: {e}")))?;
        Ok(Some(value))
    }

    fn write_limit_file(
        dir: &Path,
        name: &str,
        value: String,
        strict_cgroups: bool,
    ) -> Result<(), AhvError> {
        let path = dir.join(name);
        if !path.exists() {
            if strict_cgroups {
                return Err(AhvError::UnsupportedPrivilege(format!(
                    "strict_cgroups is enabled, but {} is not delegated",
                    path.display()
                )));
            }
            tracing::warn!(file = %path.display(), "cgroup control file missing; skipping limit");
            return Ok(());
        }

        if let Err(err) = fs::write(&path, value) {
            if strict_cgroups {
                return Err(AhvError::Io(err));
            }
            tracing::warn!(
                file = %path.display(),
                error = %err,
                "failed to write cgroup control file; continuing without this limit"
            );
        }
        Ok(())
    }
}

impl CgroupController for AdaptiveCgroupController {
    fn backend(&self) -> &CgroupBackend {
        &self.backend
    }

    fn apply_limits(&self, session: &SessionId, policy: &RuntimePolicy) -> Result<(), AhvError> {
        match &self.backend {
            CgroupBackend::RlimitFallback => {
                if policy.strict_cgroups {
                    return Err(AhvError::UnsupportedPrivilege(
                        "strict_cgroups is enabled, but no writable cgroup v2 directory is available"
                            .to_string(),
                    ));
                }
                tracing::warn!(
                    %session,
                    "no writable cgroup v2 subtree detected; falling back to rlimit/watchdog mode"
                );
                Ok(())
            }
            CgroupBackend::DelegatedUserSlice(_) | CgroupBackend::DirectCgroupFs(_) => {
                let Some(dir) = self.session_dir(session) else {
                    return Ok(());
                };
                fs::create_dir_all(&dir)?;

                let memory_high_bytes = policy.memory_high_mb.saturating_mul(1024 * 1024);
                let memory_max_bytes = policy.memory_max_mb.saturating_mul(1024 * 1024);

                Self::write_limit_file(
                    &dir,
                    "memory.high",
                    memory_high_bytes.to_string(),
                    policy.strict_cgroups,
                )?;
                Self::write_limit_file(
                    &dir,
                    "memory.max",
                    memory_max_bytes.to_string(),
                    policy.strict_cgroups,
                )?;
                Self::write_limit_file(
                    &dir,
                    "pids.max",
                    policy.max_pids.to_string(),
                    policy.strict_cgroups,
                )?;
                Ok(())
            }
        }
    }

    fn attach_pid(&self, session: &SessionId, pid: u32) -> Result<(), AhvError> {
        let Some(dir) = self.session_dir(session) else {
            return Ok(());
        };
        fs::write(dir.join("cgroup.procs"), pid.to_string())?;
        Ok(())
    }

    fn memory_current_bytes(&self, session: &SessionId) -> Result<Option<u64>, AhvError> {
        self.read_u64_control_file(session, "memory.current")
    }

    fn memory_peak_bytes(&self, session: &SessionId) -> Result<Option<u64>, AhvError> {
        self.read_u64_control_file(session, "memory.peak")
    }

    fn pids_peak(&self, session: &SessionId) -> Result<Option<usize>, AhvError> {
        Ok(self
            .read_u64_control_file(session, "pids.peak")?
            .map(|v| v as usize))
    }

    fn read_memory_pressure(
        &self,
        session: &SessionId,
    ) -> Result<Option<MemoryPressure>, AhvError> {
        let Some(dir) = self.session_dir(session) else {
            return Ok(None);
        };
        let path = dir.join("memory.pressure");
        if !path.exists() {
            return Ok(None);
        }
        let raw = fs::read_to_string(path)?;
        Ok(parse_psi_memory_pressure(&raw))
    }

    fn kill_all(&self, session: &SessionId) -> Result<bool, AhvError> {
        let Some(dir) = self.session_dir(session) else {
            return Ok(false);
        };
        let kill_file = dir.join("cgroup.kill");
        match fs::write(kill_file, "1") {
            Ok(()) => Ok(true),
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    || err.kind() == io::ErrorKind::Unsupported
                    || err.raw_os_error() == Some(22) =>
            {
                Ok(false)
            }
            Err(err) => Err(AhvError::Io(err)),
        }
    }

    fn cleanup(&self, session: &SessionId) -> Result<(), AhvError> {
        let Some(dir) = self.session_dir(session) else {
            return Ok(());
        };
        // Retry briefly on EBUSY (16) while killed processes finish tearing down.
        for attempt in 0..20 {
            match fs::remove_dir(&dir) {
                Ok(()) => return Ok(()),
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(err) if err.raw_os_error() == Some(16) && attempt < 19 => {
                    thread::sleep(Duration::from_millis(25));
                }
                Err(err) => return Err(AhvError::Io(err)),
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ahv_core::OomKillStrategy;

    #[test]
    fn strict_cgroups_fails_on_rlimit_fallback() {
        let controller = AdaptiveCgroupController::with_backend(CgroupBackend::RlimitFallback);
        let policy = RuntimePolicy {
            memory_high_mb: 256,
            memory_max_mb: 512,
            max_pids: 32,
            max_open_fds: 128,
            oom_kill_strategy: OomKillStrategy::HeaviestChildFirst,
            allowed_paths: Vec::new(),
            require_ebpf: false,
            strict_cgroups: true,
            allow_direct_network: false,
            max_file_size_mb: 32,
        };
        let err = controller
            .apply_limits(&SessionId::new(), &policy)
            .expect_err("strict_cgroups must fail on RlimitFallback");
        assert!(matches!(err, AhvError::UnsupportedPrivilege(_)));
    }

    #[test]
    fn parses_valid_psi_memory_pressure() {
        let sample = "\
some avg10=12.50 avg60=3.20 avg300=1.00 total=123456
full avg10=4.25 avg60=0.80 avg300=0.10 total=45678
";
        let psi = parse_psi_memory_pressure(sample).expect("valid PSI sample should parse");
        assert!((psi.some_avg10 - 12.50).abs() < f64::EPSILON);
        assert!((psi.full_avg10 - 4.25).abs() < f64::EPSILON);
    }

    #[test]
    fn returns_none_for_invalid_or_incomplete_psi() {
        assert_eq!(parse_psi_memory_pressure(""), None);
        assert_eq!(
            parse_psi_memory_pressure("some avg10=5.00 avg60=1.00 total=10\n"),
            None
        );
        assert_eq!(
            parse_psi_memory_pressure("some avg10=notanumber\nfull avg10=0.00\n"),
            None
        );
    }

    #[test]
    fn reads_peak_metrics_and_cleans_up_session_dir() {
        let session = SessionId::new();
        let base = std::env::temp_dir().join(format!("ahv-cgroup-test-{session}"));
        let session_dir = base.join(format!("ahv-{session}"));
        fs::create_dir_all(&session_dir).expect("create temp cgroup session dir");
        fs::write(session_dir.join("memory.peak"), "1234567\n").unwrap();
        fs::write(session_dir.join("pids.peak"), "4\n").unwrap();

        let controller =
            AdaptiveCgroupController::with_backend(CgroupBackend::DelegatedUserSlice(base.clone()));
        assert_eq!(
            controller.memory_peak_bytes(&session).unwrap(),
            Some(1_234_567)
        );
        assert_eq!(controller.pids_peak(&session).unwrap(), Some(4));

        // On real cgroupfs, kernel virtual files vanish on rmdir; remove regular files for temp-dir test.
        fs::remove_file(session_dir.join("memory.peak")).unwrap();
        fs::remove_file(session_dir.join("pids.peak")).unwrap();
        controller.cleanup(&session).expect("cleanup should succeed");
        assert!(!session_dir.exists());
        let _ = fs::remove_dir(&base);
    }

    #[test]
    fn formats_psi_trigger_payload() {
        assert_eq!(
            format_psi_trigger(50_000, 1_000_000),
            "some 50000 1000000\0"
        );
    }
}
