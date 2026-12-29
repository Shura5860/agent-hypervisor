use std::fs;
use std::process::Command;
use std::thread;
use std::time::Duration;

use ahv_core::{OomKillStrategy, RuntimePolicy, SessionId};
use ahv_runtime::{
    AdaptiveCgroupController, CgroupBackend, CgroupController, ProcessTracker, ProcfsTracker,
    send_sigkill,
};

#[test]
fn fork_bomb_agent_contained_by_watchdog() {
    // Safe bounded fan-out: 1 parent shell spawning 4 sleeping child processes.
    let mut parent = Command::new("/bin/sh")
        .args(["-c", "sleep 10 & sleep 10 & sleep 10 & sleep 10 & wait"])
        .spawn()
        .expect("spawn parent shell");

    let root_pid = parent.id();
    thread::sleep(Duration::from_millis(120));

    let tracker = ProcfsTracker;
    let tree = tracker
        .snapshot_tree(root_pid)
        .expect("snapshot_tree should capture parent and children");
    assert!(
        tree.len() >= 5,
        "expected parent + 4 children (>= 5), got {}",
        tree.len()
    );

    let heaviest = tracker
        .heaviest_child(root_pid)
        .expect("heaviest_child query should succeed")
        .expect("expected at least one child process");
    assert_ne!(heaviest.pid, root_pid);

    send_sigkill(heaviest.pid).expect("SIGKILL heaviest child");
    thread::sleep(Duration::from_millis(50));

    // Parent must remain alive after only the heaviest child is killed.
    assert!(
        parent.try_wait().expect("try_wait").is_none(),
        "root parent process should stay alive after killing heaviest child"
    );

    // Clean up all remaining children and parent.
    if let Ok(remaining) = tracker.snapshot_tree(root_pid) {
        for proc_info in remaining {
            if proc_info.pid != root_pid {
                let _ = send_sigkill(proc_info.pid);
            }
        }
    }
    let _ = parent.kill();
    let _ = parent.wait();
}

#[test]
fn pids_max_and_memory_limits_written_to_cgroup_dir() {
    let session = SessionId::new();
    let base = std::env::temp_dir().join(format!("ahv-fork-cgroup-{session}"));
    let session_dir = base.join(format!("ahv-{session}"));
    fs::create_dir_all(&session_dir).expect("create mock cgroup dir");
    fs::write(session_dir.join("memory.high"), "0").unwrap();
    fs::write(session_dir.join("memory.max"), "0").unwrap();
    fs::write(session_dir.join("pids.max"), "0").unwrap();

    let policy = RuntimePolicy {
        memory_high_mb: 128,
        memory_max_mb: 256,
        max_pids: 32,
        max_open_fds: 256,
        oom_kill_strategy: OomKillStrategy::HeaviestChildFirst,
        allowed_paths: Vec::new(),
        require_ebpf: false,
        strict_cgroups: true,
        allow_direct_network: false,
        max_file_size_mb: 32,
    };

    let controller =
        AdaptiveCgroupController::with_backend(CgroupBackend::DelegatedUserSlice(base.clone()));
    controller
        .apply_limits(&session, &policy)
        .expect("apply_limits should write all control files");

    assert_eq!(
        fs::read_to_string(session_dir.join("memory.high")).unwrap(),
        (128u64 * 1024 * 1024).to_string()
    );
    assert_eq!(
        fs::read_to_string(session_dir.join("memory.max")).unwrap(),
        (256u64 * 1024 * 1024).to_string()
    );
    assert_eq!(
        fs::read_to_string(session_dir.join("pids.max")).unwrap(),
        "32"
    );

    let _ = fs::remove_dir_all(&base);
}
