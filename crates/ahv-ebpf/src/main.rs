#![no_std]
#![no_main]

use ahv_ebpf_common::{ProcessEvent, ProcessEventKind};
use aya_ebpf::{
    helpers::bpf_get_current_pid_tgid,
    helpers::bpf_ktime_get_ns,
    macros::{map, tracepoint},
    maps::{Array, HashMap, RingBuf},
    programs::TracePointContext,
};

/// Maps tracked host PID/TGID -> session tag (assigned by userspace for the root agent PID).
#[map]
static TRACKED_PIDS: HashMap<u32, u32> = HashMap::with_max_entries(16384, 0);

/// Runtime-configured byte offset for `sched_process_fork:child_pid` (parsed from tracefs).
#[map]
static FORK_OFFSETS: Array<u32> = Array::with_max_entries(1, 0);

/// Ring buffer streaming `ProcessEvent` records to userspace.
#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

fn emit_event(kind: ProcessEventKind, pid: u32, ppid: u32, tgid: u32, exit_code: i32) {
    if let Some(mut entry) = EVENTS.reserve::<ProcessEvent>(0) {
        let ev = ProcessEvent {
            pid,
            ppid,
            tgid,
            kind: kind as u32,
            timestamp_ns: unsafe { bpf_ktime_get_ns() },
            exit_code,
            _pad: 0,
        };
        entry.write(ev);
        entry.submit(0);
    }
}

#[tracepoint]
pub fn sched_process_fork(ctx: TracePointContext) -> u32 {
    match try_sched_process_fork(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_sched_process_fork(ctx: TracePointContext) -> Result<u32, u32> {
    let parent_tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    let Some(&session_tag) = (unsafe { TRACKED_PIDS.get(&parent_tgid) }) else {
        return Ok(0);
    };

    let offset = FORK_OFFSETS.get(0).copied().unwrap_or(48);
    let child_pid: i32 = match offset {
        16 => unsafe { ctx.read_at(16) }.map_err(|_| 0u32)?,
        20 => unsafe { ctx.read_at(20) }.map_err(|_| 0u32)?,
        24 => unsafe { ctx.read_at(24) }.map_err(|_| 0u32)?,
        28 => unsafe { ctx.read_at(28) }.map_err(|_| 0u32)?,
        32 => unsafe { ctx.read_at(32) }.map_err(|_| 0u32)?,
        36 => unsafe { ctx.read_at(36) }.map_err(|_| 0u32)?,
        40 => unsafe { ctx.read_at(40) }.map_err(|_| 0u32)?,
        44 => unsafe { ctx.read_at(44) }.map_err(|_| 0u32)?,
        48 => unsafe { ctx.read_at(48) }.map_err(|_| 0u32)?,
        52 => unsafe { ctx.read_at(52) }.map_err(|_| 0u32)?,
        56 => unsafe { ctx.read_at(56) }.map_err(|_| 0u32)?,
        _ => return Ok(0),
    };
    if child_pid > 0 {
        let child = child_pid as u32;
        let _ = TRACKED_PIDS.insert(&child, &session_tag, 0);
        emit_event(ProcessEventKind::Fork, child, parent_tgid, child, 0);
    }

    Ok(0)
}

#[tracepoint]
pub fn sched_process_exec(ctx: TracePointContext) -> u32 {
    match try_sched_process_exec(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_sched_process_exec(_ctx: TracePointContext) -> Result<u32, u32> {
    let tgid = (bpf_get_current_pid_tgid() >> 32) as u32;
    if unsafe { TRACKED_PIDS.get(&tgid) }.is_none() {
        return Ok(0);
    }
    emit_event(ProcessEventKind::Exec, tgid, 0, tgid, 0);
    Ok(0)
}

#[tracepoint]
pub fn sched_process_exit(ctx: TracePointContext) -> u32 {
    match try_sched_process_exit(ctx) {
        Ok(ret) => ret,
        Err(ret) => ret,
    }
}

fn try_sched_process_exit(_ctx: TracePointContext) -> Result<u32, u32> {
    let pid_tgid = bpf_get_current_pid_tgid();
    let tgid = (pid_tgid >> 32) as u32;
    let pid = pid_tgid as u32;
    // Only remove tracking when the thread-group leader exits, not on worker thread exits.
    if pid != tgid {
        return Ok(0);
    }
    if unsafe { TRACKED_PIDS.get(&tgid) }.is_none() {
        return Ok(0);
    }
    let _ = TRACKED_PIDS.remove(&tgid);
    emit_event(ProcessEventKind::Exit, tgid, 0, tgid, 0);
    Ok(0)
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
