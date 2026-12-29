use ahv_core::AhvError;
use rsb_sandbox::sys::RawErrno;
use rsb_sandbox::sys::landlock::{self, access_net};
use rsb_sandbox::sys::seccomp::{SECCOMP_SET_MODE_FILTER, SockFilter, SockFprog, set_no_new_privs};
use rsb_sandbox::sys::syscall3;

/// Minimum Linux Landlock ABI required for TCP port rules (`LANDLOCK_RULE_NET_PORT`).
pub const LANDLOCK_NET_MIN_ABI: u32 = 4;

const BPF_LD: u16 = 0x00;
const BPF_ALU: u16 = 0x04;
const BPF_JMP: u16 = 0x05;
const BPF_RET: u16 = 0x06;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_AND: u16 = 0x50;
const BPF_JEQ: u16 = 0x10;
const BPF_K: u16 = 0x00;

const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;
const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
const EPERM: u32 = 1;
const EACCES: u32 = 13;
const SYS_IO_URING_SETUP: u32 = 425;

const AF_INET: u32 = 2;
const AF_INET6: u32 = 10;
const SOCK_STREAM: u32 = 1;
const SOCK_TYPE_MASK: u32 = 0x0f;

#[cfg(target_arch = "x86_64")]
const SYS_SOCKET: u32 = 41;
#[cfg(target_arch = "x86_64")]
const SYS_SECCOMP: usize = 317;
#[cfg(target_arch = "x86_64")]
const AUDIT_ARCH: u32 = 0xc000_003e; // AUDIT_ARCH_X86_64

#[cfg(target_arch = "aarch64")]
const SYS_SOCKET: u32 = 198;
#[cfg(target_arch = "aarch64")]
const SYS_SECCOMP: usize = 277;
#[cfg(target_arch = "aarch64")]
const AUDIT_ARCH: u32 = 0xc000_00b7; // AUDIT_ARCH_AARCH64

/// Returns `Some(abi)` when the running kernel supports Landlock TCP network rules (ABI v4+).
pub fn probe_landlock_net_abi() -> Option<u32> {
    landlock::abi_version()
        .ok()
        .filter(|&abi| abi >= LANDLOCK_NET_MIN_ABI)
}

/// Returns `true` when this target architecture supports the seccomp-BPF UDP/RAW socket blocker.
pub fn udp_seccomp_supported() -> bool {
    cfg!(any(target_arch = "x86_64", target_arch = "aarch64"))
}

/// Installs a minimal classic BPF seccomp filter blocking non-STREAM `AF_INET`/`AF_INET6` sockets
/// (`SOCK_DGRAM` UDP/DNS/QUIC, `SOCK_RAW`, etc.) with `EACCES`, while allowing `SOCK_STREAM`
/// (further restricted by Landlock) and `AF_UNIX`.
///
/// Requires `PR_SET_NO_NEW_PRIVS` to already be enabled on the calling thread.
#[cfg(any(target_arch = "x86_64", target_arch = "aarch64"))]
pub fn apply_udp_raw_seccomp_block() -> Result<(), AhvError> {
    // struct seccomp_data offsets on little-endian x86_64/aarch64:
    //   0:  nr (u32)
    //   4:  arch (u32)
    //   16: args[0] low u32 (socket domain)
    //   24: args[1] low u32 (socket type)
    let filter: [SockFilter; 15] = [
        // 0: load syscall arch
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 4,
        },
        // 1: if arch == native AUDIT_ARCH -> jump to 3; else deny compat ABI
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: AUDIT_ARCH,
        },
        // 2: deny mismatched arch (blocks 32-bit IA32/compat syscall number bypass)
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO | EACCES,
        },
        // 3: load syscall nr
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 0,
        },
        // 4: if nr == SYS_IO_URING_SETUP -> jump to 13 (deny EPERM)
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 8,
            jf: 0,
            k: SYS_IO_URING_SETUP,
        },
        // 5: if nr != SYS_SOCKET -> jump to 14 (ALLOW)
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 8,
            k: SYS_SOCKET,
        },
        // 6: load domain (args[0])
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 16,
        },
        // 7: if domain == AF_INET -> jump to 9 (check type)
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: AF_INET,
        },
        // 8: if domain != AF_INET6 -> jump to 14 (ALLOW)
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 5,
            k: AF_INET6,
        },
        // 9: load type (args[1])
        SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 24,
        },
        // 10: mask off SOCK_NONBLOCK | SOCK_CLOEXEC
        SockFilter {
            code: BPF_ALU | BPF_AND | BPF_K,
            jt: 0,
            jf: 0,
            k: SOCK_TYPE_MASK,
        },
        // 11: if (type & 0x0f) == SOCK_STREAM -> jump to 14 (ALLOW)
        SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 2,
            jf: 0,
            k: SOCK_STREAM,
        },
        // 12: deny UDP/RAW/other non-STREAM IP sockets with EACCES
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO | EACCES,
        },
        // 13: deny io_uring_setup with EPERM
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ERRNO | EPERM,
        },
        // 14: allow
        SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        },
    ];

    let prog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };

    let ret = unsafe {
        syscall3(
            SYS_SECCOMP,
            SECCOMP_SET_MODE_FILTER,
            0,
            &prog as *const SockFprog as usize,
        )
    };
    RawErrno::from_raw_ret(ret).map(|_| ()).map_err(|e| {
        AhvError::Runtime(format!(
            "failed to install seccomp-BPF UDP/RAW socket filter: {e}"
        ))
    })
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
pub fn apply_udp_raw_seccomp_block() -> Result<(), AhvError> {
    Err(AhvError::UnsupportedPrivilege(
        "seccomp-BPF UDP/RAW socket filter is only implemented for x86_64 and aarch64".to_string(),
    ))
}

/// Applies a kernel-enforced network jail to the current thread and all future descendants
/// (survives `execve`):
///
/// - **Landlock ABI v4+ TCP rules:** All outbound TCP `connect()` calls are denied except to
///   `allowed_connect_ports`; all TCP `bind()` calls are denied.
/// - **Seccomp-BPF socket filter:** All `AF_INET`/`AF_INET6` non-`SOCK_STREAM` sockets
///   (`SOCK_DGRAM` UDP/DNS/QUIC, `SOCK_RAW`, etc.) are denied with `EACCES`.
///
/// Returns `Ok(true)` if enforced, `Ok(false)` if kernel ABI < 4 and `strict == false`,
/// or `Err(UnsupportedPrivilege)` if ABI < 4 and `strict == true`.
pub fn apply_tcp_port_jail(allowed_connect_ports: &[u16], strict: bool) -> Result<bool, AhvError> {
    let Some(_abi) = probe_landlock_net_abi() else {
        if strict {
            return Err(AhvError::UnsupportedPrivilege(
                "Landlock ABI v4+ is required for strict TCP port jail enforcement".to_string(),
            ));
        }
        return Ok(false);
    };

    set_no_new_privs().map_err(|e| {
        AhvError::Runtime(format!(
            "failed to enable PR_SET_NO_NEW_PRIVS for net jail: {e}"
        ))
    })?;

    let handled_net = access_net::BIND_TCP | access_net::CONNECT_TCP;
    let ruleset = landlock::create_ruleset_ex(0, handled_net, 0).map_err(|e| {
        AhvError::Runtime(format!("failed to create Landlock network ruleset: {e}"))
    })?;

    for &port in allowed_connect_ports {
        landlock::add_net_port_rule(&ruleset, port, access_net::CONNECT_TCP).map_err(|e| {
            AhvError::Runtime(format!(
                "failed to add Landlock CONNECT_TCP rule for port {port}: {e}"
            ))
        })?;
    }

    landlock::restrict_self(&ruleset).map_err(|e| {
        AhvError::Runtime(format!("failed to apply Landlock network ruleset: {e}"))
    })?;

    apply_udp_raw_seccomp_block()?;

    Ok(true)
}
