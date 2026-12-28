use std::net::TcpListener;
use std::process::Command;

#[test]
fn landlock_net_jail_blocks_non_proxy_tcp_and_bind() {
    if ahv_runtime::probe_landlock_net_abi().is_none() {
        eprintln!("skipping net_jail_e2e: kernel lacks Landlock ABI v4+");
        return;
    }

    let allowed = TcpListener::bind("127.0.0.1:0").expect("bind allowed listener");
    let blocked = TcpListener::bind("127.0.0.1:0").expect("bind blocked listener");
    let allowed_port = allowed.local_addr().unwrap().port();
    let blocked_port = blocked.local_addr().unwrap().port();

    let script = format!(
        r#"
import socket, sys

# 1. Allowed proxy port MUST succeed.
s = socket.create_connection(("127.0.0.1", {allowed_port}), timeout=2)
s.close()

# 2. Non-allowed TCP port MUST be denied by kernel Landlock.
try:
    s2 = socket.create_connection(("127.0.0.1", {blocked_port}), timeout=2)
    s2.close()
    print("FAIL: blocked port unexpectedly connected", file=sys.stderr)
    sys.exit(2)
except PermissionError:
    pass

# 3. Binding a listening TCP socket MUST be denied by kernel Landlock.
try:
    s3 = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s3.bind(("127.0.0.1", 0))
    s3.close()
    print("FAIL: TCP bind unexpectedly succeeded", file=sys.stderr)
    sys.exit(3)
except PermissionError:
    pass

# 4. Creating a UDP (DNS/QUIC) IPv4 socket MUST be denied by seccomp-BPF.
try:
    s4 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s4.close()
    print("FAIL: IPv4 UDP socket unexpectedly allowed", file=sys.stderr)
    sys.exit(4)
except PermissionError:
    pass

# 5. Creating a UDP IPv6 socket MUST also be denied by seccomp-BPF.
try:
    s5 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s5.close()
    print("FAIL: IPv6 UDP socket unexpectedly allowed", file=sys.stderr)
    sys.exit(5)
except PermissionError:
    pass

print("NET_JAIL_OK")
"#
    );

    let bin = env!("CARGO_BIN_EXE_ahv");
    let output = Command::new(bin)
        .args([
            "__net-jail",
            "--allow-tcp-port",
            &allowed_port.to_string(),
            "--strict",
            "--",
            "/usr/bin/python3",
            "-c",
            &script,
        ])
        .output()
        .expect("run ahv __net-jail");

    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        output.status.success(),
        "__net-jail test failed (status={}):\nstdout={stdout}\nstderr={stderr}",
        output.status
    );
    assert!(stdout.contains("NET_JAIL_OK"), "unexpected stdout: {stdout}");

    drop(allowed);
    drop(blocked);
}
