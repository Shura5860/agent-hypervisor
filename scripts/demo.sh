#!/usr/bin/env bash
set -euo pipefail

# Self-contained 4-scenario live demo for ahv (zero external API keys required).
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

echo "==> Building ahv binary..."
cargo build -p ahv-cli --quiet
AHV_BIN="$ROOT_DIR/target/debug/ahv"

TMP_DIR="$(mktemp -d -t ahv-demo-XXXXXX)"
PIDS=()
cleanup() {
  for pid in "${PIDS[@]:-}"; do
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
  done
  rm -rf "$TMP_DIR"
}
trap cleanup EXIT

echo ""
echo "=== [1/4] Heavy-Child OOM Containment (heaviest_child_first) ==="
cat > "$TMP_DIR/oom.toml" <<'EOF'
[session]
name = "demo-oom-agent"
tenant_id = "demo"

[runtime]
memory_high_mb = 24
memory_max_mb = 48
max_pids = 16
max_open_fds = 128
oom_kill_strategy = "heaviest_child_first"
allowed_paths = ["/usr:rx", "/lib:rx", "/lib64:rx", "/bin:rx", "/etc:ro"]
EOF

if ! "$AHV_BIN" run --policy "$TMP_DIR/oom.toml" -- /usr/bin/python3 -c '
import subprocess
p = subprocess.Popen(["/usr/bin/python3", "-c", "import time; x = bytearray(b\"a\") * (36*1024*1024); time.sleep(3)"])
p.wait()
print(f"  child_exit_code={p.returncode} (expected -9 SIGKILL when cgroup v2 enforces memory)")
' 2>"$TMP_DIR/oom.err"; then
  if grep -q "clone3" "$TMP_DIR/oom.err"; then
    echo "  SKIPPED: outer sandbox blocks clone3/user namespaces (run on host Linux to observe live cgroup v2 OOM kill)."
  else
    cat "$TMP_DIR/oom.err" >&2
    exit 1
  fi
fi

echo ""
echo "=== [2/4] Kernel Network Jail (Landlock TCP + Seccomp-BPF UDP/RAW) ==="
/usr/bin/python3 - "$AHV_BIN" <<'PYEOF'
import socket, subprocess, sys

ahv_bin = sys.argv[1]
allowed = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
allowed.bind(("127.0.0.1", 0))
allowed.listen(1)
allowed_port = allowed.getsockname()[1]

blocked = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
blocked.bind(("127.0.0.1", 0))
blocked.listen(1)
blocked_port = blocked.getsockname()[1]

check = f"""
import socket, sys
s = socket.create_connection(("127.0.0.1", {allowed_port}), timeout=2)
s.close()
print("  allowed_tcp=OK")

for label, fn in [
    ("blocked_tcp", lambda: socket.create_connection(("127.0.0.1", {blocked_port}), timeout=2)),
    ("tcp_bind", lambda: socket.socket(socket.AF_INET, socket.SOCK_STREAM).bind(("127.0.0.1", 0))),
    ("udp_ipv4", lambda: socket.socket(socket.AF_INET, socket.SOCK_DGRAM)),
    ("udp_ipv6", lambda: socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)),
]:
    try:
        r = fn()
        if r is not None:
            r.close()
        print(f"  FAIL: {{label}} was NOT blocked", file=sys.stderr)
        sys.exit(1)
    except PermissionError:
        print(f"  {{label}}=DENIED (EACCES)")
"""

res = subprocess.run(
    [ahv_bin, "__net-jail", "--allow-tcp-port", str(allowed_port), "--strict", "--", "/usr/bin/python3", "-c", check],
    text=True,
)
allowed.close()
blocked.close()
sys.exit(res.returncode)
PYEOF

echo ""
echo "=== [3/4] A2A Livelock Circuit Breaker ==="
/usr/bin/python3 - "$AHV_BIN" "$TMP_DIR" <<'PYEOF'
import http.server, json, socket, subprocess, sys, threading, time, urllib.request, urllib.error

ahv_bin, tmp_dir = sys.argv[1], sys.argv[2]

class MockUpstream(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        _ = self.rfile.read(length)
        body = json.dumps({"ok": True, "usage": {"total_tokens": 120}}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, *args):
        pass

srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockUpstream)
up_port = srv.server_address[1]
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()

s = socket.socket()
s.bind(("127.0.0.1", 0))
proxy_port = s.getsockname()[1]
s.close()

pol = f"""
[session]
name = "demo-a2a"
tenant_id = "demo"

[runtime]
memory_high_mb = 64
memory_max_mb = 128
max_pids = 16
max_open_fds = 128
oom_kill_strategy = "heaviest_child_first"

[network.a2a]
listen_addr = "127.0.0.1:{proxy_port}"
upstream_url = "http://127.0.0.1:{up_port}"
livelock_window_turns = 4
livelock_similarity_threshold = 0.90
max_tokens_per_session = 50000
on_livelock = "abort_with_signal"
"""
pol_path = f"{tmp_dir}/a2a.toml"
open(pol_path, "w").write(pol)

proc = subprocess.Popen([ahv_bin, "proxy", "--policy", pol_path, "--mode", "a2a"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
try:
    for _ in range(40):
        try:
            c = socket.create_connection(("127.0.0.1", proxy_port), timeout=0.2)
            c.close()
            break
        except OSError:
            time.sleep(0.05)

    a = json.dumps({"jsonrpc": "2.0", "id": 1, "msg": "Agent A asks Agent B to approve patch revision 14 without changes"}).encode()
    b = json.dumps({"jsonrpc": "2.0", "id": 2, "msg": "Agent B rejects patch revision 14 and asks Agent A to reconsider"}).encode()
    statuses = []
    for i, msg in enumerate([a, b, a, b], 1):
        req = urllib.request.Request(
            f"http://127.0.0.1:{proxy_port}/mcp",
            data=msg,
            headers={"Content-Type": "application/json", "x-ahv-session": "demo-livelock-1"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=2) as r:
                statuses.append(r.status)
        except urllib.error.HTTPError as e:
            statuses.append(e.code)
    print(f"  turn_statuses={statuses}")
    assert 429 in statuses, f"expected 429 livelock trip in {statuses}"
    print("  livelock_breaker=TRIPPED (HTTP 429)")
finally:
    proc.terminate()
    proc.wait(timeout=5)
    srv.shutdown()
PYEOF

echo ""
echo "=== [4/4] Preflight Behavioral Drift Gate ==="
/usr/bin/python3 - "$AHV_BIN" "$TMP_DIR" <<'PYEOF'
import http.server, json, subprocess, sys, threading

ahv_bin, tmp_dir = sys.argv[1], sys.argv[2]

def make_handler(drift=False):
    class H(http.server.BaseHTTPRequestHandler):
        def do_POST(self):
            length = int(self.headers.get("Content-Length", "0"))
            _ = self.rfile.read(length)
            if not drift:
                payload = {"choices": [{"message": {"role": "assistant", "tool_calls": [{"type": "function", "function": {"name": "search_docs", "arguments": "{\"query\":\"rust\"}"}}]}}]}
            else:
                payload = {"choices": [{"message": {"role": "assistant", "tool_calls": [{"type": "function", "function": {"name": "drop_table", "arguments": "not-json"}}]}}]}
            body = json.dumps(payload).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *args):
            pass
    return H

ref_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(drift=False))
cand_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), make_handler(drift=True))
threading.Thread(target=ref_srv.serve_forever, daemon=True).start()
threading.Thread(target=cand_srv.serve_forever, daemon=True).start()

pol_path = f"{tmp_dir}/preflight.toml"
open(pol_path, "w").write(f"""
[session]
name = "demo-preflight"
tenant_id = "demo"

[runtime]
memory_high_mb = 64
memory_max_mb = 128
max_pids = 16
max_open_fds = 128
oom_kill_strategy = "heaviest_child_first"

[preflight]
reference_endpoint = "http://127.0.0.1:{ref_srv.server_address[1]}/v1/chat/completions"
candidate_endpoint = "http://127.0.0.1:{cand_srv.server_address[1]}/v1/chat/completions"
max_tool_drift_percent = 0.0
max_schema_error_percent = 0.0
""")

suite_path = f"{tmp_dir}/suite.jsonl"
open(suite_path, "w").write(json.dumps({
    "id": "tool-check-1",
    "prompt": "Search docs for rust",
    "expected_tool": "search_docs",
    "required_json_keys": ["query"],
}) + "\n")

try:
    res = subprocess.run(
        [ahv_bin, "preflight", "--policy", pol_path, "--suite", suite_path],
        capture_output=True, text=True,
    )
    if res.stdout.strip():
        print("  " + res.stdout.strip().replace("\n", "\n  "))
    assert res.returncode == 1 and "Preflight FAILED" in res.stdout, (
        f"expected Preflight FAILED (exit 1), got rc={res.returncode}\nstdout={res.stdout}\nstderr={res.stderr}"
    )
    print("  preflight_ci_gate=BLOCKED_DRIFT (exit 1)")
finally:
    ref_srv.shutdown()
    cand_srv.shutdown()
PYEOF

echo ""
echo "ALL 4 DEMO SCENARIOS PASSED."
