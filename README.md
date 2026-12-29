# ahv — Agent Hypervisor

`ahv` is a single-binary Linux runtime that isolates, monitors, and governs autonomous AI agents at the kernel and proxy layers. Built in Rust with no external daemon or runtime OpenSSL dependencies.

Conventional sandboxes stop at namespaces and cgroups. They do not detect when an agent burns its token budget inside a semantic retry loop, probes cross-tenant KV-cache timing, spawns a runaway worker inside an otherwise healthy session, or silently drifts in tool-call schema after a model swap. `ahv` enforces those boundaries inside one binary with an embedded offline Web Console and OpenTelemetry export.

<p align="center">
  <img src="docs/assets/architecture-flow.svg" alt="ahv Runtime and Data-Plane Architecture" width="100%">
</p>

## Production Failure Modes & Enforcement

| Failure Mode | Enforcement Mechanism |
| --- | --- |
| Runaway subprocess OOMs the host | Single-owner cgroup v2 (`memory.high`, `memory.max`, `pids.max`) + PSI/`pidfd` watchdog (`heaviest_child_first`) |
| Orphaned child tree on `Ctrl+C` / `SIGTERM` | Async-signal-safe `SignalGuard` triggers `cgroup.kill`, `SIGKILL` sweep, snapshot & cgroup cleanup (`128 + sig` exit code) |
| Agent bypasses `HTTP_PROXY` or uses UDP/`io_uring` | Landlock ABI v4+ TCP port allowlist + `AUDIT_ARCH`-checked Seccomp-BPF (`SOCK_DGRAM`/`SOCK_RAW` -> `EACCES`, `io_uring_setup` -> `EPERM`) |
| Multi-agent retry storms & SSE token burn | Streaming A2A/MCP proxy with similarity window, JSON-RPC boilerplate stripping, SSE `usage.total_tokens` (+ `delta.content` fallback), latched `429` breaker |
| Slowloris / slow-body / SSE connection exhaustion | `5s` header & body read timeouts (`408` + `Connection: close`), `128`/`256` connection caps, `32` concurrent SSE subscriber cap (`503`) |
| Cross-tenant KV-cache timing probing | Tenant-scoped prefix injection, probing RPM limiter, `TCP_NODELAY`, and randomized-phase SSE first-chunk TTFT bucketing |
| Single-file disk-fill inside `:rw` mounts | Per-file `RLIMIT_FSIZE` (`max_file_size_mb = 32` default; `0` disables) |
| Audit log flooding wiping incident evidence | Multi-generation rotation (`audit.jsonl` + 3 archives) plus isolated forensic stream (`audit-critical.jsonl` + 5 archives for `runtime`/`security`) |
| Silent regression after model / quantization changes | `ahv preflight` golden-trace diff + `aifuzzer-mutators` expansion with non-zero CI exit gate |

## Embedded Offline Web Console (`ahv serve`)

`ahv serve` embeds a 5-view operational console (`Sessions`, `Governance & Audit`, `Preflight`, `Host & Security`, `Connection`) with self-hosted `Plus Jakarta Sans` and `JetBrains Mono` `.woff2` assets. No CDN or internet access required.

**Governance & Audit** — Live `livelock_tripped`, `ttft_bucket_overflow`, `session_killed_api` events with category filtering and OTLP/JSON export:

<p align="center">
  <img src="docs/assets/console-audit.jpg" alt="ahv Governance and Audit Console" width="100%">
</p>

<table>
  <tr>
    <td width="50%" valign="top">
      <img src="docs/assets/console-security.jpg" alt="ahv Host and Security View" width="100%">
      <p align="center"><sub><b>Host &amp; Security</b> — Live Landlock ABI, Seccomp Net + <code>io_uring</code>, protected audit stream, and control-plane limits.</sub></p>
    </td>
    <td width="50%" valign="top">
      <img src="docs/assets/console-sessions.jpg" alt="ahv Sessions View" width="100%">
      <p align="center"><sub><b>Sessions</b> — Real-time SSE session table, subprocess tree inspector, RSS/FD charts, and <code>Kill Tree</code> action.</sub></p>
    </td>
  </tr>
</table>

## Selective OOM Containment

When a session crosses `memory.high`, `ahv` ranks the live process tree (eBPF `RingBuf` seeded from initial `procfs` state, or `procfs` fallback) and sends `SIGKILL` to the heaviest child process first so the root coordinator stays alive.

<p align="center">
  <img src="docs/assets/oom-containment.svg" alt="Selective OOM Containment Sequence" width="100%">
</p>

## Kernel Egress Jail & Livelock Circuit Breaker

When local proxies are enabled and `allow_direct_network = false`, `ahv run` wraps the workload in `ahv __net-jail`. Landlock TCP rules and the Seccomp-BPF filter survive `execve` and apply to every descendant regardless of environment variables.

<p align="center">
  <img src="docs/assets/egress-and-livelock.svg" alt="Kernel Egress Jail and A2A Livelock Circuit Breaker" width="100%">
</p>

## Measured Performance & Resilience

Measured on Linux `7.3.9-arch1-1` (`x86_64`, 12 cores). Full methodology and raw logs are in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Benchmark / Suite | Result |
| --- | --- |
| A2A proxy overhead (100 sequential POSTs) | `+0.38 ms` p50, `+0.35 ms` p95, `+0.45 ms` p99 |
| `__net-jail` spawn (`PR_SET_NO_NEW_PRIVS` + Landlock + Seccomp + `execve`) | `2.43 ms` p50, `4.25 ms` p95 |
| 60s sustained soak (`ahv proxy` + `ahv serve` + live rotation) | `86,922` reqs (`~1,449 req/s`), `0` failures, flat `8.3 -> 10.1 MiB` proxy RSS |
| Real-host stress suite (`--require-ebpf`) | `7/7` scenarios passed (parallel fork storm, sequential OOM, 500 concurrent POSTs, KV-Guard, SSE + Kill Tree, real `llama-server`) |
| Red-team resilience verification | `7/7` defended (`SIGINT`/`SIGTERM`, SSE budget, `io_uring`, OOM split, Slowloris/slow-body/SSE flood, audit flood, `RLIMIT_FSIZE` + KV boundary) |

## Quickstart

### 1. Build

```bash
# Default build (stable Rust, no bpf-linker required)
cargo build --release -p ahv-cli

# With embedded eBPF tracker (requires nightly, rust-src, bpf-linker)
cargo build --release -p ahv-cli --features ebpf
sudo setcap cap_bpf,cap_perfmon,cap_dac_read_search=ep target/release/ahv
```

### 2. Run the 4-Scenario Demo

No external API keys required. Exercises OOM containment, Landlock TCP + Seccomp UDP/RAW blocking, A2A livelock `429` tripping, and Preflight CI gate failure.

```bash
./scripts/demo.sh
```

### 3. CLI Reference

```bash
# Validate policy TOML
./target/release/ahv validate --policy hypervisor.example.toml

# Run an agent under sandbox, cgroup v2, watchdog, and auto-chained proxies
./target/release/ahv run --policy hypervisor.example.toml -- /usr/bin/python3 agent.py

# Standalone proxies (support http:// and https:// upstreams)
./target/release/ahv proxy --policy hypervisor.example.toml --mode a2a --upstream http://127.0.0.1:8000
./target/release/ahv proxy --policy hypervisor.example.toml --mode kv-guard --listen 127.0.0.1:8081 --upstream http://127.0.0.1:8000

# Model upgrade drift gate (exits 1 when thresholds are breached)
./target/release/ahv preflight --policy hypervisor.example.toml --suite ./golden_traces.jsonl --fuzz-variants 2 --html ./report.html

# Control Plane API + embedded Web Console
./target/release/ahv serve --listen 127.0.0.1:9090 --auth-token 'change-me'

# Terminal monitor
./target/release/ahv top --watch
```

## Workspace Architecture

| Crate | Responsibility |
| --- | --- |
| `ahv-core` | Policy schema (`hypervisor.toml`, `max_file_size_mb`), live session snapshots, locked multi-archive `audit.jsonl` + protected `audit-critical.jsonl`, OTLP/JSON serializer, preflight report persistence |
| `ahv-ebpf-common` | `#![no_std]` `#[repr(C)]` kernel/userspace ABI (`ProcessEvent`) |
| `ahv-ebpf` | Optional `aya-ebpf` tracepoints (`sched_process_fork`, `sched_process_exec`, `sched_process_exit`) with `pid == tgid` exit guard and dynamic tracefs fork offset |
| `ahv-runtime` | `rsb-sandbox` integration, rootless cgroup v2 controller (`kill_all` + retry cleanup), PSI/`pidfd` watchdog, `SignalGuard`, `ProcfsTracker` / `EbpfTracker`, Landlock TCP + Seccomp-BPF UDP/RAW/`io_uring` jail |
| `ahv-net` | Streaming HTTP/1.1 + SSE A2A/MCP proxy, `NgramCosineEngine` / async `HttpEmbeddingEngine`, SSE `usage` + `delta.content` token tap, `5s` header/body timeouts, `128` connection cap |
| `ahv-inference` | KV-Guard proxy: tenant prefix marker, bounded `ProbingGuard` (`8192` keys), randomized-phase SSE first-chunk TTFT bucketing, `5s` header/body timeouts, `128` connection cap |
| `ahv-preflight` | Cross-hardware golden-trace verifier, `aifuzzer-mutators` expansion, JSON & HTML-escaped reports |
| `ahv-api` | Control Plane HTTP/JSON + SSE server with constant-time Bearer auth, percent-decoded SSE tokens, local-origin CORS, PID-reuse guard on `kill`, `32` max SSE cap (`503`), embedded Web Console |
| `ahv-cli` | Unified `ahv` binary (`validate`, `run`, `proxy`, `preflight`, `serve`, `top`, internal `__net-jail`) |

## Control Plane API

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `GET /api/v1/health` | Public | Version, `landlock_net_abi`, `udp_seccomp_jail`, `io_uring_seccomp_jail`, `protected_audit_stream`, `header_read_timeout_secs`, `max_sse_clients`, `cgroup_backend` |
| `GET /api/v1/sessions` | Bearer | Active session snapshots including live `processes` tree |
| `GET /api/v1/sessions/{id}/tree` | Bearer | Process tree snapshot (prefers privileged snapshot over unprivileged `/proc`) |
| `POST /api/v1/sessions/{id}/kill` | Bearer | Terminates session tree with PID start-time reuse guard (`409` on mismatch) |
| `GET /api/v1/events` | Bearer / `?token=` | SSE session stream (percent-decoded token supported, `503` when 32-client cap reached) |
| `GET /api/v1/audit` | Bearer | Tail-read audit events and summary (`?category=...&limit=...`, backed by `audit-critical.jsonl`) |
| `GET /api/v1/audit/otlp` | Bearer | OpenTelemetry OTLP/JSON `resourceLogs` export |
| `GET /api/v1/preflight` | Bearer | Persisted preflight drift reports |

## Deployment (systemd)

A hardened unit template is provided at [packaging/ahv-proxy.service](packaging/ahv-proxy.service). It configures `RuntimeDirectory=ahv`, `Environment=XDG_RUNTIME_DIR=/run`, `ProtectSystem=strict`, `PrivateTmp=true`, and `NoNewPrivileges=true` so `ahv proxy` and `ahv serve` share `/run/ahv` consistently.

## Security Model & Known Limits

Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) before production deployment. Summary:

- Agents never run as `root`.
- Default rootless mode uses `delegated_user_slice`, `procfs`, Landlock ABI v4+, and Seccomp-BPF.
- Optional eBPF mode requires `cap_bpf`, `cap_perfmon`, and `cap_dac_read_search` (for `0700` tracefs). `PR_SET_DUMPABLE=1` is restored after BPF setup so unprivileged `uid_map` writes succeed.
- `ahv` shares the host Linux kernel; it is not a replacement for hardware microVMs against kernel exploitation payloads.
- `RLIMIT_FSIZE` limits each **individual file** (`32 MiB` default). For a hard total-directory quota across many separate files, mount the agent `:rw` workspace on a size-capped `tmpfs` or filesystem quota.
- `ahv-net`, `ahv-inference`, and `ahv-preflight` support both `http://` and `https://` upstreams via `hyper-rustls` (`ring` TLS provider, compiled at build time via `cc`, no runtime system OpenSSL dependency). Opaque `HTTP CONNECT` tunneling is intentionally omitted because inspecting token usage, semantic livelocks, and tenant KV prefixes requires reverse-proxy termination.
- `AF_UNIX` sockets remain allowed for local IPC inside the namespace; do not bind-mount sensitive host sockets.
- Single-host scope (Linux only). Put TLS and a strong `--auth-token` in front of `ahv serve` when binding beyond loopback.

## Verification

```bash
# Default workspace
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# With embedded eBPF tracker
cargo test --workspace --features ahv-runtime/ebpf
cargo clippy --workspace --all-targets --features ahv-runtime/ebpf -- -D warnings
```

## Licensing

`ahv` is dual-licensed:

- **Open Source:** [GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE) (`AGPL-3.0-only`). Free for open-source, research, evaluation, and AGPL-compliant deployments.
- **Commercial License:** Available for proprietary, closed-source, or internal enterprise deployments that require exemption from AGPL-3.0 copyleft obligations, along with commercial support and SLAs. Contact the maintainer to request commercial licensing terms.
