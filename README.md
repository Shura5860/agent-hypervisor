# ahv — Agent Hypervisor

`ahv` is a single-binary Linux runtime that isolates, monitors, and governs autonomous AI agents at the kernel and proxy layers. Pure Rust, zero C dependencies.

Conventional sandboxes stop at namespaces and cgroups. They do not know when an agent burns 150,000 tokens in a retry loop, leaks tenant state through KV-cache timing, spawns a runaway worker inside an otherwise healthy session, or drifts in tool-call schema after a model swap. `ahv` enforces those boundaries inside one binary with an embedded offline Web Console and OpenTelemetry export.

<p align="center">
  <img src="docs/assets/architecture-flow.svg" alt="ahv Runtime and Data-Plane Architecture" width="100%">
</p>

## What It Solves

| Failure Mode | Enforcement Mechanism |
| --- | --- |
| Runaway subprocess OOMs the host | Single-owner cgroup v2 (`memory.high`, `memory.max`, `pids.max`) + PSI watchdog using `heaviest_child_first` |
| Agent bypasses `HTTP_PROXY` or tunnels over DNS/UDP | Landlock ABI v4+ TCP port allowlist + `AUDIT_ARCH`-checked Seccomp-BPF blocker (`SOCK_DGRAM` / `SOCK_RAW` -> `EACCES`) |
| Multi-agent retry storms & semantic livelocks | Streaming A2A/MCP proxy with similarity window, JSON-RPC boilerplate stripping, real `usage.total_tokens` reconciliation, and latched `429` breaker |
| Cross-tenant KV-cache timing probing | Tenant-scoped prefix injection, probing RPM limiter, `TCP_NODELAY`, and SSE first-chunk TTFT bucketing |
| Silent regression after model / quantization changes | `ahv preflight` golden-trace diff + `aifuzzer-mutators` edge-case expansion with non-zero CI exit gate |
| Missing post-incident trail | Locked `audit.jsonl` (10 MiB rotation), persisted preflight reports, and OTLP/JSON export |

## Selective OOM Containment

When a session approaches `memory.high`, `ahv` does not tear down the whole agent by default. It tracks the live process tree (optional eBPF `RingBuf` seeded from initial `procfs` state, or `procfs` fallback) and sends `SIGKILL` to the heaviest child process first so the root coordinator stays alive.

<p align="center">
  <img src="docs/assets/oom-containment.svg" alt="Selective OOM Containment Sequence" width="100%">
</p>

## Kernel Egress Jail & Livelock Circuit Breaker

When local proxies are enabled and `allow_direct_network = false`, `ahv run` executes the payload through `ahv __net-jail`. Both Landlock TCP rules and the Seccomp-BPF filter survive `execve` and apply to all descendants, regardless of environment variables.

<p align="center">
  <img src="docs/assets/egress-and-livelock.svg" alt="Kernel Egress Jail and A2A Livelock Circuit Breaker" width="100%">
</p>

## Workspace Crates

| Crate | Responsibility |
| --- | --- |
| `ahv-core` | Policy schema (`hypervisor.toml`), live session snapshots (`ProcessNodeSnapshot`), locked `audit.jsonl` store, OTLP/JSON serializer, preflight report persistence |
| `ahv-ebpf-common` | `#![no_std]` `#[repr(C)]` kernel/userspace ABI (`ProcessEvent`) |
| `ahv-ebpf` | Optional `aya-ebpf` tracepoints (`sched_process_fork`, `sched_process_exec`, `sched_process_exit`) with `pid == tgid` exit guard and dynamic tracefs fork offset |
| `ahv-runtime` | `rsb-sandbox` integration, rootless cgroup v2 controller, PSI + `pidfd` watchdog, `ProcfsTracker` / `EbpfTracker`, Landlock TCP + Seccomp-BPF UDP/RAW jail |
| `ahv-net` | Streaming HTTP/1.1 + SSE A2A/MCP proxy, `NgramCosineEngine` / async `HttpEmbeddingEngine`, bounded `SessionRegistry` (`4096` cap, `1800s` TTL), 4 MiB body limit |
| `ahv-inference` | KV-Guard proxy: tenant prefix marker, bounded `ProbingGuard` (`8192` keys), SSE first-chunk TTFT bucketing, overflow header `x-ahv-ttft-bucket-overflow` |
| `ahv-preflight` | Cross-hardware golden-trace verifier, `aifuzzer-mutators` expansion, JSON & HTML-escaped reports |
| `ahv-api` | Control Plane HTTP/JSON + SSE server with constant-time Bearer auth, percent-decoded SSE tokens, local-origin CORS, PID-reuse guard on `kill`, embedded Web Console + self-hosted `.woff2` fonts |
| `ahv-cli` | Unified `ahv` binary (`validate`, `run`, `proxy`, `preflight`, `serve`, `top`, internal `__net-jail`) |

## Measured Overhead

Baseline figures measured on an unoptimized `target/debug/ahv` build (Linux `7.3.9-arch1-1`, `x86_64`, 12 cores). Full methodology in [docs/BENCHMARKS.md](docs/BENCHMARKS.md).

| Path | p50 | p95 | p99 |
| --- | ---: | ---: | ---: |
| A2A proxy overhead (100 sequential POSTs) | `+0.38 ms` | `+0.35 ms` | `+0.45 ms` |
| `__net-jail` spawn (`PR_SET_NO_NEW_PRIVS` + Landlock + Seccomp + `execve`) | `2.43 ms` | `4.25 ms` | — |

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

# Standalone proxies
./target/release/ahv proxy --policy hypervisor.example.toml --mode a2a --upstream http://127.0.0.1:8000
./target/release/ahv proxy --policy hypervisor.example.toml --mode kv-guard --listen 127.0.0.1:8081 --upstream http://127.0.0.1:8000

# Model upgrade drift gate (exits 1 when thresholds are breached)
./target/release/ahv preflight --policy hypervisor.example.toml --suite ./golden_traces.jsonl --fuzz-variants 2 --html ./report.html

# Control Plane API + embedded Web Console
./target/release/ahv serve --listen 127.0.0.1:9090 --auth-token 'change-me'

# Terminal monitor
./target/release/ahv top --watch
```

## Control Plane API & Web Console

`ahv serve` embeds a 5-view console (`Sessions`, `Governance & Audit`, `Preflight`, `Host & Security`, `Connection`) with self-hosted `Plus Jakarta Sans` and `JetBrains Mono` `.woff2` assets (works offline).

| Endpoint | Auth | Purpose |
| --- | --- | --- |
| `GET /api/v1/health` | Public | Version, `landlock_net_abi`, `udp_seccomp_jail`, `cgroup_backend` |
| `GET /api/v1/sessions` | Bearer | Active session snapshots including live `processes` tree |
| `GET /api/v1/sessions/{id}/tree` | Bearer | Process tree snapshot (prefers privileged snapshot over unprivileged `/proc`) |
| `POST /api/v1/sessions/{id}/kill` | Bearer | Terminates session tree with PID start-time reuse guard (`409` on mismatch) |
| `GET /api/v1/events` | Bearer / `?token=` | SSE session stream (percent-decoded token supported) |
| `GET /api/v1/audit` | Bearer | Tail-read audit events and summary (`?category=...&limit=...`) |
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
