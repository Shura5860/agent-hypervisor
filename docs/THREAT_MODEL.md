# ahv Security Threat Model

This document defines the security boundaries, kernel enforcement mechanisms, required Linux capabilities, and explicit non-goals of **ahv (Agent Hypervisor)**.

## 1. Protected Boundaries

| Boundary | Threat | Kernel / Runtime Control |
| --- | --- | --- |
| **Filesystem** | Agent reads/writes outside allowed workspace | Rootless namespaces + Landlock FS rules via `rsb-sandbox` |
| **Memory & PIDs** | Fork bomb or runaway child OOMs host | Single-owner cgroup v2 (`memory.max`, `memory.high`, `pids.max`) + PSI event-driven watchdog (`heaviest_child_first` / `session_group`) |
| **Outbound TCP Egress** | Agent bypasses A2A/KV-Guard proxy to reach arbitrary hosts | Landlock ABI v4+ `LANDLOCK_RULE_NET_PORT` (`CONNECT_TCP` allowed only to local proxy ports; all `BIND_TCP` denied) |
| **UDP / DNS / RAW Egress** | DNS tunneling, QUIC/HTTP3 bypass, raw packet crafting | Classic seccomp-BPF filter on `SYS_SOCKET`: any `AF_INET`/`AF_INET6` socket with `(type & 0x0f) != SOCK_STREAM` returns `EACCES` |
| **Inter-Agent Cost & Loops** | Semantic livelock or retry storm drains token budget | `ahv-net` A2A proxy with similarity window, JSON-RPC boilerplate stripping, and real `usage.total_tokens` reconciliation |
| **Multi-Tenant KV-Cache** | Cross-tenant prefix probing or TTFT hit/miss timing channel | `ahv-inference` KV-Guard proxy with tenant prefix isolation, per-tenant probing rate limit, `TCP_NODELAY`, and SSE first-chunk TTFT bucketing |
| **Model Upgrade Regression** | Silent tool-call drift or broken JSON schema | `ahv-preflight` golden suite + `aifuzzer-mutators` edge-case expansion CI gate |
| **Auditability** | Missing post-incident trail after session exit | Append-only JSONL audit log (`audit.jsonl`, 10 MiB rotation), persisted preflight reports, and OpenTelemetry OTLP/JSON export (`/api/v1/audit/otlp`) |

## 2. Linux Capabilities

- **Default (rootless) mode:** No elevated capabilities required. Uses `delegated_user_slice`, `procfs` tracker, Landlock ABI v4+, and seccomp-BPF.
- **Optional eBPF tracker mode (`--features ebpf`):** Requires:
  - `cap_bpf` (load BPF programs and maps)
  - `cap_perfmon` (attach tracepoints and read RingBuf)
  - `cap_dac_read_search` (read `/sys/kernel/tracing` event format on distros where tracefs is `0700 root:root`)
  - Immediately after eBPF initialization or fallback, `ahv` restores `PR_SET_DUMPABLE=1` so rootless `CLONE_NEWUSER` `uid_map` writes succeed.

## 3. Explicit Residual Risks & Non-Goals

- **Host kernel exploits:** `ahv` shares the host Linux kernel; it is not a replacement for hardware-virtualized microVMs (e.g., Firecracker) against hostile kernel-exploitation payloads.
- **Unix domain sockets (`AF_UNIX`):** Allowed by the seccomp socket filter so local IPC inside the mount namespace continues working. Sensitive host sockets must not be bind-mounted into the sandbox.
- **Single-host scope:** Distributed multi-node scheduling, cluster-wide RBAC/SSO, and remote immutable SIEM shipping are outside the single-binary OSS core scope.
- **Linux only:** macOS and Windows native isolation are not supported.
- **Control Plane API authentication:** When binding `ahv serve` beyond loopback, always configure a strong `--auth-token` and terminate TLS at a reverse proxy.
