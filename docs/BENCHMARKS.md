# ahv Measured Benchmarks

All figures below were measured locally on a **debug (`dev` profile, unoptimized)** build to establish a conservative baseline. Release builds (`--release`) will be equal or faster.

## Test Environment

- **Kernel:** Linux `7.3.9-arch1-1` (`x86_64`)
- **CPU:** 12 logical cores
- **Build Profile:** `target/debug/ahv` (`rustc 1.98.0`)

## 1. A2A Proxy Latency Overhead (100 sequential POST requests)

Local loopback mock HTTP upstream (`ThreadingHTTPServer`) returning JSON with `usage.total_tokens`, compared direct vs. through `ahv proxy --mode a2a` (n-gram cosine livelock window + token budget tracking enabled, 5 warmup requests excluded).

| Metric | Direct Upstream | Through `ahv proxy (a2a)` | Measured Overhead |
| --- | ---: | ---: | ---: |
| **p50** | `0.41 ms` | `0.79 ms` | **`+0.38 ms`** |
| **p95** | `0.53 ms` | `0.88 ms` | **`+0.35 ms`** |
| **p99** | `1.83 ms` | `2.28 ms` | **`+0.45 ms`** |

The p50 overhead is well under the `< 2.0 ms` design budget enforced by `crates/ahv-net/tests/latency_budget.rs`.

## 2. Kernel Network Jail Trampoline Spawn Overhead (20 runs)

Time to execute `target/debug/ahv __net-jail --allow-tcp-port <port> --strict -- /bin/true`, which enables `PR_SET_NO_NEW_PRIVS`, installs Landlock ABI v4+ TCP port rules (`CONNECT_TCP`/`BIND_TCP`), installs the seccomp-BPF UDP/RAW socket blocker, and `execve`s `/bin/true`.

| Metric | Duration |
| --- | ---: |
| **min** | `2.13 ms` |
| **p50** | **`2.43 ms`** |
| **p95** | `4.25 ms` |

## 3. Reproducing Benchmarks & Functional Checks

```bash
# Proxy p50 overhead gate (< 2.0 ms)
cargo test -p ahv-net --test latency_budget

# KV-Guard TTFT bucketing & SSE first-chunk tests
cargo test -p ahv-inference --test timing_probe

# End-to-end Landlock TCP + Seccomp-BPF UDP/RAW jail test
cargo test -p ahv-cli --test net_jail_e2e

# Self-contained 4-scenario live demo
./scripts/demo.sh
```
