use std::io::{self, Write};
use std::net::SocketAddr;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Command, ExitCode};
use std::time::Duration;

use ahv_api::{ApiConfig, ControlPlaneServer};
use ahv_core::{
    AhvError, AuditEvent, Policy, TelemetryEvent, append_audit_event, default_state_dir,
    list_active_sessions, save_preflight_report,
};
use ahv_inference::{KvGuardConfig, KvGuardProxyServer};
use ahv_net::{A2aProxyServer, LivelockConfig, ProxyConfig};
use ahv_preflight::{PreflightConfig, PreflightRunner, load_golden_suite, render_html_report};
use ahv_runtime::{CgroupController, RunOptions, RuntimeSupervisor, apply_tcp_port_jail};
use clap::{Parser, Subcommand, ValueEnum};

#[derive(Debug, Clone, Copy, ValueEnum)]
enum ProxyMode {
    A2a,
    KvGuard,
}

#[derive(Debug, Parser)]
#[command(name = "ahv", version, about = "Agent Hypervisor runtime CLI")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Validate a hypervisor policy file.
    Validate {
        #[arg(long)]
        policy: PathBuf,
    },
    /// Run a command inside the AHV sandboxed runtime and watchdog.
    Run {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        no_proxy: bool,
        #[arg(last = true)]
        command: Vec<String>,
    },
    /// Run standalone A2A livelock or KV-cache guard proxy.
    Proxy {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long, value_enum, default_value_t = ProxyMode::A2a)]
        mode: ProxyMode,
        #[arg(long)]
        listen: Option<String>,
        #[arg(long)]
        upstream: Option<String>,
    },
    /// Run cross-hardware preflight drift verification.
    Preflight {
        #[arg(long)]
        policy: PathBuf,
        #[arg(long)]
        suite: PathBuf,
        #[arg(long, default_value_t = 0)]
        fuzz_variants: usize,
        #[arg(long, default_value = "local")]
        model: String,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        html: Option<PathBuf>,
    },
    /// Live monitor for active agent sessions.
    Top {
        #[arg(long)]
        watch: bool,
        #[arg(long, default_value_t = 500)]
        interval_ms: u64,
        #[arg(long)]
        json: bool,
    },
    /// Run the Control Plane HTTP/JSON + SSE API server (backend for Desktop/Web consoles).
    Serve {
        #[arg(long, default_value = "127.0.0.1:9090")]
        listen: String,
        #[arg(long)]
        auth_token: Option<String>,
        #[arg(long, default_value_t = 500)]
        sse_interval_ms: u64,
    },
    /// Internal Landlock ABI v4+ TCP port jail trampoline executed inside the sandbox.
    #[command(name = "__net-jail", hide = true)]
    NetJail {
        #[arg(long = "allow-tcp-port")]
        allow_tcp_ports: Vec<u16>,
        #[arg(long)]
        strict: bool,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
}

fn main() -> ExitCode {
    tracing_subscriber::fmt()
        .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
        .init();

    let cli = Cli::parse();

    match cli.command {
        Commands::Validate { policy } => match cmd_validate(&policy) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Run {
            policy,
            no_proxy,
            command,
        } => match cmd_run(&policy, no_proxy, &command) {
            Ok(code) => code,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Proxy {
            policy,
            mode,
            listen,
            upstream,
        } => match cmd_proxy(&policy, mode, listen.as_deref(), upstream.as_deref()) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Preflight {
            policy,
            suite,
            fuzz_variants,
            model,
            json,
            html,
        } => match cmd_preflight(&policy, &suite, fuzz_variants, &model, json, html.as_deref()) {
            Ok(code) => code,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Top {
            watch,
            interval_ms,
            json,
        } => match cmd_top(watch, interval_ms, json) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::Serve {
            listen,
            auth_token,
            sse_interval_ms,
        } => match cmd_serve(&listen, auth_token, sse_interval_ms) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
        Commands::NetJail {
            allow_tcp_ports,
            strict,
            command,
        } => match cmd_net_jail(&allow_tcp_ports, strict, &command) {
            Ok(()) => ExitCode::SUCCESS,
            Err(err) => {
                eprintln!("error: {err}");
                ExitCode::FAILURE
            }
        },
    }
}

fn cmd_serve(
    listen_raw: &str,
    auth_token: Option<String>,
    sse_interval_ms: u64,
) -> Result<(), AhvError> {
    let listen_addr: SocketAddr = listen_raw
        .parse()
        .map_err(|e| AhvError::PolicyValidation(format!("invalid listen address '{listen_raw}': {e}")))?;
    let token = auth_token.or_else(|| {
        std::env::var("AHV_API_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty())
    });
    let state_dir = default_state_dir();

    let config = ApiConfig {
        listen_addr,
        state_dir: state_dir.clone(),
        auth_token: token.clone(),
        sse_interval: Duration::from_millis(sse_interval_ms.max(100)),
    };

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    rt.block_on(async move {
        let server = ControlPlaneServer::bind(config).await?;
        println!("ahv serve listening on http://{}", server.local_addr());
        println!("  state dir: {}", state_dir.display());
        println!(
            "  auth:      {}",
            if token.is_some() {
                "Bearer token enabled"
            } else {
                "disabled (use --auth-token or AHV_API_TOKEN for remote access)"
            }
        );
        server
            .serve(async {
                let _ = tokio::signal::ctrl_c().await;
            })
            .await
    })
}

fn cmd_net_jail(
    allowed_ports: &[u16],
    strict: bool,
    command: &[String],
) -> Result<(), AhvError> {
    let Some((program, args)) = command.split_first() else {
        return Err(AhvError::Runtime(
            "__net-jail requires a target command after `--`".to_string(),
        ));
    };

    apply_tcp_port_jail(allowed_ports, strict)?;
    let err = Command::new(program).args(args).exec();
    Err(AhvError::Io(err))
}

fn cmd_validate(policy_path: &PathBuf) -> Result<(), ahv_core::AhvError> {
    let policy = Policy::from_file(policy_path)?;
    println!("Policy valid: {}", policy_path.display());
    println!(
        "  session: {} (tenant: {})",
        policy.session.name, policy.session.tenant_id
    );
    println!(
        "  runtime: mem={}MB/{}MB, max_pids={}, max_open_fds={}, strategy={:?}",
        policy.runtime.memory_high_mb,
        policy.runtime.memory_max_mb,
        policy.runtime.max_pids,
        policy.runtime.max_open_fds,
        policy.runtime.oom_kill_strategy
    );
    println!(
        "  privileges: require_ebpf={}, strict_cgroups={}",
        policy.runtime.require_ebpf, policy.runtime.strict_cgroups
    );
    Ok(())
}

fn cmd_proxy(
    policy_path: &PathBuf,
    mode: ProxyMode,
    listen_override: Option<&str>,
    upstream_override: Option<&str>,
) -> Result<(), AhvError> {
    let policy = Policy::from_file(policy_path)?;

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;

    match mode {
        ProxyMode::A2a => {
            let a2a = policy
                .network
                .as_ref()
                .and_then(|n| n.a2a.as_ref())
                .ok_or_else(|| {
                    AhvError::PolicyValidation(
                        "missing [network.a2a] section in policy".to_string(),
                    )
                })?;

            let upstream_url = upstream_override
                .map(str::to_string)
                .or_else(|| a2a.upstream_url.clone())
                .or_else(|| {
                    policy
                        .inference
                        .as_ref()
                        .and_then(|i| i.kv_guard.as_ref())
                        .map(|kv| kv.upstream_url.clone())
                })
                .ok_or_else(|| {
                    AhvError::PolicyValidation(
                        "missing upstream URL (set --upstream, network.a2a.upstream_url, or inference.kv_guard.upstream_url)"
                            .to_string(),
                    )
                })?;

            let listen_raw = listen_override.unwrap_or(&a2a.listen_addr);
            let listen_addr: SocketAddr = listen_raw.parse().map_err(|e| {
                AhvError::PolicyValidation(format!("invalid listen address '{listen_raw}': {e}"))
            })?;

            let config = ProxyConfig {
                listen_addr,
                upstream_url: upstream_url.clone(),
                livelock: LivelockConfig::new(
                    a2a.livelock_window_turns,
                    a2a.livelock_similarity_threshold,
                    a2a.max_tokens_per_session,
                ),
                embedding_endpoint: a2a.embedding_endpoint.clone(),
                embedding_model: a2a.embedding_model.clone(),
                audit_dir: Some(default_state_dir()),
            };

            rt.block_on(async move {
                let server = A2aProxyServer::bind(config).await?;
                println!(
                    "ahv proxy (a2a) listening on http://{} -> {}",
                    server.local_addr(),
                    upstream_url
                );
                println!(
                    "  livelock: window={}, similarity_threshold={:.2}, max_tokens={}",
                    a2a.livelock_window_turns,
                    a2a.livelock_similarity_threshold,
                    a2a.max_tokens_per_session
                );
                server
                    .serve(async {
                        let _ = tokio::signal::ctrl_c().await;
                    })
                    .await
            })
        }
        ProxyMode::KvGuard => {
            let kv = policy
                .inference
                .as_ref()
                .and_then(|i| i.kv_guard.as_ref())
                .ok_or_else(|| {
                    AhvError::PolicyValidation(
                        "missing [inference.kv_guard] section in policy".to_string(),
                    )
                })?;

            let upstream_url = upstream_override
                .map(str::to_string)
                .unwrap_or_else(|| kv.upstream_url.clone());

            let listen_raw = listen_override
                .or(kv.listen_addr.as_deref())
                .unwrap_or("127.0.0.1:8081");
            let listen_addr: SocketAddr = listen_raw.parse().map_err(|e| {
                AhvError::PolicyValidation(format!("invalid listen address '{listen_raw}': {e}"))
            })?;

            let config = KvGuardConfig {
                listen_addr,
                upstream_url: upstream_url.clone(),
                default_tenant_id: policy.session.tenant_id.clone(),
                enforce_tenant_prefix: kv.enforce_tenant_prefix,
                ttft_bucket_ms: kv.ttft_bucket_ms,
                probing_rate_limit_rpm: kv.probing_rate_limit_rpm,
                audit_dir: Some(default_state_dir()),
            };

            rt.block_on(async move {
                let server = KvGuardProxyServer::bind(config).await?;
                println!(
                    "ahv proxy (kv-guard) listening on http://{} -> {}",
                    server.local_addr(),
                    upstream_url
                );
                println!(
                    "  kv_guard: enforce_tenant_prefix={}, ttft_bucket_ms={}, probing_rate_limit_rpm={}",
                    kv.enforce_tenant_prefix, kv.ttft_bucket_ms, kv.probing_rate_limit_rpm
                );
                server
                    .serve(async {
                        let _ = tokio::signal::ctrl_c().await;
                    })
                    .await
            })
        }
    }
}

fn cmd_preflight(
    policy_path: &PathBuf,
    suite_path: &PathBuf,
    fuzz_variants: usize,
    model: &str,
    as_json: bool,
    html_out: Option<&std::path::Path>,
) -> Result<ExitCode, AhvError> {
    let policy = Policy::from_file(policy_path)?;
    let pf = policy.preflight.ok_or_else(|| {
        AhvError::PolicyValidation("missing [preflight] section in policy".to_string())
    })?;
    let cases = load_golden_suite(suite_path)?;
    let runner = PreflightRunner::new(PreflightConfig {
        reference_endpoint: pf.reference_endpoint,
        candidate_endpoint: pf.candidate_endpoint,
        max_tool_drift_percent: pf.max_tool_drift_percent,
        max_schema_error_percent: pf.max_schema_error_percent,
        model: model.to_string(),
        fuzz_variants,
    });

    let rt = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let report = rt.block_on(runner.run(&cases))?;

    if let Ok(val) = serde_json::to_value(&report) {
        let _ = save_preflight_report(&default_state_dir(), &val);
    }

    if let Some(html_path) = html_out {
        let html = render_html_report(&report);
        std::fs::write(html_path, html)?;
        eprintln!("HTML report written: {}", html_path.display());
    }

    if as_json {
        let out = serde_json::to_string_pretty(&report)
            .map_err(|e| AhvError::Runtime(format!("failed to serialize report: {e}")))?;
        println!("{out}");
    } else {
        println!(
            "Preflight {}: total={}, schema_errors={} ({:.2}% <= {:.2}%), tool_drifts={} ({:.2}% <= {:.2}%)",
            if report.passed { "PASSED" } else { "FAILED" },
            report.total_cases,
            report.schema_errors,
            report.schema_error_percent,
            report.max_schema_error_percent,
            report.tool_drifts,
            report.tool_drift_percent,
            report.max_tool_drift_percent
        );
        for c in report.cases.iter().filter(|c| c.schema_broken || c.tool_drifted) {
            println!(
                "  - {}: {}",
                c.case_id,
                c.details.as_deref().unwrap_or("drift detected")
            );
        }
    }

    if report.passed {
        Ok(ExitCode::SUCCESS)
    } else {
        Ok(ExitCode::FAILURE)
    }
}

fn cmd_run(
    policy_path: &PathBuf,
    no_proxy: bool,
    command: &[String],
) -> Result<ExitCode, AhvError> {
    let policy = Policy::from_file(policy_path)?;
    let supervisor = RuntimeSupervisor::from_policy(policy)?;

    println!("Session: {}", supervisor.session_id);
    println!("  tracker backend: {}", supervisor.tracker.tier());
    println!("  cgroup backend:  {}", supervisor.cgroup.backend());

    let Some((program, args)) = command.split_first() else {
        println!("  no command given; pass `-- <program> [args...]` to run a sandboxed process.");
        return Ok(ExitCode::SUCCESS);
    };

    let mut options = RunOptions {
        env_vars: vec![
            ("AHV_SESSION_ID".to_string(), supervisor.session_id.to_string()),
            (
                "AHV_TENANT_ID".to_string(),
                supervisor.policy.session.tenant_id.clone(),
            ),
        ],
        ..RunOptions::default()
    };

    let has_a2a = supervisor
        .policy
        .network
        .as_ref()
        .and_then(|n| n.a2a.as_ref())
        .is_some();
    let has_kv = supervisor
        .policy
        .inference
        .as_ref()
        .and_then(|i| i.kv_guard.as_ref())
        .is_some();

    let mut proxy_rt = None;
    let mut shutdown_txs = Vec::new();
    let mut proxy_tasks = Vec::new();

    if !no_proxy && (has_a2a || has_kv) {
        let rt = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()?;

        let mut kv_local_url: Option<String> = None;
        if let Some(kv) = supervisor
            .policy
            .inference
            .as_ref()
            .and_then(|i| i.kv_guard.as_ref())
        {
            let kv_cfg = KvGuardConfig {
                listen_addr: "127.0.0.1:0".parse().expect("valid loopback addr"),
                upstream_url: kv.upstream_url.clone(),
                default_tenant_id: supervisor.policy.session.tenant_id.clone(),
                enforce_tenant_prefix: kv.enforce_tenant_prefix,
                ttft_bucket_ms: kv.ttft_bucket_ms,
                probing_rate_limit_rpm: kv.probing_rate_limit_rpm,
                audit_dir: Some(default_state_dir()),
            };
            let server = rt.block_on(KvGuardProxyServer::bind(kv_cfg))?;
            let addr = server.local_addr();
            let url = format!("http://{addr}");
            println!("  kv-guard proxy:  {url} -> {}", kv.upstream_url);
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let task = rt.spawn(server.serve(async move {
                let _ = rx.await;
            }));
            shutdown_txs.push(tx);
            proxy_tasks.push(task);
            options.allowed_proxy_ports.push(addr.port());
            options.kv_guard_proxy_addr = Some(addr.to_string());
            options
                .env_vars
                .push(("AHV_INFERENCE_PROXY".to_string(), url.clone()));
            options
                .env_vars
                .push(("OPENAI_BASE_URL".to_string(), url.clone()));
            kv_local_url = Some(url);
        }

        if let Some(a2a) = supervisor
            .policy
            .network
            .as_ref()
            .and_then(|n| n.a2a.as_ref())
        {
            // Chain A2A -> local KV-Guard proxy when both are active and no explicit A2A upstream is set.
            let chained_to_kv = a2a.upstream_url.is_none() && kv_local_url.is_some();
            let upstream_url = a2a
                .upstream_url
                .clone()
                .or(kv_local_url)
                .unwrap_or_else(|| "http://127.0.0.1:8000".to_string());
            let a2a_cfg = ProxyConfig {
                listen_addr: "127.0.0.1:0".parse().expect("valid loopback addr"),
                upstream_url: upstream_url.clone(),
                livelock: LivelockConfig::new(
                    a2a.livelock_window_turns,
                    a2a.livelock_similarity_threshold,
                    a2a.max_tokens_per_session,
                ),
                embedding_endpoint: a2a.embedding_endpoint.clone(),
                embedding_model: a2a.embedding_model.clone(),
                audit_dir: Some(default_state_dir()),
            };
            let server = rt.block_on(A2aProxyServer::bind(a2a_cfg))?;
            let addr = server.local_addr();
            let url = format!("http://{addr}");
            println!("  a2a proxy:       {url} -> {upstream_url}");
            let (tx, rx) = tokio::sync::oneshot::channel::<()>();
            let task = rt.spawn(server.serve(async move {
                let _ = rx.await;
            }));
            shutdown_txs.push(tx);
            proxy_tasks.push(task);
            options.allowed_proxy_ports.push(addr.port());
            options.a2a_proxy_addr = Some(addr.to_string());
            if chained_to_kv {
                if let Some(entry) = options
                    .env_vars
                    .iter_mut()
                    .find(|(k, _)| k == "OPENAI_BASE_URL")
                {
                    entry.1 = url.clone();
                } else {
                    options
                        .env_vars
                        .push(("OPENAI_BASE_URL".to_string(), url.clone()));
                }
            }
            options
                .env_vars
                .push(("AHV_A2A_PROXY".to_string(), url.clone()));
            options
                .env_vars
                .push(("HTTP_PROXY".to_string(), url.clone()));
            options
                .env_vars
                .push(("HTTPS_PROXY".to_string(), url.clone()));
            options.env_vars.push(("ALL_PROXY".to_string(), url));
        }

        options.allow_network = true;
        if !supervisor.policy.runtime.allow_direct_network && !options.allowed_proxy_ports.is_empty()
        {
            options.net_jail_trampoline = std::env::current_exe().ok();
        }
        proxy_rt = Some(rt);
    }

    if options.allow_network || supervisor.policy.runtime.allow_direct_network {
        if options.net_jail_trampoline.is_some() && !supervisor.policy.runtime.allow_direct_network
        {
            println!(
                "  network mode:    landlock_tcp_jail(allowed_ports={:?})",
                options.allowed_proxy_ports
            );
        } else {
            println!(
                "  network mode:    direct(allowed_ports={:?}, direct={})",
                options.allowed_proxy_ports, supervisor.policy.runtime.allow_direct_network
            );
        }
    } else {
        println!("  network mode:    isolated (CLONE_NEWNET + seccomp + landlock)");
    }

    let audit_dir = default_state_dir();
    let _ = append_audit_event(
        &audit_dir,
        &AuditEvent::new(
            "runtime",
            "session_started",
            "info",
            Some(supervisor.session_id.to_string()),
            Some(supervisor.policy.session.tenant_id.clone()),
            format!("Started session '{}'", supervisor.policy.session.name),
            serde_json::json!({
                "tracker": supervisor.tracker.tier().to_string(),
                "cgroup": supervisor.cgroup.backend().to_string(),
                "program": program,
            }),
        ),
    );

    let run_result = supervisor.run_command_with_options(program, args, &options);

    for tx in shutdown_txs {
        let _ = tx.send(());
    }
    if let Some(rt) = proxy_rt {
        rt.block_on(async {
            for task in proxy_tasks {
                let _ = task.await;
            }
        });
    }

    let report = run_result?;

    if !report.stdout.is_empty() {
        let _ = io::stdout().write_all(&report.stdout);
        let _ = io::stdout().flush();
    }
    if !report.stderr.is_empty() {
        let _ = io::stderr().write_all(&report.stderr);
        let _ = io::stderr().flush();
    }

    let oom_kills = report
        .stats
        .events
        .iter()
        .filter(|e| matches!(e, TelemetryEvent::OomChildKilled { .. }))
        .count();

    for ev in &report.stats.events {
        if let TelemetryEvent::OomChildKilled {
            session_id,
            pid,
            rss_bytes,
        } = ev
        {
            let _ = append_audit_event(
                &audit_dir,
                &AuditEvent::new(
                    "runtime",
                    "oom_child_killed",
                    "critical",
                    Some(session_id.to_string()),
                    Some(supervisor.policy.session.tenant_id.clone()),
                    format!("OOM watchdog killed child PID {pid} ({rss_bytes} B)"),
                    serde_json::json!({
                        "pid": pid,
                        "rss_bytes": rss_bytes,
                    }),
                ),
            );
        }
    }
    let _ = append_audit_event(
        &audit_dir,
        &AuditEvent::new(
            "runtime",
            "session_exited",
            if report.exit_code == Some(0) && report.signal.is_none() {
                "info"
            } else {
                "warn"
            },
            Some(supervisor.session_id.to_string()),
            Some(supervisor.policy.session.tenant_id.clone()),
            format!(
                "Session '{}' exited (code={:?}, signal={:?}, oom_kills={})",
                supervisor.policy.session.name, report.exit_code, report.signal, oom_kills
            ),
            serde_json::json!({
                "exit_code": report.exit_code,
                "signal": report.signal,
                "peak_rss_bytes": report.stats.peak_rss_bytes,
                "peak_pids": report.stats.peak_pids,
                "oom_kills": oom_kills,
                "psi_event_driven": report.stats.psi_event_driven,
                "psi_wakeups": report.stats.psi_wakeups,
            }),
        ),
    );

    println!(
        "Summary: exit_code={:?}, signal={:?}, peak_rss={}B, peak_pids={}, oom_kills={}, psi_event_driven={}, psi_wakeups={}",
        report.exit_code,
        report.signal,
        report.stats.peak_rss_bytes,
        report.stats.peak_pids,
        oom_kills,
        report.stats.psi_event_driven,
        report.stats.psi_wakeups
    );

    if let Some(sig) = report.signal {
        return Ok(ExitCode::from((128 + sig).clamp(1, 255) as u8));
    }

    if let Some(code) = report.exit_code {
        if code == 0 {
            return Ok(ExitCode::SUCCESS);
        }
        return Ok(ExitCode::from(code.clamp(1, 255) as u8));
    }

    Ok(ExitCode::FAILURE)
}

fn render_top_once(as_json: bool) -> Result<(), AhvError> {
    let dir = default_state_dir();
    let sessions = list_active_sessions(&dir)?;

    if as_json {
        let out = serde_json::to_string_pretty(&sessions)
            .map_err(|e| AhvError::Runtime(format!("failed to serialize sessions: {e}")))?;
        println!("{out}");
        return Ok(());
    }

    if sessions.is_empty() {
        println!("No active ahv sessions (state dir: {}).", dir.display());
        return Ok(());
    }

    println!(
        "{:<10} {:<20} {:<8} {:<8} {:<9} {:<9} {:<6} {:<6} {:<5} PROXIES",
        "SESSION", "NAME", "PID", "TRACKER", "RSS_MB", "PEAK_MB", "PIDS", "FDS", "OOM"
    );
    for s in sessions {
        let id_short = s.session_id.to_string();
        let id_short = &id_short[..id_short.len().min(8)];
        let rss_mb = s.rss_bytes as f64 / (1024.0 * 1024.0);
        let peak_mb = s.peak_rss_bytes as f64 / (1024.0 * 1024.0);
        let mut proxies = Vec::new();
        if let Some(addr) = s.a2a_proxy_addr {
            proxies.push(format!("a2a={addr}"));
        }
        if let Some(addr) = s.kv_guard_proxy_addr {
            proxies.push(format!("kv={addr}"));
        }
        let proxy_str = if proxies.is_empty() {
            "-".to_string()
        } else {
            proxies.join(",")
        };
        println!(
            "{:<10} {:<20} {:<8} {:<8} {:<9.1} {:<9.1} {:<6} {:<6} {:<5} {}",
            id_short,
            s.name,
            s.root_pid,
            s.tracker_tier,
            rss_mb,
            peak_mb,
            format!("{}/{}", s.pids, s.peak_pids),
            s.open_fds,
            s.oom_kills,
            proxy_str
        );
    }

    Ok(())
}

fn cmd_top(watch: bool, interval_ms: u64, as_json: bool) -> Result<(), AhvError> {
    if !watch {
        return render_top_once(as_json);
    }
    let interval = Duration::from_millis(interval_ms.max(100));
    loop {
        if !as_json {
            print!("\x1b[2J\x1b[H");
            let _ = io::stdout().flush();
        }
        render_top_once(as_json)?;
        std::thread::sleep(interval);
    }
}
