use std::path::PathBuf;

use ahv_core::{AhvError, RuntimePolicy, default_state_dir};
use rsb_sandbox::{AccessMode, FsRule, Sandbox, SandboxBuilder};

#[derive(Debug, Clone)]
pub struct RunOptions {
    pub env_vars: Vec<(String, String)>,
    pub allow_network: bool,
    pub allowed_proxy_ports: Vec<u16>,
    pub net_jail_trampoline: Option<PathBuf>,
    pub a2a_proxy_addr: Option<String>,
    pub kv_guard_proxy_addr: Option<String>,
    pub state_dir: Option<PathBuf>,
}

impl Default for RunOptions {
    fn default() -> Self {
        Self {
            env_vars: Vec::new(),
            allow_network: false,
            allowed_proxy_ports: Vec::new(),
            net_jail_trampoline: None,
            a2a_proxy_addr: None,
            kv_guard_proxy_addr: None,
            state_dir: Some(default_state_dir()),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPathRule {
    pub path: PathBuf,
    pub access: AccessMode,
}

pub fn parse_allowed_path(spec: &str) -> Result<ParsedPathRule, AhvError> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(AhvError::PolicyValidation(
            "allowed_paths entry must not be empty".to_string(),
        ));
    }

    let (path_str, access) = if let Some((p, mode)) = trimmed.rsplit_once(':') {
        let mode = match mode {
            "rw" => AccessMode::ReadWrite,
            "ro" => AccessMode::ReadOnly,
            "rx" => AccessMode::ReadExec,
            other => {
                return Err(AhvError::PolicyValidation(format!(
                    "invalid access mode '{other}' in allowed_paths entry '{trimmed}' (expected ro, rx, or rw)"
                )));
            }
        };
        (p, mode)
    } else {
        (trimmed, AccessMode::ReadOnly)
    };

    if path_str.is_empty() {
        return Err(AhvError::PolicyValidation(format!(
            "missing path in allowed_paths entry '{trimmed}'"
        )));
    }

    Ok(ParsedPathRule {
        path: PathBuf::from(path_str),
        access,
    })
}

pub struct SandboxAdapter;

impl SandboxAdapter {
    pub fn build_for_policy(
        program: impl Into<PathBuf>,
        args: &[String],
        policy: &RuntimePolicy,
    ) -> Result<SandboxBuilder, AhvError> {
        Self::build_for_policy_with_options(program, args, policy, &RunOptions::default())
    }

    pub fn build_for_policy_with_options(
        program: impl Into<PathBuf>,
        args: &[String],
        policy: &RuntimePolicy,
        options: &RunOptions,
    ) -> Result<SandboxBuilder, AhvError> {
        let program_path = program.into();
        let use_net_jail = options.net_jail_trampoline.is_some()
            && !options.allowed_proxy_ports.is_empty()
            && !policy.allow_direct_network;

        // Intentionally do NOT set memory_max/pids_limit on SandboxBuilder:
        // AdaptiveCgroupController is the single owner of the session cgroup v2 hierarchy.
        let effective_network = options.allow_network || policy.allow_direct_network;
        let mut builder = match (use_net_jail, options.net_jail_trampoline.as_ref()) {
            (true, Some(trampoline)) => {
                let mut wrapped_args =
                    Vec::with_capacity(options.allowed_proxy_ports.len() * 2 + args.len() + 3);
                wrapped_args.push("__net-jail".to_string());
                for port in &options.allowed_proxy_ports {
                    wrapped_args.push("--allow-tcp-port".to_string());
                    wrapped_args.push(port.to_string());
                }
                wrapped_args.push("--".to_string());
                wrapped_args.push(program_path.to_string_lossy().into_owned());
                wrapped_args.extend(args.iter().cloned());
                Sandbox::builder(trampoline)
                    .ro(trampoline)
                    .args(wrapped_args.iter())
            }
            _ => Sandbox::builder(program_path).args(args.iter()),
        };

        builder = builder
            .allow_system_runtime()
            .allow_network(effective_network)
            .rlimit_nofile(policy.max_open_fds)
            .strict_cgroup(policy.strict_cgroups);

        if policy.max_file_size_mb > 0 {
            builder = builder.rlimit_fsize_mb(policy.max_file_size_mb);
        }

        for (k, v) in &options.env_vars {
            builder = builder.env(k, v);
        }

        for entry in &policy.allowed_paths {
            let rule = parse_allowed_path(entry)?;
            builder = match rule.access {
                AccessMode::ReadWrite => builder.rw(rule.path),
                AccessMode::ReadOnly => builder.ro_data(rule.path),
                AccessMode::ReadExec => builder.ro(rule.path),
            };
        }

        Ok(builder)
    }

    pub fn fs_rules_for_policy(policy: &RuntimePolicy) -> Result<Vec<FsRule>, AhvError> {
        let mut rules = Vec::with_capacity(policy.allowed_paths.len());
        for entry in &policy.allowed_paths {
            let parsed = parse_allowed_path(entry)?;
            rules.push(FsRule {
                path: parsed.path,
                access: parsed.access,
            });
        }
        Ok(rules)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ahv_core::OomKillStrategy;

    #[test]
    fn parses_rw_ro_rx_and_default() {
        assert_eq!(
            parse_allowed_path("/workspace/repo:rw").unwrap(),
            ParsedPathRule {
                path: PathBuf::from("/workspace/repo"),
                access: AccessMode::ReadWrite,
            }
        );
        assert_eq!(
            parse_allowed_path("/etc/app:ro").unwrap(),
            ParsedPathRule {
                path: PathBuf::from("/etc/app"),
                access: AccessMode::ReadOnly,
            }
        );
        assert_eq!(
            parse_allowed_path("/opt/bin:rx").unwrap(),
            ParsedPathRule {
                path: PathBuf::from("/opt/bin"),
                access: AccessMode::ReadExec,
            }
        );
        assert_eq!(
            parse_allowed_path("/var/data").unwrap(),
            ParsedPathRule {
                path: PathBuf::from("/var/data"),
                access: AccessMode::ReadOnly,
            }
        );
    }

    #[test]
    fn rejects_invalid_access_mode() {
        let err = parse_allowed_path("/tmp:rwx").expect_err("rwx must be rejected");
        assert!(matches!(err, AhvError::PolicyValidation(_)));
    }

    #[test]
    fn maps_policy_to_rsb_builder() {
        let policy = RuntimePolicy {
            memory_high_mb: 512,
            memory_max_mb: 1024,
            max_pids: 64,
            max_open_fds: 256,
            oom_kill_strategy: OomKillStrategy::HeaviestChildFirst,
            allowed_paths: vec!["/workspace/repo:rw".to_string(), "/opt/data:ro".to_string()],
            require_ebpf: false,
            strict_cgroups: false,
            allow_direct_network: false,
            max_file_size_mb: 32,
        };
        let args = vec!["--version".to_string()];
        let builder = SandboxAdapter::build_for_policy("/bin/echo", &args, &policy)
            .expect("builder mapping should succeed");
        let rules = &builder.policy().fs_rules;
        assert!(rules.iter().any(|r| {
            r.path == std::path::Path::new("/workspace/repo") && r.access == AccessMode::ReadWrite
        }));
        assert!(rules.iter().any(|r| {
            r.path == std::path::Path::new("/opt/data") && r.access == AccessMode::ReadOnly
        }));
    }

    #[test]
    fn maps_run_options_network_and_env() {
        let policy = RuntimePolicy {
            memory_high_mb: 512,
            memory_max_mb: 1024,
            max_pids: 64,
            max_open_fds: 256,
            oom_kill_strategy: OomKillStrategy::HeaviestChildFirst,
            allowed_paths: Vec::new(),
            require_ebpf: false,
            strict_cgroups: false,
            allow_direct_network: false,
            max_file_size_mb: 32,
        };
        let opts = RunOptions {
            env_vars: vec![("AHV_SESSION_ID".to_string(), "s-123".to_string())],
            allow_network: true,
            ..RunOptions::default()
        };
        let builder = SandboxAdapter::build_for_policy_with_options("/bin/echo", &[], &policy, &opts)
            .expect("builder mapping with options should succeed");
        assert!(!builder.policy().namespaces.isolate_network);
        assert!(builder.policy().env.iter().any(|(k, v)| {
            k == "AHV_SESSION_ID" && v == "s-123"
        }));
    }

    #[test]
    fn wraps_command_in_net_jail_trampoline_when_proxy_ports_set() {
        let policy = RuntimePolicy {
            memory_high_mb: 512,
            memory_max_mb: 1024,
            max_pids: 64,
            max_open_fds: 256,
            oom_kill_strategy: OomKillStrategy::HeaviestChildFirst,
            allowed_paths: Vec::new(),
            require_ebpf: false,
            strict_cgroups: false,
            allow_direct_network: false,
            max_file_size_mb: 32,
        };
        let opts = RunOptions {
            allow_network: true,
            allowed_proxy_ports: vec![18080, 18081],
            net_jail_trampoline: Some(PathBuf::from("/usr/local/bin/ahv")),
            ..RunOptions::default()
        };
        let args = vec!["agent.py".to_string()];
        let builder = SandboxAdapter::build_for_policy_with_options(
            "/usr/bin/python3",
            &args,
            &policy,
            &opts,
        )
        .expect("trampoline wrapping should succeed");
        assert_eq!(builder.policy().program, PathBuf::from("/usr/local/bin/ahv"));
        let wrapped: Vec<String> = builder
            .policy()
            .args
            .iter()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            wrapped,
            vec![
                "__net-jail",
                "--allow-tcp-port",
                "18080",
                "--allow-tcp-port",
                "18081",
                "--",
                "/usr/bin/python3",
                "agent.py",
            ]
        );
    }
}
