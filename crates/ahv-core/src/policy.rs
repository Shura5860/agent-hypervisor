use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::error::AhvError;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Policy {
    pub session: SessionPolicy,
    pub runtime: RuntimePolicy,
    pub network: Option<NetworkPolicy>,
    pub inference: Option<InferencePolicy>,
    pub preflight: Option<PreflightPolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SessionPolicy {
    pub name: String,
    pub tenant_id: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum OomKillStrategy {
    HeaviestChildFirst,
    SessionGroup,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RuntimePolicy {
    pub memory_high_mb: u64,
    pub memory_max_mb: u64,
    pub max_pids: u64,
    pub max_open_fds: u64,
    pub oom_kill_strategy: OomKillStrategy,
    #[serde(default)]
    pub allowed_paths: Vec<String>,
    #[serde(default)]
    pub require_ebpf: bool,
    #[serde(default)]
    pub strict_cgroups: bool,
    #[serde(default)]
    pub allow_direct_network: bool,
    #[serde(default = "default_max_file_size_mb")]
    pub max_file_size_mb: u64,
}

fn default_max_file_size_mb() -> u64 {
    32
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkPolicy {
    pub a2a: Option<A2aPolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct A2aPolicy {
    pub listen_addr: String,
    #[serde(default)]
    pub upstream_url: Option<String>,
    #[serde(default)]
    pub embedding_endpoint: Option<String>,
    #[serde(default)]
    pub embedding_model: Option<String>,
    pub max_tokens_per_session: u64,
    pub livelock_window_turns: usize,
    pub livelock_similarity_threshold: f64,
    pub on_livelock: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InferencePolicy {
    pub kv_guard: Option<KvGuardPolicy>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct KvGuardPolicy {
    #[serde(default)]
    pub listen_addr: Option<String>,
    pub upstream_url: String,
    pub enforce_tenant_prefix: bool,
    pub ttft_bucket_ms: u64,
    pub probing_rate_limit_rpm: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightPolicy {
    pub reference_endpoint: String,
    pub candidate_endpoint: String,
    pub max_tool_drift_percent: f64,
    pub max_schema_error_percent: f64,
}

impl Policy {
    pub fn from_toml_str(input: &str) -> Result<Self, AhvError> {
        let policy: Self = toml::from_str(input)?;
        policy.validate()?;
        Ok(policy)
    }

    pub fn from_file(path: impl AsRef<Path>) -> Result<Self, AhvError> {
        let content = fs::read_to_string(path)?;
        Self::from_toml_str(&content)
    }

    pub fn validate(&self) -> Result<(), AhvError> {
        if self.session.name.trim().is_empty() {
            return Err(AhvError::PolicyValidation(
                "session.name must not be empty".to_string(),
            ));
        }
        if self.session.tenant_id.trim().is_empty() {
            return Err(AhvError::PolicyValidation(
                "session.tenant_id must not be empty".to_string(),
            ));
        }
        if self.runtime.memory_high_mb == 0 {
            return Err(AhvError::PolicyValidation(
                "runtime.memory_high_mb must be greater than 0".to_string(),
            ));
        }
        if self.runtime.memory_high_mb > self.runtime.memory_max_mb {
            return Err(AhvError::PolicyValidation(
                "runtime.memory_high_mb must be <= runtime.memory_max_mb".to_string(),
            ));
        }
        if self.runtime.max_pids == 0 {
            return Err(AhvError::PolicyValidation(
                "runtime.max_pids must be greater than 0".to_string(),
            ));
        }
        if self.runtime.max_open_fds == 0 {
            return Err(AhvError::PolicyValidation(
                "runtime.max_open_fds must be greater than 0".to_string(),
            ));
        }

        if let Some(a2a) = self.network.as_ref().and_then(|n| n.a2a.as_ref()) {
            let t = a2a.livelock_similarity_threshold;
            if !(t > 0.0 && t <= 1.0) {
                return Err(AhvError::PolicyValidation(
                    "network.a2a.livelock_similarity_threshold must be in (0.0, 1.0]".to_string(),
                ));
            }
            if a2a.livelock_window_turns < 2 {
                return Err(AhvError::PolicyValidation(
                    "network.a2a.livelock_window_turns must be >= 2".to_string(),
                ));
            }
        }

        if let Some(kv) = self.inference.as_ref().and_then(|i| i.kv_guard.as_ref()) {
            if kv.upstream_url.trim().is_empty() {
                return Err(AhvError::PolicyValidation(
                    "inference.kv_guard.upstream_url must not be empty".to_string(),
                ));
            }
            if kv.probing_rate_limit_rpm == 0 {
                return Err(AhvError::PolicyValidation(
                    "inference.kv_guard.probing_rate_limit_rpm must be greater than 0".to_string(),
                ));
            }
        }

        if let Some(pf) = self.preflight.as_ref() {
            if pf.reference_endpoint.trim().is_empty() {
                return Err(AhvError::PolicyValidation(
                    "preflight.reference_endpoint must not be empty".to_string(),
                ));
            }
            if pf.candidate_endpoint.trim().is_empty() {
                return Err(AhvError::PolicyValidation(
                    "preflight.candidate_endpoint must not be empty".to_string(),
                ));
            }
            if !(0.0..=100.0).contains(&pf.max_tool_drift_percent) {
                return Err(AhvError::PolicyValidation(
                    "preflight.max_tool_drift_percent must be in [0.0, 100.0]".to_string(),
                ));
            }
            if !(0.0..=100.0).contains(&pf.max_schema_error_percent) {
                return Err(AhvError::PolicyValidation(
                    "preflight.max_schema_error_percent must be in [0.0, 100.0]".to_string(),
                ));
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXAMPLE: &str = include_str!("../../../hypervisor.example.toml");

    #[test]
    fn parses_example_policy() {
        let policy = Policy::from_toml_str(EXAMPLE).expect("example policy should be valid");
        assert_eq!(policy.session.name, "code-review-agent");
        assert_eq!(policy.session.tenant_id, "org-eng-internal");
        assert_eq!(
            policy.runtime.oom_kill_strategy,
            OomKillStrategy::HeaviestChildFirst
        );
        assert!(!policy.runtime.require_ebpf);
        assert!(!policy.runtime.strict_cgroups);
    }

    #[test]
    fn rejects_invalid_memory_bounds() {
        let raw = EXAMPLE.replace("memory_high_mb = 2048", "memory_high_mb = 8192");
        let err = Policy::from_toml_str(&raw).expect_err("memory_high > memory_max must fail");
        assert!(matches!(err, AhvError::PolicyValidation(_)));
    }

    #[test]
    fn rejects_invalid_similarity_threshold() {
        let raw = EXAMPLE.replace(
            "livelock_similarity_threshold = 0.92",
            "livelock_similarity_threshold = 1.5",
        );
        let err = Policy::from_toml_str(&raw).expect_err("threshold > 1.0 must fail");
        assert!(matches!(err, AhvError::PolicyValidation(_)));
    }

    #[test]
    fn rejects_zero_similarity_threshold() {
        let raw = EXAMPLE.replace(
            "livelock_similarity_threshold = 0.92",
            "livelock_similarity_threshold = 0.0",
        );
        let err = Policy::from_toml_str(&raw).expect_err("threshold == 0.0 must fail");
        assert!(matches!(err, AhvError::PolicyValidation(_)));
    }
}
