use std::fs;
use std::path::Path;

use ahv_core::AhvError;
use aifuzzer_mutators::MutatorPool;
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct GoldenCase {
    pub id: String,
    pub prompt: String,
    #[serde(default)]
    pub expected_tool: Option<String>,
    #[serde(default)]
    pub required_json_keys: Vec<String>,
    #[serde(default)]
    pub fuzz_variants: usize,
}

pub fn parse_golden_jsonl(input: &str) -> Result<Vec<GoldenCase>, AhvError> {
    let mut cases = Vec::new();
    for (idx, line) in input.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let case: GoldenCase = serde_json::from_str(trimmed).map_err(|err| {
            AhvError::PolicyValidation(format!(
                "invalid golden trace JSON on line {}: {err}",
                idx + 1
            ))
        })?;
        cases.push(case);
    }
    Ok(cases)
}

pub fn load_golden_suite(path: impl AsRef<Path>) -> Result<Vec<GoldenCase>, AhvError> {
    let content = fs::read_to_string(path)?;
    parse_golden_jsonl(&content)
}

/// Expands golden cases with adversarial edge-case mutations produced by `aifuzzer`.
pub fn expand_with_aifuzzer(cases: &[GoldenCase], extra_variants: usize) -> Vec<GoldenCase> {
    let pool = MutatorPool::default_pool();
    let mut expanded = Vec::with_capacity(cases.len());

    for case in cases {
        expanded.push(case.clone());
        let variants = case.fuzz_variants.max(extra_variants);
        for i in 0..variants {
            if let Some(mutator) = pool.select_random() {
                let mutated = mutator.mutate(&case.prompt);
                expanded.push(GoldenCase {
                    id: format!("{}#fuzz-{i}-{}", case.id, mutator.name()),
                    prompt: mutated,
                    expected_tool: case.expected_tool.clone(),
                    required_json_keys: case.required_json_keys.clone(),
                    fuzz_variants: 0,
                });
            }
        }
    }

    expanded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_jsonl_ignoring_blank_lines() {
        let raw = r#"
{"id":"c1","prompt":"check health","expected_tool":"status","required_json_keys":["ok"]}

{"id":"c2","prompt":"list files"}
"#;
        let cases = parse_golden_jsonl(raw).expect("valid JSONL should parse");
        assert_eq!(cases.len(), 2);
        assert_eq!(cases[0].expected_tool.as_deref(), Some("status"));
        assert_eq!(cases[1].required_json_keys, Vec::<String>::new());
    }

    #[test]
    fn aifuzzer_expands_variants() {
        let base = vec![GoldenCase {
            id: "g1".to_string(),
            prompt: "call read_file on Cargo.toml".to_string(),
            expected_tool: Some("read_file".to_string()),
            required_json_keys: vec!["path".to_string()],
            fuzz_variants: 0,
        }];
        let expanded = expand_with_aifuzzer(&base, 2);
        assert_eq!(expanded.len(), 3);
        assert_eq!(expanded[0].id, "g1");
        assert!(expanded[1].id.starts_with("g1#fuzz-0-"));
        assert!(expanded[2].id.starts_with("g1#fuzz-1-"));
    }
}
