use std::collections::HashMap;

use serde_json::Value;

pub trait SimilarityEngine: Send + Sync {
    fn name(&self) -> &'static str;
    fn similarity(&self, a: &str, b: &str) -> f64;
}

const BOILERPLATE_KEYS: &[&str] = &[
    "jsonrpc",
    "id",
    "request_id",
    "timestamp",
    "created",
    "model",
    "object",
    "role",
    "type",
];

fn collect_json_leaves(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Null => {}
        Value::Bool(b) => out.push(b.to_string()),
        Value::Number(n) => out.push(n.to_string()),
        Value::String(s) => {
            let trimmed = s.trim();
            if !trimmed.is_empty() {
                out.push(trimmed.to_string());
            }
        }
        Value::Array(items) => {
            for item in items {
                collect_json_leaves(item, out);
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                if BOILERPLATE_KEYS.contains(&k.to_ascii_lowercase().as_str()) {
                    continue;
                }
                collect_json_leaves(v, out);
            }
        }
    }
}

fn normalize_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut prev_space = true;
    for ch in input.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            for lower in ch.to_lowercase() {
                out.push(lower);
            }
            prev_space = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

/// Extracts semantically meaningful text from raw HTTP/MCP/JSON payloads by stripping
/// repetitive envelope/boilerplate fields before normalization.
pub fn extract_semantic_text(raw: &str) -> String {
    if let Ok(value) = serde_json::from_str::<Value>(raw) {
        let mut leaves = Vec::new();
        collect_json_leaves(&value, &mut leaves);
        if !leaves.is_empty() {
            return normalize_text(&leaves.join(" "));
        }
    }
    normalize_text(raw)
}

#[derive(Debug, Clone)]
pub struct NgramCosineEngine {
    n: usize,
}

impl Default for NgramCosineEngine {
    fn default() -> Self {
        Self::new(3)
    }
}

impl NgramCosineEngine {
    pub fn new(n: usize) -> Self {
        Self { n: n.max(1) }
    }

    fn ngram_counts(&self, text: &str) -> HashMap<String, u32> {
        let chars: Vec<char> = text.chars().collect();
        let mut counts = HashMap::new();
        if chars.len() < self.n {
            if !text.is_empty() {
                *counts.entry(text.to_string()).or_insert(0) += 1;
            }
            return counts;
        }
        for window in chars.windows(self.n) {
            let gram: String = window.iter().collect();
            *counts.entry(gram).or_insert(0) += 1;
        }
        counts
    }
}

impl SimilarityEngine for NgramCosineEngine {
    fn name(&self) -> &'static str {
        "ngram_cosine"
    }

    fn similarity(&self, a: &str, b: &str) -> f64 {
        if a.is_empty() && b.is_empty() {
            return 1.0;
        }
        if a.is_empty() || b.is_empty() {
            return 0.0;
        }
        if a == b {
            return 1.0;
        }

        let va = self.ngram_counts(a);
        let vb = self.ngram_counts(b);
        if va.is_empty() || vb.is_empty() {
            return 0.0;
        }

        let mut dot = 0.0_f64;
        let mut norm_a = 0.0_f64;
        let mut norm_b = 0.0_f64;

        for (gram, &ca) in &va {
            let fa = ca as f64;
            norm_a += fa * fa;
            if let Some(&cb) = vb.get(gram) {
                dot += fa * (cb as f64);
            }
        }
        for &cb in vb.values() {
            let fb = cb as f64;
            norm_b += fb * fb;
        }

        let denom = norm_a.sqrt() * norm_b.sqrt();
        if denom == 0.0 {
            0.0
        } else {
            (dot / denom).clamp(0.0, 1.0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn identical_text_scores_one() {
        let engine = NgramCosineEngine::default();
        assert!((engine.similarity("hello world", "hello world") - 1.0).abs() < f64::EPSILON);
    }

    #[test]
    fn unrelated_text_scores_low() {
        let engine = NgramCosineEngine::default();
        let sim = engine.similarity("compile rust workspace kernel ebpf", "banana yogurt recipe");
        assert!(sim < 0.2, "expected low similarity, got {sim}");
    }

    #[test]
    fn strips_json_rpc_boilerplate_for_distinct_calls() {
        let engine = NgramCosineEngine::default();
        let a = extract_semantic_text(
            r#"{"jsonrpc":"2.0","id":1,"timestamp":"2026-01-01","method":"tools/call","params":{"name":"read_file","path":"Cargo.toml"}}"#,
        );
        let b = extract_semantic_text(
            r#"{"jsonrpc":"2.0","id":2,"timestamp":"2026-01-02","method":"tools/call","params":{"name":"delete_cache","target":"/tmp/xyz"}}"#,
        );
        let sim = engine.similarity(&a, &b);
        assert!(
            sim < 0.65,
            "distinct MCP calls should not look identical (sim={sim}, a={a:?}, b={b:?})"
        );
    }

    #[test]
    fn retry_storm_with_only_id_and_timestamp_changed_scores_near_one() {
        let engine = NgramCosineEngine::default();
        let a = extract_semantic_text(
            r#"{"jsonrpc":"2.0","id":101,"timestamp":"2026-12-28T00:00:01Z","method":"tools/call","params":{"error":"connection refused retrying"}}"#,
        );
        let b = extract_semantic_text(
            r#"{"jsonrpc":"2.0","id":102,"timestamp":"2026-12-28T00:00:05Z","method":"tools/call","params":{"error":"connection refused retrying"}}"#,
        );
        let sim = engine.similarity(&a, &b);
        assert!(sim >= 0.95, "expected retry storm similarity >= 0.95, got {sim}");
    }
}
