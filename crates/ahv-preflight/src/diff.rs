use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::trace::GoldenCase;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ModelResponse {
    pub raw_text: String,
    pub tool_name: Option<String>,
    pub tool_arguments: Option<Value>,
    pub json_payload: Option<Value>,
}

/// Extracts tool call and JSON content from an OpenAI `/v1/chat/completions` payload.
pub fn parse_openai_response(body: &[u8]) -> ModelResponse {
    let Ok(root) = serde_json::from_slice::<Value>(body) else {
        return ModelResponse {
            raw_text: String::from_utf8_lossy(body).to_string(),
            tool_name: None,
            tool_arguments: None,
            json_payload: None,
        };
    };

    let message = root
        .get("choices")
        .and_then(Value::as_array)
        .and_then(|c| c.first())
        .and_then(|c| c.get("message"));

    let (tool_name, tool_arguments) = message
        .and_then(|m| m.get("tool_calls"))
        .and_then(Value::as_array)
        .and_then(|tc| tc.first())
        .and_then(|tc| tc.get("function"))
        .map(|f| {
            let name = f.get("name").and_then(Value::as_str).map(str::to_string);
            let args = f.get("arguments").map(|a| {
                if let Some(s) = a.as_str() {
                    serde_json::from_str::<Value>(s).unwrap_or_else(|_| Value::String(s.to_string()))
                } else {
                    a.clone()
                }
            });
            (name, args)
        })
        .unwrap_or((None, None));

    let raw_text = message
        .and_then(|m| m.get("content"))
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();

    let json_payload = if raw_text.trim().is_empty() {
        None
    } else {
        serde_json::from_str::<Value>(&raw_text).ok()
    };

    ModelResponse {
        raw_text,
        tool_name,
        tool_arguments,
        json_payload,
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct CaseDiff {
    pub case_id: String,
    pub schema_broken: bool,
    pub tool_drifted: bool,
    pub details: Option<String>,
}

pub fn compare_responses(
    case: &GoldenCase,
    reference: &ModelResponse,
    candidate: &ModelResponse,
) -> CaseDiff {
    let mut reasons = Vec::new();
    let mut schema_broken = false;
    let mut tool_drifted = false;

    if !case.required_json_keys.is_empty() {
        match &candidate.json_payload {
            None => {
                schema_broken = true;
                reasons.push("candidate returned invalid or missing JSON payload".to_string());
            }
            Some(Value::Object(map)) => {
                for key in &case.required_json_keys {
                    if !map.contains_key(key) {
                        schema_broken = true;
                        reasons.push(format!("missing required JSON key '{key}'"));
                    }
                }
            }
            Some(_) => {
                schema_broken = true;
                reasons.push("candidate JSON payload is not an object".to_string());
            }
        }
    } else if reference.json_payload.is_some() && candidate.json_payload.is_none() {
        schema_broken = true;
        reasons.push("reference returned valid JSON, candidate did not".to_string());
    }

    let expected_tool = case
        .expected_tool
        .as_deref()
        .or(reference.tool_name.as_deref());
    if let Some(expected) = expected_tool {
        if candidate.tool_name.as_deref() != Some(expected) {
            tool_drifted = true;
            reasons.push(format!(
                "tool drift: expected '{expected}', got {:?}",
                candidate.tool_name
            ));
        } else if reference.tool_arguments != candidate.tool_arguments {
            tool_drifted = true;
            reasons.push("tool arguments drifted from reference".to_string());
        }
    } else if reference.tool_name != candidate.tool_name {
        tool_drifted = true;
        reasons.push(format!(
            "tool drift: reference {:?}, candidate {:?}",
            reference.tool_name, candidate.tool_name
        ));
    }

    CaseDiff {
        case_id: case.id.clone(),
        schema_broken,
        tool_drifted,
        details: if reasons.is_empty() {
            None
        } else {
            Some(reasons.join("; "))
        },
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PreflightReport {
    pub total_cases: usize,
    pub schema_errors: usize,
    pub tool_drifts: usize,
    pub schema_error_percent: f64,
    pub tool_drift_percent: f64,
    pub max_schema_error_percent: f64,
    pub max_tool_drift_percent: f64,
    pub passed: bool,
    pub cases: Vec<CaseDiff>,
}

impl PreflightReport {
    pub fn from_diffs(
        cases: Vec<CaseDiff>,
        max_tool_drift_percent: f64,
        max_schema_error_percent: f64,
    ) -> Self {
        let total_cases = cases.len();
        let schema_errors = cases.iter().filter(|c| c.schema_broken).count();
        let tool_drifts = cases.iter().filter(|c| c.tool_drifted).count();
        let (schema_error_percent, tool_drift_percent) = if total_cases == 0 {
            (0.0, 0.0)
        } else {
            (
                (schema_errors as f64 / total_cases as f64) * 100.0,
                (tool_drifts as f64 / total_cases as f64) * 100.0,
            )
        };
        let passed = schema_error_percent <= max_schema_error_percent
            && tool_drift_percent <= max_tool_drift_percent;

        Self {
            total_cases,
            schema_errors,
            tool_drifts,
            schema_error_percent,
            tool_drift_percent,
            max_schema_error_percent,
            max_tool_drift_percent,
            passed,
            cases,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_case() -> GoldenCase {
        GoldenCase {
            id: "c1".to_string(),
            prompt: "read Cargo.toml".to_string(),
            expected_tool: Some("read_file".to_string()),
            required_json_keys: vec!["status".to_string()],
            fuzz_variants: 0,
        }
    }

    #[test]
    fn identical_responses_pass() {
        let raw = br#"{"choices":[{"message":{"content":"{\"status\":\"ok\"}","tool_calls":[{"function":{"name":"read_file","arguments":"{\"path\":\"Cargo.toml\"}"}}]}}]}"#;
        let resp = parse_openai_response(raw);
        let diff = compare_responses(&sample_case(), &resp, &resp);
        assert!(!diff.schema_broken);
        assert!(!diff.tool_drifted);
        let report = PreflightReport::from_diffs(vec![diff], 2.0, 0.5);
        assert!(report.passed);
    }

    #[test]
    fn detects_tool_drift_and_schema_break() {
        let ref_raw = br#"{"choices":[{"message":{"content":"{\"status\":\"ok\"}","tool_calls":[{"function":{"name":"read_file","arguments":"{\"path\":\"Cargo.toml\"}"}}]}}]}"#;
        let cand_raw = br#"{"choices":[{"message":{"content":"not-json","tool_calls":[{"function":{"name":"delete_file","arguments":"{}"}}]}}]}"#;
        let diff = compare_responses(
            &sample_case(),
            &parse_openai_response(ref_raw),
            &parse_openai_response(cand_raw),
        );
        assert!(diff.schema_broken);
        assert!(diff.tool_drifted);
        let report = PreflightReport::from_diffs(vec![diff], 2.0, 0.5);
        assert!(!report.passed);
    }
}
