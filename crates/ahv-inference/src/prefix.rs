use serde_json::{Value, json};

const FNV_OFFSET_BASIS: u64 = 0xcbf29ce484222325;
const FNV_PRIME: u64 = 0x100000001b3;

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS;
    for &b in bytes {
        hash ^= b as u64;
        hash = hash.wrapping_mul(FNV_PRIME);
    }
    hash
}

/// Derives a deterministic, tenant-scoped virtual prefix marker so distinct
/// tenants/roles never collide on shared KV-cache prefix blocks.
pub fn derive_tenant_prefix(tenant_id: &str, agent_role: Option<&str>) -> String {
    let mut key = String::with_capacity(tenant_id.len() + 32);
    key.push_str(tenant_id.trim());
    if let Some(role) = agent_role.map(str::trim).filter(|r| !r.is_empty()) {
        key.push(':');
        key.push_str(role);
    }
    let digest = fnv1a_64(key.as_bytes());
    format!("[ahv:tenant={digest:016x}]")
}

/// Injects the tenant isolation prefix into OpenAI-compatible chat or legacy
/// completion JSON payloads. Returns `(output_bytes, was_injected)`.
pub fn inject_tenant_prefix(
    body: &[u8],
    tenant_id: &str,
    agent_role: Option<&str>,
) -> (Vec<u8>, bool) {
    let Ok(mut value) = serde_json::from_slice::<Value>(body) else {
        return (body.to_vec(), false);
    };

    let marker = derive_tenant_prefix(tenant_id, agent_role);

    if let Some(messages) = value.get_mut("messages").and_then(Value::as_array_mut) {
        if let Some(first) = messages.first_mut() {
            if first.get("role").and_then(Value::as_str) == Some("system") {
                if let Some(content) = first.get("content").and_then(Value::as_str) {
                    if !content.starts_with(&marker) {
                        let updated = format!("{marker}\n{content}");
                        first["content"] = Value::String(updated);
                    }
                    return (
                        serde_json::to_vec(&value).unwrap_or_else(|_| body.to_vec()),
                        true,
                    );
                }
            }
        }

        messages.insert(0, json!({ "role": "system", "content": marker }));
        return (
            serde_json::to_vec(&value).unwrap_or_else(|_| body.to_vec()),
            true,
        );
    }

    if let Some(prompt) = value.get("prompt").and_then(Value::as_str) {
        if !prompt.starts_with(&marker) {
            value["prompt"] = Value::String(format!("{marker}\n{prompt}"));
        }
        return (
            serde_json::to_vec(&value).unwrap_or_else(|_| body.to_vec()),
            true,
        );
    }

    (body.to_vec(), false)
}

/// Computes a fingerprint over the first 256 bytes of prompt/message content
/// for detecting repeated KV-cache prefix probing.
pub fn extract_prefix_fingerprint(body: &[u8]) -> u64 {
    if let Ok(value) = serde_json::from_slice::<Value>(body) {
        if let Some(messages) = value.get("messages").and_then(Value::as_array) {
            let mut acc = String::new();
            for msg in messages {
                if let Some(content) = msg.get("content").and_then(Value::as_str) {
                    acc.push_str(content);
                    acc.push('\n');
                    if acc.len() >= 256 {
                        break;
                    }
                }
            }
            let slice = &acc.as_bytes()[..acc.len().min(256)];
            return fnv1a_64(slice);
        }
        if let Some(prompt) = value.get("prompt").and_then(Value::as_str) {
            let bytes = prompt.as_bytes();
            return fnv1a_64(&bytes[..bytes.len().min(256)]);
        }
    }

    fnv1a_64(&body[..body.len().min(256)])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn different_tenants_produce_different_prefixes() {
        let a = derive_tenant_prefix("tenant-a", None);
        let b = derive_tenant_prefix("tenant-b", None);
        assert_ne!(a, b);
        assert!(a.starts_with("[ahv:tenant="));
        assert!(b.ends_with(']'));
    }

    #[test]
    fn injects_system_message_when_absent() {
        let raw = br#"{"model":"local","messages":[{"role":"user","content":"hi"}]}"#;
        let (out, injected) = inject_tenant_prefix(raw, "org-1", Some("coder"));
        assert!(injected);
        let v: Value = serde_json::from_slice(&out).unwrap();
        let msgs = v["messages"].as_array().unwrap();
        assert_eq!(msgs.len(), 2);
        assert_eq!(msgs[0]["role"], "system");
        assert_eq!(
            msgs[0]["content"].as_str().unwrap(),
            derive_tenant_prefix("org-1", Some("coder"))
        );
    }

    #[test]
    fn prepends_to_existing_system_message() {
        let raw = br#"{"messages":[{"role":"system","content":"be brief"},{"role":"user","content":"hi"}]}"#;
        let (out, injected) = inject_tenant_prefix(raw, "org-1", None);
        assert!(injected);
        let v: Value = serde_json::from_slice(&out).unwrap();
        let content = v["messages"][0]["content"].as_str().unwrap();
        let marker = derive_tenant_prefix("org-1", None);
        assert!(content.starts_with(&marker));
        assert!(content.ends_with("be brief"));
    }

    #[test]
    fn injects_into_legacy_prompt() {
        let raw = br#"{"prompt":"Once upon a time"}"#;
        let (out, injected) = inject_tenant_prefix(raw, "org-2", None);
        assert!(injected);
        let v: Value = serde_json::from_slice(&out).unwrap();
        let prompt = v["prompt"].as_str().unwrap();
        assert!(prompt.starts_with(&derive_tenant_prefix("org-2", None)));
        assert!(prompt.ends_with("Once upon a time"));
    }

    #[test]
    fn leaves_non_json_body_unchanged() {
        let raw = b"plain text payload";
        let (out, injected) = inject_tenant_prefix(raw, "org-1", None);
        assert!(!injected);
        assert_eq!(out, raw);
    }
}
