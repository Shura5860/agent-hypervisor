use std::collections::HashSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use uuid::Uuid;

use crate::AhvError;

const AUDIT_FILE_NAME: &str = "audit.jsonl";
const AUDIT_CRITICAL_FILE_NAME: &str = "audit-critical.jsonl";
const AUDIT_LOCK_FILE_NAME: &str = "audit.lock";
const MAX_AUDIT_BYTES: u64 = 10 * 1024 * 1024; // 10 MiB
const MAX_AUDIT_ARCHIVES: usize = 3;
const MAX_CRITICAL_ARCHIVES: usize = 5;

fn is_protected_forensic_event(event: &AuditEvent) -> bool {
    event.category.eq_ignore_ascii_case("runtime")
        || event.category.eq_ignore_ascii_case("security")
}

fn rotate_log_file(base_dir: &Path, stem: &str, max_archives: usize) {
    if max_archives == 0 {
        return;
    }
    let oldest = base_dir.join(format!("{stem}.{max_archives}.jsonl"));
    let _ = fs::remove_file(&oldest);
    for idx in (2..=max_archives).rev() {
        let src = base_dir.join(format!("{stem}.{}.jsonl", idx - 1));
        let dst = base_dir.join(format!("{stem}.{idx}.jsonl"));
        if src.exists() {
            let _ = fs::rename(&src, &dst);
        }
    }
    let active = base_dir.join(format!("{stem}.jsonl"));
    let first = base_dir.join(format!("{stem}.1.jsonl"));
    if active.exists() {
        let _ = fs::rename(&active, &first);
    }
}

fn log_stream_paths(state_dir: &Path, stem: &str, max_archives: usize) -> Vec<PathBuf> {
    let mut paths = Vec::with_capacity(max_archives + 1);
    paths.push(state_dir.join(format!("{stem}.jsonl")));
    for idx in 1..=max_archives {
        paths.push(state_dir.join(format!("{stem}.{idx}.jsonl")));
    }
    paths
}
const TAIL_CHUNK_BYTES: usize = 64 * 1024; // 64 KiB
const PREFLIGHT_DIR_NAME: &str = "preflight";
const MAX_PREFLIGHT_REPORTS: usize = 50;

struct AuditLockGuard {
    path: PathBuf,
}

impl Drop for AuditLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.path);
    }
}

fn acquire_audit_lock(state_dir: &Path) -> Option<AuditLockGuard> {
    let lock_path = state_dir.join(AUDIT_LOCK_FILE_NAME);
    for _ in 0..40 {
        match OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&lock_path)
        {
            Ok(mut f) => {
                let _ = write!(f, "{}", std::process::id());
                return Some(AuditLockGuard { path: lock_path });
            }
            Err(_) => {
                // Recover stale lock left behind by a crashed process (> 5s old).
                if let Ok(meta) = fs::metadata(&lock_path) {
                    if let Ok(modified) = meta.modified() {
                        if modified.elapsed().unwrap_or(Duration::ZERO) > Duration::from_secs(5) {
                            let _ = fs::remove_file(&lock_path);
                            continue;
                        }
                    }
                }
                thread::sleep(Duration::from_millis(5));
            }
        }
    }
    None
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct AuditEvent {
    pub id: String,
    pub timestamp_unix_ms: u64,
    pub category: String,
    pub event_type: String,
    pub severity: String,
    pub session_id: Option<String>,
    pub tenant_id: Option<String>,
    pub summary: String,
    pub details: Value,
}

impl AuditEvent {
    pub fn new(
        category: impl Into<String>,
        event_type: impl Into<String>,
        severity: impl Into<String>,
        session_id: Option<String>,
        tenant_id: Option<String>,
        summary: impl Into<String>,
        details: Value,
    ) -> Self {
        Self {
            id: Uuid::new_v4().to_string(),
            timestamp_unix_ms: now_unix_ms(),
            category: category.into(),
            event_type: event_type.into(),
            severity: severity.into(),
            session_id,
            tenant_id,
            summary: summary.into(),
            details,
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct AuditSummary {
    pub total_events: usize,
    pub runtime_events: usize,
    pub oom_kills: usize,
    pub a2a_livelocks: usize,
    pub a2a_budget_trips: usize,
    pub kv_probing_throttles: usize,
    pub kv_ttft_overflows: usize,
    pub preflight_runs: usize,
    pub preflight_failures: usize,
    pub security_events: usize,
}

fn now_unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

fn audit_log_path(state_dir: &Path) -> PathBuf {
    state_dir.join(AUDIT_FILE_NAME)
}

fn preflight_dir(state_dir: &Path) -> PathBuf {
    state_dir.join(PREFLIGHT_DIR_NAME)
}

pub fn append_audit_event(state_dir: &Path, event: &AuditEvent) -> Result<(), AhvError> {
    fs::create_dir_all(state_dir)?;
    let _lock = acquire_audit_lock(state_dir);
    let path = audit_log_path(state_dir);

    if let Ok(meta) = fs::metadata(&path) {
        if meta.len() >= MAX_AUDIT_BYTES {
            rotate_log_file(state_dir, "audit", MAX_AUDIT_ARCHIVES);
        }
    }

    let mut line = serde_json::to_string(event)
        .map_err(|e| AhvError::Runtime(format!("failed to serialize audit event: {e}")))?;
    line.push('\n');

    let mut file = OpenOptions::new().create(true).append(true).open(&path)?;
    file.write_all(line.as_bytes())?;

    if is_protected_forensic_event(event) {
        let crit_path = state_dir.join(AUDIT_CRITICAL_FILE_NAME);
        if let Ok(meta) = fs::metadata(&crit_path) {
            if meta.len() >= MAX_AUDIT_BYTES {
                rotate_log_file(state_dir, "audit-critical", MAX_CRITICAL_ARCHIVES);
            }
        }
        let mut crit_file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&crit_path)?;
        crit_file.write_all(line.as_bytes())?;
    }
    Ok(())
}

pub fn read_audit_events(
    state_dir: &Path,
    category: Option<&str>,
    limit: usize,
) -> Result<Vec<AuditEvent>, AhvError> {
    let mut events = Vec::new();
    let mut seen_ids: HashSet<String> = HashSet::new();
    let max_items = limit.clamp(1, 5_000);

    let wants_protected = category.is_some_and(|cat| {
        cat.eq_ignore_ascii_case("runtime") || cat.eq_ignore_ascii_case("security")
    });
    let wants_all = category.is_none_or(|cat| cat.is_empty() || cat.eq_ignore_ascii_case("all"));

    let paths: Vec<PathBuf> = if wants_protected {
        let mut p = log_stream_paths(state_dir, "audit-critical", MAX_CRITICAL_ARCHIVES);
        p.extend(log_stream_paths(state_dir, "audit", MAX_AUDIT_ARCHIVES));
        p
    } else if wants_all {
        let mut p = log_stream_paths(state_dir, "audit", MAX_AUDIT_ARCHIVES);
        p.extend(log_stream_paths(
            state_dir,
            "audit-critical",
            MAX_CRITICAL_ARCHIVES,
        ));
        p
    } else {
        log_stream_paths(state_dir, "audit", MAX_AUDIT_ARCHIVES)
    };

    for path in paths {
        if !path.exists() {
            continue;
        }
        let mut file = File::open(&path)?;
        let mut pos = file.seek(SeekFrom::End(0))?;
        let mut remainder: Vec<u8> = Vec::new();

        while pos > 0 && events.len() < max_items {
            let chunk_size = (pos as usize).min(TAIL_CHUNK_BYTES);
            pos -= chunk_size as u64;
            file.seek(SeekFrom::Start(pos))?;

            let mut buf = vec![0u8; chunk_size];
            file.read_exact(&mut buf)?;
            if !remainder.is_empty() {
                buf.extend_from_slice(&remainder);
                remainder.clear();
            }

            let mut lines: Vec<&[u8]> = buf.split(|&b| b == b'\n').collect();
            if pos > 0 && !lines.is_empty() {
                // First slice may be a partial line split across chunk boundaries.
                remainder = lines.remove(0).to_vec();
            }

            for raw_line in lines.into_iter().rev() {
                let Ok(line) = std::str::from_utf8(raw_line) else {
                    continue;
                };
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let Ok(ev) = serde_json::from_str::<AuditEvent>(trimmed) else {
                    continue;
                };
                if let Some(cat) = category {
                    if !cat.is_empty()
                        && !cat.eq_ignore_ascii_case("all")
                        && !ev.category.eq_ignore_ascii_case(cat)
                    {
                        continue;
                    }
                }
                if seen_ids.insert(ev.id.clone()) {
                    events.push(ev);
                    if events.len() >= max_items {
                        return Ok(events);
                    }
                }
            }
        }

        if !remainder.is_empty() && events.len() < max_items {
            if let Ok(line) = std::str::from_utf8(&remainder) {
                let trimmed = line.trim();
                if let Ok(ev) = serde_json::from_str::<AuditEvent>(trimmed) {
                    let matches = category.is_none_or(|cat| {
                        cat.is_empty()
                            || cat.eq_ignore_ascii_case("all")
                            || ev.category.eq_ignore_ascii_case(cat)
                    });
                    if matches && seen_ids.insert(ev.id.clone()) {
                        events.push(ev);
                    }
                }
            }
        }
    }

    Ok(events)
}

pub fn summarize_audit_events(events: &[AuditEvent]) -> AuditSummary {
    let mut s = AuditSummary {
        total_events: events.len(),
        ..Default::default()
    };

    for ev in events {
        match ev.category.as_str() {
            "runtime" => s.runtime_events += 1,
            "security" => s.security_events += 1,
            _ => {}
        }
        match ev.event_type.as_str() {
            "oom_child_killed" => s.oom_kills += 1,
            "livelock_tripped" => s.a2a_livelocks += 1,
            "budget_exceeded" => s.a2a_budget_trips += 1,
            "probing_throttled" => s.kv_probing_throttles += 1,
            "ttft_bucket_overflow" => s.kv_ttft_overflows += 1,
            "preflight_completed" => {
                s.preflight_runs += 1;
                if ev.details.get("passed").and_then(Value::as_bool) == Some(false) {
                    s.preflight_failures += 1;
                }
            }
            _ => {}
        }
    }

    s
}

pub fn to_otlp_logs_json(events: &[AuditEvent], service_version: &str) -> Value {
    let log_records: Vec<Value> = events
        .iter()
        .map(|ev| {
            let mut attrs = vec![
                json!({ "key": "ahv.event.id", "value": { "stringValue": ev.id } }),
                json!({ "key": "ahv.category", "value": { "stringValue": ev.category } }),
                json!({ "key": "ahv.event_type", "value": { "stringValue": ev.event_type } }),
            ];
            if let Some(sid) = &ev.session_id {
                attrs.push(json!({ "key": "ahv.session_id", "value": { "stringValue": sid } }));
            }
            if let Some(tid) = &ev.tenant_id {
                attrs.push(json!({ "key": "ahv.tenant_id", "value": { "stringValue": tid } }));
            }
            if let Ok(details_str) = serde_json::to_string(&ev.details) {
                attrs.push(
                    json!({ "key": "ahv.details_json", "value": { "stringValue": details_str } }),
                );
            }

            let severity_number = match ev.severity.as_str() {
                "critical" => 17,
                "warn" | "warning" => 13,
                _ => 9,
            };

            let nanos = (ev.timestamp_unix_ms as u128) * 1_000_000;
            json!({
                "timeUnixNano": nanos.to_string(),
                "severityNumber": severity_number,
                "severityText": ev.severity.to_ascii_uppercase(),
                "body": { "stringValue": ev.summary },
                "attributes": attrs,
            })
        })
        .collect();

    json!({
        "resourceLogs": [
            {
                "resource": {
                    "attributes": [
                        { "key": "service.name", "value": { "stringValue": "ahv" } },
                        { "key": "service.version", "value": { "stringValue": service_version } }
                    ]
                },
                "scopeLogs": [
                    {
                        "scope": { "name": "ahv.audit", "version": service_version },
                        "logRecords": log_records
                    }
                ]
            }
        ]
    })
}

pub fn save_preflight_report(state_dir: &Path, report: &Value) -> Result<PathBuf, AhvError> {
    let dir = preflight_dir(state_dir);
    fs::create_dir_all(&dir)?;

    let ts = now_unix_ms();
    let id = Uuid::new_v4().to_string();
    let short = &id[..8];
    let path = dir.join(format!("{ts}-{short}.json"));

    let mut enriched = report.clone();
    if let Some(obj) = enriched.as_object_mut() {
        obj.entry("report_id".to_string())
            .or_insert_with(|| json!(id));
        obj.entry("recorded_at_unix_ms".to_string())
            .or_insert_with(|| json!(ts));
    }

    let payload = serde_json::to_string_pretty(&enriched)
        .map_err(|e| AhvError::Runtime(format!("failed to serialize preflight report: {e}")))?;
    fs::write(&path, payload)?;

    prune_old_preflight_reports(&dir, MAX_PREFLIGHT_REPORTS);

    let passed = enriched
        .get("passed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let total_cases = enriched
        .get("total_cases")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let schema_errors = enriched
        .get("schema_errors")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let tool_drifts = enriched
        .get("tool_drifts")
        .and_then(Value::as_u64)
        .unwrap_or(0);

    let ev = AuditEvent::new(
        "preflight",
        "preflight_completed",
        if passed { "info" } else { "critical" },
        None,
        None,
        format!(
            "Preflight {}: {} cases, {} schema errors, {} tool drifts",
            if passed { "PASSED" } else { "FAILED" },
            total_cases,
            schema_errors,
            tool_drifts
        ),
        json!({
            "report_id": id,
            "passed": passed,
            "total_cases": total_cases,
            "schema_errors": schema_errors,
            "tool_drifts": tool_drifts,
        }),
    );
    let _ = append_audit_event(state_dir, &ev);

    Ok(path)
}

fn prune_old_preflight_reports(dir: &Path, keep: usize) {
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    let mut files: Vec<PathBuf> = entries
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    if files.len() <= keep {
        return;
    }
    files.sort();
    let to_remove = files.len() - keep;
    for old in files.into_iter().take(to_remove) {
        let _ = fs::remove_file(old);
    }
}

pub fn list_preflight_reports(state_dir: &Path, limit: usize) -> Result<Vec<Value>, AhvError> {
    let dir = preflight_dir(state_dir);
    if !dir.exists() {
        return Ok(Vec::new());
    }
    let mut files: Vec<PathBuf> = fs::read_dir(&dir)?
        .filter_map(|e| e.ok().map(|x| x.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("json"))
        .collect();
    files.sort();
    files.reverse();

    let max_items = limit.clamp(1, MAX_PREFLIGHT_REPORTS);
    let mut reports = Vec::new();
    for path in files.into_iter().take(max_items) {
        if let Ok(raw) = fs::read_to_string(&path) {
            if let Ok(val) = serde_json::from_str::<Value>(&raw) {
                reports.push(val);
            }
        }
    }
    Ok(reports)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "ahv-audit-test-{tag}-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn append_read_filter_and_summarize_events() {
        let dir = temp_dir("events");
        append_audit_event(
            &dir,
            &AuditEvent::new(
                "runtime",
                "oom_child_killed",
                "critical",
                Some("s1".into()),
                Some("t1".into()),
                "Killed heavy child PID 42",
                json!({ "pid": 42 }),
            ),
        )
        .unwrap();
        append_audit_event(
            &dir,
            &AuditEvent::new(
                "a2a",
                "livelock_tripped",
                "critical",
                Some("s1".into()),
                Some("t1".into()),
                "Similarity loop detected",
                json!({ "similarity": 0.96 }),
            ),
        )
        .unwrap();

        let all = read_audit_events(&dir, None, 50).unwrap();
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].event_type, "livelock_tripped");

        let a2a = read_audit_events(&dir, Some("a2a"), 50).unwrap();
        assert_eq!(a2a.len(), 1);

        let summary = summarize_audit_events(&all);
        assert_eq!(summary.total_events, 2);
        assert_eq!(summary.oom_kills, 1);
        assert_eq!(summary.a2a_livelocks, 1);
        assert_eq!(summary.runtime_events, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn otlp_export_follows_resource_logs_schema() {
        let ev = AuditEvent::new(
            "kv_guard",
            "probing_throttled",
            "warn",
            Some("sess-9".into()),
            Some("tenant-a".into()),
            "Rate limit exceeded",
            json!({ "rpm": 60 }),
        );
        let otlp = to_otlp_logs_json(&[ev], "0.1.0");
        let records = otlp["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
            .as_array()
            .unwrap();
        assert_eq!(records.len(), 1);
        assert_eq!(records[0]["severityText"], "WARN");
        assert_eq!(records[0]["body"]["stringValue"], "Rate limit exceeded");
    }

    #[test]
    fn preflight_save_list_and_audit_link() {
        let dir = temp_dir("preflight");
        let report = json!({
            "passed": false,
            "total_cases": 4,
            "schema_errors": 1,
            "tool_drifts": 2,
        });
        let saved = save_preflight_report(&dir, &report).unwrap();
        assert!(saved.exists());

        let reports = list_preflight_reports(&dir, 10).unwrap();
        assert_eq!(reports.len(), 1);
        assert_eq!(reports[0]["passed"], false);
        assert!(reports[0]["report_id"].is_string());

        let events = read_audit_events(&dir, Some("preflight"), 10).unwrap();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].event_type, "preflight_completed");
        let summary = summarize_audit_events(&events);
        assert_eq!(summary.preflight_runs, 1);
        assert_eq!(summary.preflight_failures, 1);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn critical_runtime_events_survive_main_log_rotation_flood() {
        let dir = temp_dir("critical_survive");
        let canary = AuditEvent::new(
            "runtime",
            "oom_child_killed",
            "critical",
            Some("canary-oom".into()),
            Some("tenant-sec".into()),
            "OOM watchdog killed child",
            json!({ "pid": 4242 }),
        );
        append_audit_event(&dir, &canary).unwrap();

        // Simulate flooding audit.jsonl across 4 rotations (> MAX_AUDIT_ARCHIVES).
        for _ in 0..4 {
            let pad_path = audit_log_path(&dir);
            let mut f = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&pad_path)
                .unwrap();
            f.write_all(&vec![b'x'; MAX_AUDIT_BYTES as usize]).unwrap();
            drop(f);
            let flood = AuditEvent::new(
                "a2a",
                "livelock_tripped",
                "critical",
                Some("flood".into()),
                None,
                "flood event",
                json!({}),
            );
            append_audit_event(&dir, &flood).unwrap();
        }

        let runtime_events = read_audit_events(&dir, Some("runtime"), 50).unwrap();
        assert_eq!(runtime_events.len(), 1);
        assert_eq!(runtime_events[0].session_id.as_deref(), Some("canary-oom"));

        let _ = fs::remove_dir_all(&dir);
    }
}
