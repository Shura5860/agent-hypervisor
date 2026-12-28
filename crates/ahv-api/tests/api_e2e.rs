use std::fs;
use std::net::SocketAddr;
use std::process::Command;
use std::time::Duration;

use ahv_api::{ApiConfig, ControlPlaneServer};
use ahv_core::{
    AuditEvent, SessionId, SessionSnapshot, append_audit_event, now_unix_secs,
    save_preflight_report, write_session_snapshot,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Empty};
use hyper::header::AUTHORIZATION;
use hyper::{Method, Request, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use serde_json::Value;
use tokio::sync::oneshot;

fn temp_state_dir(label: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("ahv-api-test-{label}-{}", SessionId::new()))
}

fn make_snapshot(root_pid: u32) -> SessionSnapshot {
    let now = now_unix_secs();
    SessionSnapshot {
        session_id: SessionId::new(),
        name: "api-test-agent".to_string(),
        tenant_id: "org-test".to_string(),
        root_pid,
        tracker_tier: "ebpf".to_string(),
        cgroup_backend: "delegated_user_slice".to_string(),
        rss_bytes: 12 * 1024 * 1024,
        peak_rss_bytes: 24 * 1024 * 1024,
        pids: 2,
        peak_pids: 3,
        open_fds: 16,
        oom_kills: 0,
        a2a_proxy_addr: Some("127.0.0.1:18080".to_string()),
        kv_guard_proxy_addr: Some("127.0.0.1:18081".to_string()),
        started_at_unix: now,
        updated_at_unix: now,
        processes: Vec::new(),
    }
}

async fn send_req(
    addr: SocketAddr,
    method: Method,
    path: &str,
    bearer: Option<&str>,
) -> (StatusCode, String) {
    let client = Client::builder(TokioExecutor::new()).build_http();
    let mut builder = Request::builder()
        .method(method)
        .uri(format!("http://{addr}{path}"));
    if let Some(tok) = bearer {
        builder = builder.header(AUTHORIZATION, format!("Bearer {tok}"));
    }
    let req = builder.body(Empty::<Bytes>::new()).unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8_lossy(&body).to_string())
}

#[tokio::test]
async fn health_and_sessions_endpoints_return_live_state() {
    let dir = temp_state_dir("list");
    let snap = make_snapshot(std::process::id());
    write_session_snapshot(&dir, &snap).unwrap();

    let server = ControlPlaneServer::bind(ApiConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        state_dir: dir.clone(),
        auth_token: None,
        sse_interval: Duration::from_millis(200),
    })
    .await
    .unwrap();
    let addr = server.local_addr();
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));

    let (hs, hbody) = send_req(addr, Method::GET, "/api/v1/health", None).await;
    assert_eq!(hs, StatusCode::OK);
    let hval: Value = serde_json::from_str(&hbody).unwrap();
    assert_eq!(hval["status"], "ok");

    let (ls, lbody) = send_req(addr, Method::GET, "/api/v1/sessions", None).await;
    assert_eq!(ls, StatusCode::OK);
    let list: Vec<SessionSnapshot> = serde_json::from_str(&lbody).unwrap();
    assert_eq!(list.len(), 1);
    assert_eq!(list[0].session_id, snap.session_id);

    let (gs, gbody) = send_req(
        addr,
        Method::GET,
        &format!("/api/v1/sessions/{}", snap.session_id),
        None,
    )
    .await;
    assert_eq!(gs, StatusCode::OK);
    let single: SessionSnapshot = serde_json::from_str(&gbody).unwrap();
    assert_eq!(single.name, "api-test-agent");

    let (ts, tbody) = send_req(
        addr,
        Method::GET,
        &format!("/api/v1/sessions/{}/tree", snap.session_id),
        None,
    )
    .await;
    assert_eq!(ts, StatusCode::OK);
    let tval: Value = serde_json::from_str(&tbody).unwrap();
    assert_eq!(tval["root_pid"], snap.root_pid);
    let procs = tval["processes"].as_array().unwrap();
    assert!(procs.iter().any(|p| p["pid"] == snap.root_pid));

    let (nt, _) = send_req(addr, Method::GET, "/api/v1/sessions/missing/tree", None).await;
    assert_eq!(nt, StatusCode::NOT_FOUND);

    let (ns, _) = send_req(addr, Method::GET, "/api/v1/sessions/missing", None).await;
    assert_eq!(ns, StatusCode::NOT_FOUND);

    let _ = tx.send(());
    let _ = task.await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn bearer_auth_blocks_unauthorized_requests() {
    let dir = temp_state_dir("auth");
    let server = ControlPlaneServer::bind(ApiConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        state_dir: dir.clone(),
        auth_token: Some("secret-token".to_string()),
        sse_interval: Duration::from_millis(200),
    })
    .await
    .unwrap();
    let addr = server.local_addr();
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));

    assert_eq!(
        send_req(addr, Method::GET, "/api/v1/health", None).await.0,
        StatusCode::OK
    );
    assert_eq!(
        send_req(addr, Method::GET, "/api/v1/sessions", None).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send_req(addr, Method::GET, "/api/v1/sessions", Some("wrong"))
            .await
            .0,
        StatusCode::UNAUTHORIZED
    );
    assert_eq!(
        send_req(addr, Method::GET, "/api/v1/sessions", Some("secret-token"))
            .await
            .0,
        StatusCode::OK
    );
    assert_eq!(
        send_req(addr, Method::GET, "/api/v1/events", None).await.0,
        StatusCode::UNAUTHORIZED
    );

    let client = Client::builder(TokioExecutor::new()).build_http();
    let sse_req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{addr}/api/v1/events?token=secret-token"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let sse_resp = client.request(sse_req).await.unwrap();
    assert_eq!(sse_resp.status(), StatusCode::OK);
    drop(sse_resp);

    let _ = tx.send(());
    let _ = task.await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn serves_embedded_web_console_assets() {
    let dir = temp_state_dir("assets");
    let server = ControlPlaneServer::bind(ApiConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        state_dir: dir.clone(),
        auth_token: Some("secret-token".to_string()),
        sse_interval: Duration::from_millis(200),
    })
    .await
    .unwrap();
    let addr = server.local_addr();
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));

    let client = Client::builder(TokioExecutor::new()).build_http();
    for (path, expected_ct) in [
        ("/", "text/html"),
        ("/styles.css", "text/css"),
        ("/app.js", "application/javascript"),
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("http://{addr}{path}"))
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "asset {path} must return 200");
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(
            ct.contains(expected_ct),
            "expected {expected_ct} for {path}, got {ct}"
        );
    }

    for font_path in [
        "/fonts/plus-jakarta-sans-latin.woff2",
        "/fonts/jetbrains-mono-latin.woff2",
    ] {
        let req = Request::builder()
            .method(Method::GET)
            .uri(format!("http://{addr}{font_path}"))
            .body(Empty::<Bytes>::new())
            .unwrap();
        let resp = client.request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK, "font {font_path} must return 200");
        let ct = resp
            .headers()
            .get("content-type")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        assert!(ct.contains("font/woff2"), "expected font/woff2 for {font_path}, got {ct}");
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        assert!(body.starts_with(b"wOF2"), "font {font_path} must start with wOF2");
    }

    let _ = tx.send(());
    let _ = task.await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn kill_endpoint_terminates_live_child_session() {
    let dir = temp_state_dir("kill");
    let mut child = Command::new("/bin/sh")
        .args(["-c", "sleep 30"])
        .spawn()
        .expect("spawn sleep child");
    let snap = make_snapshot(child.id());
    write_session_snapshot(&dir, &snap).unwrap();

    let server = ControlPlaneServer::bind(ApiConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        state_dir: dir.clone(),
        auth_token: None,
        sse_interval: Duration::from_millis(200),
    })
    .await
    .unwrap();
    let addr = server.local_addr();
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));

    let (status, body) = send_req(
        addr,
        Method::POST,
        &format!("/api/v1/sessions/{}/kill", snap.session_id),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let val: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(val["killed"], true);

    let exit = child.wait().expect("wait killed child");
    assert!(!exit.success());

    let _ = tx.send(());
    let _ = task.await;
    let _ = fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn sse_events_stream_pushes_session_snapshots() {
    let dir = temp_state_dir("sse");
    let snap = make_snapshot(std::process::id());
    write_session_snapshot(&dir, &snap).unwrap();

    let server = ControlPlaneServer::bind(ApiConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        state_dir: dir.clone(),
        auth_token: None,
        sse_interval: Duration::from_millis(100),
    })
    .await
    .unwrap();
    let addr = server.local_addr();
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));

    let client = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{addr}/api/v1/events"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let mut resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    let first_frame = resp.body_mut().frame().await.unwrap().unwrap();
    let data = first_frame.into_data().unwrap();
    let text = String::from_utf8_lossy(&data);
    assert!(text.starts_with("event: sessions\ndata: "));
    assert!(text.contains(&snap.session_id.to_string()));

    drop(resp);
    let _ = tx.send(());
    let _ = task.await;
    let _ = fs::remove_dir_all(&dir);
}


#[tokio::test]
async fn audit_otlp_and_preflight_endpoints_enforce_auth_and_return_data() {
    let dir = temp_state_dir("audit");
    append_audit_event(
        &dir,
        &AuditEvent::new(
            "a2a",
            "livelock_tripped",
            "critical",
            Some("sess-1".into()),
            Some("tenant-x".into()),
            "Ping-pong livelock detected",
            serde_json::json!({ "similarity": 0.95 }),
        ),
    )
    .unwrap();
    save_preflight_report(
        &dir,
        &serde_json::json!({
            "passed": false,
            "total_cases": 3,
            "schema_errors": 1,
            "tool_drifts": 1,
            "schema_error_percent": 33.33,
            "tool_drift_percent": 33.33,
            "max_schema_error_percent": 0.0,
            "max_tool_drift_percent": 0.0,
            "cases": []
        }),
    )
    .unwrap();

    let server = ControlPlaneServer::bind(ApiConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        state_dir: dir.clone(),
        auth_token: Some("tok-123".to_string()),
        sse_interval: Duration::from_millis(200),
    })
    .await
    .unwrap();
    let addr = server.local_addr();
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));

    // Unauthenticated requests must be rejected.
    for path in ["/api/v1/audit", "/api/v1/audit/otlp", "/api/v1/preflight"] {
        let (st, _) = send_req(addr, Method::GET, path, None).await;
        assert_eq!(st, StatusCode::UNAUTHORIZED, "{path} must require auth");
    }

    let (st, body) = send_req(addr, Method::GET, "/api/v1/audit?category=a2a", Some("tok-123")).await;
    assert_eq!(st, StatusCode::OK);
    let aval: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(aval["summary"]["a2a_livelocks"], 1);
    assert_eq!(aval["events"].as_array().unwrap().len(), 1);

    let (ost, obody) = send_req(addr, Method::GET, "/api/v1/audit/otlp", Some("tok-123")).await;
    assert_eq!(ost, StatusCode::OK);
    let oval: Value = serde_json::from_str(&obody).unwrap();
    let recs = oval["resourceLogs"][0]["scopeLogs"][0]["logRecords"]
        .as_array()
        .unwrap();
    assert_eq!(recs.len(), 2);

    let (pst, pbody) = send_req(addr, Method::GET, "/api/v1/preflight", Some("tok-123")).await;
    assert_eq!(pst, StatusCode::OK);
    let pval: Value = serde_json::from_str(&pbody).unwrap();
    assert_eq!(pval.as_array().unwrap().len(), 1);
    assert_eq!(pval[0]["passed"], false);

    let _ = tx.send(());
    let _ = task.await;
    let _ = fs::remove_dir_all(&dir);
}


#[tokio::test]
async fn sse_accepts_percent_encoded_token() {
    let dir = temp_state_dir("pct");
    let token = "ab+cd/ef==";
    let encoded = "ab%2Bcd%2Fef%3D%3D";
    let server = ControlPlaneServer::bind(ApiConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        state_dir: dir.clone(),
        auth_token: Some(token.to_string()),
        sse_interval: Duration::from_millis(150),
    })
    .await
    .unwrap();
    let addr = server.local_addr();
    let (tx, rx) = oneshot::channel();
    let task = tokio::spawn(server.serve(async move {
        let _ = rx.await;
    }));

    let client = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .method(Method::GET)
        .uri(format!("http://{addr}/api/v1/events?token={encoded}"))
        .body(Empty::<Bytes>::new())
        .unwrap();
    let resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    drop(resp);

    let _ = tx.send(());
    let _ = task.await;
    let _ = fs::remove_dir_all(&dir);
}
