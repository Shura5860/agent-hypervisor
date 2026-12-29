use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use ahv_core::{
    AhvError, AuditEvent, append_audit_event, list_active_sessions, list_preflight_reports,
    read_audit_events, remove_session_snapshot, summarize_audit_events, to_otlp_logs_json,
};
use ahv_runtime::{
    ProcessTracker, ProcfsTracker, detect_cgroup_backend, probe_landlock_net_abi, send_sigkill,
    udp_seccomp_supported,
};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{
    ACCESS_CONTROL_ALLOW_HEADERS, ACCESS_CONTROL_ALLOW_METHODS, ACCESS_CONTROL_ALLOW_ORIGIN,
    AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, HeaderValue,
};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, mpsc};

type ApiBody = BoxBody<Bytes, Infallible>;

const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_CONNECTIONS: usize = 256;
const MAX_CONCURRENT_SSE_CLIENTS: usize = 32;

struct ChannelBody {
    rx: mpsc::Receiver<Bytes>,
    _permit: Option<OwnedSemaphorePermit>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(chunk)) => Poll::Ready(Some(Ok(Frame::data(chunk)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

#[derive(Debug, Clone)]
pub struct ApiConfig {
    pub listen_addr: SocketAddr,
    pub state_dir: PathBuf,
    pub auth_token: Option<String>,
    pub sse_interval: Duration,
}

pub struct ControlPlaneServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    config: ApiConfig,
}

impl ControlPlaneServer {
    pub async fn bind(config: ApiConfig) -> Result<Self, AhvError> {
        let listener = TcpListener::bind(config.listen_addr).await?;
        let local_addr = listener.local_addr()?;
        Ok(Self {
            listener,
            local_addr,
            config,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn serve<F>(self, shutdown: F) -> Result<(), AhvError>
    where
        F: Future<Output = ()> + Send,
    {
        let config = self.config;
        let conn_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
        let sse_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_SSE_CLIENTS));
        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    tracing::info!(addr = %self.local_addr, "ahv control plane API shutting down");
                    break;
                }
                accepted = self.listener.accept() => {
                    let (stream, _peer) = accepted?;
                    let Ok(permit) = conn_permits.clone().try_acquire_owned() else {
                        tracing::warn!(addr = %self.local_addr, "control plane connection limit reached; dropping connection");
                        drop(stream);
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let io = TokioIo::new(stream);
                    let config = config.clone();
                    let sse_permits = sse_permits.clone();

                    tokio::spawn(async move {
                        let _permit = permit;
                        let service = service_fn(move |req| {
                            handle_request(req, config.clone(), sse_permits.clone())
                        });
                        if let Err(err) = http1::Builder::new()
                            .timer(TokioTimer::new())
                            .header_read_timeout(HEADER_READ_TIMEOUT)
                            .serve_connection(io, service)
                            .await
                        {
                            tracing::debug!(error = %err, "control plane connection closed with error");
                        }
                    });
                }
            }
        }

        Ok(())
    }
}

fn is_trusted_origin(origin: &str) -> bool {
    origin.starts_with("http://127.0.0.1")
        || origin.starts_with("http://localhost")
        || origin.starts_with("https://127.0.0.1")
        || origin.starts_with("https://localhost")
        || origin == "tauri://localhost"
}

fn attach_cors(resp: &mut Response<ApiBody>) {
    let headers = resp.headers_mut();
    headers.insert(
        ACCESS_CONTROL_ALLOW_METHODS,
        HeaderValue::from_static("GET, POST, OPTIONS"),
    );
    headers.insert(
        ACCESS_CONTROL_ALLOW_HEADERS,
        HeaderValue::from_static("Authorization, Content-Type"),
    );
}

fn apply_trusted_origin(resp: &mut Response<ApiBody>, origin: Option<&str>) {
    if let Some(orig) = origin {
        if is_trusted_origin(orig) {
            if let Ok(val) = HeaderValue::from_str(orig) {
                resp.headers_mut().insert(ACCESS_CONTROL_ALLOW_ORIGIN, val);
            }
        }
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn percent_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            if let Ok(hex) = std::str::from_utf8(&bytes[i + 1..i + 3]) {
                if let Ok(val) = u8::from_str_radix(hex, 16) {
                    out.push(val);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn json_response(status: StatusCode, payload: serde_json::Value) -> Response<ApiBody> {
    let mut resp = Response::new(Full::new(Bytes::from(payload.to_string())).boxed());
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    attach_cors(&mut resp);
    resp
}

const INDEX_HTML: &str = include_str!("../../../ui/index.html");
const STYLES_CSS: &str = include_str!("../../../ui/styles.css");
const APP_JS: &str = include_str!("../../../ui/app.js");
const FONT_PLUS_JAKARTA_LATIN: &[u8] =
    include_bytes!("../../../ui/fonts/plus-jakarta-sans-latin.woff2");
const FONT_PLUS_JAKARTA_LATIN_EXT: &[u8] =
    include_bytes!("../../../ui/fonts/plus-jakarta-sans-latin-ext.woff2");
const FONT_JETBRAINS_LATIN: &[u8] =
    include_bytes!("../../../ui/fonts/jetbrains-mono-latin.woff2");
const FONT_JETBRAINS_LATIN_EXT: &[u8] =
    include_bytes!("../../../ui/fonts/jetbrains-mono-latin-ext.woff2");

fn static_asset_response(content_type: &'static str, body: &'static str) -> Response<ApiBody> {
    let mut resp = Response::new(Full::new(Bytes::from_static(body.as_bytes())).boxed());
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp
}

fn static_binary_response(content_type: &'static str, body: &'static [u8]) -> Response<ApiBody> {
    let mut resp = Response::new(Full::new(Bytes::from_static(body)).boxed());
    *resp.status_mut() = StatusCode::OK;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static(content_type));
    resp.headers_mut().insert(
        CACHE_CONTROL,
        HeaderValue::from_static("public, max-age=31536000, immutable"),
    );
    attach_cors(&mut resp);
    resp
}

fn query_param<'a>(query: Option<&'a str>, key: &str) -> Option<&'a str> {
    let q = query?;
    for pair in q.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == key && !v.is_empty() {
                return Some(v);
            }
        }
    }
    None
}

fn query_token(query: Option<&str>) -> Option<String> {
    query_param(query, "token").map(percent_decode)
}

fn is_authorized(
    req: &Request<Incoming>,
    expected_token: Option<&str>,
    allow_query_token: bool,
) -> bool {
    let Some(expected) = expected_token else {
        return true;
    };
    let expected_bytes = expected.as_bytes();
    if let Some(header) = req.headers().get(AUTHORIZATION).and_then(|v| v.to_str().ok()) {
        if header
            .strip_prefix("Bearer ")
            .is_some_and(|provided| constant_time_eq(provided.as_bytes(), expected_bytes))
        {
            return true;
        }
    }
    if allow_query_token {
        return query_token(req.uri().query())
            .is_some_and(|provided| constant_time_eq(provided.as_bytes(), expected_bytes));
    }
    false
}

async fn handle_request(
    req: Request<Incoming>,
    config: ApiConfig,
    sse_permits: Arc<Semaphore>,
) -> Result<Response<ApiBody>, Infallible> {
    let origin = req
        .headers()
        .get("origin")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let mut resp = handle_request_inner(req, config, sse_permits).await;
    apply_trusted_origin(&mut resp, origin.as_deref());
    Ok(resp)
}

async fn handle_request_inner(
    req: Request<Incoming>,
    config: ApiConfig,
    sse_permits: Arc<Semaphore>,
) -> Response<ApiBody> {
    if req.method() == Method::OPTIONS {
        let mut resp = Response::new(Full::new(Bytes::new()).boxed());
        *resp.status_mut() = StatusCode::NO_CONTENT;
        attach_cors(&mut resp);
        return resp;
    }

    let path = req.uri().path().to_string();
    let method = req.method().clone();

    if method == Method::GET {
        match path.as_str() {
            "/" | "/index.html" => {
                return static_asset_response("text/html; charset=utf-8", INDEX_HTML);
            }
            "/styles.css" => {
                return static_asset_response("text/css; charset=utf-8", STYLES_CSS);
            }
            "/app.js" => {
                return static_asset_response("application/javascript; charset=utf-8", APP_JS);
            }
            "/fonts/plus-jakarta-sans-latin.woff2" => {
                return static_binary_response("font/woff2", FONT_PLUS_JAKARTA_LATIN);
            }
            "/fonts/plus-jakarta-sans-latin-ext.woff2" => {
                return static_binary_response("font/woff2", FONT_PLUS_JAKARTA_LATIN_EXT);
            }
            "/fonts/jetbrains-mono-latin.woff2" => {
                return static_binary_response("font/woff2", FONT_JETBRAINS_LATIN);
            }
            "/fonts/jetbrains-mono-latin-ext.woff2" => {
                return static_binary_response("font/woff2", FONT_JETBRAINS_LATIN_EXT);
            }
            _ => {}
        }
    }

    if method == Method::GET && path == "/api/v1/health" {
        let payload = json!({
            "status": "ok",
            "version": env!("CARGO_PKG_VERSION"),
            "landlock_net_abi": probe_landlock_net_abi(),
            "udp_seccomp_jail": udp_seccomp_supported(),
            "io_uring_seccomp_jail": udp_seccomp_supported(),
            "protected_audit_stream": true,
            "header_read_timeout_secs": HEADER_READ_TIMEOUT.as_secs(),
            "max_sse_clients": MAX_CONCURRENT_SSE_CLIENTS,
            "cgroup_backend": detect_cgroup_backend().to_string(),
        });
        return json_response(StatusCode::OK, payload);
    }

    let is_sse_events = method == Method::GET && path == "/api/v1/events";
    if !is_authorized(&req, config.auth_token.as_deref(), is_sse_events) {
        return json_response(
            StatusCode::UNAUTHORIZED,
            json!({ "error": "unauthorized", "message": "valid Bearer token required" }),
        );
    }

    if method == Method::GET && path == "/api/v1/audit" {
        let query = req.uri().query();
        let category = query_param(query, "category");
        let limit = query_param(query, "limit")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(200);
        return match read_audit_events(&config.state_dir, category, limit) {
            Ok(events) => {
                let summary = summarize_audit_events(&events);
                json_response(
                    StatusCode::OK,
                    json!({ "summary": summary, "events": events }),
                )
            }
            Err(err) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "audit_read_failed", "message": err.to_string() }),
            ),
        };
    }

    if method == Method::GET && path == "/api/v1/audit/otlp" {
        let limit = query_param(req.uri().query(), "limit")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(500);
        return match read_audit_events(&config.state_dir, None, limit) {
            Ok(events) => json_response(
                StatusCode::OK,
                to_otlp_logs_json(&events, env!("CARGO_PKG_VERSION")),
            ),
            Err(err) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "audit_read_failed", "message": err.to_string() }),
            ),
        };
    }

    if method == Method::GET && path == "/api/v1/preflight" {
        let limit = query_param(req.uri().query(), "limit")
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(50);
        return match list_preflight_reports(&config.state_dir, limit) {
            Ok(reports) => json_response(
                StatusCode::OK,
                serde_json::to_value(reports).unwrap_or_else(|_| json!([])),
            ),
            Err(err) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "preflight_read_failed", "message": err.to_string() }),
            ),
        };
    }

    if method == Method::GET && path == "/api/v1/sessions" {
        return match list_active_sessions(&config.state_dir) {
            Ok(sessions) => json_response(
                StatusCode::OK,
                serde_json::to_value(sessions).unwrap_or_else(|_| json!([])),
            ),
            Err(err) => json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "state_read_failed", "message": err.to_string() }),
            ),
        };
    }

    if method == Method::GET && path == "/api/v1/events" {
        let Ok(permit) = sse_permits.try_acquire_owned() else {
            return json_response(
                StatusCode::SERVICE_UNAVAILABLE,
                json!({
                    "error": "sse_limit_reached",
                    "message": "maximum concurrent SSE subscribers reached",
                }),
            );
        };
        let (tx, rx) = mpsc::channel::<Bytes>(8);
        let state_dir = config.state_dir.clone();
        let interval = config.sse_interval.max(Duration::from_millis(100));
        tokio::spawn(async move {
            loop {
                let sessions = list_active_sessions(&state_dir).unwrap_or_default();
                let data = serde_json::to_string(&sessions).unwrap_or_else(|_| "[]".to_string());
                let frame = format!("event: sessions\ndata: {data}\n\n");
                if tx.send(Bytes::from(frame)).await.is_err() {
                    break;
                }
                tokio::time::sleep(interval).await;
            }
        });
        let mut resp = Response::new(
            ChannelBody {
                rx,
                _permit: Some(permit),
            }
            .boxed(),
        );
        *resp.status_mut() = StatusCode::OK;
        resp.headers_mut()
            .insert(CONTENT_TYPE, HeaderValue::from_static("text/event-stream"));
        resp.headers_mut()
            .insert(CACHE_CONTROL, HeaderValue::from_static("no-cache"));
        attach_cors(&mut resp);
        return resp;
    }

    if let Some(rest) = path.strip_prefix("/api/v1/sessions/") {
        if let Some(session_id_str) = rest.strip_suffix("/kill") {
            if method == Method::POST {
                return handle_kill(&config.state_dir, session_id_str);
            }
        } else if let Some(session_id_str) = rest.strip_suffix("/tree") {
            if method == Method::GET {
                return handle_get_session_tree(&config.state_dir, session_id_str);
            }
        } else if method == Method::GET {
            return handle_get_session(&config.state_dir, rest);
        }
    }

    json_response(
        StatusCode::NOT_FOUND,
        json!({ "error": "not_found", "path": path }),
    )
}

fn handle_get_session(state_dir: &Path, session_id_str: &str) -> Response<ApiBody> {
    let sessions = match list_active_sessions(state_dir) {
        Ok(s) => s,
        Err(err) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "state_read_failed", "message": err.to_string() }),
            );
        }
    };
    match sessions
        .into_iter()
        .find(|s| s.session_id.to_string() == session_id_str)
    {
        Some(snap) => json_response(
            StatusCode::OK,
            serde_json::to_value(snap).unwrap_or_else(|_| json!({})),
        ),
        None => json_response(
            StatusCode::NOT_FOUND,
            json!({ "error": "session_not_found", "session_id": session_id_str }),
        ),
    }
}


fn handle_get_session_tree(state_dir: &Path, session_id_str: &str) -> Response<ApiBody> {
    let sessions = match list_active_sessions(state_dir) {
        Ok(s) => s,
        Err(err) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "state_read_failed", "message": err.to_string() }),
            );
        }
    };
    let Some(snap) = sessions
        .into_iter()
        .find(|s| s.session_id.to_string() == session_id_str)
    else {
        return json_response(
            StatusCode::NOT_FOUND,
            json!({ "error": "session_not_found", "session_id": session_id_str }),
        );
    };

    let tracker = ProcfsTracker;
    let procfs_tree = tracker.snapshot_tree(snap.root_pid).ok();
    let procfs_rss: u64 = procfs_tree
        .as_ref()
        .map(|t| t.iter().map(|p| p.rss_bytes).sum())
        .unwrap_or(0);
    let procfs_len = procfs_tree.as_ref().map_or(0, Vec::len);

    // Prefer the privileged snapshot tree written by `ahv run` when unprivileged `ahv serve`
    // cannot inspect a `setcap` child's `/proc/<pid>/statm` or `/fd`.
    let use_snapshot = !snap.processes.is_empty()
        && (snap.processes.len() > procfs_len || procfs_rss == 0);

    let processes: Vec<serde_json::Value> = if use_snapshot {
        snap.processes
            .into_iter()
            .map(|p| {
                json!({
                    "pid": p.pid,
                    "ppid": p.ppid,
                    "comm": p.comm,
                    "rss_bytes": p.rss_bytes,
                    "open_fds": p.open_fds,
                })
            })
            .collect()
    } else if let Some(tree) = procfs_tree {
        tree.into_iter()
            .map(|p| {
                let comm = std::fs::read_to_string(format!("/proc/{}/comm", p.pid))
                    .map(|s| s.trim().to_string())
                    .ok()
                    .filter(|s| !s.is_empty())
                    .unwrap_or_else(|| p.pid.to_string());
                json!({
                    "pid": p.pid,
                    "ppid": p.ppid,
                    "comm": comm,
                    "rss_bytes": p.rss_bytes,
                    "open_fds": p.open_fds,
                })
            })
            .collect()
    } else {
        return json_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            json!({ "error": "tree_read_failed", "message": "unable to read process tree" }),
        );
    };

    json_response(
        StatusCode::OK,
        json!({
            "session_id": snap.session_id,
            "root_pid": snap.root_pid,
            "processes": processes,
        }),
    )
}

fn proc_start_time_unix(pid: u32) -> Option<u64> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let rparen = stat.rfind(')')?;
    let fields: Vec<&str> = stat[rparen + 2..].split_whitespace().collect();
    // starttime is field 22 (index 19 after comm + ')').
    let starttime_ticks: u64 = fields.get(19)?.parse().ok()?;
    let proc_stat = std::fs::read_to_string("/proc/stat").ok()?;
    let btime: u64 = proc_stat
        .lines()
        .find_map(|l| l.strip_prefix("btime "))?
        .trim()
        .parse()
        .ok()?;
    // Linux USER_HZ is 100 on x86_64/aarch64.
    Some(btime + starttime_ticks / 100)
}

fn handle_kill(state_dir: &Path, session_id_str: &str) -> Response<ApiBody> {
    let sessions = match list_active_sessions(state_dir) {
        Ok(s) => s,
        Err(err) => {
            return json_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                json!({ "error": "state_read_failed", "message": err.to_string() }),
            );
        }
    };
    let Some(snap) = sessions
        .into_iter()
        .find(|s| s.session_id.to_string() == session_id_str)
    else {
        return json_response(
            StatusCode::NOT_FOUND,
            json!({ "error": "session_not_found", "session_id": session_id_str }),
        );
    };

    // Guard against PID reuse: if the live process started meaningfully after the snapshot,
    // remove the stale snapshot instead of killing an unrelated process.
    if let Some(actual_start) = proc_start_time_unix(snap.root_pid) {
        if actual_start > snap.started_at_unix.saturating_add(5) {
            remove_session_snapshot(state_dir, &snap.session_id);
            return json_response(
                StatusCode::CONFLICT,
                json!({
                    "error": "pid_reused",
                    "message": "live PID start time does not match session snapshot",
                    "root_pid": snap.root_pid,
                }),
            );
        }
    }

    let tracker = ProcfsTracker;
    if let Ok(tree) = tracker.snapshot_tree(snap.root_pid) {
        for proc_info in tree {
            if proc_info.pid != snap.root_pid {
                let _ = send_sigkill(proc_info.pid);
            }
        }
    }
    let _ = send_sigkill(snap.root_pid);
    remove_session_snapshot(state_dir, &snap.session_id);
    let _ = append_audit_event(
        state_dir,
        &AuditEvent::new(
            "security",
            "session_killed_api",
            "warn",
            Some(snap.session_id.to_string()),
            Some(snap.tenant_id.clone()),
            format!("Session '{}' (PID {}) terminated via Control Plane API", snap.name, snap.root_pid),
            json!({ "root_pid": snap.root_pid }),
        ),
    );

    json_response(
        StatusCode::OK,
        json!({
            "killed": true,
            "session_id": snap.session_id,
            "root_pid": snap.root_pid,
        }),
    )
}
