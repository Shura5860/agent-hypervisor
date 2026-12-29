use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::Duration;

use ahv_core::{AhvError, AuditEvent, append_audit_event};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited, combinators::BoxBody};
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{CONNECTION, CONTENT_TYPE, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Uri};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::embedding::HttpEmbeddingEngine;
use crate::livelock::{LivelockConfig, SessionRegistry, TurnVerdict, estimate_tokens};

type ProxyBody = BoxBody<Bytes, hyper::Error>;
type HttpClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;
const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_CONNECTIONS: usize = 128;
const MAX_SSE_LINE_BYTES: usize = 64 * 1024; // 64 KiB

fn extract_sse_usage_tokens(line: &str) -> Option<u64> {
    let trimmed = line.trim();
    let payload = trimmed
        .strip_prefix("data:")
        .map(str::trim)
        .unwrap_or(trimmed);
    if payload.is_empty() || payload == "[DONE]" || !payload.contains("\"usage\"") {
        return None;
    }
    let val: serde_json::Value = serde_json::from_str(payload).ok()?;
    let usage = val.get("usage")?;
    if let Some(total) = usage.get("total_tokens").and_then(|v| v.as_u64()) {
        return Some(total);
    }
    let prompt = usage.get("prompt_tokens").and_then(|v| v.as_u64()).unwrap_or(0);
    let completion = usage
        .get("completion_tokens")
        .and_then(|v| v.as_u64())
        .unwrap_or(0);
    let sum = prompt.saturating_add(completion);
    if sum > 0 { Some(sum) } else { None }
}

fn extract_sse_delta_chars(line: &str) -> usize {
    let trimmed = line.trim();
    let payload = trimmed
        .strip_prefix("data:")
        .map(str::trim)
        .unwrap_or(trimmed);
    if payload.is_empty() || payload == "[DONE]" || !payload.contains("content") {
        return 0;
    }
    let Ok(val) = serde_json::from_str::<serde_json::Value>(payload) else {
        return 0;
    };
    let Some(choices) = val.get("choices").and_then(|c| c.as_array()) else {
        return 0;
    };
    let mut total = 0usize;
    for choice in choices {
        if let Some(delta) = choice.get("delta") {
            if let Some(s) = delta.get("content").and_then(|v| v.as_str()) {
                total = total.saturating_add(s.len());
            }
            if let Some(s) = delta.get("reasoning_content").and_then(|v| v.as_str()) {
                total = total.saturating_add(s.len());
            }
        }
    }
    total
}

struct SseUsageTapBody {
    inner: Incoming,
    registry: SessionRegistry,
    session_id: String,
    estimated_tokens: u64,
    estimated_output_chars: usize,
    line_buf: Vec<u8>,
    recorded: bool,
}

impl SseUsageTapBody {
    fn new(
        inner: Incoming,
        registry: SessionRegistry,
        session_id: String,
        estimated_tokens: u64,
    ) -> Self {
        Self {
            inner,
            registry,
            session_id,
            estimated_tokens,
            estimated_output_chars: 0,
            line_buf: Vec::new(),
            recorded: false,
        }
    }

    fn inspect_chunk(&mut self, data: &[u8]) {
        if self.recorded {
            return;
        }
        for &b in data {
            if b == b'\n' {
                if !self.line_buf.is_empty() {
                    if let Ok(line) = std::str::from_utf8(&self.line_buf) {
                        if let Some(actual) = extract_sse_usage_tokens(line) {
                            self.registry.record_usage_tokens(
                                &self.session_id,
                                self.estimated_tokens,
                                actual,
                            );
                            self.recorded = true;
                            self.line_buf.clear();
                            return;
                        }
                        self.estimated_output_chars = self
                            .estimated_output_chars
                            .saturating_add(extract_sse_delta_chars(line));
                    }
                    self.line_buf.clear();
                }
            } else if self.line_buf.len() < MAX_SSE_LINE_BYTES {
                self.line_buf.push(b);
            } else {
                // Drop oversized partial line to keep memory bounded.
                self.line_buf.clear();
            }
        }
    }

    fn flush_tail(&mut self) {
        if self.recorded {
            return;
        }
        if !self.line_buf.is_empty() {
            if let Ok(line) = std::str::from_utf8(&self.line_buf) {
                if let Some(actual) = extract_sse_usage_tokens(line) {
                    self.registry.record_usage_tokens(
                        &self.session_id,
                        self.estimated_tokens,
                        actual,
                    );
                    self.recorded = true;
                    self.line_buf.clear();
                    return;
                }
                self.estimated_output_chars = self
                    .estimated_output_chars
                    .saturating_add(extract_sse_delta_chars(line));
            }
            self.line_buf.clear();
        }
        if self.estimated_output_chars > 0 {
            let out_tokens = (self.estimated_output_chars as u64).div_ceil(4);
            let total_est = self.estimated_tokens.saturating_add(out_tokens);
            self.registry
                .record_usage_tokens(&self.session_id, self.estimated_tokens, total_est);
            self.recorded = true;
        }
    }
}

impl Drop for SseUsageTapBody {
    fn drop(&mut self) {
        self.flush_tail();
    }
}

impl Body for SseUsageTapBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match Pin::new(&mut self.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                if !self.recorded {
                    if let Some(data) = frame.data_ref() {
                        self.inspect_chunk(data);
                    }
                }
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(None) => {
                self.flush_tail();
                Poll::Ready(None)
            }
            other => other,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }
}

#[derive(Debug, Clone)]
pub struct ProxyConfig {
    pub listen_addr: SocketAddr,
    pub upstream_url: String,
    pub livelock: LivelockConfig,
    pub embedding_endpoint: Option<String>,
    pub embedding_model: Option<String>,
    pub audit_dir: Option<PathBuf>,
}

pub struct A2aProxyServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    upstream_base: String,
    registry: SessionRegistry,
    audit_dir: Option<PathBuf>,
}

impl A2aProxyServer {
    pub async fn bind(config: ProxyConfig) -> Result<Self, AhvError> {
        let listener = TcpListener::bind(config.listen_addr).await?;
        let local_addr = listener.local_addr()?;
        let upstream_base = config.upstream_url.trim_end_matches('/').to_string();
        let registry = if let Some(endpoint) = config.embedding_endpoint {
            let engine = HttpEmbeddingEngine::new(endpoint, config.embedding_model);
            SessionRegistry::with_embedding_engine(config.livelock, Arc::new(engine))
        } else {
            SessionRegistry::new(config.livelock)
        };
        Ok(Self {
            listener,
            local_addr,
            upstream_base,
            registry,
            audit_dir: config.audit_dir,
        })
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub async fn serve<F>(self, shutdown: F) -> Result<(), AhvError>
    where
        F: Future<Output = ()> + Send,
    {
        #[allow(deprecated)] // ring avoids aws-lc-rs cmake/nasm build requirements
        let tls_provider = rustls::crypto::ring::default_provider();
        let connector = HttpsConnectorBuilder::new()
            .with_provider_and_webpki_roots(tls_provider)
            .map_err(|e| AhvError::Runtime(format!("failed to init TLS connector: {e}")))?
            .https_or_http()
            .enable_http1()
            .build();
        let client: HttpClient = Client::builder(TokioExecutor::new()).build(connector);
        let upstream_base = self.upstream_base;
        let registry = self.registry;
        let audit_dir = self.audit_dir;
        let conn_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    tracing::info!(addr = %self.local_addr, "ahv a2a proxy shutting down");
                    break;
                }
                accepted = self.listener.accept() => {
                    let (stream, _peer) = accepted?;
                    let Ok(permit) = conn_permits.clone().try_acquire_owned() else {
                        tracing::warn!(addr = %self.local_addr, "a2a proxy connection limit reached; dropping connection");
                        drop(stream);
                        continue;
                    };
                    let io = TokioIo::new(stream);
                    let client = client.clone();
                    let upstream_base = upstream_base.clone();
                    let registry = registry.clone();
                    let audit_dir = audit_dir.clone();

                    tokio::spawn(async move {
                        let _permit = permit;
                        let service = service_fn(move |req| {
                            handle_request(
                                req,
                                client.clone(),
                                upstream_base.clone(),
                                registry.clone(),
                                audit_dir.clone(),
                            )
                        });
                        if let Err(err) = http1::Builder::new()
                            .timer(TokioTimer::new())
                            .header_read_timeout(HEADER_READ_TIMEOUT)
                            .serve_connection(io, service)
                            .await
                        {
                            tracing::debug!(error = %err, "proxy connection closed with error");
                        }
                    });
                }
            }
        }

        Ok(())
    }
}

fn json_abort_response(status: StatusCode, code: &str, message: &str) -> Response<ProxyBody> {
    let payload = json!({
        "error": "CONGESTION_ABORT",
        "code": code,
        "message": message,
    });
    let body = Bytes::from(payload.to_string());
    let mut resp = Response::new(
        Full::new(body)
            .map_err(|never: Infallible| match never {})
            .boxed(),
    );
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp.headers_mut()
        .insert("x-ahv-circuit-breaker", HeaderValue::from_static("open"));
    resp
}

fn upstream_error_response(message: &str) -> Response<ProxyBody> {
    let payload = json!({
        "error": "UPSTREAM_ERROR",
        "message": message,
    });
    let mut resp = Response::new(
        Full::new(Bytes::from(payload.to_string()))
            .map_err(|never: Infallible| match never {})
            .boxed(),
    );
    *resp.status_mut() = StatusCode::BAD_GATEWAY;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    resp
}

async fn handle_request(
    req: Request<Incoming>,
    client: HttpClient,
    upstream_base: String,
    registry: SessionRegistry,
    audit_dir: Option<PathBuf>,
) -> Result<Response<ProxyBody>, Infallible> {
    let session_id = req
        .headers()
        .get("x-ahv-session")
        .and_then(|v| v.to_str().ok())
        .unwrap_or("default")
        .to_string();

    let (parts, body) = req.into_parts();
    let collected = match tokio::time::timeout(
        BODY_READ_TIMEOUT,
        Limited::new(body, MAX_REQUEST_BODY_BYTES).collect(),
    )
    .await
    {
        Ok(Ok(c)) => c.to_bytes(),
        Ok(Err(err)) => {
            if err.is::<http_body_util::LengthLimitError>() {
                return Ok(json_abort_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "payload_too_large",
                    "request body exceeded 4 MiB limit",
                ));
            }
            return Ok(upstream_error_response(&format!(
                "failed to read request body: {err}"
            )));
        }
        Err(_) => {
            let mut resp = json_abort_response(
                StatusCode::REQUEST_TIMEOUT,
                "request_body_timeout",
                "request body read exceeded 5s timeout",
            );
            resp.headers_mut()
                .insert(CONNECTION, HeaderValue::from_static("close"));
            return Ok(resp);
        }
    };

    let body_text = String::from_utf8_lossy(&collected);
    let estimated_tokens = estimate_tokens(&body_text);
    let (turn, total_tokens, max_similarity) =
        match registry.check_turn_async(&session_id, &body_text).await {
        TurnVerdict::Allow {
            turn,
            total_tokens,
            max_similarity,
            ..
        } => (turn, total_tokens, max_similarity),
        TurnVerdict::BudgetExceeded {
            total_tokens,
            max_tokens,
        } => {
            let msg = format!(
                "CONGESTION_ABORT: Session token budget exceeded ({total_tokens}/{max_tokens})"
            );
            if let Some(dir) = &audit_dir {
                let _ = append_audit_event(
                    dir,
                    &AuditEvent::new(
                        "a2a",
                        "budget_exceeded",
                        "critical",
                        Some(session_id.clone()),
                        None,
                        msg.clone(),
                        json!({
                            "total_tokens": total_tokens,
                            "max_tokens": max_tokens,
                        }),
                    ),
                );
            }
            return Ok(json_abort_response(
                StatusCode::TOO_MANY_REQUESTS,
                "token_budget_exceeded",
                &msg,
            ));
        }
        TurnVerdict::LivelockDetected { reason, .. } => {
            if let Some(dir) = &audit_dir {
                let _ = append_audit_event(
                    dir,
                    &AuditEvent::new(
                        "a2a",
                        "livelock_tripped",
                        "critical",
                        Some(session_id.clone()),
                        None,
                        reason.clone(),
                        json!({
                            "estimated_tokens": estimated_tokens,
                        }),
                    ),
                );
            }
            return Ok(json_abort_response(
                StatusCode::TOO_MANY_REQUESTS,
                "semantic_livelock",
                &reason,
            ));
        }
    };

    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let target_str = format!("{upstream_base}{path_and_query}");
    let target_uri: Uri = match target_str.parse() {
        Ok(u) => u,
        Err(err) => {
            return Ok(upstream_error_response(&format!(
                "invalid upstream URI '{target_str}': {err}"
            )));
        }
    };

    let mut out_req = Request::new(Full::new(collected));
    *out_req.method_mut() = parts.method;
    *out_req.uri_mut() = target_uri;
    *out_req.headers_mut() = parts.headers;
    out_req.headers_mut().remove(hyper::header::HOST);

    let upstream_resp = match client.request(out_req).await {
        Ok(r) => r,
        Err(err) => {
            return Ok(upstream_error_response(&format!(
                "upstream request failed: {err}"
            )));
        }
    };

    let (mut resp_parts, resp_body) = upstream_resp.into_parts();
    let content_type = resp_parts
        .headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .unwrap_or("");
    let is_json = content_type.contains("application/json");
    let is_sse = content_type.contains("text/event-stream");

    let out_body: ProxyBody = if is_json {
        match resp_body.collect().await {
            Ok(bytes_body) => {
                let raw = bytes_body.to_bytes();
                if let Ok(val) = serde_json::from_slice::<serde_json::Value>(&raw) {
                    if let Some(actual) = val
                        .get("usage")
                        .and_then(|u| u.get("total_tokens"))
                        .and_then(|v| v.as_u64())
                    {
                        registry.record_usage_tokens(&session_id, estimated_tokens, actual);
                        if let Ok(v) = HeaderValue::from_str(&actual.to_string()) {
                            resp_parts.headers.insert("x-ahv-usage-tokens", v);
                        }
                    }
                }
                Full::new(raw)
                    .map_err(|never: Infallible| match never {})
                    .boxed()
            }
            Err(err) => {
                return Ok(upstream_error_response(&format!(
                    "failed to read upstream JSON response: {err}"
                )));
            }
        }
    } else if is_sse {
        // Stream SSE directly while tapping final usage.total_tokens for budget accounting.
        SseUsageTapBody::new(resp_body, registry, session_id, estimated_tokens).boxed()
    } else {
        // Stream non-JSON responses directly without buffering.
        resp_body.boxed()
    };

    if let Ok(v) = HeaderValue::from_str(&turn.to_string()) {
        resp_parts.headers.insert("x-ahv-turn", v);
    }
    if let Ok(v) = HeaderValue::from_str(&total_tokens.to_string()) {
        resp_parts.headers.insert("x-ahv-tokens", v);
    }
    if let Ok(v) = HeaderValue::from_str(&format!("{max_similarity:.3}")) {
        resp_parts.headers.insert("x-ahv-similarity", v);
    }

    Ok(Response::from_parts(resp_parts, out_body))
}

#[cfg(test)]
mod tests {
    use super::extract_sse_usage_tokens;

    #[test]
    fn extracts_sse_total_tokens() {
        let line = r#"data: {"choices":[],"usage":{"prompt_tokens":10,"completion_tokens":4990,"total_tokens":5000}}"#;
        assert_eq!(extract_sse_usage_tokens(line), Some(5000));
    }

    #[test]
    fn extracts_sse_prompt_plus_completion_fallback() {
        let line = r#"data: {"choices":[],"usage":{"prompt_tokens":120,"completion_tokens":380}}"#;
        assert_eq!(extract_sse_usage_tokens(line), Some(500));
    }

    #[test]
    fn ignores_non_usage_sse_lines() {
        assert_eq!(extract_sse_usage_tokens("data: [DONE]"), None);
        assert_eq!(
            extract_sse_usage_tokens(r#"data: {"choices":[{"delta":{"content":"hi"}}]}"#),
            None
        );
    }

    #[test]
    fn extracts_sse_delta_chars_for_fallback_estimation() {
        use super::extract_sse_delta_chars;
        assert_eq!(
            extract_sse_delta_chars(
                r#"data: {"choices":[{"delta":{"content":"hello world","reasoning_content":"think"}}]}"#
            ),
            16
        );
        assert_eq!(extract_sse_delta_chars("data: [DONE]"), 0);
    }
}
