use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use ahv_core::{AhvError, AuditEvent, append_audit_event};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited, combinators::BoxBody};
use hyper::body::Incoming;
use hyper::header::{CONTENT_TYPE, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Uri};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::json;
use tokio::net::TcpListener;

use crate::embedding::HttpEmbeddingEngine;
use crate::livelock::{LivelockConfig, SessionRegistry, TurnVerdict, estimate_tokens};

type ProxyBody = BoxBody<Bytes, hyper::Error>;
const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024; // 4 MiB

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
        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let upstream_base = self.upstream_base;
        let registry = self.registry;
        let audit_dir = self.audit_dir;

        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    tracing::info!(addr = %self.local_addr, "ahv a2a proxy shutting down");
                    break;
                }
                accepted = self.listener.accept() => {
                    let (stream, _peer) = accepted?;
                    let io = TokioIo::new(stream);
                    let client = client.clone();
                    let upstream_base = upstream_base.clone();
                    let registry = registry.clone();
                    let audit_dir = audit_dir.clone();

                    tokio::spawn(async move {
                        let service = service_fn(move |req| {
                            handle_request(
                                req,
                                client.clone(),
                                upstream_base.clone(),
                                registry.clone(),
                                audit_dir.clone(),
                            )
                        });
                        if let Err(err) = http1::Builder::new().serve_connection(io, service).await {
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
    client: Client<HttpConnector, Full<Bytes>>,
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
    let collected = match Limited::new(body, MAX_REQUEST_BODY_BYTES).collect().await {
        Ok(c) => c.to_bytes(),
        Err(err) => {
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
    let is_json = resp_parts
        .headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("application/json"));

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
    } else {
        // Stream non-JSON responses (including SSE) directly without buffering.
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
