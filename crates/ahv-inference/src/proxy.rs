use std::convert::Infallible;
use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use ahv_core::{AhvError, AuditEvent, append_audit_event};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited, combinators::BoxBody};
use hyper::body::{Body, Frame, Incoming};
use hyper::header::{CONNECTION, CONTENT_LENGTH, CONTENT_TYPE, HOST, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response, StatusCode, Uri};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::prefix::{extract_prefix_fingerprint, inject_tenant_prefix};
use crate::probing::{ProbingGuard, ProbingVerdict};
use crate::ttft::normalize_ttft_detailed;

type ProxyBody = BoxBody<Bytes, hyper::Error>;
type HttpClient = Client<HttpsConnector<HttpConnector>, Full<Bytes>>;
const MAX_REQUEST_BODY_BYTES: usize = 4 * 1024 * 1024; // 4 MiB
const HEADER_READ_TIMEOUT: Duration = Duration::from_secs(5);
const BODY_READ_TIMEOUT: Duration = Duration::from_secs(5);
const MAX_CONCURRENT_CONNECTIONS: usize = 128;

/// Yields the already-read first SSE frame before streaming the remainder of `inner`
/// without buffering subsequent chunks.
struct PrependFrameBody {
    first: Option<Frame<Bytes>>,
    inner: Incoming,
}

impl Body for PrependFrameBody {
    type Data = Bytes;
    type Error = hyper::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        if let Some(frame) = self.first.take() {
            return Poll::Ready(Some(Ok(frame)));
        }
        Pin::new(&mut self.inner).poll_frame(cx)
    }
}

#[derive(Debug, Clone)]
pub struct KvGuardConfig {
    pub listen_addr: SocketAddr,
    pub upstream_url: String,
    pub default_tenant_id: String,
    pub enforce_tenant_prefix: bool,
    pub ttft_bucket_ms: u64,
    pub probing_rate_limit_rpm: u64,
    pub audit_dir: Option<PathBuf>,
}

pub struct KvGuardProxyServer {
    listener: TcpListener,
    local_addr: SocketAddr,
    config: KvGuardConfig,
    probing: ProbingGuard,
}

impl KvGuardProxyServer {
    pub async fn bind(mut config: KvGuardConfig) -> Result<Self, AhvError> {
        let listener = TcpListener::bind(config.listen_addr).await?;
        let local_addr = listener.local_addr()?;
        config.upstream_url = config.upstream_url.trim_end_matches('/').to_string();
        let probing = ProbingGuard::new(config.probing_rate_limit_rpm);
        Ok(Self {
            listener,
            local_addr,
            config,
            probing,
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
        let config = self.config;
        let probing = self.probing;
        let conn_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_CONNECTIONS));

        tokio::pin!(shutdown);

        loop {
            tokio::select! {
                _ = &mut shutdown => {
                    tracing::info!(addr = %self.local_addr, "ahv kv-guard proxy shutting down");
                    break;
                }
                accepted = self.listener.accept() => {
                    let (stream, _peer) = accepted?;
                    let Ok(permit) = conn_permits.clone().try_acquire_owned() else {
                        tracing::warn!(addr = %self.local_addr, "kv-guard connection limit reached; dropping connection");
                        drop(stream);
                        continue;
                    };
                    let _ = stream.set_nodelay(true);
                    let io = TokioIo::new(stream);
                    let client = client.clone();
                    let config = config.clone();
                    let probing = probing.clone();

                    tokio::spawn(async move {
                        let _permit = permit;
                        let service = service_fn(move |req| {
                            handle_request(req, client.clone(), config.clone(), probing.clone())
                        });
                        if let Err(err) = http1::Builder::new()
                            .timer(TokioTimer::new())
                            .header_read_timeout(HEADER_READ_TIMEOUT)
                            .serve_connection(io, service)
                            .await
                        {
                            tracing::debug!(error = %err, "kv-guard connection closed with error");
                        }
                    });
                }
            }
        }

        Ok(())
    }
}

fn json_error_response(
    status: StatusCode,
    error: &str,
    message: &str,
    guard_header: Option<&'static str>,
) -> Response<ProxyBody> {
    let payload = json!({
        "error": error,
        "message": message,
    });
    let mut resp = Response::new(
        Full::new(Bytes::from(payload.to_string()))
            .map_err(|never: Infallible| match never {})
            .boxed(),
    );
    *resp.status_mut() = status;
    resp.headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Some(val) = guard_header {
        resp.headers_mut()
            .insert("x-ahv-kv-guard", HeaderValue::from_static(val));
    }
    resp
}

async fn handle_request(
    req: Request<Incoming>,
    client: HttpClient,
    config: KvGuardConfig,
    probing: ProbingGuard,
) -> Result<Response<ProxyBody>, Infallible> {
    let req_start = Instant::now();

    let tenant_id = req
        .headers()
        .get("x-ahv-tenant")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| config.default_tenant_id.clone());
    let agent_role = req
        .headers()
        .get("x-ahv-role")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);

    let (parts, body) = req.into_parts();
    let raw_body = match tokio::time::timeout(
        BODY_READ_TIMEOUT,
        Limited::new(body, MAX_REQUEST_BODY_BYTES).collect(),
    )
    .await
    {
        Ok(Ok(c)) => c.to_bytes(),
        Ok(Err(err)) => {
            if err.is::<http_body_util::LengthLimitError>() {
                return Ok(json_error_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "PAYLOAD_TOO_LARGE",
                    "request body exceeded 4 MiB limit",
                    None,
                ));
            }
            return Ok(json_error_response(
                StatusCode::BAD_GATEWAY,
                "UPSTREAM_ERROR",
                &format!("failed to read request body: {err}"),
                None,
            ));
        }
        Err(_) => {
            let mut resp = json_error_response(
                StatusCode::REQUEST_TIMEOUT,
                "REQUEST_BODY_TIMEOUT",
                "request body read exceeded 5s timeout",
                None,
            );
            resp.headers_mut()
                .insert(CONNECTION, HeaderValue::from_static("close"));
            return Ok(resp);
        }
    };

    let prefix_fp = extract_prefix_fingerprint(&raw_body);
    if let ProbingVerdict::Throttled { count, limit } =
        probing.check_and_record(&tenant_id, prefix_fp)
    {
        let msg = format!("prefix probing rate limit exceeded ({count}/{limit} rpm)");
        if let Some(dir) = &config.audit_dir {
            let _ = append_audit_event(
                dir,
                &AuditEvent::new(
                    "kv_guard",
                    "probing_throttled",
                    "warn",
                    None,
                    Some(tenant_id.clone()),
                    msg.clone(),
                    json!({ "count": count, "limit_rpm": limit }),
                ),
            );
        }
        return Ok(json_error_response(
            StatusCode::TOO_MANY_REQUESTS,
            "KV_PROBE_THROTTLED",
            &msg,
            Some("throttled"),
        ));
    }

    let (forward_bytes, prefix_injected) = if config.enforce_tenant_prefix {
        inject_tenant_prefix(&raw_body, &tenant_id, agent_role.as_deref())
    } else {
        (raw_body.to_vec(), false)
    };

    let path_and_query = parts
        .uri
        .path_and_query()
        .map(|pq| pq.as_str())
        .unwrap_or("/");
    let target_str = format!("{}{}", config.upstream_url, path_and_query);
    let target_uri: Uri = match target_str.parse() {
        Ok(u) => u,
        Err(err) => {
            return Ok(json_error_response(
                StatusCode::BAD_GATEWAY,
                "UPSTREAM_ERROR",
                &format!("invalid upstream URI '{target_str}': {err}"),
                None,
            ));
        }
    };

    let mut out_req = Request::new(Full::new(Bytes::from(forward_bytes)));
    *out_req.method_mut() = parts.method;
    *out_req.uri_mut() = target_uri;
    *out_req.headers_mut() = parts.headers;
    out_req.headers_mut().remove(HOST);
    out_req.headers_mut().remove(CONTENT_LENGTH);

    let upstream_resp = match client.request(out_req).await {
        Ok(r) => r,
        Err(err) => {
            return Ok(json_error_response(
                StatusCode::BAD_GATEWAY,
                "UPSTREAM_ERROR",
                &format!("upstream request failed: {err}"),
                None,
            ));
        }
    };

    let (mut resp_parts, mut resp_body) = upstream_resp.into_parts();
    let is_sse = resp_parts
        .headers
        .get(CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|ct| ct.contains("text/event-stream"));

    // For SSE streaming responses, wait for the actual first chunk (prefill / first token)
    // before applying TTFT bucketing so early 200 OK headers do not bypass normalization.
    let out_body: ProxyBody = if is_sse {
        let first_frame = match resp_body.frame().await {
            Some(Ok(frame)) => Some(frame),
            Some(Err(err)) => {
                return Ok(json_error_response(
                    StatusCode::BAD_GATEWAY,
                    "UPSTREAM_ERROR",
                    &format!("upstream SSE stream failed before first token: {err}"),
                    None,
                ));
            }
            None => None,
        };
        PrependFrameBody {
            first: first_frame,
            inner: resp_body,
        }
        .boxed()
    } else {
        resp_body.boxed()
    };

    let ttft = normalize_ttft_detailed(req_start, config.ttft_bucket_ms).await;
    if ttft.bucket_overflow {
        tracing::warn!(
            tenant_id = %tenant_id,
            raw_ms = ttft.raw_ms,
            bucket_ms = config.ttft_bucket_ms,
            bucket_index = ttft.bucket_index,
            "TTFT exceeded first bucket; calibrate ttft_bucket_ms upward to hide hit/miss latency"
        );
        if let Some(dir) = &config.audit_dir {
            let _ = append_audit_event(
                dir,
                &AuditEvent::new(
                    "kv_guard",
                    "ttft_bucket_overflow",
                    "warn",
                    None,
                    Some(tenant_id.clone()),
                    format!(
                        "TTFT {}ms exceeded bucket {}ms (index {})",
                        ttft.raw_ms, config.ttft_bucket_ms, ttft.bucket_index
                    ),
                    json!({
                        "raw_ms": ttft.raw_ms,
                        "bucket_ms": config.ttft_bucket_ms,
                        "bucket_index": ttft.bucket_index,
                    }),
                ),
            );
        }
    }

    resp_parts.headers.insert(
        "x-ahv-kv-prefix-injected",
        HeaderValue::from_static(if prefix_injected { "true" } else { "false" }),
    );
    resp_parts.headers.insert(
        "x-ahv-ttft-mode",
        HeaderValue::from_static(if is_sse { "sse_first_chunk" } else { "header" }),
    );
    if let Ok(v) = HeaderValue::from_str(&config.ttft_bucket_ms.to_string()) {
        resp_parts.headers.insert("x-ahv-ttft-bucket-ms", v);
    }
    if let Ok(v) = HeaderValue::from_str(&ttft.pad_ms.to_string()) {
        resp_parts.headers.insert("x-ahv-ttft-pad-ms", v);
    }
    resp_parts.headers.insert(
        "x-ahv-ttft-bucket-overflow",
        HeaderValue::from_static(if ttft.bucket_overflow { "true" } else { "false" }),
    );

    Ok(Response::from_parts(resp_parts, out_body))
}
