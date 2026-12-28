use std::convert::Infallible;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use ahv_inference::{KvGuardConfig, KvGuardProxyServer, derive_tenant_prefix};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, combinators::BoxBody};
use hyper::body::{Body, Frame, Incoming};
use hyper::header::CONTENT_TYPE;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use serde_json::Value;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot};

struct ChannelBody {
    rx: mpsc::Receiver<Bytes>,
}

impl Body for ChannelBody {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        match self.rx.poll_recv(cx) {
            Poll::Ready(Some(data)) => Poll::Ready(Some(Ok(Frame::data(data)))),
            Poll::Ready(None) => Poll::Ready(None),
            Poll::Pending => Poll::Pending,
        }
    }
}

async fn spawn_timed_mock_upstream() -> (SocketAddr, Arc<AtomicUsize>, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = hits.clone();
    let (tx, mut rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let _ = stream.set_nodelay(true);
                    let io = TokioIo::new(stream);
                    let hits_req = hits_srv.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let hits_req = hits_req.clone();
                            async move {
                                hits_req.fetch_add(1, Ordering::SeqCst);
                                let is_stream = req
                                    .headers()
                                    .get("x-sim-stream")
                                    .and_then(|v| v.to_str().ok())
                                    == Some("true");
                                let cache_hdr = req
                                    .headers()
                                    .get("x-sim-cache")
                                    .and_then(|v| v.to_str().ok())
                                    .map(str::to_string);

                                if is_stream {
                                    let _ = req.into_body().collect().await;
                                    let delay_ms = match cache_hdr.as_deref() {
                                        Some("hit") => 2,
                                        Some("miss") => 14,
                                        _ => 0,
                                    };
                                    let (tx, rx) = mpsc::channel(4);
                                    tokio::spawn(async move {
                                        if delay_ms > 0 {
                                            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                                        }
                                        let _ = tx
                                            .send(Bytes::from_static(
                                                b"data: {\"choices\":[{\"delta\":{\"content\":\"hi\"}}]}\n\n",
                                            ))
                                            .await;
                                        let _ = tx.send(Bytes::from_static(b"data: [DONE]\n\n")).await;
                                    });
                                    let mut resp: Response<BoxBody<Bytes, Infallible>> =
                                        Response::new(ChannelBody { rx }.boxed());
                                    resp.headers_mut().insert(
                                        CONTENT_TYPE,
                                        "text/event-stream".parse().unwrap(),
                                    );
                                    return Ok::<_, Infallible>(resp);
                                }

                                let delay_ms = match cache_hdr.as_deref() {
                                    Some("hit") => 2,
                                    Some("miss") => 12,
                                    _ => 0,
                                };
                                if delay_ms > 0 {
                                    tokio::time::sleep(Duration::from_millis(delay_ms)).await;
                                }
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                let mut resp: Response<BoxBody<Bytes, Infallible>> =
                                    Response::new(Full::new(body).boxed());
                                resp.headers_mut().insert(
                                    CONTENT_TYPE,
                                    "application/json".parse().unwrap(),
                                );
                                Ok::<_, Infallible>(resp)
                            }
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    (addr, hits, tx)
}

async fn send_completion(
    addr: SocketAddr,
    tenant: &str,
    cache_mode: &str,
    payload: &str,
) -> (StatusCode, f64, String) {
    let client = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{addr}/v1/chat/completions"))
        .header(CONTENT_TYPE, "application/json")
        .header("x-ahv-tenant", tenant)
        .header("x-sim-cache", cache_mode)
        .body(Full::new(Bytes::from(payload.to_string())))
        .unwrap();

    let start = Instant::now();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
    (status, elapsed_ms, String::from_utf8_lossy(&body).to_string())
}

fn percentile(mut samples: Vec<f64>, pct: f64) -> f64 {
    samples.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let idx = ((samples.len() - 1) as f64 * pct).round() as usize;
    samples[idx]
}

#[tokio::test]
async fn ttft_bucketing_collapses_hit_miss_distinguishability() {
    let (up_addr, _hits, up_tx) = spawn_timed_mock_upstream().await;
    let payload = r#"{"model":"local","messages":[{"role":"user","content":"probe"}]}"#;
    let samples = 25;

    // Baseline: bucketing disabled.
    let raw_proxy = KvGuardProxyServer::bind(KvGuardConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        upstream_url: format!("http://{up_addr}"),
        default_tenant_id: "default".to_string(),
        enforce_tenant_prefix: true,
        ttft_bucket_ms: 0,
        probing_rate_limit_rpm: 1_000,
        audit_dir: None,
    })
    .await
    .unwrap();
    let raw_addr = raw_proxy.local_addr();
    let (raw_tx, raw_rx) = oneshot::channel();
    let raw_task = tokio::spawn(raw_proxy.serve(async move {
        let _ = raw_rx.await;
    }));

    let mut raw_hits = Vec::with_capacity(samples);
    let mut raw_misses = Vec::with_capacity(samples);
    for _ in 0..samples {
        raw_hits.push(send_completion(raw_addr, "t1", "hit", payload).await.1);
        raw_misses.push(send_completion(raw_addr, "t1", "miss", payload).await.1);
    }
    let raw_gap = (percentile(raw_misses, 0.5) - percentile(raw_hits, 0.5)).abs();
    assert!(
        raw_gap >= 7.0,
        "expected obvious raw hit/miss median gap >= 7ms, got {raw_gap:.2}ms"
    );
    let _ = raw_tx.send(());
    let _ = raw_task.await;

    // Guarded: 25ms TTFT bucketing collapses 2ms hit and 12ms miss into the same bucket.
    let guarded_proxy = KvGuardProxyServer::bind(KvGuardConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        upstream_url: format!("http://{up_addr}"),
        default_tenant_id: "default".to_string(),
        enforce_tenant_prefix: true,
        ttft_bucket_ms: 25,
        probing_rate_limit_rpm: 1_000,
        audit_dir: None,
    })
    .await
    .unwrap();
    let guarded_addr = guarded_proxy.local_addr();
    let (g_tx, g_rx) = oneshot::channel();
    let g_task = tokio::spawn(guarded_proxy.serve(async move {
        let _ = g_rx.await;
    }));

    let mut guarded_hits = Vec::with_capacity(samples);
    let mut guarded_misses = Vec::with_capacity(samples);
    for _ in 0..samples {
        guarded_hits.push(send_completion(guarded_addr, "t1", "hit", payload).await.1);
        guarded_misses.push(send_completion(guarded_addr, "t1", "miss", payload).await.1);
    }
    let guarded_gap = (percentile(guarded_misses, 0.5) - percentile(guarded_hits, 0.5)).abs();
    assert!(
        guarded_gap < 5.0,
        "expected bucketed hit/miss median gap < 5ms, got {guarded_gap:.2}ms"
    );

    let _ = g_tx.send(());
    let _ = g_task.await;
    let _ = up_tx.send(());
}

#[tokio::test]
async fn tenant_prefix_isolation_separates_tenants() {
    let (up_addr, _hits, up_tx) = spawn_timed_mock_upstream().await;
    let proxy = KvGuardProxyServer::bind(KvGuardConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        upstream_url: format!("http://{up_addr}"),
        default_tenant_id: "default".to_string(),
        enforce_tenant_prefix: true,
        ttft_bucket_ms: 0,
        probing_rate_limit_rpm: 100,
        audit_dir: None,
    })
    .await
    .unwrap();
    let proxy_addr = proxy.local_addr();
    let (p_tx, p_rx) = oneshot::channel();
    let p_task = tokio::spawn(proxy.serve(async move {
        let _ = p_rx.await;
    }));

    let payload = r#"{"model":"local","messages":[{"role":"user","content":"shared prompt"}]}"#;
    let (st_a, _, body_a) = send_completion(proxy_addr, "tenant-a", "none", payload).await;
    let (st_b, _, body_b) = send_completion(proxy_addr, "tenant-b", "none", payload).await;
    assert_eq!(st_a, StatusCode::OK);
    assert_eq!(st_b, StatusCode::OK);

    let va: Value = serde_json::from_str(&body_a).unwrap();
    let vb: Value = serde_json::from_str(&body_b).unwrap();
    let prefix_a = va["messages"][0]["content"].as_str().unwrap();
    let prefix_b = vb["messages"][0]["content"].as_str().unwrap();
    assert_eq!(prefix_a, derive_tenant_prefix("tenant-a", None));
    assert_eq!(prefix_b, derive_tenant_prefix("tenant-b", None));
    assert_ne!(prefix_a, prefix_b);

    let _ = p_tx.send(());
    let _ = p_task.await;
    let _ = up_tx.send(());
}
#[tokio::test]
async fn probing_rate_limiter_throttles_excessive_probes() {
    let (up_addr, hits, up_tx) = spawn_timed_mock_upstream().await;
    let proxy = KvGuardProxyServer::bind(KvGuardConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        upstream_url: format!("http://{up_addr}"),
        default_tenant_id: "default".to_string(),
        enforce_tenant_prefix: true,
        ttft_bucket_ms: 0,
        probing_rate_limit_rpm: 3,
        audit_dir: None,
    })
    .await
    .unwrap();
    let proxy_addr = proxy.local_addr();
    let (p_tx, p_rx) = oneshot::channel();
    let p_task = tokio::spawn(proxy.serve(async move {
        let _ = p_rx.await;
    }));

    let payload = r#"{"model":"local","messages":[{"role":"user","content":"same prefix"}]}"#;
    for _ in 0..3 {
        let (st, _, _) = send_completion(proxy_addr, "prober", "none", payload).await;
        assert_eq!(st, StatusCode::OK);
    }
    let (st4, _, body4) = send_completion(proxy_addr, "prober", "none", payload).await;
    assert_eq!(st4, StatusCode::TOO_MANY_REQUESTS);
    assert!(body4.contains("KV_PROBE_THROTTLED"));
    assert_eq!(hits.load(Ordering::SeqCst), 3);

    let _ = p_tx.send(());
    let _ = p_task.await;
    let _ = up_tx.send(());
}

async fn send_sse_first_chunk_ms(addr: SocketAddr, cache_mode: &str, payload: &str) -> f64 {
    let client = Client::builder(TokioExecutor::new()).build_http();
    let req = Request::builder()
        .method(Method::POST)
        .uri(format!("http://{addr}/v1/chat/completions"))
        .header(CONTENT_TYPE, "application/json")
        .header("x-ahv-tenant", "sse-tenant")
        .header("x-sim-stream", "true")
        .header("x-sim-cache", cache_mode)
        .body(Full::new(Bytes::from(payload.to_string())))
        .unwrap();

    let start = Instant::now();
    let mut resp = client.request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        resp.headers()
            .get("x-ahv-ttft-mode")
            .and_then(|v| v.to_str().ok()),
        Some("sse_first_chunk")
    );
    let _first = resp.body_mut().frame().await.unwrap().unwrap();
    let ttft_ms = start.elapsed().as_secs_f64() * 1000.0;
    let _ = resp.into_body().collect().await;
    ttft_ms
}

#[tokio::test]
async fn sse_first_token_bucketing_collapses_prefill_gap() {
    let (up_addr, _hits, up_tx) = spawn_timed_mock_upstream().await;
    let payload = r#"{"model":"local","stream":true,"messages":[{"role":"user","content":"hi"}]}"#;
    let samples = 20;

    let raw_proxy = KvGuardProxyServer::bind(KvGuardConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        upstream_url: format!("http://{up_addr}"),
        default_tenant_id: "default".to_string(),
        enforce_tenant_prefix: true,
        ttft_bucket_ms: 0,
        probing_rate_limit_rpm: 1_000,
        audit_dir: None,
    })
    .await
    .unwrap();
    let raw_addr = raw_proxy.local_addr();
    let (raw_tx, raw_rx) = oneshot::channel();
    let raw_task = tokio::spawn(raw_proxy.serve(async move {
        let _ = raw_rx.await;
    }));

    let mut raw_hits = Vec::with_capacity(samples);
    let mut raw_misses = Vec::with_capacity(samples);
    for _ in 0..samples {
        raw_hits.push(send_sse_first_chunk_ms(raw_addr, "hit", payload).await);
        raw_misses.push(send_sse_first_chunk_ms(raw_addr, "miss", payload).await);
    }
    let hit_p50 = percentile(raw_hits, 0.5);
    let miss_p50 = percentile(raw_misses, 0.5);
    let raw_gap = (miss_p50 - hit_p50).abs();
    assert!(
        raw_gap >= 8.0,
        "expected unbucketed SSE first-token gap >= 8ms, got {raw_gap:.2}ms (hit_p50={hit_p50:.2}ms, miss_p50={miss_p50:.2}ms)"
    );
    let _ = raw_tx.send(());
    let _ = raw_task.await;

    let guarded_proxy = KvGuardProxyServer::bind(KvGuardConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        upstream_url: format!("http://{up_addr}"),
        default_tenant_id: "default".to_string(),
        enforce_tenant_prefix: true,
        ttft_bucket_ms: 25,
        probing_rate_limit_rpm: 1_000,
        audit_dir: None,
    })
    .await
    .unwrap();
    let guarded_addr = guarded_proxy.local_addr();
    let (g_tx, g_rx) = oneshot::channel();
    let g_task = tokio::spawn(guarded_proxy.serve(async move {
        let _ = g_rx.await;
    }));

    let mut guarded_hits = Vec::with_capacity(samples);
    let mut guarded_misses = Vec::with_capacity(samples);
    for _ in 0..samples {
        guarded_hits.push(send_sse_first_chunk_ms(guarded_addr, "hit", payload).await);
        guarded_misses.push(send_sse_first_chunk_ms(guarded_addr, "miss", payload).await);
    }
    let guarded_gap = (percentile(guarded_misses, 0.5) - percentile(guarded_hits, 0.5)).abs();
    assert!(
        guarded_gap < 5.0,
        "expected bucketed SSE first-token gap < 5ms, got {guarded_gap:.2}ms"
    );

    let _ = g_tx.send(());
    let _ = g_task.await;
    let _ = up_tx.send(());
}