use std::convert::Infallible;
use std::net::SocketAddr;
use std::time::Instant;

use ahv_net::{A2aProxyServer, LivelockConfig, ProxyConfig};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::CONTENT_TYPE;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioIo};
use tokio::net::TcpListener;
use tokio::sync::oneshot;

async fn spawn_fast_upstream() -> (SocketAddr, oneshot::Sender<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, mut rx) = oneshot::channel::<()>();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = &mut rx => break,
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break };
                    let io = TokioIo::new(stream);
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| async move {
                            let _ = req.into_body().collect().await;
                            let mut resp = Response::new(Full::new(Bytes::from_static(b"{\"ok\":true}")));
                            resp.headers_mut()
                                .insert(CONTENT_TYPE, "application/json".parse().unwrap());
                            Ok::<_, Infallible>(resp)
                        });
                        let _ = http1::Builder::new().serve_connection(io, svc).await;
                    });
                }
            }
        }
    });

    (addr, tx)
}

fn percentile(mut values: Vec<f64>, pct: f64) -> f64 {
    values.sort_by(|a, b| a.partial_cmp(b).unwrap());
    let idx = ((values.len() - 1) as f64 * pct).round() as usize;
    values[idx]
}

async fn run_requests(addr: SocketAddr, count: usize) -> Vec<f64> {
    let client = Client::builder(TokioExecutor::new()).build_http();
    let mut latencies = Vec::with_capacity(count);
    for i in 0..count {
        let payload = format!(
            r#"{{"jsonrpc":"2.0","id":{i},"method":"tools/call","params":{{"name":"op_{i}","arg":"unique_payload_{i}_value_{}"}}}}"#,
            i * 97
        );
        let req = Request::builder()
            .method(Method::POST)
            .uri(format!("http://{addr}/mcp"))
            .header(CONTENT_TYPE, "application/json")
            .header("x-ahv-session", format!("bench-{i}"))
            .body(Full::new(Bytes::from(payload)))
            .unwrap();
        let start = Instant::now();
        let resp = client.request(req).await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let _ = resp.into_body().collect().await.unwrap();
        latencies.push(start.elapsed().as_secs_f64() * 1000.0);
    }
    latencies
}

#[tokio::test]
async fn proxy_p50_overhead_stays_under_2ms() {
    let (up_addr, up_tx) = spawn_fast_upstream().await;
    let proxy = A2aProxyServer::bind(ProxyConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        upstream_url: format!("http://{up_addr}"),
        livelock: LivelockConfig::new(5, 0.92, 500_000),
        embedding_endpoint: None,
        embedding_model: None,
        audit_dir: None,
    })
    .await
    .unwrap();
    let proxy_addr = proxy.local_addr();
    let (proxy_tx, proxy_rx) = oneshot::channel::<()>();
    let proxy_task = tokio::spawn(proxy.serve(async move {
        let _ = proxy_rx.await;
    }));

    // Warm up connection pool.
    let _ = run_requests(up_addr, 5).await;
    let _ = run_requests(proxy_addr, 5).await;

    let count = 100;
    let direct_p50 = percentile(run_requests(up_addr, count).await, 0.5);
    let proxy_p50 = percentile(run_requests(proxy_addr, count).await, 0.5);
    let overhead_ms = (proxy_p50 - direct_p50).max(0.0);

    assert!(
        overhead_ms < 2.0,
        "A2A proxy p50 overhead exceeded 2ms budget: direct={direct_p50:.3}ms, proxy={proxy_p50:.3}ms, overhead={overhead_ms:.3}ms"
    );

    let _ = proxy_tx.send(());
    let _ = up_tx.send(());
    let _ = proxy_task.await;
}
