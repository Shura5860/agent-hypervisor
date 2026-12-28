use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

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

async fn spawn_mock_upstream() -> (SocketAddr, Arc<AtomicUsize>, oneshot::Sender<()>) {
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
                    let io = TokioIo::new(stream);
                    let hits_req = hits_srv.clone();
                    tokio::spawn(async move {
                        let svc = service_fn(move |req: Request<Incoming>| {
                            let hits_req = hits_req.clone();
                            async move {
                                hits_req.fetch_add(1, Ordering::SeqCst);
                                if req.uri().path() == "/usage" {
                                    let body = r#"{"ok":true,"usage":{"total_tokens":5000}}"#;
                                    let mut resp = Response::new(Full::new(Bytes::from(body)));
                                    resp.headers_mut().insert(
                                        CONTENT_TYPE,
                                        "application/json".parse().unwrap(),
                                    );
                                    return Ok::<_, Infallible>(resp);
                                }
                                if req.uri().path() == "/stream" {
                                    let sse = "data: chunk-1\n\ndata: chunk-2\n\n";
                                    let mut resp = Response::new(Full::new(Bytes::from(sse)));
                                    resp.headers_mut().insert(
                                        CONTENT_TYPE,
                                        "text/event-stream".parse().unwrap(),
                                    );
                                    return Ok::<_, Infallible>(resp);
                                }
                                let body = req.into_body().collect().await.unwrap().to_bytes();
                                let mut resp = Response::new(Full::new(body));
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

async fn send_post(
    addr: SocketAddr,
    path: &str,
    session: &str,
    payload: &str,
) -> (StatusCode, Option<String>, String) {
    let client = Client::builder(TokioExecutor::new()).build_http();
    let uri = format!("http://{addr}{path}");
    let req = Request::builder()
        .method(Method::POST)
        .uri(uri)
        .header(CONTENT_TYPE, "application/json")
        .header("x-ahv-session", session)
        .body(Full::new(Bytes::from(payload.to_string())))
        .unwrap();
    let resp = client.request(req).await.unwrap();
    let status = resp.status();
    let breaker = resp
        .headers()
        .get("x-ahv-circuit-breaker")
        .and_then(|v| v.to_str().ok())
        .map(str::to_string);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    (status, breaker, String::from_utf8_lossy(&body).to_string())
}

#[tokio::test]
async fn ping_pong_livelock_trips_circuit_breaker() {
    let (up_addr, hits, up_tx) = spawn_mock_upstream().await;
    let proxy = A2aProxyServer::bind(ProxyConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        upstream_url: format!("http://{up_addr}"),
        livelock: LivelockConfig::new(4, 0.90, 50_000),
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

    let a = r#"{"jsonrpc":"2.0","id":1,"msg":"Agent A asks Agent B to approve patch revision 14 without changes"}"#;
    let b = r#"{"jsonrpc":"2.0","id":2,"msg":"Agent B rejects patch revision 14 and asks Agent A to reconsider"}"#;

    let mut statuses = Vec::new();
    let mut last_body = String::new();
    let mut last_breaker = None;
    for msg in [a, b, a, b] {
        let (status, breaker, body) = send_post(proxy_addr, "/mcp", "sim-1", msg).await;
        statuses.push(status);
        last_body = body;
        last_breaker = breaker;
    }

    assert_eq!(statuses[0], StatusCode::OK);
    assert_eq!(statuses[1], StatusCode::OK);
    assert!(
        statuses.contains(&StatusCode::TOO_MANY_REQUESTS),
        "expected circuit breaker 429 in {statuses:?}"
    );
    assert_eq!(last_breaker.as_deref(), Some("open"));
    assert!(last_body.contains("CONGESTION_ABORT"));

    let hits_before_blocked = hits.load(Ordering::SeqCst);
    let (after_status, _, _) = send_post(proxy_addr, "/mcp", "sim-1", a).await;
    assert_eq!(after_status, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(
        hits.load(Ordering::SeqCst),
        hits_before_blocked,
        "upstream must not be hit after breaker opens"
    );

    let _ = proxy_tx.send(());
    let _ = up_tx.send(());
    let _ = proxy_task.await;
}

#[tokio::test]
async fn sse_streaming_passes_through_without_blocking() {
    let (up_addr, _hits, up_tx) = spawn_mock_upstream().await;
    let proxy = A2aProxyServer::bind(ProxyConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        upstream_url: format!("http://{up_addr}"),
        livelock: LivelockConfig::new(4, 0.90, 50_000),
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

    let (status, _, body) = send_post(proxy_addr, "/stream", "sse-1", "start stream").await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body, "data: chunk-1\n\ndata: chunk-2\n\n");

    let _ = proxy_tx.send(());
    let _ = up_tx.send(());
    let _ = proxy_task.await;
}

#[tokio::test]
async fn progressing_conversation_stays_open() {
    let (up_addr, hits, up_tx) = spawn_mock_upstream().await;
    let proxy = A2aProxyServer::bind(ProxyConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        upstream_url: format!("http://{up_addr}"),
        livelock: LivelockConfig::new(4, 0.90, 50_000),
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

    let calls = [
        r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"list_dir","path":"crates"}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"read_file","path":"Cargo.toml"}}"#,
        r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"grep","pattern":"SessionRegistry"}}"#,
        r#"{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"edit_file","target":"proxy.rs"}}"#,
        r#"{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"run_test","suite":"livelock_sim"}}"#,
        r#"{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"clippy","flags":"-D warnings"}}"#,
    ];

    for msg in calls {
        let (status, _, _) = send_post(proxy_addr, "/mcp", "prog-1", msg).await;
        assert_eq!(status, StatusCode::OK, "unexpected abort for {msg}");
    }
    assert_eq!(hits.load(Ordering::SeqCst), calls.len());

    let _ = proxy_tx.send(());
    let _ = up_tx.send(());
    let _ = proxy_task.await;
}

#[tokio::test]
async fn upstream_usage_tokens_enforces_real_budget() {
    let (up_addr, hits, up_tx) = spawn_mock_upstream().await;
    let proxy = A2aProxyServer::bind(ProxyConfig {
        listen_addr: "127.0.0.1:0".parse().unwrap(),
        upstream_url: format!("http://{up_addr}"),
        livelock: LivelockConfig::new(4, 0.90, 4_000),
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

    let (st1, _, _) = send_post(proxy_addr, "/usage", "usage-1", r#"{"msg":"first"}"#).await;
    assert_eq!(st1, StatusCode::OK);
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let (st2, breaker2, body2) =
        send_post(proxy_addr, "/usage", "usage-1", r#"{"msg":"second"}"#).await;
    assert_eq!(st2, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(breaker2.as_deref(), Some("open"));
    assert!(body2.contains("CONGESTION_ABORT"));
    assert_eq!(hits.load(Ordering::SeqCst), 1);

    let _ = proxy_tx.send(());
    let _ = up_tx.send(());
    let _ = proxy_task.await;
}
