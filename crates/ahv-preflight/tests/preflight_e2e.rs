use std::convert::Infallible;
use std::net::SocketAddr;

use ahv_preflight::{GoldenCase, PreflightConfig, PreflightRunner};
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::body::Incoming;
use hyper::header::CONTENT_TYPE;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use tokio::net::TcpListener;
use tokio::sync::oneshot;

async fn spawn_mock_model(response_json: &'static str) -> (SocketAddr, oneshot::Sender<()>) {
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
                            let mut resp = Response::new(Full::new(Bytes::from(response_json)));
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

const GOOD_RESPONSE: &str = r#"{"choices":[{"message":{"content":"{\"ok\":true}","tool_calls":[{"function":{"name":"read_file","arguments":"{\"path\":\"Cargo.toml\"}"}}]}}]}"#;
const DRIFT_RESPONSE: &str = r#"{"choices":[{"message":{"content":"broken-json","tool_calls":[{"function":{"name":"rm_file","arguments":"{}"}}]}}]}"#;

fn sample_cases() -> Vec<GoldenCase> {
    vec![GoldenCase {
        id: "t1".to_string(),
        prompt: "inspect Cargo.toml".to_string(),
        expected_tool: Some("read_file".to_string()),
        required_json_keys: vec!["ok".to_string()],
        fuzz_variants: 0,
    }]
}

#[tokio::test]
async fn preflight_passes_when_candidate_matches_reference() {
    let (ref_addr, ref_tx) = spawn_mock_model(GOOD_RESPONSE).await;
    let (cand_addr, cand_tx) = spawn_mock_model(GOOD_RESPONSE).await;

    let runner = PreflightRunner::new(PreflightConfig {
        reference_endpoint: format!("http://{ref_addr}"),
        candidate_endpoint: format!("http://{cand_addr}"),
        max_tool_drift_percent: 2.0,
        max_schema_error_percent: 0.5,
        model: "local".to_string(),
        fuzz_variants: 0,
    });

    let report = runner.run(&sample_cases()).await.unwrap();
    assert!(report.passed);
    assert_eq!(report.total_cases, 1);
    assert_eq!(report.tool_drifts, 0);
    assert_eq!(report.schema_errors, 0);

    let _ = ref_tx.send(());
    let _ = cand_tx.send(());
}

#[tokio::test]
async fn preflight_fails_ci_gate_on_tool_and_schema_drift() {
    let (ref_addr, ref_tx) = spawn_mock_model(GOOD_RESPONSE).await;
    let (cand_addr, cand_tx) = spawn_mock_model(DRIFT_RESPONSE).await;

    let runner = PreflightRunner::new(PreflightConfig {
        reference_endpoint: format!("http://{ref_addr}"),
        candidate_endpoint: format!("http://{cand_addr}"),
        max_tool_drift_percent: 2.0,
        max_schema_error_percent: 0.5,
        model: "local".to_string(),
        fuzz_variants: 0,
    });

    let report = runner.run(&sample_cases()).await.unwrap();
    assert!(!report.passed);
    assert_eq!(report.tool_drifts, 1);
    assert_eq!(report.schema_errors, 1);

    let _ = ref_tx.send(());
    let _ = cand_tx.send(());
}

#[tokio::test]
async fn aifuzzer_expands_edge_case_variants() {
    let (ref_addr, ref_tx) = spawn_mock_model(GOOD_RESPONSE).await;
    let (cand_addr, cand_tx) = spawn_mock_model(GOOD_RESPONSE).await;

    let runner = PreflightRunner::new(PreflightConfig {
        reference_endpoint: format!("http://{ref_addr}"),
        candidate_endpoint: format!("http://{cand_addr}"),
        max_tool_drift_percent: 2.0,
        max_schema_error_percent: 0.5,
        model: "local".to_string(),
        fuzz_variants: 2,
    });

    let report = runner.run(&sample_cases()).await.unwrap();
    assert!(report.passed);
    assert_eq!(report.total_cases, 3);

    let _ = ref_tx.send(());
    let _ = cand_tx.send(());
}
