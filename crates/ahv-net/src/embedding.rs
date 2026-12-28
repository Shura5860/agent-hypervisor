use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::Mutex;
use std::time::Duration;

use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::CONTENT_TYPE;
use hyper::{Method, Request, Uri};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use serde_json::{Value, json};

use crate::similarity::{NgramCosineEngine, SimilarityEngine};

const MAX_CACHE_ENTRIES: usize = 1024;
const DEFAULT_TIMEOUT: Duration = Duration::from_millis(250);

/// Optional OpenAI-compatible `/v1/embeddings` similarity backend (e.g. `LocalAIProject/api_server`).
/// Falls back transparently to `NgramCosineEngine` if the endpoint is unreachable or returns invalid data.
pub struct HttpEmbeddingEngine {
    endpoint: String,
    model: String,
    timeout: Duration,
    fallback: NgramCosineEngine,
    cache: Mutex<HashMap<String, Vec<f32>>>,
}

impl HttpEmbeddingEngine {
    pub fn new(endpoint: impl Into<String>, model: Option<String>) -> Self {
        Self {
            endpoint: endpoint.into().trim_end_matches('/').to_string(),
            model: model.unwrap_or_else(|| "default".to_string()),
            timeout: DEFAULT_TIMEOUT,
            fallback: NgramCosineEngine::default(),
            cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn with_timeout(mut self, timeout: Duration) -> Self {
        self.timeout = timeout;
        self
    }

    fn parse_host_port_path(url: &str) -> Option<(String, String)> {
        let rest = url.strip_prefix("http://")?;
        let (host_port, path) = match rest.find('/') {
            Some(idx) => (&rest[..idx], &rest[idx..]),
            None => (rest, ""),
        };
        let target_path = if path.is_empty() {
            "/v1/embeddings".to_string()
        } else {
            format!("{}/v1/embeddings", path.trim_end_matches('/'))
        };
        Some((host_port.to_string(), target_path))
    }

    fn fetch_embedding(&self, text: &str) -> Option<Vec<f32>> {
        if let Some(cached) = self
            .cache
            .lock()
            .ok()
            .and_then(|map| map.get(text).cloned())
        {
            return Some(cached);
        }

        let (host_port, path) = Self::parse_host_port_path(&self.endpoint)?;
        let addr = host_port.to_socket_addrs().ok()?.next()?;
        let mut stream = TcpStream::connect_timeout(&addr, self.timeout).ok()?;
        let _ = stream.set_read_timeout(Some(self.timeout));
        let _ = stream.set_write_timeout(Some(self.timeout));

        let payload = json!({
            "model": self.model,
            "input": text,
        })
        .to_string();

        let req = format!(
            "POST {path} HTTP/1.1\r\nHost: {host_port}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        );
        stream.write_all(req.as_bytes()).ok()?;

        let mut resp_bytes = Vec::new();
        stream.read_to_end(&mut resp_bytes).ok()?;
        let resp_text = String::from_utf8_lossy(&resp_bytes);
        let (_, body) = resp_text.split_once("\r\n\r\n")?;
        let value: Value = serde_json::from_str(body).ok()?;
        let arr = value
            .get("data")?
            .as_array()?
            .first()?
            .get("embedding")?
            .as_array()?;
        let vec: Vec<f32> = arr
            .iter()
            .filter_map(|v| v.as_f64().map(|f| f as f32))
            .collect();
        if vec.is_empty() {
            return None;
        }

        if let Ok(mut cache) = self.cache.lock() {
            if cache.len() >= MAX_CACHE_ENTRIES {
                cache.clear();
            }
            cache.insert(text.to_string(), vec.clone());
        }
        Some(vec)
    }

    async fn fetch_embedding_async(&self, text: &str) -> Option<Vec<f32>> {
        if let Some(cached) = self
            .cache
            .lock()
            .ok()
            .and_then(|map| map.get(text).cloned())
        {
            return Some(cached);
        }

        let (host_port, path) = Self::parse_host_port_path(&self.endpoint)?;
        let uri: Uri = format!("http://{host_port}{path}").parse().ok()?;
        let payload = json!({
            "model": self.model,
            "input": text,
        })
        .to_string();

        let client: Client<HttpConnector, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build_http();
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(payload)))
            .ok()?;

        let resp = tokio::time::timeout(self.timeout, client.request(req))
            .await
            .ok()?
            .ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let body = tokio::time::timeout(self.timeout, resp.into_body().collect())
            .await
            .ok()?
            .ok()?
            .to_bytes();
        let value: Value = serde_json::from_slice(&body).ok()?;
        let arr = value
            .get("data")?
            .as_array()?
            .first()?
            .get("embedding")?
            .as_array()?;
        let vec: Vec<f32> = arr
            .iter()
            .filter_map(|v| v.as_f64().map(|f| f as f32))
            .collect();
        if vec.is_empty() {
            return None;
        }

        if let Ok(mut cache) = self.cache.lock() {
            if cache.len() >= MAX_CACHE_ENTRIES {
                cache.clear();
            }
            cache.insert(text.to_string(), vec.clone());
        }
        Some(vec)
    }

    /// Non-blocking async similarity lookup for Tokio proxy handlers.
    /// Falls back to `NgramCosineEngine` if the endpoint times out or fails.
    pub async fn similarity_async(&self, a: &str, b: &str) -> f64 {
        let (va, vb) = tokio::join!(self.fetch_embedding_async(a), self.fetch_embedding_async(b));
        match (va, vb) {
            (Some(va), Some(vb)) => Self::cosine_f32(&va, &vb),
            _ => self.fallback.similarity(a, b),
        }
    }

    fn cosine_f32(a: &[f32], b: &[f32]) -> f64 {
        if a.len() != b.len() || a.is_empty() {
            return 0.0;
        }
        let mut dot = 0.0_f64;
        let mut na = 0.0_f64;
        let mut nb = 0.0_f64;
        for (&x, &y) in a.iter().zip(b.iter()) {
            let fx = f64::from(x);
            let fy = f64::from(y);
            dot += fx * fy;
            na += fx * fx;
            nb += fy * fy;
        }
        let denom = na.sqrt() * nb.sqrt();
        if denom == 0.0 {
            0.0
        } else {
            (dot / denom).clamp(0.0, 1.0)
        }
    }
}

impl SimilarityEngine for HttpEmbeddingEngine {
    fn name(&self) -> &'static str {
        "http_embedding"
    }

    fn similarity(&self, a: &str, b: &str) -> f64 {
        match (self.fetch_embedding(a), self.fetch_embedding(b)) {
            (Some(va), Some(vb)) => Self::cosine_f32(&va, &vb),
            _ => self.fallback.similarity(a, b),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::TcpListener;
    use std::thread;

    use super::*;

    #[test]
    fn computes_paraphrase_similarity_from_mock_embedding_endpoint() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let handle = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 2048];
                let _ = stream.read(&mut buf);
                let body = r#"{"data":[{"embedding":[0.8,0.6,0.0]}]}"#;
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                stream.write_all(resp.as_bytes()).unwrap();
            }
        });

        let engine = HttpEmbeddingEngine::new(format!("http://{addr}"), None);
        let sim = engine.similarity("please approve this pull request", "kindly merge my patch");
        assert!(sim > 0.99, "expected embedding similarity ~1.0, got {sim}");
        handle.join().unwrap();
    }

    #[test]
    fn falls_back_to_ngram_when_endpoint_is_unreachable() {
        let engine = HttpEmbeddingEngine::new("http://127.0.0.1:1", None)
            .with_timeout(Duration::from_millis(50));
        let sim = engine.similarity("exact same text", "exact same text");
        assert!((sim - 1.0).abs() < f64::EPSILON);
    }

    #[tokio::test]
    async fn async_embedding_computes_paraphrase_without_blocking() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let task = tokio::spawn(async move {
            for _ in 0..2 {
                let (stream, _) = listener.accept().await.unwrap();
                let io = hyper_util::rt::TokioIo::new(stream);
                tokio::spawn(async move {
                    let svc = hyper::service::service_fn(
                        |_req: Request<hyper::body::Incoming>| async move {
                            let body = r#"{"data":[{"embedding":[0.6,0.8,0.0]}]}"#;
                            let mut resp = json_ok_resp(body);
                            resp.headers_mut()
                                .insert(CONTENT_TYPE, "application/json".parse().unwrap());
                            Ok::<_, std::convert::Infallible>(resp)
                        },
                    );
                    let _ = hyper::server::conn::http1::Builder::new()
                        .serve_connection(io, svc)
                        .await;
                });
            }
        });

        let engine = HttpEmbeddingEngine::new(format!("http://{addr}"), None);
        let sim = engine
            .similarity_async("request rejected", "please reconsider change")
            .await;
        assert!(sim > 0.99, "expected async embedding similarity ~1.0, got {sim}");
        let _ = task.await;
    }

    fn json_ok_resp(body: &'static str) -> hyper::Response<Full<Bytes>> {
        hyper::Response::new(Full::new(Bytes::from_static(body.as_bytes())))
    }
}
