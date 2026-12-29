use ahv_core::AhvError;
use bytes::Bytes;
use http_body_util::{BodyExt, Full};
use hyper::header::CONTENT_TYPE;
use hyper::{Method, Request, Uri};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::client::legacy::{Client, connect::HttpConnector};
use hyper_util::rt::TokioExecutor;
use serde_json::json;

use crate::diff::{ModelResponse, PreflightReport, compare_responses, parse_openai_response};
use crate::trace::{GoldenCase, expand_with_aifuzzer};

#[derive(Debug, Clone)]
pub struct PreflightConfig {
    pub reference_endpoint: String,
    pub candidate_endpoint: String,
    pub max_tool_drift_percent: f64,
    pub max_schema_error_percent: f64,
    pub model: String,
    pub fuzz_variants: usize,
}

pub struct PreflightRunner {
    config: PreflightConfig,
}

impl PreflightRunner {
    pub fn new(config: PreflightConfig) -> Self {
        Self { config }
    }

    async fn call_endpoint(
        &self,
        client: &Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
        endpoint: &str,
        prompt: &str,
    ) -> Result<ModelResponse, AhvError> {
        let base = endpoint.trim_end_matches('/');
        let uri: Uri = format!("{base}/v1/chat/completions")
            .parse()
            .map_err(|e| AhvError::Runtime(format!("invalid preflight endpoint '{base}': {e}")))?;

        let body = json!({
            "model": self.config.model,
            "messages": [{ "role": "user", "content": prompt }],
        });
        let req = Request::builder()
            .method(Method::POST)
            .uri(uri)
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(body.to_string())))
            .map_err(|e| AhvError::Runtime(format!("failed to build preflight request: {e}")))?;

        let resp = client
            .request(req)
            .await
            .map_err(|e| AhvError::Runtime(format!("preflight request to '{base}' failed: {e}")))?;
        let status = resp.status();
        let raw = resp
            .into_body()
            .collect()
            .await
            .map_err(|e| AhvError::Runtime(format!("failed to read preflight response: {e}")))?
            .to_bytes();

        if !status.is_success() {
            return Err(AhvError::Runtime(format!(
                "preflight endpoint '{base}' returned HTTP {status}"
            )));
        }

        Ok(parse_openai_response(&raw))
    }

    pub async fn run(&self, base_cases: &[GoldenCase]) -> Result<PreflightReport, AhvError> {
        let cases = if self.config.fuzz_variants > 0
            || base_cases.iter().any(|c| c.fuzz_variants > 0)
        {
            expand_with_aifuzzer(base_cases, self.config.fuzz_variants)
        } else {
            base_cases.to_vec()
        };

        #[allow(deprecated)] // ring avoids aws-lc-rs cmake/nasm build requirements
        let tls_provider = rustls::crypto::ring::default_provider();
        let connector = HttpsConnectorBuilder::new()
            .with_provider_and_webpki_roots(tls_provider)
            .map_err(|e| AhvError::Runtime(format!("failed to init TLS connector: {e}")))?
            .https_or_http()
            .enable_http1()
            .build();
        let client: Client<HttpsConnector<HttpConnector>, Full<Bytes>> =
            Client::builder(TokioExecutor::new()).build(connector);

        let mut diffs = Vec::with_capacity(cases.len());
        for case in &cases {
            let reference = self
                .call_endpoint(&client, &self.config.reference_endpoint, &case.prompt)
                .await?;
            let candidate = self
                .call_endpoint(&client, &self.config.candidate_endpoint, &case.prompt)
                .await?;
            diffs.push(compare_responses(case, &reference, &candidate));
        }

        Ok(PreflightReport::from_diffs(
            diffs,
            self.config.max_tool_drift_percent,
            self.config.max_schema_error_percent,
        ))
    }
}
