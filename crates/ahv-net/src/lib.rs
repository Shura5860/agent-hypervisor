pub mod embedding;
pub mod livelock;
pub mod proxy;
pub mod similarity;

pub use embedding::HttpEmbeddingEngine;
pub use livelock::{
    DEFAULT_MIN_INFORMATION_GAIN, LivelockConfig, LivelockDetector, SessionRegistry, TurnVerdict,
    estimate_tokens,
};
pub use proxy::{A2aProxyServer, ProxyConfig};
pub use similarity::{NgramCosineEngine, SimilarityEngine, extract_semantic_text};
