use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

const MAX_SESSIONS: usize = 4_096;
const SESSION_TTL: Duration = Duration::from_secs(1_800);

use crate::embedding::HttpEmbeddingEngine;
use crate::similarity::{NgramCosineEngine, SimilarityEngine, extract_semantic_text};

pub const DEFAULT_MIN_INFORMATION_GAIN: f64 = 0.12;

#[derive(Debug, Clone)]
pub struct LivelockConfig {
    pub window_turns: usize,
    pub similarity_threshold: f64,
    pub max_tokens_per_session: u64,
    pub min_information_gain: f64,
}

impl LivelockConfig {
    pub fn new(window_turns: usize, similarity_threshold: f64, max_tokens_per_session: u64) -> Self {
        Self {
            window_turns: window_turns.max(2),
            similarity_threshold,
            max_tokens_per_session,
            min_information_gain: DEFAULT_MIN_INFORMATION_GAIN,
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum TurnVerdict {
    Allow {
        turn: usize,
        total_tokens: u64,
        max_similarity: f64,
        info_gain: f64,
    },
    BudgetExceeded {
        total_tokens: u64,
        max_tokens: u64,
    },
    LivelockDetected {
        turn: usize,
        window_turns: usize,
        avg_similarity: f64,
        info_gain: f64,
        reason: String,
    },
}

pub fn estimate_tokens(text: &str) -> u64 {
    (text.len() as u64).div_ceil(4).max(1)
}

fn word_set(text: &str) -> HashSet<&str> {
    text.split(|c: char| !c.is_alphanumeric() && c != '_')
        .filter(|w| !w.is_empty())
        .collect()
}

fn compute_info_gain(current: &str, window: &VecDeque<String>) -> f64 {
    let cur_words = word_set(current);
    if cur_words.is_empty() {
        return 0.0;
    }
    let mut prev_words = HashSet::new();
    for msg in window {
        prev_words.extend(word_set(msg));
    }
    let novel = cur_words.difference(&prev_words).count();
    novel as f64 / cur_words.len() as f64
}

#[derive(Debug, Clone)]
pub struct LivelockDetector {
    cfg: LivelockConfig,
    window: VecDeque<String>,
    total_tokens: u64,
    turn_count: usize,
    tripped: Option<String>,
}

impl LivelockDetector {
    pub fn new(cfg: LivelockConfig) -> Self {
        Self {
            cfg,
            window: VecDeque::new(),
            total_tokens: 0,
            turn_count: 0,
            tripped: None,
        }
    }

    pub fn is_tripped(&self) -> bool {
        self.tripped.is_some()
    }

    pub fn record_turn(&mut self, raw_message: &str, engine: &dyn SimilarityEngine) -> TurnVerdict {
        let semantic = extract_semantic_text(raw_message);
        let (max_sim, avg_sim) = if self.window.is_empty() {
            (0.0, 0.0)
        } else {
            let mut max_s = 0.0_f64;
            let mut sum_s = 0.0_f64;
            for prev in &self.window {
                let s = engine.similarity(&semantic, prev);
                max_s = max_s.max(s);
                sum_s += s;
            }
            (max_s, sum_s / self.window.len() as f64)
        };
        self.record_turn_with_scores(raw_message, semantic, max_sim, avg_sim)
    }

    pub fn record_turn_with_scores(
        &mut self,
        raw_message: &str,
        semantic: String,
        max_similarity: f64,
        avg_similarity: f64,
    ) -> TurnVerdict {
        if let Some(reason) = &self.tripped {
            return TurnVerdict::LivelockDetected {
                turn: self.turn_count,
                window_turns: self.cfg.window_turns,
                avg_similarity: 1.0,
                info_gain: 0.0,
                reason: reason.clone(),
            };
        }

        self.turn_count += 1;
        let tokens = estimate_tokens(raw_message);
        self.total_tokens = self.total_tokens.saturating_add(tokens);

        if self.total_tokens > self.cfg.max_tokens_per_session {
            let reason = format!(
                "CONGESTION_ABORT: Session token budget exceeded ({}/{})",
                self.total_tokens, self.cfg.max_tokens_per_session
            );
            self.tripped = Some(reason);
            return TurnVerdict::BudgetExceeded {
                total_tokens: self.total_tokens,
                max_tokens: self.cfg.max_tokens_per_session,
            };
        }

        let info_gain = if self.window.is_empty() {
            1.0
        } else {
            compute_info_gain(&semantic, &self.window)
        };

        self.window.push_back(semantic);
        while self.window.len() > self.cfg.window_turns {
            self.window.pop_front();
        }

        let window_ready = self.turn_count >= self.cfg.window_turns;
        let stalled = max_similarity >= self.cfg.similarity_threshold
            || (avg_similarity >= self.cfg.similarity_threshold
                && info_gain < self.cfg.min_information_gain);

        if window_ready && stalled {
            let reason = format!(
                "CONGESTION_ABORT: No semantic progress in last {} turns (similarity={max_similarity:.3}, info_gain={info_gain:.3})",
                self.cfg.window_turns
            );
            self.tripped = Some(reason.clone());
            return TurnVerdict::LivelockDetected {
                turn: self.turn_count,
                window_turns: self.cfg.window_turns,
                avg_similarity,
                info_gain,
                reason,
            };
        }

        TurnVerdict::Allow {
            turn: self.turn_count,
            total_tokens: self.total_tokens,
            max_similarity,
            info_gain,
        }
    }

    /// Reconciles the turn's heuristic token estimate with the actual `usage.total_tokens`
    /// returned by the upstream LLM server. Trips the breaker if the real budget is exceeded.
    pub fn reconcile_usage_tokens(&mut self, estimated_for_turn: u64, actual_total_tokens: u64) {
        self.total_tokens = self
            .total_tokens
            .saturating_sub(estimated_for_turn)
            .saturating_add(actual_total_tokens);
        if self.total_tokens > self.cfg.max_tokens_per_session && self.tripped.is_none() {
            self.tripped = Some(format!(
                "CONGESTION_ABORT: Session token budget exceeded ({}/{})",
                self.total_tokens, self.cfg.max_tokens_per_session
            ));
        }
    }
}

#[derive(Clone)]
pub struct SessionRegistry {
    cfg: LivelockConfig,
    engine: Arc<dyn SimilarityEngine>,
    embedding_engine: Option<Arc<HttpEmbeddingEngine>>,
    sessions: Arc<RwLock<HashMap<String, (LivelockDetector, Instant)>>>,
}

impl SessionRegistry {
    pub fn new(cfg: LivelockConfig) -> Self {
        Self::with_engine(cfg, Arc::new(NgramCosineEngine::default()))
    }

    pub fn with_engine(cfg: LivelockConfig, engine: Arc<dyn SimilarityEngine>) -> Self {
        Self {
            cfg,
            engine,
            embedding_engine: None,
            sessions: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    pub fn with_embedding_engine(cfg: LivelockConfig, engine: Arc<HttpEmbeddingEngine>) -> Self {
        Self {
            cfg,
            engine: engine.clone(),
            embedding_engine: Some(engine),
            sessions: Arc::new(RwLock::new(HashMap::new())),
        }
    }

    fn ensure_capacity(
        guard: &mut HashMap<String, (LivelockDetector, Instant)>,
        session_id: &str,
        now: Instant,
    ) {
        if guard.contains_key(session_id) || guard.len() < MAX_SESSIONS {
            return;
        }
        guard.retain(|_, (_, last_seen)| now.duration_since(*last_seen) < SESSION_TTL);
        if guard.len() >= MAX_SESSIONS {
            if let Some(oldest_key) = guard
                .iter()
                .min_by_key(|(_, (_, last_seen))| *last_seen)
                .map(|(k, _)| k.clone())
            {
                guard.remove(&oldest_key);
            }
        }
    }

    pub fn check_turn(&self, session_id: &str, raw_message: &str) -> TurnVerdict {
        let now = Instant::now();
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        Self::ensure_capacity(&mut guard, session_id, now);
        let (detector, last_seen) = guard
            .entry(session_id.to_string())
            .or_insert_with(|| (LivelockDetector::new(self.cfg.clone()), now));
        *last_seen = now;
        detector.record_turn(raw_message, self.engine.as_ref())
    }

    /// Evaluates a turn without holding the registry write lock across async embedding I/O.
    pub async fn check_turn_async(&self, session_id: &str, raw_message: &str) -> TurnVerdict {
        let Some(embed) = &self.embedding_engine else {
            return self.check_turn(session_id, raw_message);
        };

        let semantic = extract_semantic_text(raw_message);
        let prev_window: Vec<String> = {
            let guard = self.sessions.read().unwrap_or_else(|e| e.into_inner());
            guard
                .get(session_id)
                .map(|(d, _)| d.window.iter().cloned().collect())
                .unwrap_or_default()
        };

        let (max_sim, avg_sim) = if prev_window.is_empty() {
            (0.0, 0.0)
        } else {
            let mut max_s = 0.0_f64;
            let mut sum_s = 0.0_f64;
            for prev in &prev_window {
                let s = embed.similarity_async(&semantic, prev).await;
                max_s = max_s.max(s);
                sum_s += s;
            }
            (max_s, sum_s / prev_window.len() as f64)
        };

        let now = Instant::now();
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        Self::ensure_capacity(&mut guard, session_id, now);
        let (detector, last_seen) = guard
            .entry(session_id.to_string())
            .or_insert_with(|| (LivelockDetector::new(self.cfg.clone()), now));
        *last_seen = now;
        detector.record_turn_with_scores(raw_message, semantic, max_sim, avg_sim)
    }

    pub fn record_usage_tokens(&self, session_id: &str, estimated: u64, actual: u64) {
        let mut guard = self.sessions.write().unwrap_or_else(|e| e.into_inner());
        if let Some((detector, last_seen)) = guard.get_mut(session_id) {
            *last_seen = Instant::now();
            detector.reconcile_usage_tokens(estimated, actual);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn progressing_conversation_is_allowed() {
        let engine = NgramCosineEngine::default();
        let mut det = LivelockDetector::new(LivelockConfig::new(4, 0.90, 10_000));
        let turns = [
            "List workspace files inside crates directory",
            "Inspect Cargo.toml dependencies for hyper version",
            "Compile unit tests and report failing assertions",
            "Fix missing import in proxy handler module",
            "Run clippy lint check with warnings denied",
        ];
        for msg in turns {
            assert!(
                matches!(det.record_turn(msg, &engine), TurnVerdict::Allow { .. }),
                "expected Allow for progressing turn: {msg}"
            );
        }
    }

    #[test]
    fn ping_pong_livelock_trips_detector() {
        let engine = NgramCosineEngine::default();
        let mut det = LivelockDetector::new(LivelockConfig::new(4, 0.90, 10_000));
        let a = "Agent A asks Agent B to approve patch revision 14 without changes";
        let b = "Agent B rejects patch revision 14 and asks Agent A to reconsider";
        let mut tripped = false;
        for msg in [a, b, a, b] {
            if let TurnVerdict::LivelockDetected { reason, .. } = det.record_turn(msg, &engine) {
                assert!(reason.starts_with("CONGESTION_ABORT:"));
                tripped = true;
            }
        }
        assert!(tripped, "expected ping-pong livelock to trip detector");
    }

    #[test]
    fn circuit_breaker_latches_once_tripped() {
        let engine = NgramCosineEngine::default();
        let mut det = LivelockDetector::new(LivelockConfig::new(2, 0.90, 10_000));
        let same = "retrying failed tool call with identical payload";
        let _ = det.record_turn(same, &engine);
        assert!(matches!(
            det.record_turn(same, &engine),
            TurnVerdict::LivelockDetected { .. }
        ));
        assert!(matches!(
            det.record_turn("completely new message after trip", &engine),
            TurnVerdict::LivelockDetected { .. }
        ));
    }

    #[test]
    fn budget_exceeded_trips_breaker() {
        let engine = NgramCosineEngine::default();
        let mut det = LivelockDetector::new(LivelockConfig::new(4, 0.95, 5));
        let verdict = det.record_turn("this message definitely exceeds five tokens", &engine);
        assert!(matches!(verdict, TurnVerdict::BudgetExceeded { .. }));
        assert!(det.is_tripped());
    }

    #[test]
    fn reconcile_usage_tokens_trips_real_budget() {
        let engine = NgramCosineEngine::default();
        let mut det = LivelockDetector::new(LivelockConfig::new(4, 0.95, 100));
        let msg = "short";
        let est = estimate_tokens(msg);
        assert!(matches!(det.record_turn(msg, &engine), TurnVerdict::Allow { .. }));
        det.reconcile_usage_tokens(est, 150);
        assert!(det.is_tripped());
        assert!(matches!(
            det.record_turn("another turn", &engine),
            TurnVerdict::LivelockDetected { .. }
        ));
    }
}
