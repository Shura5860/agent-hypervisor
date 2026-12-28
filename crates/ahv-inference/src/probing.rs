use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

const WINDOW: Duration = Duration::from_secs(60);
const MAX_PROBE_KEYS: usize = 8_192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbingVerdict {
    Allow { count: usize, limit: u64 },
    Throttled { count: usize, limit: u64 },
}

type ProbeMap = HashMap<(String, u64), VecDeque<Instant>>;

#[derive(Clone)]
pub struct ProbingGuard {
    max_rpm: u64,
    hits: Arc<Mutex<ProbeMap>>,
}

impl ProbingGuard {
    pub fn new(max_rpm: u64) -> Self {
        Self {
            max_rpm,
            hits: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    pub fn check_and_record(&self, tenant_id: &str, prefix_fp: u64) -> ProbingVerdict {
        self.check_and_record_at(tenant_id, prefix_fp, Instant::now())
    }

    pub fn check_and_record_at(
        &self,
        tenant_id: &str,
        prefix_fp: u64,
        now: Instant,
    ) -> ProbingVerdict {
        let mut guard = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        let key = (tenant_id.to_string(), prefix_fp);
        if !guard.contains_key(&key) && guard.len() >= MAX_PROBE_KEYS {
            guard.retain(|_, q| {
                while let Some(&front) = q.front() {
                    if now.duration_since(front) >= WINDOW {
                        q.pop_front();
                    } else {
                        break;
                    }
                }
                !q.is_empty()
            });
            if guard.len() >= MAX_PROBE_KEYS {
                if let Some(oldest_key) = guard
                    .iter()
                    .min_by_key(|(_, q)| q.back().copied().unwrap_or(now))
                    .map(|(k, _)| k.clone())
                {
                    guard.remove(&oldest_key);
                }
            }
        }

        let queue = guard.entry(key).or_default();

        while let Some(&front) = queue.front() {
            if now.duration_since(front) >= WINDOW {
                queue.pop_front();
            } else {
                break;
            }
        }

        if queue.len() as u64 >= self.max_rpm {
            return ProbingVerdict::Throttled {
                count: queue.len(),
                limit: self.max_rpm,
            };
        }

        queue.push_back(now);
        ProbingVerdict::Allow {
            count: queue.len(),
            limit: self.max_rpm,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn allows_up_to_limit_then_throttles() {
        let guard = ProbingGuard::new(3);
        let t0 = Instant::now();
        assert_eq!(
            guard.check_and_record_at("t1", 42, t0),
            ProbingVerdict::Allow { count: 1, limit: 3 }
        );
        assert_eq!(
            guard.check_and_record_at("t1", 42, t0 + Duration::from_secs(1)),
            ProbingVerdict::Allow { count: 2, limit: 3 }
        );
        assert_eq!(
            guard.check_and_record_at("t1", 42, t0 + Duration::from_secs(2)),
            ProbingVerdict::Allow { count: 3, limit: 3 }
        );
        assert_eq!(
            guard.check_and_record_at("t1", 42, t0 + Duration::from_secs(3)),
            ProbingVerdict::Throttled { count: 3, limit: 3 }
        );
        // After 61 seconds both t0 and t0+1s expire, leaving t0+2s plus this call (count = 2).
        assert_eq!(
            guard.check_and_record_at("t1", 42, t0 + Duration::from_secs(61)),
            ProbingVerdict::Allow { count: 2, limit: 3 }
        );
    }

    #[test]
    fn isolates_different_tenants_and_prefixes() {
        let guard = ProbingGuard::new(1);
        let t0 = Instant::now();
        assert!(matches!(
            guard.check_and_record_at("t1", 10, t0),
            ProbingVerdict::Allow { .. }
        ));
        assert!(matches!(
            guard.check_and_record_at("t2", 10, t0),
            ProbingVerdict::Allow { .. }
        ));
        assert!(matches!(
            guard.check_and_record_at("t1", 11, t0),
            ProbingVerdict::Allow { .. }
        ));
    }
}
