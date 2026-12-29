use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

static PHASE_COUNTER: AtomicU64 = AtomicU64::new(0);

fn random_phase_us(max_us: u64) -> u64 {
    if max_us == 0 {
        return 0;
    }
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    let seq = PHASE_COUNTER.fetch_add(1, Ordering::Relaxed);
    let mut z = nanos ^ seq.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    z % max_us
}

/// Computes bucket padding after adding a randomized phase offset `phase_us`
/// so hits and misses straddling a deterministic boundary do not experience
/// systematic cliff amplification.
pub fn compute_randomized_bucket_padding(
    elapsed: Duration,
    bucket_ms: u64,
    phase_us: u64,
) -> Duration {
    if bucket_ms == 0 {
        return Duration::ZERO;
    }
    let bucket_us = u128::from(bucket_ms).saturating_mul(1_000);
    let elapsed_us = elapsed.as_micros();
    let phase = u128::from(phase_us) % bucket_us;
    let shifted = elapsed_us.saturating_add(phase);
    let rem = shifted % bucket_us;
    let target_us = if shifted == 0 {
        bucket_us
    } else if rem == 0 {
        shifted
    } else {
        shifted.saturating_add(bucket_us - rem)
    };
    let pad_us = target_us.saturating_sub(elapsed_us);
    Duration::from_micros(pad_us.min(u64::MAX as u128) as u64)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TtftMeasurement {
    pub raw_ms: u64,
    pub pad_ms: u64,
    pub bucket_index: u64,
    pub bucket_overflow: bool,
}

/// Computes the sleep padding required to round `elapsed` up to the next
/// `bucket_ms` boundary. Returns `Duration::ZERO` when `bucket_ms == 0`
/// or when `elapsed` already lies on an exact bucket boundary.
pub fn compute_bucket_padding(elapsed: Duration, bucket_ms: u64) -> Duration {
    if bucket_ms == 0 {
        return Duration::ZERO;
    }

    let bucket_us = u128::from(bucket_ms).saturating_mul(1_000);
    let elapsed_us = elapsed.as_micros();

    if elapsed_us == 0 {
        return Duration::from_millis(bucket_ms);
    }

    let rem = elapsed_us % bucket_us;
    if rem == 0 {
        return Duration::ZERO;
    }

    let pad_us = bucket_us - rem;
    Duration::from_micros(pad_us.min(u64::MAX as u128) as u64)
}

/// Computes bucket alignment metadata including whether `elapsed` overflowed
/// the first TTFT bucket (signaling that `ttft_bucket_ms` should be calibrated higher).
pub fn measure_bucket(elapsed: Duration, bucket_ms: u64) -> TtftMeasurement {
    let pad = compute_bucket_padding(elapsed, bucket_ms);
    let raw_ms = elapsed.as_millis() as u64;
    let pad_ms = pad.as_millis() as u64;
    let total_ms = raw_ms.saturating_add(pad_ms);
    let (bucket_index, bucket_overflow) = match total_ms.checked_div(bucket_ms) {
        Some(idx) => (idx, elapsed > Duration::from_millis(bucket_ms)),
        None => (0, false),
    };

    TtftMeasurement {
        raw_ms,
        pad_ms,
        bucket_index,
        bucket_overflow,
    }
}

/// Sleeps until `start.elapsed()` aligns with the next `bucket_ms` boundary,
/// returning detailed bucket/overflow telemetry.
pub async fn normalize_ttft_detailed(start: Instant, bucket_ms: u64) -> TtftMeasurement {
    let elapsed = start.elapsed();
    // Randomize phase across [0, bucket_ms/2) to break deterministic boundary cliffs
    // while keeping fast hit/miss deltas (< bucket_ms/2) collapsed into the same bucket.
    let phase_us = random_phase_us(bucket_ms.saturating_mul(500));
    let pad = compute_randomized_bucket_padding(elapsed, bucket_ms, phase_us);
    if !pad.is_zero() {
        tokio::time::sleep(pad).await;
    }
    measure_bucket(elapsed, bucket_ms)
}

/// Sleeps until `start.elapsed()` aligns with the next `bucket_ms` boundary,
/// returning the computed padding duration.
pub async fn normalize_ttft(start: Instant, bucket_ms: u64) -> Duration {
    let m = normalize_ttft_detailed(start, bucket_ms).await;
    Duration::from_millis(m.pad_ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_bucket_returns_zero() {
        assert_eq!(
            compute_bucket_padding(Duration::from_millis(3), 0),
            Duration::ZERO
        );
        let m = measure_bucket(Duration::from_millis(50), 0);
        assert!(!m.bucket_overflow);
        assert_eq!(m.pad_ms, 0);
    }

    #[test]
    fn rounds_up_to_bucket_boundary() {
        assert_eq!(
            compute_bucket_padding(Duration::ZERO, 20),
            Duration::from_millis(20)
        );
        assert_eq!(
            compute_bucket_padding(Duration::from_millis(3), 20),
            Duration::from_millis(17)
        );
        assert_eq!(
            compute_bucket_padding(Duration::from_millis(14), 20),
            Duration::from_millis(6)
        );
        assert_eq!(
            compute_bucket_padding(Duration::from_millis(20), 20),
            Duration::ZERO
        );
        assert_eq!(
            compute_bucket_padding(Duration::from_millis(21), 20),
            Duration::from_millis(19)
        );
    }

    #[test]
    fn detects_bucket_overflow() {
        let within = measure_bucket(Duration::from_millis(12), 25);
        assert!(!within.bucket_overflow);
        assert_eq!(within.bucket_index, 1);

        let over = measure_bucket(Duration::from_millis(28), 25);
        assert!(over.bucket_overflow);
        assert_eq!(over.bucket_index, 2);
    }

    #[test]
    fn randomized_phase_breaks_boundary_cliff_and_collapses_fast_gap() {
        // 22ms with phase >= 3ms crosses into the 50ms bucket instead of always sitting at 25ms.
        let pad_shifted = compute_randomized_bucket_padding(Duration::from_millis(22), 25, 4_000);
        assert_eq!(pad_shifted, Duration::from_millis(28));

        // 2ms and 12ms both collapse to 25ms for any phase < 12.5ms.
        for phase_us in [0, 3_000, 9_500, 12_499] {
            let p_hit = compute_randomized_bucket_padding(Duration::from_millis(2), 25, phase_us);
            let p_miss = compute_randomized_bucket_padding(Duration::from_millis(12), 25, phase_us);
            assert_eq!(Duration::from_millis(2) + p_hit, Duration::from_millis(25));
            assert_eq!(Duration::from_millis(12) + p_miss, Duration::from_millis(25));
        }
    }
}
