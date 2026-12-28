pub mod prefix;
pub mod probing;
pub mod proxy;
pub mod ttft;

pub use prefix::{derive_tenant_prefix, extract_prefix_fingerprint, inject_tenant_prefix};
pub use probing::{ProbingGuard, ProbingVerdict};
pub use proxy::{KvGuardConfig, KvGuardProxyServer};
pub use ttft::{TtftMeasurement, compute_bucket_padding, measure_bucket, normalize_ttft, normalize_ttft_detailed};
