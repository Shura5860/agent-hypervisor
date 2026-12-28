use serde::{Deserialize, Serialize};

use crate::session::SessionId;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum TelemetryEvent {
    SessionStarted {
        session_id: SessionId,
        name: String,
        tenant_id: String,
    },
    ProcessSpawned {
        session_id: SessionId,
        pid: u32,
        ppid: u32,
    },
    ProcessExited {
        session_id: SessionId,
        pid: u32,
        exit_code: i32,
    },
    OomChildKilled {
        session_id: SessionId,
        pid: u32,
        rss_bytes: u64,
    },
    TrackerDegraded {
        session_id: SessionId,
        from: String,
        to: String,
        reason: String,
    },
}
