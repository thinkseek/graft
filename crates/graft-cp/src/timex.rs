//! Comparison and clock helpers for [`graft_core::model::Timestamp`].
//!
//! `Timestamp` exposes a canonical UTC RFC3339Nano rendering but does not
//! implement [`Ord`]. The fixed-width key built here is lexicographically
//! ordered for every instant in the supported range, so it gives correct
//! chronological comparison without touching the crate's private fields.

use std::cmp::Ordering;
use std::sync::OnceLock;
use std::time::{SystemTime, UNIX_EPOCH};

use graft_core::model::Timestamp;

/// Current UTC instant.
#[must_use]
pub fn now() -> Timestamp {
    Timestamp::now_utc()
}

/// Unix nanoseconds since the epoch, used for generated identifiers.
#[must_use]
pub fn unix_nanos() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0)
}

/// Fixed-width, lexicographically sortable UTC key:
/// `YYYY-MM-DDTHH:MM:SS.nnnnnnnnnZ`.
#[must_use]
pub fn sort_key(t: &Timestamp) -> String {
    let raw = t.to_rfc3339_nano_utc();
    let Some(body) = raw.strip_suffix('Z') else {
        return raw;
    };
    let (base, frac) = match body.split_once('.') {
        Some((b, f)) => (b, f.to_string()),
        None => (body, String::new()),
    };
    let mut frac9 = frac;
    if frac9.len() >= 9 {
        frac9.truncate(9);
    } else {
        frac9.push_str(&"0".repeat(9 - frac9.len()));
    }
    format!("{base}.{frac9}Z")
}

/// Chronological ordering.
#[must_use]
pub fn cmp(a: &Timestamp, b: &Timestamp) -> Ordering {
    sort_key(a).cmp(&sort_key(b))
}

fn json_logs_enabled() -> bool {
    static JSON_LOGS: OnceLock<bool> = OnceLock::new();
    *JSON_LOGS.get_or_init(|| {
        std::env::var("GRAFT_LOG_FORMAT")
            .ok()
            .is_some_and(|v| v.trim().eq_ignore_ascii_case("json"))
    })
}

/// Emit one runtime log line to stderr with a whole-second UTC RFC3339 prefix:
/// `<YYYY-MM-DDTHH:MM:SSZ> <message>` (or JSON `{"ts":...,"msg":...}` when
/// `GRAFT_LOG_FORMAT=json` is set, #41). Every graftd background-loop and
/// lifecycle line goes through this so `/data/graft/logs/graftd.log` is
/// fully time-searchable across days.
pub fn log_line(message: impl std::fmt::Display) {
    let ts = now().to_rfc3339_secs_utc();
    if json_logs_enabled() {
        let line = serde_json::json!({
            "ts": ts,
            "msg": message.to_string(),
        });
        eprintln!("{line}");
    } else {
        eprintln!("{ts} {message}");
    }
}

/// True when `a` is strictly after `b` (mirrors Go `Time.After`).
#[must_use]
pub fn after(a: &Timestamp, b: &Timestamp) -> bool {
    cmp(a, b) == Ordering::Greater
}
