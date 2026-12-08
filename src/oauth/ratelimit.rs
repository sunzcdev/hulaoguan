//! Tiny in-memory rate limiter (per IP, per bucket).
//!
//! Buckets (1MCP passes its server rate-limit config to all OAuth
//! endpoints; the SDK defaults are stricter for register, and we keep
//! them — see SPEC §2):
//! - `oauth`: 100 requests / 15 min / IP (authorize, token, revoke, consent)
//! - `register`: 20 requests / 1 h / IP (DCR)
//! - `admin_login_fail`: 5 consecutive failures / 15 min / IP+username,
//!   then 429 until the window passes.

use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

pub struct RateLimiter {
    buckets: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl RateLimiter {
    pub fn new() -> Self {
        RateLimiter {
            buckets: Mutex::new(HashMap::new()),
        }
    }

    /// Record a hit; returns false when the bucket is already over
    /// `limit` hits inside `window`.
    pub fn check(&self, key: &str, limit: usize, window: Duration) -> bool {
        let mut buckets = match self.buckets.lock() {
            Ok(b) => b,
            Err(_) => return true,
        };
        let now = Instant::now();
        let q = buckets.entry(key.to_string()).or_default();
        while let Some(front) = q.front() {
            if now.duration_since(*front) > window {
                q.pop_front();
            } else {
                break;
            }
        }
        if q.len() >= limit {
            return false;
        }
        q.push_back(now);
        true
    }

    /// Number of recorded hits for `key` inside `window` (no recording).
    pub fn count(&self, key: &str, window: Duration) -> usize {
        let mut buckets = match self.buckets.lock() {
            Ok(b) => b,
            Err(_) => return 0,
        };
        let now = Instant::now();
        let Some(q) = buckets.get_mut(key) else {
            return 0;
        };
        while let Some(front) = q.front() {
            if now.duration_since(*front) > window {
                q.pop_front();
            } else {
                break;
            }
        }
        q.len()
    }

    /// Record one hit for `key` (used for failure counting, where the
    /// check must not consume a slot on success).
    pub fn record(&self, key: &str) {
        if let Ok(mut buckets) = self.buckets.lock() {
            buckets.entry(key.to_string()).or_default().push_back(Instant::now());
        }
    }

    /// Clear all recorded hits for `key` (e.g. a successful login resets
    /// the failure count).
    pub fn clear(&self, key: &str) {
        if let Ok(mut buckets) = self.buckets.lock() {
            buckets.remove(key);
        }
    }
}

pub const OAUTH_LIMIT: usize = 100;
pub const OAUTH_WINDOW: Duration = Duration::from_secs(15 * 60);
pub const REGISTER_LIMIT: usize = 20;
pub const REGISTER_WINDOW: Duration = Duration::from_secs(60 * 60);
pub const ADMIN_LOGIN_FAIL_LIMIT: usize = 5;
pub const ADMIN_LOGIN_FAIL_WINDOW: Duration = Duration::from_secs(15 * 60);
