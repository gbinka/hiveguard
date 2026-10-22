//! Compact per-key "N hits within W seconds" counter.
//!
//! Detectors that need a long window (24 h for slow brute force) cannot keep
//! a `VecDeque<DateTime<Utc>>` of every hit per IP: at 16 bytes per timestamp
//! and an unbounded deque, a busy host would hold days of history. A
//! [`RateTier`] keeps, per key, only the **last `threshold` hit times** as
//! `u32` Unix seconds: that is exactly enough to answer "were there at least
//! `threshold` hits in the last `window` seconds?" (the oldest kept hit is the
//! `threshold`-th most recent one). Memory per tracked key is therefore at
//! most `threshold × 4` bytes plus the map/deque overhead, independent of the
//! attack rate, and keys whose newest hit left the window are dropped by
//! [`RateTier::sweep`].
//!
//! Time resolution is one second, which is plenty for windows of minutes to
//! days. Timestamps before 1970 or after 2106 are clamped.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::Duration;

use chrono::{DateTime, Utc};
use dashmap::DashMap;

/// Human-readable window for signal reasons (`24h`, `10m`, `90s`).
pub fn fmt_window(window: Duration) -> String {
    let s = window.as_secs();
    if s >= 3600 && s.is_multiple_of(3600) {
        format!("{}h", s / 3600)
    } else if s >= 60 && s.is_multiple_of(60) {
        format!("{}m", s / 60)
    } else {
        format!("{s}s")
    }
}

/// One rate tier: `threshold` hits within `window` (threshold 0 = disabled).
pub struct RateTier {
    threshold: u32,
    window_secs: u64,
    ban_duration: Duration,
    hits: DashMap<IpAddr, VecDeque<u32>>,
}

fn unix_secs(t: DateTime<Utc>) -> u32 {
    t.timestamp().clamp(0, u32::MAX as i64) as u32
}

impl RateTier {
    pub fn new(threshold: u32, window: Duration, ban_duration: Duration) -> Self {
        Self {
            threshold,
            window_secs: window.as_secs().max(1),
            ban_duration,
            hits: DashMap::new(),
        }
    }

    /// A tier that never fires and keeps no state.
    pub fn disabled() -> Self {
        Self::new(0, Duration::from_secs(1), Duration::from_secs(1))
    }

    pub fn is_enabled(&self) -> bool {
        self.threshold > 0
    }

    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    pub fn window(&self) -> Duration {
        Duration::from_secs(self.window_secs)
    }

    pub fn ban_duration(&self) -> Duration {
        self.ban_duration
    }

    /// Record one hit for `key` at `now`. Returns `Some(count)` when the
    /// tier fires (at least `threshold` hits inside the window); the key's
    /// history is then cleared so the next firing needs `threshold` new hits.
    pub fn record(&self, key: IpAddr, now: DateTime<Utc>) -> Option<u32> {
        if self.threshold == 0 {
            return None;
        }
        let now_s = unix_secs(now);
        let cutoff = now_s.saturating_sub(self.window_secs.min(u32::MAX as u64) as u32);
        let mut deque = self.hits.entry(key).or_default();
        deque.push_back(now_s);
        while deque.len() > self.threshold as usize || deque.front().is_some_and(|t| *t < cutoff) {
            deque.pop_front();
        }
        if deque.len() < self.threshold as usize {
            return None;
        }
        let count = deque.len() as u32;
        drop(deque);
        self.hits.remove(&key);
        Some(count)
    }

    /// Forget `key` (another tier already fired for it).
    pub fn forget(&self, key: &IpAddr) {
        if self.threshold > 0 {
            self.hits.remove(key);
        }
    }

    /// Drop keys whose newest hit is older than the window.
    pub fn sweep(&self, now: DateTime<Utc>) {
        if self.threshold == 0 {
            return;
        }
        let cutoff = unix_secs(now).saturating_sub(self.window_secs.min(u32::MAX as u64) as u32);
        self.hits
            .retain(|_, d| d.back().is_some_and(|t| *t >= cutoff));
    }

    /// Number of tracked keys (tests / introspection).
    pub fn tracked_keys(&self) -> usize {
        self.hits.len()
    }

    /// Hits currently held for `key` (at most `threshold - 1`).
    pub fn held(&self, key: &IpAddr) -> usize {
        self.hits.get(key).map_or(0, |d| d.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn window_formatting() {
        assert_eq!(fmt_window(Duration::from_secs(86_400)), "24h");
        assert_eq!(fmt_window(Duration::from_secs(600)), "10m");
        assert_eq!(fmt_window(Duration::from_secs(90)), "90s");
    }

    #[test]
    fn fires_at_threshold_inside_window_and_resets() {
        let tier = RateTier::new(3, Duration::from_secs(100), Duration::from_secs(60));
        let t0 = Utc::now();
        let a = ip("100.64.0.1");
        assert!(tier.record(a, t0).is_none());
        assert!(tier.record(a, t0 + chrono::Duration::seconds(50)).is_none());
        assert_eq!(tier.record(a, t0 + chrono::Duration::seconds(99)), Some(3));
        assert_eq!(tier.held(&a), 0, "cleared after firing");
        assert!(tier
            .record(a, t0 + chrono::Duration::seconds(100))
            .is_none());
    }

    #[test]
    fn hits_older_than_window_do_not_count() {
        let tier = RateTier::new(3, Duration::from_secs(100), Duration::from_secs(60));
        let t0 = Utc::now();
        let a = ip("100.64.0.1");
        for i in 0..10 {
            // One hit every 60 s: at most 2 inside any 100 s window.
            assert!(tier
                .record(a, t0 + chrono::Duration::seconds(i * 60))
                .is_none());
        }
    }

    #[test]
    fn memory_is_bounded_by_threshold() {
        let tier = RateTier::new(5, Duration::from_secs(10), Duration::from_secs(60));
        let t0 = Utc::now();
        let a = ip("100.64.0.1");
        for i in 0..1000 {
            // 1 hit / 20 s never fires but must not accumulate.
            tier.record(a, t0 + chrono::Duration::seconds(i * 20));
            assert!(tier.held(&a) <= 4);
        }
    }

    #[test]
    fn sweep_drops_idle_keys_and_disabled_tier_is_inert() {
        let tier = RateTier::new(5, Duration::from_secs(10), Duration::from_secs(60));
        let t0 = Utc::now();
        tier.record(ip("100.64.0.1"), t0);
        tier.record(ip("100.64.0.2"), t0 + chrono::Duration::seconds(30));
        tier.sweep(t0 + chrono::Duration::seconds(35));
        assert_eq!(tier.tracked_keys(), 1);

        let off = RateTier::disabled();
        assert!(!off.is_enabled());
        for _ in 0..100 {
            assert!(off.record(ip("100.64.0.1"), t0).is_none());
        }
        assert_eq!(off.tracked_keys(), 0);
    }
}
