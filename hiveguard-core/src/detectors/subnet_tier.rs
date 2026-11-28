//! Counters for attacks that rotate through many addresses.
//!
//! * [`SubnetTier`] — "N hits from one subnet within W, from at least M
//!   distinct addresses". Credential-stuffing and login botnets send a few
//!   attempts per address and move on to the next address of the same /24
//!   (production 2026-11: exactly 10 Basic-Auth tries per address, the next
//!   address of the /24 about two hours later), so per-address counters fire
//!   only after each address has had its tries. The `M` distinct-address
//!   minimum keeps one noisy host (handled per address anyway) from banning
//!   its neighbours.
//! * [`DistinctTier`] — "N distinct values (e.g. usernames) for one key
//!   within W, from at least M distinct addresses". Values are hashed with a
//!   per-tier random key; only `(u32 time, u64 hash, address)` is kept.
//!
//! Both keep at most `threshold × 4 + slack` entries per key, independent of
//! the attack rate, and drop idle keys in [`SubnetTier::sweep`] /
//! [`DistinctTier::sweep`]. Time resolution is one second.

use std::collections::{HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::time::Duration;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use ipnet::IpNet;

/// Hard cap of tracked keys per tier; past it a sweep that still leaves too
/// many keys forgets them all (an attacker spraying from millions of
/// subnets must not grow memory without bound).
pub const MAX_TRACKED_KEYS: usize = 200_000;

fn unix_secs(t: DateTime<Utc>) -> u32 {
    t.timestamp().clamp(0, u32::MAX as i64) as u32
}

fn cutoff(now: DateTime<Utc>, window_secs: u64) -> u32 {
    unix_secs(now).saturating_sub(window_secs.min(u32::MAX as u64) as u32)
}

/// What a [`SubnetTier`] reports when it fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SubnetFire {
    /// Hits of the subnet inside the window.
    pub count: u32,
    /// Distinct source addresses among them.
    pub distinct_ips: usize,
}

/// `threshold` hits within `window` from at least `min_distinct_ips`
/// addresses of one subnet (threshold 0 = disabled). The caller computes the
/// (truncated) subnet key, e.g. with [`super::netkey::subnet_of`].
pub struct SubnetTier {
    threshold: u32,
    min_distinct_ips: usize,
    window_secs: u64,
    ban_duration: Duration,
    hits: DashMap<IpNet, VecDeque<(u32, IpAddr)>>,
}

impl SubnetTier {
    pub fn new(
        threshold: u32,
        min_distinct_ips: usize,
        window: Duration,
        ban_duration: Duration,
    ) -> Self {
        Self {
            threshold,
            min_distinct_ips: min_distinct_ips.max(1),
            window_secs: window.as_secs().max(1),
            ban_duration,
            hits: DashMap::new(),
        }
    }

    /// A tier that never fires and keeps no state.
    pub fn disabled() -> Self {
        Self::new(0, 1, Duration::from_secs(1), Duration::from_secs(1))
    }

    /// Same thresholds, another window / ban duration.
    pub fn with_window(self, window: Duration, ban_duration: Duration) -> Self {
        Self::new(self.threshold, self.min_distinct_ips, window, ban_duration)
    }

    pub fn is_enabled(&self) -> bool {
        self.threshold > 0
    }

    pub fn threshold(&self) -> u32 {
        self.threshold
    }

    pub fn min_distinct_ips(&self) -> usize {
        self.min_distinct_ips
    }

    pub fn window(&self) -> Duration {
        Duration::from_secs(self.window_secs)
    }

    pub fn ban_duration(&self) -> Duration {
        self.ban_duration
    }

    /// Record one hit of `ip` in `subnet` at `now`. Returns the counts when
    /// the subnet reaches `threshold` hits from `min_distinct_ips` addresses
    /// inside the window; the subnet's history is then cleared.
    pub fn record(&self, subnet: IpNet, ip: IpAddr, now: DateTime<Utc>) -> Option<SubnetFire> {
        if self.threshold == 0 {
            return None;
        }
        let now_s = unix_secs(now);
        let cut = cutoff(now, self.window_secs);
        let cap = self.threshold as usize * 4 + 64;
        let mut deque = self.hits.entry(subnet).or_default();
        deque.push_back((now_s, ip));
        while deque.front().is_some_and(|(t, _)| *t < cut) || deque.len() > cap {
            deque.pop_front();
        }
        let count = deque.len();
        if count < self.threshold as usize {
            return None;
        }
        let distinct_ips = deque.iter().map(|(_, a)| *a).collect::<HashSet<_>>().len();
        if distinct_ips < self.min_distinct_ips {
            return None;
        }
        drop(deque);
        self.hits.remove(&subnet);
        Some(SubnetFire {
            count: count as u32,
            distinct_ips,
        })
    }

    /// Forget `subnet` (another tier already fired for it).
    pub fn forget(&self, subnet: &IpNet) {
        if self.threshold > 0 {
            self.hits.remove(subnet);
        }
    }

    /// Drop subnets whose newest hit is older than the window.
    pub fn sweep(&self, now: DateTime<Utc>) {
        if self.threshold == 0 {
            return;
        }
        let cut = cutoff(now, self.window_secs);
        self.hits
            .retain(|_, d| d.back().is_some_and(|(t, _)| *t >= cut));
        if self.hits.len() > MAX_TRACKED_KEYS {
            self.hits.clear();
        }
    }

    /// Number of tracked subnets (tests / introspection).
    pub fn tracked_keys(&self) -> usize {
        self.hits.len()
    }
}

/// What a [`DistinctTier`] reports when it fires.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DistinctFire {
    /// Distinct values inside the window.
    pub values: usize,
    /// Distinct source addresses that sent them.
    pub distinct_ips: usize,
}

/// `threshold` distinct values for one key within `window`, sent from at
/// least `min_distinct_ips` addresses (threshold 0 = disabled).
pub struct DistinctTier {
    threshold: u32,
    min_distinct_ips: usize,
    window_secs: u64,
    hasher: RandomState,
    /// Per key: (last seen, value hash, address), one entry per value.
    entries: DashMap<IpNet, VecDeque<(u32, u64, IpAddr)>>,
}

impl DistinctTier {
    pub fn new(threshold: u32, min_distinct_ips: usize, window: Duration) -> Self {
        Self {
            threshold,
            min_distinct_ips: min_distinct_ips.max(1),
            window_secs: window.as_secs().max(1),
            hasher: RandomState::new(),
            entries: DashMap::new(),
        }
    }

    /// A tier that never fires and keeps no state.
    pub fn disabled() -> Self {
        Self::new(0, 1, Duration::from_secs(1))
    }

    pub fn is_enabled(&self) -> bool {
        self.threshold > 0
    }

    pub fn window(&self) -> Duration {
        Duration::from_secs(self.window_secs)
    }

    /// Record `value` seen for `key` from `ip` at `now`. Returns the counts
    /// when the key reaches `threshold` distinct values from
    /// `min_distinct_ips` addresses inside the window; the key's history is
    /// then cleared.
    pub fn record(
        &self,
        key: IpNet,
        value: &str,
        ip: IpAddr,
        now: DateTime<Utc>,
    ) -> Option<DistinctFire> {
        if self.threshold == 0 {
            return None;
        }
        let hash = self.hasher.hash_one(value);
        let now_s = unix_secs(now);
        let cut = cutoff(now, self.window_secs);
        let cap = self.threshold as usize * 4 + 16;
        let mut deque = self.entries.entry(key).or_default();
        // A value seen again is refreshed, not counted twice.
        if let Some(pos) = deque.iter().position(|(_, h, _)| *h == hash) {
            deque.remove(pos);
        }
        deque.push_back((now_s, hash, ip));
        while deque.front().is_some_and(|(t, _, _)| *t < cut) || deque.len() > cap {
            deque.pop_front();
        }
        let values = deque.len();
        if values < self.threshold as usize {
            return None;
        }
        let distinct_ips = deque
            .iter()
            .map(|(_, _, a)| *a)
            .collect::<HashSet<_>>()
            .len();
        if distinct_ips < self.min_distinct_ips {
            return None;
        }
        drop(deque);
        self.entries.remove(&key);
        Some(DistinctFire {
            values,
            distinct_ips,
        })
    }

    /// Forget `key` (another tier already fired for it).
    pub fn forget(&self, key: &IpNet) {
        if self.threshold > 0 {
            self.entries.remove(key);
        }
    }

    /// Drop keys whose newest value is older than the window.
    pub fn sweep(&self, now: DateTime<Utc>) {
        if self.threshold == 0 {
            return;
        }
        let cut = cutoff(now, self.window_secs);
        self.entries
            .retain(|_, d| d.iter().any(|(t, _, _)| *t >= cut));
        if self.entries.len() > MAX_TRACKED_KEYS {
            self.entries.clear();
        }
    }

    /// Number of tracked keys (tests / introspection).
    pub fn tracked_keys(&self) -> usize {
        self.entries.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn secs(n: i64) -> chrono::Duration {
        chrono::Duration::seconds(n)
    }

    #[test]
    fn subnet_tier_needs_threshold_and_distinct_ips_in_window() {
        let tier = SubnetTier::new(5, 2, Duration::from_secs(3600), Duration::from_secs(60));
        let t0 = Utc::now();
        let s = net("100.64.9.0/24");
        // One noisy host: never fires however many hits.
        for i in 0..50 {
            assert!(tier.record(s, ip("100.64.9.1"), t0 + secs(i)).is_none());
        }
        // A second address: fires (the window holds >= 5 hits from 2 IPs).
        let fire = tier
            .record(s, ip("100.64.9.2"), t0 + secs(60))
            .expect("fires");
        assert_eq!(fire.distinct_ips, 2);
        assert!(fire.count >= 5);
        assert_eq!(tier.tracked_keys(), 0, "cleared after firing");
    }

    #[test]
    fn subnet_tier_window_expires_and_sweeps() {
        let tier = SubnetTier::new(3, 2, Duration::from_secs(100), Duration::from_secs(60));
        let t0 = Utc::now();
        let s = net("100.64.9.0/24");
        assert!(tier.record(s, ip("100.64.9.1"), t0).is_none());
        assert!(tier.record(s, ip("100.64.9.2"), t0 + secs(10)).is_none());
        // 200 s later the first two are out of the window.
        assert!(tier.record(s, ip("100.64.9.3"), t0 + secs(210)).is_none());
        tier.record(net("100.64.10.0/24"), ip("100.64.10.1"), t0);
        tier.sweep(t0 + secs(250));
        assert_eq!(tier.tracked_keys(), 1);
        let off = SubnetTier::disabled();
        assert!(!off.is_enabled());
        for _ in 0..10 {
            assert!(off.record(s, ip("100.64.9.1"), t0).is_none());
        }
        assert_eq!(off.tracked_keys(), 0);
    }

    #[test]
    fn subnet_tier_memory_is_bounded() {
        let tier = SubnetTier::new(
            10,
            1000,
            Duration::from_secs(86_400),
            Duration::from_secs(60),
        );
        let t0 = Utc::now();
        let s = net("100.64.9.0/24");
        for i in 0..10_000 {
            tier.record(s, ip("100.64.9.1"), t0 + secs(i));
        }
        assert!(tier.hits.get(&s).unwrap().len() <= 10 * 4 + 64);
    }

    #[test]
    fn distinct_tier_counts_each_value_once() {
        let tier = DistinctTier::new(3, 1, Duration::from_secs(600));
        let t0 = Utc::now();
        let k = net("100.64.9.7/32");
        let a = ip("100.64.9.7");
        // The same username over and over is one value.
        for i in 0..20 {
            assert!(tier.record(k, "admin", a, t0 + secs(i)).is_none());
        }
        assert!(tier.record(k, "root", a, t0 + secs(21)).is_none());
        let fire = tier
            .record(k, "test", a, t0 + secs(22))
            .expect("3 distinct");
        assert_eq!(
            fire,
            DistinctFire {
                values: 3,
                distinct_ips: 1
            }
        );
        assert_eq!(tier.tracked_keys(), 0);
    }

    #[test]
    fn distinct_tier_window_min_ips_and_sweep() {
        let tier = DistinctTier::new(3, 2, Duration::from_secs(600));
        let t0 = Utc::now();
        let k = net("100.64.9.0/24");
        // Three users from one address: below the 2-address minimum.
        for (i, u) in ["a", "b", "c", "d"].iter().enumerate() {
            assert!(tier
                .record(k, u, ip("100.64.9.1"), t0 + secs(i as i64))
                .is_none());
        }
        assert!(tier
            .record(k, "e", ip("100.64.9.2"), t0 + secs(5))
            .is_some());
        // Values older than the window are dropped.
        assert!(tier.record(k, "x", ip("100.64.9.1"), t0).is_none());
        assert!(tier
            .record(k, "y", ip("100.64.9.2"), t0 + secs(700))
            .is_none());
        assert!(tier
            .record(k, "z", ip("100.64.9.3"), t0 + secs(1400))
            .is_none());
        tier.sweep(t0 + secs(3000));
        assert_eq!(tier.tracked_keys(), 0);
        let off = DistinctTier::disabled();
        assert!(off.record(k, "a", ip("100.64.9.1"), t0).is_none());
        assert_eq!(off.tracked_keys(), 0);
    }
}
