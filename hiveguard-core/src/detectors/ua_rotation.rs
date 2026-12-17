//! User-Agent rotation detector (`detector.ua_rotation`).
//!
//! Scrapers that sit behind a block of addresses often send a *different*
//! User-Agent with almost every request, so that per-UA detectors
//! (`campaign`, `distributed_scan`'s `(vhost, UA)` groups) never see two
//! requests with one fingerprint. Real
//! clients do the opposite: one browser sends many requests (page, assets,
//! XHR) with one User-Agent, and modern browsers report frozen, shared
//! UA strings, so even a busy NAT or a mobile-carrier /24 yields few distinct
//! strings per request.
//!
//! The detector therefore counts, per source key, the requests and the
//! distinct User-Agents of a sliding window and fires when *both* the number
//! of distinct UAs and the share `distinct UAs / requests` are high:
//!
//! * **address level** — the source address (IPv4 /32, IPv6 `ipv6_prefix`,
//!   default /64): `ip_min_user_agents` distinct UAs and a share of at least
//!   `ip_min_ratio`; bans that key.
//! * **subnet level** — the /`subnet_v4_prefix` (default /24) or
//!   /`subnet_v6_prefix` (default /48): `subnet_min_user_agents` distinct UAs
//!   from at least `subnet_min_addresses` addresses and a share of at least
//!   `subnet_min_ratio`; bans the subnet. This catches the slow form (each
//!   address a few requests an hour, the block as a whole tens).
//!
//! The window is kept as two generations of `window_secs` each (the current
//! and the previous one), so what is counted spans between one and two
//! windows. Per key at most `max_tracked_user_agents` UA hashes (and as many
//! member hashes) are remembered per generation; the maps hold at most
//! `max_keys` entries each and evict the least recently seen entry of a
//! sample when full (a flood of new keys cannot blind the detector for the
//! keys that matter, and memory stays bounded).
//!
//! After a key fires it is quiet for `window_secs` (one signal per window;
//! the ban stops the traffic anyway). The whitelist is applied by the
//! scoring engine, so a subnet that contains a whitelisted address is never
//! banned.

use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, HashSet};
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::Deserialize;

use crate::detector::Detector;
use crate::detectors::netkey::{
    source_key, subnet_of, validate_ipv6_prefix, validate_v4_subnet_prefix,
};
use crate::models::{Action, DetectionSignal, EventType, NormalizedEvent};

/// Name in `DetectionSignal::detector_name` / ban sources.
pub const DETECTOR_NAME: &str = "ua_rotation";

/// Sweep stale keys every this many processed events.
const SWEEP_EVERY: u64 = 4096;
/// Entries inspected when a full map has to evict one.
const EVICT_SAMPLE: usize = 64;

/// Tunables of [`UaRotationDetector`]. Field names and units are the plugin's
/// config keys (`detector.ua_rotation`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UaRotationConfig {
    /// Length of one window generation (seconds).
    pub window_secs: u64,
    /// Address level: distinct User-Agents needed (0 = address level off).
    pub ip_min_user_agents: usize,
    /// Address level: minimum `distinct UAs / requests`.
    pub ip_min_ratio: f64,
    /// Subnet level: distinct User-Agents needed (0 = subnet level off).
    pub subnet_min_user_agents: usize,
    /// Subnet level: distinct source addresses needed.
    pub subnet_min_addresses: usize,
    /// Subnet level: minimum `distinct UAs / requests`.
    pub subnet_min_ratio: f64,
    /// IPv4 subnet prefix (16..=32).
    pub subnet_v4_prefix: u8,
    /// IPv6 subnet prefix (48..=128).
    pub subnet_v6_prefix: u8,
    /// IPv6 address-level key (0 = per address, else 48..=128).
    pub ipv6_prefix: u8,
    /// Ban for an address-level hit.
    pub ban_duration_secs: u64,
    /// Ban for a subnet-level hit.
    pub subnet_ban_duration_secs: u64,
    /// Signal severity (the scoring engine multiplies by confidence 0.8).
    pub severity: u8,
    /// Case-insensitive User-Agent substrings never counted.
    pub ignore_user_agents: Vec<String>,
    /// Exact vhosts never counted.
    pub ignore_vhosts: Vec<String>,
    /// Max keys per level.
    pub max_keys: usize,
    /// Max UA (and member) hashes remembered per key and generation.
    pub max_tracked_user_agents: usize,
}

impl Default for UaRotationConfig {
    fn default() -> Self {
        Self {
            window_secs: 3600,
            ip_min_user_agents: 15,
            ip_min_ratio: 0.4,
            subnet_min_user_agents: 20,
            subnet_min_addresses: 3,
            subnet_min_ratio: 0.3,
            subnet_v4_prefix: 24,
            subnet_v6_prefix: 48,
            ipv6_prefix: 64,
            ban_duration_secs: 21_600,
            subnet_ban_duration_secs: 21_600,
            severity: 150,
            ignore_user_agents: Vec::new(),
            ignore_vhosts: Vec::new(),
            max_keys: 50_000,
            max_tracked_user_agents: 128,
        }
    }
}

impl UaRotationConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(60..=86_400).contains(&self.window_secs) {
            return Err(format!("window_secs must be in 60..=86400, got {}", self.window_secs));
        }
        if self.ip_min_user_agents == 0 && self.subnet_min_user_agents == 0 {
            return Err("ip_min_user_agents and subnet_min_user_agents are both 0 (detector would never fire)".into());
        }
        for (k, v) in [("ip_min_ratio", self.ip_min_ratio), ("subnet_min_ratio", self.subnet_min_ratio)] {
            if !(v > 0.0 && v <= 1.0) {
                return Err(format!("{k} must be in (0, 1], got {v}"));
            }
        }
        for (k, v) in [
            ("ip_min_user_agents", self.ip_min_user_agents),
            ("subnet_min_user_agents", self.subnet_min_user_agents),
        ] {
            if v == 1 {
                return Err(format!("{k} must be 0 (off) or >= 2"));
            }
            if v > self.max_tracked_user_agents {
                return Err(format!(
                    "{k} ({v}) exceeds max_tracked_user_agents ({})",
                    self.max_tracked_user_agents
                ));
            }
        }
        if self.subnet_min_user_agents > 0
            && !(1..=self.max_tracked_user_agents).contains(&self.subnet_min_addresses)
        {
            return Err(format!(
                "subnet_min_addresses must be in 1..=max_tracked_user_agents, got {}",
                self.subnet_min_addresses
            ));
        }
        if self.subnet_v4_prefix == 0 {
            return Err("subnet_v4_prefix must be 16..=32".into());
        }
        validate_v4_subnet_prefix("subnet_v4_prefix", self.subnet_v4_prefix)?;
        if self.subnet_v6_prefix == 0 {
            return Err("subnet_v6_prefix must be 48..=128".into());
        }
        validate_ipv6_prefix("subnet_v6_prefix", self.subnet_v6_prefix)?;
        validate_ipv6_prefix("ipv6_prefix", self.ipv6_prefix)?;
        if self.ban_duration_secs == 0 || self.subnet_ban_duration_secs == 0 {
            return Err("ban durations must be >= 1".into());
        }
        if self.severity == 0 {
            return Err("severity must be >= 1".into());
        }
        if !(1..=10_000_000).contains(&self.max_keys) {
            return Err("max_keys must be in 1..=10000000".into());
        }
        if !(2..=4096).contains(&self.max_tracked_user_agents) {
            return Err("max_tracked_user_agents must be in 2..=4096".into());
        }
        Ok(())
    }
}

/// One window generation of a key.
struct Gen {
    start: DateTime<Utc>,
    requests: u64,
    uas: HashSet<u64>,
    members: HashSet<u64>,
}

impl Gen {
    fn new(start: DateTime<Utc>) -> Self {
        Self { start, requests: 0, uas: HashSet::new(), members: HashSet::new() }
    }
}

struct KeyState {
    cur: Gen,
    prev: Option<Gen>,
    last_seen: DateTime<Utc>,
    quiet_until: Option<DateTime<Utc>>,
}

/// Counts over both generations.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Tally {
    pub requests: u64,
    pub user_agents: usize,
    pub members: usize,
}

impl KeyState {
    fn new(ts: DateTime<Utc>) -> Self {
        Self { cur: Gen::new(ts), prev: None, last_seen: ts, quiet_until: None }
    }

    fn roll(&mut self, ts: DateTime<Utc>, window: chrono::Duration) {
        if ts - self.cur.start < window {
            return;
        }
        let fresh = Gen::new(ts);
        let old = std::mem::replace(&mut self.cur, fresh);
        // The old generation still overlaps [ts - window, ts) only if it
        // started less than two windows ago.
        self.prev = (ts - old.start < window * 2).then_some(old);
    }

    fn add(&mut self, ua: u64, member: Option<u64>, cap: usize) {
        self.cur.requests += 1;
        if self.cur.uas.len() < cap {
            self.cur.uas.insert(ua);
        }
        if let Some(m) = member {
            if self.cur.members.len() < cap {
                self.cur.members.insert(m);
            }
        }
    }

    fn tally(&self) -> Tally {
        let union = |a: &HashSet<u64>, b: Option<&HashSet<u64>>| {
            a.len() + b.map_or(0, |b| b.iter().filter(|x| !a.contains(x)).count())
        };
        let prev = self.prev.as_ref();
        Tally {
            requests: self.cur.requests + prev.map_or(0, |p| p.requests),
            user_agents: union(&self.cur.uas, prev.map(|p| &p.uas)),
            members: union(&self.cur.members, prev.map(|p| &p.members)),
        }
    }
}

#[derive(Default)]
struct Maps {
    ips: HashMap<IpNet, KeyState>,
    subnets: HashMap<IpNet, KeyState>,
}

/// Counters for metrics / tests.
#[derive(Debug, Default)]
pub struct UaRotationStats {
    pub events: AtomicU64,
    pub ip_signals: AtomicU64,
    pub subnet_signals: AtomicU64,
    pub evictions: AtomicU64,
}

pub struct UaRotationDetector {
    cfg: UaRotationConfig,
    window: chrono::Duration,
    ignore_lower: Vec<String>,
    maps: Mutex<Maps>,
    pub stats: UaRotationStats,
}

fn hash_of<T: Hash + ?Sized>(v: &T) -> u64 {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

fn fmt_secs(s: u64) -> String {
    if s % 3600 == 0 {
        format!("{}h", s / 3600)
    } else if s % 60 == 0 {
        format!("{}m", s / 60)
    } else {
        format!("{s}s")
    }
}

impl UaRotationDetector {
    pub fn new() -> Self {
        Self::with_config(UaRotationConfig::default()).expect("default config is valid")
    }

    pub fn with_config(cfg: UaRotationConfig) -> Result<Self, String> {
        cfg.validate()?;
        Ok(Self {
            window: chrono::Duration::seconds(cfg.window_secs as i64),
            ignore_lower: cfg
                .ignore_user_agents
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            cfg,
            maps: Mutex::new(Maps::default()),
            stats: UaRotationStats::default(),
        })
    }

    pub fn config(&self) -> &UaRotationConfig {
        &self.cfg
    }

    /// Current tally of a key (`/32`, `/64`, `/24`, …) — for tests and tools.
    pub fn tally(&self, key: &IpNet) -> Option<Tally> {
        let maps = self.maps.lock().unwrap_or_else(|e| e.into_inner());
        maps.ips.get(key).or_else(|| maps.subnets.get(key)).map(KeyState::tally)
    }

    /// Number of tracked keys (address level, subnet level).
    pub fn key_counts(&self) -> (usize, usize) {
        let maps = self.maps.lock().unwrap_or_else(|e| e.into_inner());
        (maps.ips.len(), maps.subnets.len())
    }

    fn sweep(map: &mut HashMap<IpNet, KeyState>, now: DateTime<Utc>, stale: chrono::Duration) {
        map.retain(|_, s| now - s.last_seen < stale);
    }

    /// Make room for one new key in a full map: sweep stale keys, else evict
    /// the least recently seen of a sample.
    fn make_room(&self, map: &mut HashMap<IpNet, KeyState>, now: DateTime<Utc>) {
        if map.len() < self.cfg.max_keys {
            return;
        }
        Self::sweep(map, now, self.window * 2);
        if map.len() < self.cfg.max_keys {
            return;
        }
        let victim = map
            .iter()
            .take(EVICT_SAMPLE)
            .min_by_key(|(_, s)| s.last_seen)
            .map(|(k, _)| *k);
        if let Some(k) = victim {
            map.remove(&k);
            self.stats.evictions.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Update one key; returns its tally when it is not in its quiet period.
    fn bump(
        &self,
        map: &mut HashMap<IpNet, KeyState>,
        key: IpNet,
        ts: DateTime<Utc>,
        ua: u64,
        member: Option<u64>,
    ) -> Option<Tally> {
        if !map.contains_key(&key) {
            self.make_room(map, ts);
        }
        let st = map.entry(key).or_insert_with(|| KeyState::new(ts));
        st.roll(ts, self.window);
        st.add(ua, member, self.cfg.max_tracked_user_agents);
        if ts > st.last_seen {
            st.last_seen = ts;
        }
        if st.quiet_until.is_some_and(|q| ts < q) {
            return None;
        }
        Some(st.tally())
    }

    fn quiet(&self, map: &mut HashMap<IpNet, KeyState>, key: &IpNet, ts: DateTime<Utc>) {
        if let Some(st) = map.get_mut(key) {
            st.quiet_until = Some(ts + self.window);
        }
    }

    fn signal(&self, target: IpNet, t: Tally, ts: DateTime<Utc>, subnet: bool) -> DetectionSignal {
        let ban = if subnet { self.cfg.subnet_ban_duration_secs } else { self.cfg.ban_duration_secs };
        let level = if subnet { "subnet" } else { "address" };
        let members = if subnet { format!(" ({} addresses)", t.members) } else { String::new() };
        let reason = format!(
            "User-Agent rotation ({level}): {} distinct User-Agents in {} requests from {target}{members} within {}-{}, ban {}",
            t.user_agents,
            t.requests,
            fmt_secs(self.cfg.window_secs),
            fmt_secs(self.cfg.window_secs * 2),
            fmt_secs(ban),
        );
        let evidence = format!(
            "{target}:{DETECTOR_NAME}:{level}:{}:{}:{}",
            t.user_agents,
            t.requests,
            ts.timestamp() / 60
        );
        DetectionSignal {
            source_ip: target,
            severity: self.cfg.severity,
            confidence: 0.8,
            reason,
            evidence_hash: *blake3::hash(evidence.as_bytes()).as_bytes(),
            suggested_action: Action::Ban(Duration::from_secs(ban)),
            detector_name: DETECTOR_NAME.into(),
            timestamp: ts,
        }
    }

    fn ignored(&self, event: &NormalizedEvent, ua: &str) -> bool {
        if !self.cfg.ignore_vhosts.is_empty() {
            if let Some(v) = event.metadata.get("vhost") {
                if self.cfg.ignore_vhosts.iter().any(|x| x.eq_ignore_ascii_case(v)) {
                    return true;
                }
            }
        }
        if !self.ignore_lower.is_empty() {
            let lower = ua.to_ascii_lowercase();
            if self.ignore_lower.iter().any(|p| lower.contains(p.as_str())) {
                return true;
            }
        }
        false
    }
}

impl Default for UaRotationDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for UaRotationDetector {
    fn name(&self) -> &str {
        DETECTOR_NAME
    }

    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        match event.event_type {
            EventType::HttpRequest | EventType::Http4xx | EventType::Http5xx => {}
            _ => return None,
        }
        let ua = event
            .metadata
            .get("user_agent")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && *s != "-")
            .unwrap_or("");
        if self.ignored(event, ua) {
            return None;
        }
        let ts = event.timestamp;
        let n = self.stats.events.fetch_add(1, Ordering::Relaxed);
        let ua_h = hash_of(ua);
        let ip: IpAddr = event.source_ip;
        let cfg = &self.cfg;

        let mut maps = self.maps.lock().unwrap_or_else(|e| e.into_inner());
        if n % SWEEP_EVERY == SWEEP_EVERY - 1 {
            let stale = self.window * 2;
            Self::sweep(&mut maps.ips, ts, stale);
            Self::sweep(&mut maps.subnets, ts, stale);
        }

        // Subnet first: a subnet ban covers the address as well.
        if cfg.subnet_min_user_agents > 0 {
            if let Some(subnet) = subnet_of(ip, cfg.subnet_v4_prefix, cfg.subnet_v6_prefix) {
                let member = hash_of(&source_key(ip, cfg.ipv6_prefix));
                if let Some(t) = self.bump(&mut maps.subnets, subnet, ts, ua_h, Some(member)) {
                    if t.user_agents >= cfg.subnet_min_user_agents
                        && t.members >= cfg.subnet_min_addresses
                        && t.user_agents as f64 >= cfg.subnet_min_ratio * t.requests as f64
                    {
                        self.quiet(&mut maps.subnets, &subnet, ts);
                        self.stats.subnet_signals.fetch_add(1, Ordering::Relaxed);
                        return Some(self.signal(subnet, t, ts, true));
                    }
                }
            }
        }

        if cfg.ip_min_user_agents > 0 {
            let key = source_key(ip, cfg.ipv6_prefix);
            if let Some(t) = self.bump(&mut maps.ips, key, ts, ua_h, None) {
                if t.user_agents >= cfg.ip_min_user_agents
                    && t.user_agents as f64 >= cfg.ip_min_ratio * t.requests as f64
                {
                    self.quiet(&mut maps.ips, &key, ts);
                    self.stats.ip_signals.fetch_add(1, Ordering::Relaxed);
                    return Some(self.signal(key, t, ts, false));
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap as Map;

    fn ev(ip: &str, ua: &str, ts: DateTime<Utc>) -> NormalizedEvent {
        let mut metadata = Map::new();
        metadata.insert("path".to_string(), "/catalog/item".to_string());
        metadata.insert("status_code".to_string(), "200".to_string());
        metadata.insert("user_agent".to_string(), ua.to_string());
        metadata.insert("vhost".to_string(), "shop.example".to_string());
        NormalizedEvent {
            timestamp: ts,
            source_ip: ip.parse().unwrap(),
            event_type: EventType::HttpRequest,
            source_name: "nginx".into(),
            raw_line: String::new(),
            metadata,
        }
    }

    fn chrome(v: u32) -> String {
        format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.{}.0 Safari/537.36",
            v * 7 % 1000
        )
    }

    fn t0() -> DateTime<Utc> {
        DateTime::from_timestamp(1_766_000_000, 0).unwrap()
    }

    fn secs(n: i64) -> chrono::Duration {
        chrono::Duration::seconds(n)
    }

    #[test]
    fn default_config_is_valid() {
        UaRotationConfig::default().validate().unwrap();
    }

    #[test]
    fn rejects_bad_config() {
        let bad = [
            UaRotationConfig { window_secs: 10, ..Default::default() },
            UaRotationConfig { ip_min_user_agents: 0, subnet_min_user_agents: 0, ..Default::default() },
            UaRotationConfig { ip_min_ratio: 0.0, ..Default::default() },
            UaRotationConfig { subnet_min_ratio: 1.5, ..Default::default() },
            UaRotationConfig { ip_min_user_agents: 1, ..Default::default() },
            UaRotationConfig { subnet_min_user_agents: 500, ..Default::default() },
            UaRotationConfig { subnet_v4_prefix: 8, ..Default::default() },
            UaRotationConfig { subnet_v6_prefix: 32, ..Default::default() },
            UaRotationConfig { ipv6_prefix: 40, ..Default::default() },
            UaRotationConfig { ban_duration_secs: 0, ..Default::default() },
            UaRotationConfig { max_keys: 0, ..Default::default() },
            UaRotationConfig { subnet_min_addresses: 0, ..Default::default() },
        ];
        for c in bad {
            assert!(c.validate().is_err(), "{c:?}");
        }
    }

    /// The slow scraper pattern: ~20 addresses of one /24, each a few
    /// requests an hour, nearly every request with a new User-Agent.
    #[test]
    fn slow_subnet_rotation_bans_the_subnet() {
        let d = UaRotationDetector::new();
        let mut fired = None;
        for i in 0..60u32 {
            let ip = format!("203.0.113.{}", 10 + i % 20);
            let ts = t0() + secs(i as i64 * 60);
            if let Some(s) = d.process(&ev(&ip, &chrome(100 + i), ts)) {
                fired = Some((i, s));
                break;
            }
        }
        let (i, s) = fired.expect("subnet fires");
        assert_eq!(i, 19, "fires at the 20th distinct UA");
        assert_eq!(s.source_ip, "203.0.113.0/24".parse::<IpNet>().unwrap());
        assert_eq!(s.detector_name, "ua_rotation");
        assert_eq!(s.suggested_action, Action::Ban(Duration::from_secs(21_600)));
        assert!(s.severity as f32 * s.confidence >= 100.0, "bans on its own");
        assert!(s.reason.contains("20 distinct User-Agents in 20 requests"), "{}", s.reason);
    }

    /// One address rotating fast fires at address level (its /24 has only one
    /// member, so the subnet level stays silent).
    #[test]
    fn single_address_rotation_bans_the_address() {
        let d = UaRotationDetector::new();
        let mut out = vec![];
        for i in 0..30u32 {
            if let Some(s) = d.process(&ev("198.51.100.7", &chrome(100 + i), t0() + secs(i as i64 * 30))) {
                out.push(s);
            }
        }
        assert_eq!(out.len(), 1, "one signal per window");
        assert_eq!(out[0].source_ip, "198.51.100.7/32".parse::<IpNet>().unwrap());
        assert!(out[0].reason.contains("(address)"));
    }

    /// A busy NAT / carrier block: many real users, each browsing several
    /// pages with one (often identical, frozen) User-Agent.
    #[test]
    fn many_real_users_behind_one_subnet_do_not_fire() {
        let d = UaRotationDetector::new();
        let mut t = t0();
        for user in 0..60u32 {
            let ip = format!("192.0.2.{}", user % 30);
            // 40 users share 8 frozen strings, 20 have their own.
            let ua = if user < 40 { chrome(150 + user % 8) } else { chrome(300 + user) };
            for _ in 0..6 {
                t += secs(5);
                assert!(d.process(&ev(&ip, &ua, t)).is_none());
            }
        }
        let tally = d.tally(&"192.0.2.0/24".parse().unwrap()).unwrap();
        assert_eq!(tally.requests, 360);
        assert_eq!(tally.user_agents, 28);
    }

    /// The share guard alone: many distinct UAs but many more requests.
    #[test]
    fn low_share_does_not_fire() {
        let d = UaRotationDetector::new();
        for i in 0..400u32 {
            // each UA used for ten consecutive requests: 40 UAs, share 0.1
            let ua = chrome(100 + (i / 10) % 40);
            assert!(d.process(&ev("192.0.2.9", &ua, t0() + secs(i as i64 * 5))).is_none());
        }
    }

    #[test]
    fn subnet_needs_several_addresses() {
        let cfg = UaRotationConfig { ip_min_user_agents: 0, ..Default::default() };
        let d = UaRotationDetector::with_config(cfg).unwrap();
        for i in 0..40u32 {
            let ip = format!("203.0.113.{}", 1 + i % 2);
            assert!(d.process(&ev(&ip, &chrome(100 + i), t0() + secs(i as i64))).is_none());
        }
    }

    #[test]
    fn old_generations_expire() {
        let d = UaRotationDetector::new();
        // 14 distinct UAs, then a pause of two windows, then 14 more: never 15
        // within the counted span.
        for i in 0..14u32 {
            assert!(d.process(&ev("198.51.100.8", &chrome(100 + i), t0() + secs(i as i64))).is_none());
        }
        let later = t0() + secs(2 * 3600 + 10);
        for i in 0..14u32 {
            assert!(d
                .process(&ev("198.51.100.8", &chrome(200 + i), later + secs(i as i64)))
                .is_none());
        }
        // Within one window + previous generation they add up.
        let d = UaRotationDetector::new();
        for i in 0..14u32 {
            assert!(d.process(&ev("198.51.100.9", &chrome(100 + i), t0() + secs(i as i64))).is_none());
        }
        let next = t0() + secs(3600 + 60);
        assert!(d.process(&ev("198.51.100.9", &chrome(999), next)).is_some());
    }

    #[test]
    fn quiet_after_firing_then_fires_again() {
        let d = UaRotationDetector::new();
        let mut hits = vec![];
        for i in 0..400u32 {
            let ts = t0() + secs(i as i64 * 30); // 200 min
            if let Some(s) = d.process(&ev("198.51.100.10", &chrome(100 + i), ts)) {
                hits.push(s.timestamp);
            }
        }
        assert!(hits.len() >= 2, "{hits:?}");
        assert!(hits[1] - hits[0] >= secs(3600));
    }

    #[test]
    fn ignore_lists_and_non_http_events() {
        let cfg = UaRotationConfig {
            ignore_user_agents: vec!["MyMonitor".into()],
            ignore_vhosts: vec!["SHOP.example".into()],
            ..Default::default()
        };
        let d = UaRotationDetector::with_config(cfg).unwrap();
        for i in 0..40u32 {
            assert!(d.process(&ev("198.51.100.11", &chrome(100 + i), t0() + secs(i as i64))).is_none());
        }
        let cfg = UaRotationConfig { ignore_user_agents: vec!["mymonitor".into()], ..Default::default() };
        let d = UaRotationDetector::with_config(cfg).unwrap();
        for i in 0..40u32 {
            let ua = format!("MyMonitor/{i}");
            assert!(d.process(&ev("198.51.100.12", &ua, t0() + secs(i as i64))).is_none());
        }
        let mut e = ev("198.51.100.13", "x", t0());
        e.event_type = EventType::AuthFailure;
        assert!(d.process(&e).is_none());
    }

    #[test]
    fn ipv6_rotation_inside_a_64_counts_as_one_address() {
        let cfg = UaRotationConfig { subnet_min_user_agents: 0, ..Default::default() };
        let d = UaRotationDetector::with_config(cfg).unwrap();
        let mut fired = None;
        for i in 0..20u32 {
            let ip = format!("2001:db8:1:2::{:x}", i + 1);
            if let Some(s) = d.process(&ev(&ip, &chrome(100 + i), t0() + secs(i as i64))) {
                fired = Some(s);
                break;
            }
        }
        assert_eq!(fired.unwrap().source_ip, "2001:db8:1:2::/64".parse::<IpNet>().unwrap());
    }

    #[test]
    fn maps_stay_bounded() {
        let cfg = UaRotationConfig { max_keys: 100, ..Default::default() };
        let d = UaRotationDetector::with_config(cfg).unwrap();
        for i in 0..5000u32 {
            let ip = format!("10.{}.{}.{}", i / 65536 % 256, i / 256 % 256, i % 256);
            d.process(&ev(&ip, "ua", t0() + secs(i as i64 / 100)));
        }
        let (a, s) = d.key_counts();
        assert!(a <= 100 && s <= 100, "{a} {s}");
        assert!(d.stats.evictions.load(Ordering::Relaxed) > 0);
        // A rotating subnet arriving after the flood is still tracked.
        let mut fired = false;
        for i in 0..30u32 {
            let ip = format!("203.0.113.{}", 10 + i % 10);
            fired |= d.process(&ev(&ip, &chrome(500 + i), t0() + secs(60 + i as i64))).is_some();
        }
        assert!(fired);
    }

    #[test]
    fn tracked_user_agents_are_capped() {
        let cfg = UaRotationConfig {
            ip_min_user_agents: 0,
            subnet_min_user_agents: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
        let cfg = UaRotationConfig { max_tracked_user_agents: 20, ..Default::default() };
        let d = UaRotationDetector::with_config(cfg).unwrap();
        for i in 0..19u32 {
            d.process(&ev("198.51.100.14", &chrome(100 + i), t0() + secs(i as i64)));
        }
        // address level fired at 15 and went quiet; the tally keeps counting up to the cap
        for i in 0..50u32 {
            d.process(&ev("198.51.100.14", &chrome(300 + i), t0() + secs(100 + i as i64)));
        }
        let t = d.tally(&"198.51.100.14/32".parse().unwrap()).unwrap();
        assert_eq!(t.user_agents, 20);
    }

    #[test]
    fn config_deserializes_and_rejects_unknown_keys() {
        let c: UaRotationConfig =
            serde_json::from_value(serde_json::json!({"window_secs": 1800, "subnet_min_user_agents": 30}))
                .unwrap();
        assert_eq!(c.window_secs, 1800);
        assert_eq!(c.ip_min_user_agents, 15);
        assert!(serde_json::from_value::<UaRotationConfig>(serde_json::json!({"windw": 1})).is_err());
    }
}
