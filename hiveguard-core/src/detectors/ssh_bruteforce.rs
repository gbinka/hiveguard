use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use ipnet::IpNet;

use crate::detector::Detector;
use crate::detectors::netkey::{source_key, DEFAULT_IPV6_PREFIX};
use crate::detectors::rate_tier::{fmt_window, RateTier};
use crate::models::{Action, DetectionSignal, EventType, NormalizedEvent};

/// SSH brute-force and user-enumeration detector.
///
/// Tracks failed authentication attempts per IP in a sliding window.
/// When `invalid_user` metadata is present, uses separate (stricter)
/// thresholds for user-enumeration detection.
///
/// IPv6 sources are counted per `/ipv6_prefix` (default /64) and banned as
/// that prefix, so a client rotating addresses inside its /64 is one source.
///
/// A third, **long** tier (default 8 failures in 24 h, ban 48 h) catches slow
/// brute force that stays below the short window: one attempt per hour on
/// `root`, or a distributed spray where each address tries every ~1.5 h. It
/// counts every failure (normal and invalid-user) and keeps at most
/// `long_threshold` timestamps per source (see [`RateTier`]).
///
/// A fourth, **pre-auth** tier counts only events with `preauth_close`
/// metadata ("Connection closed by / Disconnected from authenticating user
/// ... [preauth]"): on key-only hosts a password spray against an existing
/// account leaves nothing else in the log. A legitimate client whose agent
/// offers a wrong key produces the same line, so these events never feed the
/// other tiers and use their own, laxer threshold (default 10 per hour).
/// sshd often logs two or three close lines for one connection; they are
/// counted once per connection (`sshd_pid` + `src_port` metadata).
///
/// A fifth, **spray** tier is keyed by the *username*: when one user name
/// (also `root`, also pre-auth closes) fails from at least
/// `spray_min_sources` distinct sources within `spray_window`, every one of
/// those sources is banned (`process_multi`), and while the user stays "hot"
/// each further source trying it is banned on its first attempt. This is the
/// distributed spray that keeps every address at 1–6 tries (below all
/// per-source tiers), e.g. user names taken from the hosted site names.
/// Sources that logged in successfully within the last 24 h are never
/// banned by this tier; `spray_exempt_users` lists shared accounts
/// (`git`, `sftp`, …) that legitimately fail from many places.
pub struct SshBruteforceDetector {
    /// Normal brute-force settings
    threshold: u32,
    window: Duration,
    ban_duration: Duration,

    /// User-enumeration settings (invalid user attempts)
    enum_threshold: u32,
    enum_window: Duration,
    enum_ban_duration: Duration,

    /// Sliding window of failure timestamps per IP (normal failures)
    failures: DashMap<IpAddr, VecDeque<DateTime<Utc>>>,
    /// Sliding window of invalid-user failure timestamps per IP
    enum_failures: DashMap<IpAddr, VecDeque<DateTime<Utc>>>,
    /// IPv6 aggregation prefix (0/128 = per address).
    ipv6_prefix: u8,
    /// Slow brute force: failures within a long window (threshold 0 = off).
    long: RateTier,
    /// Pre-auth closes of an existing user (threshold 0 = off).
    preauth: RateTier,
    /// Recently counted pre-auth connections per source address:
    /// (unix seconds, connection id).
    preauth_seen: DashMap<IpAddr, VecDeque<(i64, String)>>,
    events: AtomicU64,
    /// Spray tier settings (min_sources 0 = off).
    spray_min_sources: usize,
    spray_window: Duration,
    spray_ban_duration: Duration,
    spray_exempt_users: Vec<String>,
    /// Per user name: recent failing sources (time, key), and "hot" until.
    spray: DashMap<String, SprayState>,
    /// Sources with a successful login (unix seconds of the last one).
    recent_success: DashMap<IpAddr, i64>,
}

#[derive(Debug, Default)]
struct SprayState {
    sources: VecDeque<(DateTime<Utc>, IpNet)>,
    hot_until: Option<DateTime<Utc>>,
}

/// Spray tier defaults (plugin keys `spray_min_sources`,
/// `spray_window_secs`, `spray_ban_duration_secs`, `spray_exempt_users`).
pub const DEFAULT_SPRAY_MIN_SOURCES: usize = 5;
pub const DEFAULT_SPRAY_WINDOW_SECS: u64 = 3600;
pub const DEFAULT_SPRAY_BAN_SECS: u64 = 86_400;
/// A successful login exempts its source from the spray tier this long.
const SUCCESS_MEMORY_SECS: i64 = 86_400;
/// Bounded memory: user names and sources per user tracked at most.
const SPRAY_MAX_USERS: usize = 20_000;
const SPRAY_MAX_SOURCES_PER_USER: usize = 256;
const SUCCESS_MAX: usize = 50_000;

/// Long-tier defaults (plugin keys `long_window_secs`, `long_threshold`,
/// `long_ban_duration_secs`).
pub const DEFAULT_LONG_WINDOW_SECS: u64 = 86_400;
pub const DEFAULT_LONG_THRESHOLD: u32 = 8;
pub const DEFAULT_LONG_BAN_SECS: u64 = 172_800;

/// Pre-auth tier defaults (plugin keys `preauth_threshold`,
/// `preauth_window_secs`, `preauth_ban_duration_secs`).
pub const DEFAULT_PREAUTH_THRESHOLD: u32 = 10;
pub const DEFAULT_PREAUTH_WINDOW_SECS: u64 = 3600;
pub const DEFAULT_PREAUTH_BAN_SECS: u64 = 86_400;

/// Close messages of one connection arrive within milliseconds; remember a
/// counted connection this long, and at most this many per source address.
const PREAUTH_DEDUP_SECS: i64 = 120;
const PREAUTH_DEDUP_MAX: usize = 32;

/// Sweep idle per-source state every this many failures.
const SWEEP_EVERY: u64 = 4096;

fn default_long_tier() -> RateTier {
    RateTier::new(
        DEFAULT_LONG_THRESHOLD,
        Duration::from_secs(DEFAULT_LONG_WINDOW_SECS),
        Duration::from_secs(DEFAULT_LONG_BAN_SECS),
    )
}

fn default_preauth_tier() -> RateTier {
    RateTier::new(
        DEFAULT_PREAUTH_THRESHOLD,
        Duration::from_secs(DEFAULT_PREAUTH_WINDOW_SECS),
        Duration::from_secs(DEFAULT_PREAUTH_BAN_SECS),
    )
}

impl SshBruteforceDetector {
    pub fn new() -> Self {
        Self {
            threshold: 5,
            window: Duration::from_secs(300),       // 5 min
            ban_duration: Duration::from_secs(86400), // 24h
            enum_threshold: 3,
            enum_window: Duration::from_secs(120),    // 2 min
            enum_ban_duration: Duration::from_secs(172800), // 48h
            failures: DashMap::new(),
            enum_failures: DashMap::new(),
            ipv6_prefix: DEFAULT_IPV6_PREFIX,
            long: default_long_tier(),
            preauth: default_preauth_tier(),
            preauth_seen: DashMap::new(),
            events: AtomicU64::new(0),
            spray_min_sources: DEFAULT_SPRAY_MIN_SOURCES,
            spray_window: Duration::from_secs(DEFAULT_SPRAY_WINDOW_SECS),
            spray_ban_duration: Duration::from_secs(DEFAULT_SPRAY_BAN_SECS),
            spray_exempt_users: Vec::new(),
            spray: DashMap::new(),
            recent_success: DashMap::new(),
        }
    }

    /// Create with custom thresholds.
    pub fn with_config(
        threshold: u32,
        window: Duration,
        ban_duration: Duration,
        enum_threshold: u32,
        enum_window: Duration,
        enum_ban_duration: Duration,
    ) -> Self {
        Self {
            threshold,
            window,
            ban_duration,
            enum_threshold,
            enum_window,
            enum_ban_duration,
            failures: DashMap::new(),
            enum_failures: DashMap::new(),
            ipv6_prefix: DEFAULT_IPV6_PREFIX,
            long: default_long_tier(),
            preauth: default_preauth_tier(),
            preauth_seen: DashMap::new(),
            events: AtomicU64::new(0),
            spray_min_sources: DEFAULT_SPRAY_MIN_SOURCES,
            spray_window: Duration::from_secs(DEFAULT_SPRAY_WINDOW_SECS),
            spray_ban_duration: Duration::from_secs(DEFAULT_SPRAY_BAN_SECS),
            spray_exempt_users: Vec::new(),
            spray: DashMap::new(),
            recent_success: DashMap::new(),
        }
    }

    /// Count (and ban) IPv6 sources per this prefix; 0 or 128 = per address.
    pub fn with_ipv6_prefix(mut self, prefix: u8) -> Self {
        self.ipv6_prefix = prefix;
        self
    }

    /// Configure the long (slow brute-force) tier; `threshold` 0 disables it.
    pub fn with_long_window(
        mut self,
        threshold: u32,
        window: Duration,
        ban_duration: Duration,
    ) -> Self {
        self.long = RateTier::new(threshold, window, ban_duration);
        self
    }

    /// Configure the pre-auth close tier; `threshold` 0 disables it.
    pub fn with_preauth_window(
        mut self,
        threshold: u32,
        window: Duration,
        ban_duration: Duration,
    ) -> Self {
        self.preauth = RateTier::new(threshold, window, ban_duration);
        self
    }

    /// Configure the spray tier; `min_sources` 0 disables it.
    pub fn with_spray(
        mut self,
        min_sources: usize,
        window: Duration,
        ban_duration: Duration,
        exempt_users: Vec<String>,
    ) -> Self {
        self.spray_min_sources = min_sources;
        self.spray_window = window;
        self.spray_ban_duration = ban_duration;
        self.spray_exempt_users = exempt_users;
        self
    }

    fn succeeded_recently(&self, ip: &IpAddr, now: DateTime<Utc>) -> bool {
        self.recent_success
            .get(ip)
            .is_some_and(|t| now.timestamp() - *t < SUCCESS_MEMORY_SECS)
    }

    fn note_success(&self, event: &NormalizedEvent) {
        let now = event.timestamp.timestamp();
        if self.recent_success.len() >= SUCCESS_MAX {
            self.recent_success.retain(|_, t| now - *t < SUCCESS_MEMORY_SECS);
            if self.recent_success.len() >= SUCCESS_MAX {
                return;
            }
        }
        self.recent_success.insert(event.source_ip, now);
        // Whatever that source tried before is not part of a spray.
        let key = source_key(event.source_ip, self.ipv6_prefix);
        for mut st in self.spray.iter_mut() {
            st.sources.retain(|(_, k)| *k != key);
        }
    }

    fn spray_signal(&self, key: IpNet, user: &str, n: usize, now: DateTime<Utc>) -> DetectionSignal {
        let reason = format!(
            "SSH user spray: user '{user}' failed from {n} sources in {} (incl. {key})",
            fmt_window(self.spray_window)
        );
        DetectionSignal {
            source_ip: key,
            severity: 150,
            confidence: 0.9,
            evidence_hash: Self::compute_evidence_hash(&key.addr(), &format!("spray:{user}")),
            reason,
            suggested_action: Action::Ban(self.spray_ban_duration),
            detector_name: self.name().to_string(),
            timestamp: now,
        }
    }

    /// Spray tier: signals for the sources of a user name sprayed from many
    /// sources (see the struct documentation).
    fn process_spray(&self, event: &NormalizedEvent, key: IpNet) -> Vec<DetectionSignal> {
        if self.spray_min_sources == 0 {
            return Vec::new();
        }
        let Some(user) = event.metadata.get("user").map(|u| u.trim()) else {
            return Vec::new();
        };
        if user.is_empty() || user.len() > 64 || self.spray_exempt_users.iter().any(|u| u == user) {
            return Vec::new();
        }
        let now = event.timestamp;
        if self.succeeded_recently(&event.source_ip, now) {
            return Vec::new();
        }
        if self.spray.len() >= SPRAY_MAX_USERS && !self.spray.contains_key(user) {
            return Vec::new();
        }
        let window = chrono::Duration::from_std(self.spray_window).unwrap_or(chrono::Duration::zero());
        let mut st = self.spray.entry(user.to_string()).or_default();
        while st.sources.front().is_some_and(|(t, _)| *t < now - window) {
            st.sources.pop_front();
        }
        let hot = st.hot_until.is_some_and(|h| now < h);
        if hot {
            // Already reported campaign: ban each new source at once.
            if st.sources.iter().any(|(_, k)| *k == key) {
                return Vec::new();
            }
            if st.sources.len() >= SPRAY_MAX_SOURCES_PER_USER {
                st.sources.pop_front();
            }
            st.sources.push_back((now, key));
            st.hot_until = Some(now + window);
            let n = st.sources.len();
            return vec![self.spray_signal(key, user, n, now)];
        }
        if !st.sources.iter().any(|(_, k)| *k == key) {
            if st.sources.len() >= SPRAY_MAX_SOURCES_PER_USER {
                st.sources.pop_front();
            }
            st.sources.push_back((now, key));
        }
        let mut distinct: Vec<IpNet> = st.sources.iter().map(|(_, k)| *k).collect();
        distinct.sort();
        distinct.dedup();
        if distinct.len() < self.spray_min_sources {
            return Vec::new();
        }
        st.hot_until = Some(now + window);
        let n = distinct.len();
        drop(st);
        distinct
            .into_iter()
            .filter(|k| !self.succeeded_recently(&k.addr(), now))
            .map(|k| self.spray_signal(k, user, n, now))
            .collect()
    }

    /// Every signal for one event: the per-source tiers first, then the
    /// spray tier (which may name other sources).
    pub fn signals(&self, event: &NormalizedEvent) -> Vec<DetectionSignal> {
        match event.event_type {
            EventType::AuthSuccess => {
                self.note_success(event);
                return Vec::new();
            }
            EventType::AuthFailure => {}
            _ => return Vec::new(),
        }
        let key: IpNet = source_key(event.source_ip, self.ipv6_prefix);
        let mut out: Vec<DetectionSignal> = self.process_single(event).into_iter().collect();
        for sig in self.process_spray(event, key) {
            if !out.iter().any(|o| o.source_ip == sig.source_ip) {
                out.push(sig);
            }
        }
        out
    }

    fn maybe_sweep(&self, now: DateTime<Utc>) {
        if self.events.fetch_add(1, Ordering::Relaxed) % SWEEP_EVERY != SWEEP_EVERY - 1 {
            return;
        }
        let cutoff =
            |w: Duration| now - chrono::Duration::from_std(w).unwrap_or(chrono::Duration::zero());
        let (short, enum_) = (cutoff(self.window), cutoff(self.enum_window));
        self.failures
            .retain(|_, d| d.back().is_some_and(|t| *t >= short));
        self.enum_failures
            .retain(|_, d| d.back().is_some_and(|t| *t >= enum_));
        self.long.sweep(now);
        self.preauth.sweep(now);
        let dedup = now.timestamp() - PREAUTH_DEDUP_SECS;
        self.preauth_seen
            .retain(|_, d| d.back().is_some_and(|(t, _)| *t >= dedup));
        let spray_cut = cutoff(self.spray_window);
        self.spray.retain(|_, st| {
            st.sources.back().is_some_and(|(t, _)| *t >= spray_cut)
                || st.hot_until.is_some_and(|h| h > now)
        });
        let ts = now.timestamp();
        self.recent_success.retain(|_, t| ts - *t < SUCCESS_MEMORY_SECS);
    }

    /// True if this close message belongs to a connection already counted
    /// (same address and same `sshd_pid`/`src_port`); records it otherwise.
    /// Without either identifier every message counts.
    fn preauth_duplicate(&self, event: &NormalizedEvent) -> bool {
        let pid = event.metadata.get("sshd_pid");
        let port = event.metadata.get("src_port");
        if pid.is_none() && port.is_none() {
            return false;
        }
        let conn = format!(
            "{}/{}",
            pid.map_or("-", String::as_str),
            port.map_or("-", String::as_str)
        );
        let now = event.timestamp.timestamp();
        let mut seen = self.preauth_seen.entry(event.source_ip).or_default();
        while seen
            .front()
            .is_some_and(|(t, _)| *t < now - PREAUTH_DEDUP_SECS)
        {
            seen.pop_front();
        }
        if seen.iter().any(|(_, c)| *c == conn) {
            return true;
        }
        if seen.len() >= PREAUTH_DEDUP_MAX {
            seen.pop_front();
        }
        seen.push_back((now, conn));
        false
    }

    fn process_preauth_close(
        &self,
        event: &NormalizedEvent,
        key: IpNet,
    ) -> Option<DetectionSignal> {
        if !self.preauth.is_enabled() || self.preauth_duplicate(event) {
            return None;
        }
        let ip = key.addr();
        let now = event.timestamp;
        let count = self.preauth.record(ip, now)?;
        let reason = format!(
            "SSH pre-auth spray: {count} connections from {key} closed while authenticating an existing user in {}",
            fmt_window(self.preauth.window())
        );
        let evidence_hash = Self::compute_evidence_hash(&ip, &reason);
        Some(DetectionSignal {
            source_ip: key,
            severity: 150,
            confidence: 0.9,
            reason,
            evidence_hash,
            suggested_action: Action::Ban(self.preauth.ban_duration()),
            detector_name: self.name().to_string(),
            timestamp: now,
        })
    }

    fn compute_evidence_hash(ip: &IpAddr, reason: &str) -> [u8; 32] {
        let input = format!("{ip}:{reason}");
        *blake3::hash(input.as_bytes()).as_bytes()
    }

    /// Prune entries older than `window` from a deque, relative to `now`.
    fn prune_window(deque: &mut VecDeque<DateTime<Utc>>, window: Duration, now: DateTime<Utc>) {
        let cutoff = now - chrono::Duration::from_std(window).unwrap_or(chrono::Duration::zero());
        while let Some(front) = deque.front() {
            if *front < cutoff {
                deque.pop_front();
            } else {
                break;
            }
        }
    }
}

impl Default for SshBruteforceDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for SshBruteforceDetector {
    fn name(&self) -> &str {
        "ssh_bruteforce"
    }

    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        self.signals(event).into_iter().next()
    }

    fn process_multi(&self, event: &NormalizedEvent) -> Vec<DetectionSignal> {
        self.signals(event)
    }
}

impl SshBruteforceDetector {
    /// The per-source tiers (short, user enumeration, long, pre-auth).
    fn process_single(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        if event.event_type != EventType::AuthFailure {
            return None;
        }

        let key: IpNet = source_key(event.source_ip, self.ipv6_prefix);
        let ip = key.addr();
        let now = event.timestamp;
        let is_invalid_user = event
            .metadata
            .get("invalid_user")
            .map(|v| v == "true")
            .unwrap_or(false);
        self.maybe_sweep(now);

        // Weak evidence: its own tier only, never the failed-login tiers.
        if event
            .metadata
            .get("preauth_close")
            .is_some_and(|v| v == "true")
        {
            return self.process_preauth_close(event, key);
        }

        // Long tier counts every failure; evaluated after the short tiers so
        // a fast attack is reported (and banned) by the short tier.
        let long_fired = self.long.record(ip, now);

        // Always track in the normal brute-force window
        {
            let mut deque = self.failures.entry(ip).or_default();
            deque.push_back(now);
            Self::prune_window(&mut deque, self.window, now);

            if deque.len() >= self.threshold as usize {
                let reason = format!(
                    "SSH brute-force: {} failed logins from {} in window",
                    deque.len(),
                    key
                );
                let evidence_hash = Self::compute_evidence_hash(&ip, &reason);
                // Clear to avoid re-triggering on every subsequent event
                deque.clear();
                self.long.forget(&ip);
                return Some(DetectionSignal {
                    source_ip: key,
                    severity: 150,
                    confidence: 0.9,
                    reason,
                    evidence_hash,
                    suggested_action: Action::Ban(self.ban_duration),
                    detector_name: self.name().to_string(),
                    timestamp: now,
                });
            }
        }

        // Additionally track in user-enumeration window if invalid_user
        if is_invalid_user {
            let mut deque = self.enum_failures.entry(ip).or_default();
            deque.push_back(now);
            Self::prune_window(&mut deque, self.enum_window, now);

            if deque.len() >= self.enum_threshold as usize {
                let reason = format!(
                    "SSH user enumeration: {} invalid-user attempts from {} in window",
                    deque.len(),
                    key
                );
                let evidence_hash = Self::compute_evidence_hash(&ip, &reason);
                deque.clear();
                self.long.forget(&ip);
                return Some(DetectionSignal {
                    source_ip: key,
                    severity: 180,
                    confidence: 0.9,
                    reason,
                    evidence_hash,
                    suggested_action: Action::Ban(self.enum_ban_duration),
                    detector_name: self.name().to_string(),
                    timestamp: now,
                });
            }
        }

        let count = long_fired?;
        let reason = format!(
            "SSH slow brute-force: {count} failed logins from {key} in {}",
            fmt_window(self.long.window())
        );
        let evidence_hash = Self::compute_evidence_hash(&ip, &reason);
        // A short-tier window may still hold a few of these failures.
        self.failures.remove(&ip);
        self.enum_failures.remove(&ip);
        Some(DetectionSignal {
            source_ip: key,
            severity: 150,
            confidence: 0.9,
            reason,
            evidence_hash,
            suggested_action: Action::Ban(self.long.ban_duration()),
            detector_name: self.name().to_string(),
            timestamp: now,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn make_auth_failure(ip: &str, ts: DateTime<Utc>, invalid_user: bool) -> NormalizedEvent {
        let mut metadata = HashMap::new();
        metadata.insert("user".to_string(), "root".to_string());
        if invalid_user {
            metadata.insert("invalid_user".to_string(), "true".to_string());
        }
        NormalizedEvent {
            timestamp: ts,
            source_ip: ip.parse().unwrap(),
            event_type: EventType::AuthFailure,
            source_name: "ssh".to_string(),
            raw_line: "test line".to_string(),
            metadata,
        }
    }

    #[test]
    fn four_failures_no_ban() {
        let mut det = SshBruteforceDetector::new();
        let ip = "192.168.1.100";
        let base = Utc::now();

        for i in 0..4 {
            let ts = base + chrono::Duration::seconds(i * 30);
            let event = make_auth_failure(ip, ts, false);
            assert!(det.process(&event).is_none(), "should not trigger at {i}");
        }
    }

    #[test]
    fn five_failures_triggers_ban() {
        let mut det = SshBruteforceDetector::new();
        let ip = "192.168.1.100";
        let base = Utc::now();

        let mut signal = None;
        for i in 0..5 {
            let ts = base + chrono::Duration::seconds(i * 30);
            let event = make_auth_failure(ip, ts, false);
            if let Some(s) = det.process(&event) {
                signal = Some(s);
            }
        }

        let s = signal.expect("should have triggered");
        assert_eq!(s.severity, 150);
        assert_eq!(s.confidence, 0.9);
        assert_eq!(s.suggested_action, Action::Ban(Duration::from_secs(86400)));
        assert_eq!(s.detector_name, "ssh_bruteforce");
    }

    #[test]
    fn five_failures_outside_window_no_ban() {
        let mut det = SshBruteforceDetector::new();
        let ip = "192.168.1.100";
        let base = Utc::now();

        // Space failures 2.5 minutes apart → 5 events over 10 minutes
        // Window is 5 minutes, so at any point only 2-3 are inside
        for i in 0..5 {
            let ts = base + chrono::Duration::seconds(i * 150);
            let event = make_auth_failure(ip, ts, false);
            assert!(
                det.process(&event).is_none(),
                "should not trigger when spread over 10 min"
            );
        }
    }

    #[test]
    fn different_ips_dont_interfere() {
        let mut det = SshBruteforceDetector::new();
        let base = Utc::now();

        // 3 failures from IP A, 3 from IP B — neither reaches threshold of 5
        for i in 0..3 {
            let ts = base + chrono::Duration::seconds(i * 10);
            assert!(det
                .process(&make_auth_failure("10.0.0.1", ts, false))
                .is_none());
            assert!(det
                .process(&make_auth_failure("10.0.0.2", ts, false))
                .is_none());
        }
    }

    #[test]
    fn user_enum_three_invalid_users_triggers_ban() {
        let mut det = SshBruteforceDetector::new();
        let ip = "10.0.0.50";
        let base = Utc::now();

        let mut signal = None;
        for i in 0..3 {
            let ts = base + chrono::Duration::seconds(i * 20);
            let event = make_auth_failure(ip, ts, true);
            if let Some(s) = det.process(&event) {
                signal = Some(s);
            }
        }

        let s = signal.expect("user enum should have triggered");
        assert_eq!(s.severity, 180);
        assert_eq!(
            s.suggested_action,
            Action::Ban(Duration::from_secs(172800))
        );
        assert!(s.reason.contains("user enumeration"));
    }

    #[test]
    fn auth_success_ignored() {
        let mut det = SshBruteforceDetector::new();
        let event = NormalizedEvent {
            timestamp: Utc::now(),
            source_ip: "1.2.3.4".parse().unwrap(),
            event_type: EventType::AuthSuccess,
            source_name: "ssh".to_string(),
            raw_line: "accepted".to_string(),
            metadata: HashMap::new(),
        };
        assert!(det.process(&event).is_none());
    }

    #[test]
    fn http_event_ignored() {
        let mut det = SshBruteforceDetector::new();
        let event = NormalizedEvent {
            timestamp: Utc::now(),
            source_ip: "1.2.3.4".parse().unwrap(),
            event_type: EventType::HttpRequest,
            source_name: "nginx".to_string(),
            raw_line: "GET /".to_string(),
            metadata: HashMap::new(),
        };
        assert!(det.process(&event).is_none());
    }

    // --- Phase 10: comprehensive coverage ---

    #[test]
    fn exactly_at_threshold_triggers() {
        let mut det = SshBruteforceDetector::with_config(
            3, Duration::from_secs(300), Duration::from_secs(3600),
            3, Duration::from_secs(120), Duration::from_secs(7200),
        );
        let ip = "10.0.0.1";
        let base = Utc::now();

        // Exactly 3 failures with threshold=3
        let mut signal = None;
        for i in 0..3 {
            let ts = base + chrono::Duration::seconds(i * 10);
            if let Some(s) = det.process(&make_auth_failure(ip, ts, false)) {
                signal = Some(s);
            }
        }
        assert!(signal.is_some(), "exactly at threshold should trigger");
    }

    #[test]
    fn one_below_threshold_no_trigger() {
        let mut det = SshBruteforceDetector::with_config(
            3, Duration::from_secs(300), Duration::from_secs(3600),
            3, Duration::from_secs(120), Duration::from_secs(7200),
        );
        let ip = "10.0.0.1";
        let base = Utc::now();

        for i in 0..2 {
            let ts = base + chrono::Duration::seconds(i * 10);
            assert!(det.process(&make_auth_failure(ip, ts, false)).is_none());
        }
    }

    #[test]
    fn one_above_threshold_triggers() {
        let mut det = SshBruteforceDetector::new(); // threshold=5
        let ip = "10.0.0.1";
        let base = Utc::now();

        let mut signal = None;
        // Send 6 failures (one above threshold of 5)
        for i in 0..6 {
            let ts = base + chrono::Duration::seconds(i * 10);
            if let Some(s) = det.process(&make_auth_failure(ip, ts, false)) {
                signal = Some(s);
            }
        }
        assert!(signal.is_some(), "one above threshold should trigger");
    }

    #[test]
    fn sliding_window_boundary_exact() {
        // Events exactly at window boundary
        let mut det = SshBruteforceDetector::with_config(
            3, Duration::from_secs(60), Duration::from_secs(3600),
            3, Duration::from_secs(120), Duration::from_secs(7200),
        );
        let ip = "10.0.0.1";
        let base = Utc::now();

        // Event at t=0
        det.process(&make_auth_failure(ip, base, false));
        // Event at t=30s
        det.process(&make_auth_failure(ip, base + chrono::Duration::seconds(30), false));
        // Event at t=61s — the first event should be pruned (>60s window)
        let result = det.process(&make_auth_failure(ip, base + chrono::Duration::seconds(61), false));
        assert!(result.is_none(), "first event should be pruned, only 2 in window");
    }

    #[test]
    fn after_trigger_window_resets() {
        let mut det = SshBruteforceDetector::new(); // threshold=5
        let ip = "10.0.0.1";
        let base = Utc::now();

        // Trigger once with 5 events
        for i in 0..5 {
            let ts = base + chrono::Duration::seconds(i * 10);
            det.process(&make_auth_failure(ip, ts, false));
        }

        // After triggering, the next 4 failures should NOT trigger again
        let base2 = base + chrono::Duration::seconds(100);
        for i in 0..4 {
            let ts = base2 + chrono::Duration::seconds(i * 10);
            assert!(det.process(&make_auth_failure(ip, ts, false)).is_none(),
                    "should not re-trigger before reaching threshold again");
        }

        // But 5 more should trigger again
        let ts = base2 + chrono::Duration::seconds(4 * 10);
        let result = det.process(&make_auth_failure(ip, ts, false));
        assert!(result.is_some(), "should trigger again after threshold reached");
    }

    #[test]
    fn user_enum_boundary_two_invalid_no_trigger() {
        let mut det = SshBruteforceDetector::new(); // enum_threshold=3
        let ip = "10.0.0.50";
        let base = Utc::now();

        for i in 0..2 {
            let ts = base + chrono::Duration::seconds(i * 20);
            assert!(det.process(&make_auth_failure(ip, ts, true)).is_none());
        }
    }

    #[test]
    fn user_enum_outside_window_no_trigger() {
        let mut det = SshBruteforceDetector::new(); // enum_window=2min, enum_threshold=3
        let ip = "10.0.0.50";
        let base = Utc::now();

        // 3 invalid user attempts, each 1.5min apart (total 3min > 2min window)
        for i in 0..3 {
            let ts = base + chrono::Duration::seconds(i * 90);
            let result = det.process(&make_auth_failure(ip, ts, true));
            // At most 2 should be in the 2min window at any point
            assert!(result.is_none() || i == 2, "should not trigger spread over 3min");
        }
    }

    #[test]
    fn ipv6_failures_trigger() {
        let mut det = SshBruteforceDetector::new();
        let ip = "2001:db8::dead:beef";
        let base = Utc::now();

        let mut signal = None;
        for i in 0..5 {
            let ts = base + chrono::Duration::seconds(i * 10);
            if let Some(s) = det.process(&make_auth_failure(ip, ts, false)) {
                signal = Some(s);
            }
        }

        let s = signal.expect("IPv6 should trigger");
        assert!(s.source_ip.addr().to_string().contains("2001:db8"));
        assert_eq!(s.severity, 150);
    }

    #[test]
    fn custom_event_type_ignored() {
        let mut det = SshBruteforceDetector::new();
        let event = NormalizedEvent {
            timestamp: Utc::now(),
            source_ip: "1.2.3.4".parse().unwrap(),
            event_type: EventType::Custom("something".to_string()),
            source_name: "custom".to_string(),
            raw_line: "test".to_string(),
            metadata: HashMap::new(),
        };
        assert!(det.process(&event).is_none());
    }

    #[test]
    fn with_config_custom_values() {
        let det = SshBruteforceDetector::with_config(
            10, Duration::from_secs(600), Duration::from_secs(172800),
            5, Duration::from_secs(300), Duration::from_secs(86400),
        );
        assert_eq!(det.name(), "ssh_bruteforce");
        assert_eq!(det.threshold, 10);
        assert_eq!(det.window, Duration::from_secs(600));
    }

    #[test]
    fn default_constructor() {
        let det = SshBruteforceDetector::default();
        assert_eq!(det.threshold, 5);
        assert_eq!(det.window, Duration::from_secs(300));
        assert_eq!(det.enum_threshold, 3);
        assert_eq!(det.enum_window, Duration::from_secs(120));
    }

    #[test]
    fn ipv6_rotation_within_slash64_is_aggregated() {
        let det = SshBruteforceDetector::new(); // threshold 5, ipv6_prefix 64
        let now = Utc::now();
        let mut last = None;
        for i in 1..=5 {
            let ip = format!("2001:db8:8000:2::{i:x}");
            last = det.process(&make_auth_failure(&ip, now, false));
        }
        let s = last.expect("aggregated per /64");
        assert_eq!(s.source_ip.to_string(), "2001:db8:8000:2::/64");
        assert!(s.reason.contains("2001:db8:8000:2::/64"));
    }

    #[test]
    fn ipv6_prefix_128_is_per_address_and_v4_unchanged() {
        // Per-source tiers only (five sources on one user would be a spray).
        let no_spray = |d: SshBruteforceDetector| d.with_spray(0, Duration::from_secs(60), Duration::from_secs(60), vec![]);
        let det = no_spray(SshBruteforceDetector::new().with_ipv6_prefix(128));
        let now = Utc::now();
        for i in 1..=5 {
            let ip = format!("2001:db8:8000:2::{i:x}");
            assert!(det.process(&make_auth_failure(&ip, now, false)).is_none());
        }
        let det = no_spray(SshBruteforceDetector::new());
        let mut last = None;
        for i in 1..=5 {
            // Five different IPv4 hosts in one /24: still per host.
            last = det.process(&make_auth_failure(&format!("100.64.0.{i}"), now, false));
        }
        assert!(last.is_none());
    }

    // --- Long (slow brute-force) tier ---

    /// Production 2026-10: one password attempt on `root` every ~60 min for
    /// 11 days (206 attempts) never reached 5 in 300 s. The long tier bans on
    /// the 8th attempt, ~7 h in, for 48 h.
    #[test]
    fn long_tier_bans_one_root_attempt_per_hour() {
        let det = SshBruteforceDetector::new();
        let t0 = Utc::now();
        for h in 0..7 {
            let ts = t0 + chrono::Duration::minutes(h * 60 + (h % 3) * 7);
            assert!(
                det.process(&make_auth_failure("100.64.7.7", ts, false))
                    .is_none(),
                "hour {h}"
            );
        }
        let s = det
            .process(&make_auth_failure(
                "100.64.7.7",
                t0 + chrono::Duration::hours(7),
                false,
            ))
            .expect("8th attempt in 24h bans");
        assert_eq!(
            s.suggested_action,
            Action::Ban(Duration::from_secs(DEFAULT_LONG_BAN_SECS))
        );
        assert_eq!(s.source_ip.to_string(), "100.64.7.7/32");
        assert!(
            s.reason.contains("slow brute-force") && s.reason.contains("24h"),
            "{}",
            s.reason
        );
        assert!(s.severity as f32 * s.confidence >= 100.0, "bans on its own");
        // History cleared: the next attempt starts a new count.
        assert!(det
            .process(&make_auth_failure(
                "100.64.7.7",
                t0 + chrono::Duration::hours(8),
                false
            ))
            .is_none());
    }

    /// Production 2026-10: distributed invalid-user spray, median gap of
    /// 84 min per address. An address that keeps that pace is banned after
    /// its 8th attempt (~10 h); one that tries every 4 h (6 per day) stays
    /// below the default and is left to the subnet escalation / operator.
    #[test]
    fn long_tier_spray_with_84_minute_gap() {
        let det = SshBruteforceDetector::new();
        let t0 = Utc::now();
        let mut fired_at = None;
        for i in 0..12 {
            let ts = t0 + chrono::Duration::minutes(i * 84);
            if det
                .process(&make_auth_failure("100.64.8.1", ts, true))
                .is_some()
            {
                fired_at = Some(i);
                break;
            }
        }
        assert_eq!(fired_at, Some(7), "8th invalid-user attempt");

        for i in 0..12 {
            let ts = t0 + chrono::Duration::hours(i * 4);
            assert!(det
                .process(&make_auth_failure("100.64.8.2", ts, true))
                .is_none());
        }
    }

    #[test]
    fn long_tier_can_be_disabled_and_tuned() {
        let off = SshBruteforceDetector::new().with_long_window(
            0,
            Duration::from_secs(86_400),
            Duration::from_secs(60),
        );
        let t0 = Utc::now();
        for h in 0..48 {
            assert!(off
                .process(&make_auth_failure(
                    "100.64.9.1",
                    t0 + chrono::Duration::hours(h),
                    false
                ))
                .is_none());
        }
        let tuned = SshBruteforceDetector::new().with_long_window(
            3,
            Duration::from_secs(3 * 3600),
            Duration::from_secs(600),
        );
        assert!(tuned
            .process(&make_auth_failure("100.64.9.2", t0, false))
            .is_none());
        assert!(tuned
            .process(&make_auth_failure(
                "100.64.9.2",
                t0 + chrono::Duration::hours(1),
                false
            ))
            .is_none());
        let s = tuned
            .process(&make_auth_failure(
                "100.64.9.2",
                t0 + chrono::Duration::hours(2),
                false,
            ))
            .expect("3 in 3h");
        assert_eq!(s.suggested_action, Action::Ban(Duration::from_secs(600)));
        assert!(s.reason.contains("3h"));
    }

    #[test]
    fn short_tier_firing_resets_long_tier() {
        let det = SshBruteforceDetector::new();
        let t0 = Utc::now();
        // 5 fast failures -> short-tier ban (24h), not the long tier.
        let mut last = None;
        for i in 0..5 {
            last = det.process(&make_auth_failure(
                "100.64.9.3",
                t0 + chrono::Duration::seconds(i),
                false,
            ));
        }
        let s = last.expect("short tier");
        assert_eq!(s.suggested_action, Action::Ban(Duration::from_secs(86_400)));
        // Three slow failures afterwards: 3 < 8, the five fast ones were forgotten.
        for h in 1..=3 {
            assert!(det
                .process(&make_auth_failure(
                    "100.64.9.3",
                    t0 + chrono::Duration::hours(h),
                    false
                ))
                .is_none());
        }
    }

    #[test]
    fn long_tier_aggregates_ipv6_per_prefix() {
        let det = SshBruteforceDetector::new();
        let t0 = Utc::now();
        let mut last = None;
        for i in 0..8 {
            let ip = format!("2001:db8:7:1::{:x}", i + 1);
            last = det.process(&make_auth_failure(
                &ip,
                t0 + chrono::Duration::hours(i),
                false,
            ));
        }
        assert_eq!(
            last.expect("8 in 24h per /64").source_ip.to_string(),
            "2001:db8:7:1::/64"
        );
    }

    fn make_preauth_close(
        ip: &str,
        ts: DateTime<Utc>,
        pid: Option<u32>,
        port: Option<u16>,
    ) -> NormalizedEvent {
        let mut event = make_auth_failure(ip, ts, false);
        event
            .metadata
            .insert("preauth_close".to_string(), "true".to_string());
        if let Some(pid) = pid {
            event
                .metadata
                .insert("sshd_pid".to_string(), pid.to_string());
        }
        if let Some(port) = port {
            event
                .metadata
                .insert("src_port".to_string(), port.to_string());
        }
        event
    }

    /// One connection of a sprayer: "Connection closed by" and "Disconnected
    /// from authenticating user" lines with the same pid and port.
    fn spray_connection(
        det: &SshBruteforceDetector,
        ip: &str,
        ts: DateTime<Utc>,
        n: u32,
    ) -> Option<DetectionSignal> {
        let (pid, port) = (Some(1000 + n), Some(40000 + n as u16));
        let first = det.process(&make_preauth_close(ip, ts, pid, port));
        let second = det.process(&make_preauth_close(ip, ts, pid, port));
        assert!(second.is_none(), "duplicate close line must not count");
        first
    }

    #[test]
    fn preauth_spray_bans_at_default_threshold() {
        let det = SshBruteforceDetector::new();
        let t0 = Utc::now();
        for n in 0..9 {
            let ts = t0 + chrono::Duration::seconds(n as i64 * 60);
            assert!(
                spray_connection(&det, "100.64.20.1", ts, n).is_none(),
                "conn {n}"
            );
        }
        let s = spray_connection(&det, "100.64.20.1", t0 + chrono::Duration::minutes(10), 9)
            .expect("10 connections in 1h");
        assert_eq!(s.source_ip.to_string(), "100.64.20.1/32");
        assert_eq!(s.detector_name, "ssh_bruteforce");
        assert_eq!(
            s.suggested_action,
            Action::Ban(Duration::from_secs(DEFAULT_PREAUTH_BAN_SECS))
        );
        assert!(s.reason.contains("pre-auth"), "{}", s.reason);
    }

    #[test]
    fn preauth_closes_never_feed_failed_login_tiers() {
        // Normal threshold 2 and long threshold 2 would fire on the second
        // failed password; pre-auth closes must not count toward either.
        let det = SshBruteforceDetector::with_config(
            2,
            Duration::from_secs(300),
            Duration::from_secs(86400),
            2,
            Duration::from_secs(120),
            Duration::from_secs(172800),
        )
        .with_long_window(2, Duration::from_secs(86400), Duration::from_secs(172800));
        let t0 = Utc::now();
        for n in 0..9 {
            assert!(spray_connection(&det, "100.64.20.2", t0, n).is_none());
        }
        // Failed-password path is unchanged: still needs 2 real failures.
        assert!(det
            .process(&make_auth_failure("100.64.20.2", t0, false))
            .is_none());
        let s = det
            .process(&make_auth_failure("100.64.20.2", t0, false))
            .expect("2 failed passwords");
        assert!(s.reason.starts_with("SSH brute-force"), "{}", s.reason);
    }

    #[test]
    fn occasional_wrong_key_is_not_banned() {
        // A real user whose agent offers a wrong key 9 times in an hour.
        let det = SshBruteforceDetector::new();
        let t0 = Utc::now();
        for n in 0..9 {
            let ts = t0 + chrono::Duration::minutes(n as i64 * 6);
            assert!(spray_connection(&det, "100.64.20.3", ts, n).is_none());
        }
    }

    #[test]
    fn preauth_window_expires_old_connections() {
        let det = SshBruteforceDetector::new();
        let t0 = Utc::now();
        // 10 connections spread over 3609 s: never 10 inside 3600 s.
        for n in 0..10 {
            let ts = t0 + chrono::Duration::seconds(n as i64 * 401);
            assert!(
                spray_connection(&det, "100.64.20.4", ts, n).is_none(),
                "conn {n}"
            );
        }
    }

    #[test]
    fn preauth_dedup_falls_back_to_port_and_counts_distinct_connections() {
        let det = SshBruteforceDetector::new().with_preauth_window(
            2,
            Duration::from_secs(3600),
            Duration::from_secs(600),
        );
        let t0 = Utc::now();
        let close = |ip: &str, ts, pid, port| det.process(&make_preauth_close(ip, ts, pid, port));
        // Same port, no pid: one connection.
        assert!(close("100.64.20.5", t0, None, Some(50000)).is_none());
        assert!(close("100.64.20.5", t0, None, Some(50000)).is_none());
        // Same pid but another port is another connection (pid reuse).
        assert!(close("100.64.20.6", t0, Some(7), Some(1)).is_none());
        let s = close("100.64.20.6", t0, Some(7), Some(2)).expect("two connections");
        assert_eq!(s.suggested_action, Action::Ban(Duration::from_secs(600)));
        // A second connection from the first address fires as well.
        assert!(close("100.64.20.5", t0, None, Some(50001)).is_some());
        // Same port re-used after the dedup horizon is a new connection.
        let later = t0 + chrono::Duration::seconds(PREAUTH_DEDUP_SECS + 1);
        assert!(close("100.64.20.7", t0, None, Some(9)).is_none());
        assert!(close("100.64.20.7", later, None, Some(9)).is_some());
        // Without any connection id every message counts.
        assert!(close("100.64.20.8", t0, None, None).is_none());
        assert!(close("100.64.20.8", t0, None, None).is_some());
    }

    #[test]
    fn preauth_tier_can_be_disabled() {
        let det = SshBruteforceDetector::new().with_preauth_window(
            0,
            Duration::from_secs(3600),
            Duration::from_secs(600),
        );
        let t0 = Utc::now();
        for n in 0..50 {
            assert!(spray_connection(&det, "100.64.20.9", t0, n).is_none());
        }
    }

    #[test]
    fn preauth_tier_aggregates_ipv6_per_prefix() {
        let det = SshBruteforceDetector::new();
        let t0 = Utc::now();
        let mut last = None;
        for n in 0..10u32 {
            let ip = format!("2001:db8:9:1::{:x}", n + 1);
            last = spray_connection(&det, &ip, t0, n);
        }
        assert_eq!(
            last.expect("10 per /64").source_ip.to_string(),
            "2001:db8:9:1::/64"
        );
    }

    // --- User-spray tier ---

    fn fail_as(ip: &str, user: &str, ts: DateTime<Utc>) -> NormalizedEvent {
        let mut e = make_auth_failure(ip, ts, true);
        e.metadata.insert("user".to_string(), user.to_string());
        e
    }

    #[test]
    fn spray_bans_every_source_of_a_sprayed_user() {
        let det = SshBruteforceDetector::new();
        let t0 = Utc::now();
        for i in 1..=4 {
            let ip = format!("100.64.{i}.9");
            assert!(det.signals(&fail_as(&ip, "sitename", t0)).is_empty(), "{ip}");
        }
        let sigs = det.signals(&fail_as("100.64.5.9", "sitename", t0));
        assert_eq!(sigs.len(), 5, "{sigs:?}");
        assert!(sigs.iter().all(|s| s.reason.contains("user spray")));
        assert!(sigs.iter().all(|s| s.suggested_action == Action::Ban(Duration::from_secs(DEFAULT_SPRAY_BAN_SECS))));
        // Campaign is hot: the next source is banned on its first try.
        let later = t0 + chrono::Duration::seconds(600);
        let s = det.signals(&fail_as("100.64.6.9", "sitename", later));
        assert_eq!(s.len(), 1);
        assert_eq!(s[0].source_ip.to_string(), "100.64.6.9/32");
        // A different user is unaffected.
        assert!(det.signals(&fail_as("100.64.7.9", "operator", later)).is_empty());
    }

    #[test]
    fn spray_spares_sources_with_a_recent_successful_login() {
        let det = SshBruteforceDetector::new();
        let t0 = Utc::now();
        let mut ok = fail_as("100.64.1.1", "admin", t0);
        ok.event_type = EventType::AuthSuccess;
        assert!(det.signals(&ok).is_empty());
        for i in 1..=5 {
            det.signals(&fail_as(&format!("100.64.1.{i}"), "dp", t0));
        }
        let sigs = det.signals(&fail_as("100.64.1.6", "dp", t0));
        assert!(!sigs.is_empty());
        let all: Vec<String> = (1..=6)
            .flat_map(|i| det.signals(&fail_as(&format!("100.64.1.{i}"), "dp", t0)))
            .chain(sigs)
            .map(|s| s.source_ip.to_string())
            .collect();
        assert!(!all.contains(&"100.64.1.1/32".to_string()), "{all:?}");
    }

    #[test]
    fn spray_ignores_exempt_users_and_old_failures() {
        let det = SshBruteforceDetector::new().with_spray(
            3,
            Duration::from_secs(3600),
            Duration::from_secs(60),
            vec!["git".into()],
        );
        let t0 = Utc::now();
        for i in 1..=5 {
            assert!(det.signals(&fail_as(&format!("100.64.2.{i}"), "git", t0)).is_empty());
        }
        // Two sources two hours ago + one now: below 3 within the window.
        let old = t0 - chrono::Duration::seconds(7200);
        det.signals(&fail_as("100.64.3.1", "oracle", old));
        det.signals(&fail_as("100.64.3.2", "oracle", old));
        assert!(det.signals(&fail_as("100.64.3.3", "oracle", t0)).is_empty());
    }
}
