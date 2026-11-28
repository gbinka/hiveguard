use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use ipnet::IpNet;

use crate::detector::Detector;
use crate::detectors::netkey::{source_key, FullSweepGate, DEFAULT_IPV6_PREFIX};
use crate::models::{Action, DetectionSignal, EventType, NormalizedEvent};

/// Default cap of sources tracked at once (plugin key `max_tracked_ips`).
pub const DEFAULT_MAX_TRACKED_IPS: usize = 50_000;

/// Sweep idle per-source state every this many failures.
const SWEEP_EVERY: u64 = 4096;

/// SMTP brute-force detector.
///
/// Tracks SMTP authentication failure counts per IP in a sliding window.
/// Analogous to SSH brute-force detector but operates on `SmtpAuthFailure` events.
///
/// IPv6 sources are counted per `/ipv6_prefix` (default /64) and banned as
/// that prefix. Memory is bounded: sources whose newest failure left the
/// window are swept every 4096 failures, and at most `max_tracked_ips`
/// sources are tracked (when full, new sources are not counted until a sweep
/// frees room: fail-open).
pub struct SmtpBruteforceDetector {
    threshold: u32,
    window: Duration,
    ban_duration: Duration,
    /// Sliding window of failure timestamps per source key
    failures: DashMap<IpAddr, VecDeque<DateTime<Utc>>>,
    /// IPv6 aggregation prefix (0/128 = per address).
    ipv6_prefix: u8,
    /// Cap of sources tracked at once.
    max_tracked_ips: usize,
    events: AtomicU64,
    full_sweep: FullSweepGate,
}

impl SmtpBruteforceDetector {
    pub fn new() -> Self {
        Self {
            threshold: 5,
            window: Duration::from_secs(300),       // 5 min
            ban_duration: Duration::from_secs(86400), // 24h
            failures: DashMap::new(),
            ipv6_prefix: DEFAULT_IPV6_PREFIX,
            max_tracked_ips: DEFAULT_MAX_TRACKED_IPS,
            events: AtomicU64::new(0),
            full_sweep: FullSweepGate::default(),
        }
    }

    pub fn with_config(threshold: u32, window: Duration, ban_duration: Duration) -> Self {
        Self {
            threshold,
            window,
            ban_duration,
            failures: DashMap::new(),
            ipv6_prefix: DEFAULT_IPV6_PREFIX,
            max_tracked_ips: DEFAULT_MAX_TRACKED_IPS,
            events: AtomicU64::new(0),
            full_sweep: FullSweepGate::default(),
        }
    }

    /// Count (and ban) IPv6 sources per this prefix; 0 or 128 = per address.
    pub fn with_ipv6_prefix(mut self, prefix: u8) -> Self {
        self.ipv6_prefix = prefix;
        self
    }

    /// Cap the number of sources tracked at once (min 1).
    pub fn with_max_tracked_ips(mut self, max: usize) -> Self {
        self.max_tracked_ips = max.max(1);
        self
    }

    fn maybe_sweep(&self, now: DateTime<Utc>) {
        if self.events.fetch_add(1, Ordering::Relaxed) % SWEEP_EVERY == SWEEP_EVERY - 1 {
            self.sweep(now);
        }
    }

    /// Drop sources whose newest failure left the window.
    fn sweep(&self, now: DateTime<Utc>) {
        let cutoff = now - chrono::Duration::from_std(self.window).unwrap_or(chrono::Duration::zero());
        self.failures.retain(|_, d| d.back().is_some_and(|t| *t >= cutoff));
    }

    /// May `key` be tracked? When full, sweeps (at most once per second);
    /// fails open if the map is still full of live sources.
    fn admit(&self, key: &IpAddr, now: DateTime<Utc>) -> bool {
        if self.failures.len() < self.max_tracked_ips || self.failures.contains_key(key) {
            return true;
        }
        if self.full_sweep.ready() {
            self.sweep(now);
        }
        self.failures.len() < self.max_tracked_ips
    }

    fn compute_evidence_hash(ip: &IpAddr, reason: &str) -> [u8; 32] {
        let input = format!("{ip}:{reason}");
        *blake3::hash(input.as_bytes()).as_bytes()
    }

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

impl Default for SmtpBruteforceDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for SmtpBruteforceDetector {
    fn name(&self) -> &str {
        "smtp_bruteforce"
    }

    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        if event.event_type != EventType::SmtpAuthFailure {
            return None;
        }

        let key: IpNet = source_key(event.source_ip, self.ipv6_prefix);
        let ip = key.addr();
        let now = event.timestamp;
        self.maybe_sweep(now);
        if !self.admit(&ip, now) {
            return None;
        }

        let mut deque = self.failures.entry(ip).or_default();
        deque.push_back(now);
        Self::prune_window(&mut deque, self.window, now);

        if deque.len() >= self.threshold as usize {
            let reason = format!(
                "SMTP brute-force: {} failed SASL authentications from {} in window",
                deque.len(),
                key
            );
            let evidence_hash = Self::compute_evidence_hash(&ip, &reason);
            drop(deque);
            self.failures.remove(&ip);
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

        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn make_smtp_failure(ip: &str, ts: DateTime<Utc>) -> NormalizedEvent {
        let mut metadata = HashMap::new();
        metadata.insert("mechanism".to_string(), "LOGIN".to_string());
        NormalizedEvent {
            timestamp: ts,
            source_ip: ip.parse().unwrap(),
            event_type: EventType::SmtpAuthFailure,
            source_name: "postfix".to_string(),
            raw_line: "SASL LOGIN authentication failed".to_string(),
            metadata,
        }
    }

    #[test]
    fn four_failures_no_ban() {
        let mut det = SmtpBruteforceDetector::new();
        let ip = "192.168.1.100";
        let base = Utc::now();

        for i in 0..4 {
            let ts = base + chrono::Duration::seconds(i * 30);
            assert!(det.process(&make_smtp_failure(ip, ts)).is_none());
        }
    }

    #[test]
    fn five_failures_triggers_ban() {
        let mut det = SmtpBruteforceDetector::new();
        let ip = "192.168.1.100";
        let base = Utc::now();

        let mut signal = None;
        for i in 0..5 {
            let ts = base + chrono::Duration::seconds(i * 30);
            if let Some(s) = det.process(&make_smtp_failure(ip, ts)) {
                signal = Some(s);
            }
        }

        let s = signal.expect("should have triggered");
        assert_eq!(s.severity, 150);
        assert_eq!(s.confidence, 0.9);
        assert_eq!(s.suggested_action, Action::Ban(Duration::from_secs(86400)));
        assert_eq!(s.detector_name, "smtp_bruteforce");
        assert!(s.reason.contains("SMTP brute-force"));
    }

    #[test]
    fn six_failures_triggers_ban() {
        let mut det = SmtpBruteforceDetector::new();
        let ip = "192.168.1.100";
        let base = Utc::now();

        let mut signal = None;
        for i in 0..6 {
            let ts = base + chrono::Duration::seconds(i * 10);
            if let Some(s) = det.process(&make_smtp_failure(ip, ts)) {
                signal = Some(s);
            }
        }
        assert!(signal.is_some());
    }

    #[test]
    fn failures_outside_window_no_ban() {
        let mut det = SmtpBruteforceDetector::new(); // window=5min
        let ip = "192.168.1.100";
        let base = Utc::now();

        // 5 failures spread over 10 minutes
        for i in 0..5 {
            let ts = base + chrono::Duration::seconds(i * 150);
            assert!(
                det.process(&make_smtp_failure(ip, ts)).is_none(),
                "should not trigger when spread over 10min"
            );
        }
    }

    #[test]
    fn different_ips_independent() {
        let mut det = SmtpBruteforceDetector::new();
        let base = Utc::now();

        for i in 0..3 {
            let ts = base + chrono::Duration::seconds(i * 10);
            assert!(det.process(&make_smtp_failure("10.0.0.1", ts)).is_none());
            assert!(det.process(&make_smtp_failure("10.0.0.2", ts)).is_none());
        }
    }

    #[test]
    fn auth_failure_event_ignored() {
        let mut det = SmtpBruteforceDetector::new();
        let event = NormalizedEvent {
            timestamp: Utc::now(),
            source_ip: "1.2.3.4".parse().unwrap(),
            event_type: EventType::AuthFailure,
            source_name: "ssh".to_string(),
            raw_line: "test".to_string(),
            metadata: HashMap::new(),
        };
        assert!(det.process(&event).is_none());
    }

    #[test]
    fn http_event_ignored() {
        let mut det = SmtpBruteforceDetector::new();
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

    #[test]
    fn custom_config() {
        let mut det = SmtpBruteforceDetector::with_config(
            3,
            Duration::from_secs(120),
            Duration::from_secs(7200),
        );
        let ip = "10.0.0.1";
        let base = Utc::now();

        let mut signal = None;
        for i in 0..3 {
            let ts = base + chrono::Duration::seconds(i * 10);
            if let Some(s) = det.process(&make_smtp_failure(ip, ts)) {
                signal = Some(s);
            }
        }

        let s = signal.expect("should trigger at custom threshold 3");
        assert_eq!(s.suggested_action, Action::Ban(Duration::from_secs(7200)));
    }

    #[test]
    fn window_resets_after_trigger() {
        let mut det = SmtpBruteforceDetector::new(); // threshold=5
        let ip = "10.0.0.1";
        let base = Utc::now();

        // Trigger with 5 events
        for i in 0..5 {
            let ts = base + chrono::Duration::seconds(i * 10);
            det.process(&make_smtp_failure(ip, ts));
        }

        // After trigger, 4 more should NOT trigger
        let base2 = base + chrono::Duration::seconds(100);
        for i in 0..4 {
            let ts = base2 + chrono::Duration::seconds(i * 10);
            assert!(det.process(&make_smtp_failure(ip, ts)).is_none());
        }

        // 5th should trigger again
        let ts = base2 + chrono::Duration::seconds(4 * 10);
        let result = det.process(&make_smtp_failure(ip, ts));
        assert!(result.is_some(), "should trigger again after reset");
    }

    #[test]
    fn ipv6_failures_trigger() {
        let mut det = SmtpBruteforceDetector::new();
        let ip = "2001:db8::1";
        let base = Utc::now();

        let mut signal = None;
        for i in 0..5 {
            let ts = base + chrono::Duration::seconds(i * 10);
            if let Some(s) = det.process(&make_smtp_failure(ip, ts)) {
                signal = Some(s);
            }
        }

        let s = signal.expect("IPv6 should trigger");
        assert!(s.source_ip.addr().to_string().contains("2001:db8"));
        assert_eq!(s.severity, 150);
    }

    #[test]
    fn default_constructor() {
        let det = SmtpBruteforceDetector::default();
        assert_eq!(det.threshold, 5);
        assert_eq!(det.window, Duration::from_secs(300));
        assert_eq!(det.ban_duration, Duration::from_secs(86400));
        assert_eq!(det.name(), "smtp_bruteforce");
    }

    #[test]
    fn sliding_window_boundary() {
        let mut det = SmtpBruteforceDetector::with_config(
            3,
            Duration::from_secs(60),
            Duration::from_secs(3600),
        );
        let ip = "10.0.0.1";
        let base = Utc::now();

        // Event at t=0
        det.process(&make_smtp_failure(ip, base));
        // Event at t=30s
        det.process(&make_smtp_failure(ip, base + chrono::Duration::seconds(30)));
        // Event at t=61s — first event pruned, only 2 in window
        let result = det.process(&make_smtp_failure(ip, base + chrono::Duration::seconds(61)));
        assert!(result.is_none(), "first event should be pruned");
    }

    #[test]
    fn reason_contains_ip() {
        let mut det = SmtpBruteforceDetector::with_config(
            3,
            Duration::from_secs(300),
            Duration::from_secs(86400),
        );
        let ip = "10.0.0.42";
        let base = Utc::now();

        let mut signal = None;
        for i in 0..3 {
            let ts = base + chrono::Duration::seconds(i * 10);
            if let Some(s) = det.process(&make_smtp_failure(ip, ts)) {
                signal = Some(s);
            }
        }

        let s = signal.unwrap();
        assert!(s.reason.contains("10.0.0.42"));
        assert!(s.reason.contains("SMTP brute-force"));
        assert!(s.reason.contains("SASL"));
    }

    #[test]
    fn auth_success_ignored() {
        let mut det = SmtpBruteforceDetector::new();
        let event = NormalizedEvent {
            timestamp: Utc::now(),
            source_ip: "1.2.3.4".parse().unwrap(),
            event_type: EventType::AuthSuccess,
            source_name: "postfix".to_string(),
            raw_line: "test".to_string(),
            metadata: HashMap::new(),
        };
        assert!(det.process(&event).is_none());
    }

    fn nth_ip(i: u32) -> String {
        std::net::Ipv4Addr::from(u32::from(std::net::Ipv4Addr::new(100, 64, 0, 0)) + i).to_string()
    }

    #[test]
    fn flood_of_100k_sources_stays_under_the_cap() {
        let base = Utc::now();
        let det = SmtpBruteforceDetector::new().with_max_tracked_ips(1_000);
        for i in 0..100_000u32 {
            det.process(&make_smtp_failure(&nth_ip(i), base));
            assert!(det.failures.len() <= 1_000);
        }
        let det = SmtpBruteforceDetector::new();
        for i in 0..100_000u32 {
            det.process(&make_smtp_failure(&nth_ip(i), base));
        }
        assert!(det.failures.len() <= DEFAULT_MAX_TRACKED_IPS);
    }

    #[test]
    fn sweep_drops_sources_that_left_the_window() {
        let base = Utc::now();
        let det = SmtpBruteforceDetector::new(); // window 300 s
        for i in 0..100u32 {
            det.process(&make_smtp_failure(&nth_ip(i), base));
        }
        assert_eq!(det.failures.len(), 100);
        let later = base + chrono::Duration::seconds(600);
        let probe: IpAddr = "100.65.0.1".parse().unwrap();
        for _ in 0..SWEEP_EVERY {
            det.process(&make_smtp_failure("100.65.0.1", later));
            det.failures.remove(&probe);
        }
        assert_eq!(det.failures.len(), 0, "expired sources swept");
    }

    #[test]
    fn full_map_admits_new_source_once_old_ones_expire() {
        let base = Utc::now();
        let det = SmtpBruteforceDetector::with_config(2, Duration::from_secs(300), Duration::from_secs(3600))
            .with_max_tracked_ips(5);
        for i in 0..5u32 {
            det.process(&make_smtp_failure(&nth_ip(i), base));
        }
        let later = base + chrono::Duration::seconds(600);
        let fired = (0..2)
            .filter_map(|_| det.process(&make_smtp_failure("100.65.0.1", later)))
            .count();
        assert_eq!(fired, 1);
        // Full of live sources now: another new one is not counted.
        for i in 10..20u32 {
            det.process(&make_smtp_failure(&nth_ip(i), later));
        }
        assert!(det.failures.len() <= 5);
    }

    #[test]
    fn ipv6_rotation_inside_one_slash64_is_one_source() {
        let base = Utc::now();
        let det = SmtpBruteforceDetector::new();
        let s = (1..=5)
            .filter_map(|i| det.process(&make_smtp_failure(&format!("2001:db8:5::{i:x}"), base)))
            .next()
            .expect("five addresses of one /64 reach the threshold");
        assert_eq!(s.source_ip.to_string(), "2001:db8:5::/64");
        let det = SmtpBruteforceDetector::new().with_ipv6_prefix(0);
        assert!((1..=5).all(|i| det
            .process(&make_smtp_failure(&format!("2001:db8:5::{i:x}"), base))
            .is_none()));
    }
}
