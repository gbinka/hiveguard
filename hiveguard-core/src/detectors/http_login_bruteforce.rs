use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use ipnet::IpNet;

use crate::detector::Detector;
use crate::detectors::netkey::subnet_of;
use crate::detectors::rate_tier::{fmt_window, RateTier};
use crate::detectors::subnet_tier::SubnetTier;
use crate::http_path::normalize_path;
use crate::models::{Action, DetectionSignal, EventType, NormalizedEvent};

/// Sweep idle per-IP / per-subnet state every this many counted POSTs.
const SWEEP_EVERY: u64 = 4096;

/// HTTP login brute-force detector.
///
/// Tracks POST requests to login endpoints (e.g. `/wp-login.php`,
/// `/xmlrpc.php`) per IP in a sliding window. Detects bots that
/// spray login attempts across multiple WordPress sites.
///
/// Unlike `PathProbeDetector` (which fires on a single hit and is
/// too aggressive for legitimate admin login pages), this detector
/// uses threshold-based rate limiting — real users log in once or
/// twice, bots hammer the endpoint dozens of times.
///
/// A second, **long** tier (default 40 POSTs in 24 h, ban 7 days) catches
/// bots that learned the short threshold and stay just below it (e.g.
/// 17–18 POSTs per hour for days, or a credential-stuffing cycle every
/// 12 minutes). It keeps at most `long_threshold` compact timestamps per IP.
pub struct HttpLoginBruteforceDetector {
    /// Login paths to monitor (POST requests only).
    paths: Vec<String>,
    /// Number of POST requests in `window` to trigger detection.
    threshold: u32,
    /// Sliding window duration.
    window: Duration,
    /// Ban duration once threshold is exceeded.
    ban_duration: Duration,
    /// Sliding window of POST timestamps per IP.
    hits: DashMap<IpAddr, VecDeque<DateTime<Utc>>>,
    /// Optional subnet aggregation (UA-rotating botnets spreading the
    /// attempts over many addresses of one /24): prefix 0 = off per family.
    subnet_v4_prefix: u8,
    subnet_v6_prefix: u8,
    /// POSTs from the whole subnet within its window (default: `window`)
    /// from at least `min_distinct_ips` addresses, so one noisy host
    /// (handled per IP anyway) never bans its neighbours (threshold 0 = off).
    subnet: SubnetTier,
    /// Explicit subnet window / ban (`None` = follow `window` /
    /// `ban_duration`).
    subnet_window: Option<Duration>,
    subnet_ban_duration: Option<Duration>,
    /// Slow brute force per IP (threshold 0 = off).
    long: RateTier,
    events: AtomicU64,
}

/// Long-tier defaults (plugin keys `long_window_secs`, `long_threshold`,
/// `long_ban_duration_secs`).
pub const DEFAULT_LONG_WINDOW_SECS: u64 = 86_400;
pub const DEFAULT_LONG_THRESHOLD: u32 = 40;
pub const DEFAULT_LONG_BAN_SECS: u64 = 604_800;

fn default_long_tier() -> RateTier {
    RateTier::new(
        DEFAULT_LONG_THRESHOLD,
        Duration::from_secs(DEFAULT_LONG_WINDOW_SECS),
        Duration::from_secs(DEFAULT_LONG_BAN_SECS),
    )
}

/// Defaults applied when subnet aggregation is enabled without explicit
/// thresholds (plugin keys `subnet_threshold` / `subnet_min_distinct_ips`).
pub const DEFAULT_SUBNET_THRESHOLD: u32 = 20;
pub const DEFAULT_SUBNET_MIN_DISTINCT_IPS: usize = 5;

impl HttpLoginBruteforceDetector {
    pub fn new() -> Self {
        Self::with_config(
            default_login_paths(),
            5,
            Duration::from_secs(600),   // 10 min
            Duration::from_secs(86400), // 24h
        )
    }

    pub fn with_config(
        paths: Vec<String>,
        threshold: u32,
        window: Duration,
        ban_duration: Duration,
    ) -> Self {
        Self {
            paths,
            threshold,
            window,
            ban_duration,
            hits: DashMap::new(),
            subnet_v4_prefix: 0,
            subnet_v6_prefix: 0,
            subnet: SubnetTier::new(
                DEFAULT_SUBNET_THRESHOLD,
                DEFAULT_SUBNET_MIN_DISTINCT_IPS,
                window,
                ban_duration,
            ),
            subnet_window: None,
            subnet_ban_duration: None,
            long: default_long_tier(),
            events: AtomicU64::new(0),
        }
    }

    fn rebuild_subnet_tier(&mut self, threshold: u32, min_distinct_ips: usize) {
        self.subnet = SubnetTier::new(
            threshold,
            min_distinct_ips,
            self.subnet_window.unwrap_or(self.window),
            self.subnet_ban_duration.unwrap_or(self.ban_duration),
        );
    }

    /// Enable subnet aggregation: POSTs from all addresses of one IPv4
    /// `/v4_prefix` (IPv6 `/v6_prefix`) are counted together; when the subnet
    /// reaches `threshold` POSTs in the window from at least
    /// `min_distinct_ips` different addresses, the signal targets the whole
    /// (truncated) subnet. A prefix of 0 disables that family; `threshold`
    /// 0 disables both.
    pub fn with_subnet_aggregation(
        mut self,
        v4_prefix: u8,
        v6_prefix: u8,
        threshold: u32,
        min_distinct_ips: usize,
    ) -> Self {
        self.subnet_v4_prefix = v4_prefix.min(32);
        self.subnet_v6_prefix = v6_prefix.min(128);
        self.rebuild_subnet_tier(threshold, min_distinct_ips);
        self
    }

    /// Give subnet aggregation its own window and ban duration (`None` =
    /// the per-IP `window` / `ban_duration`). Botnets that send one burst
    /// per address and come back from the next address of the /24 hours
    /// later need a window far longer than the per-IP one.
    pub fn with_subnet_window(
        mut self,
        window: Option<Duration>,
        ban_duration: Option<Duration>,
    ) -> Self {
        self.subnet_window = window;
        self.subnet_ban_duration = ban_duration;
        let (threshold, min) = (self.subnet.threshold(), self.subnet.min_distinct_ips());
        self.rebuild_subnet_tier(threshold, min);
        self
    }

    /// Configure the long (slow brute-force) per-IP tier; `threshold` 0
    /// disables it.
    pub fn with_long_window(
        mut self,
        threshold: u32,
        window: Duration,
        ban_duration: Duration,
    ) -> Self {
        self.long = RateTier::new(threshold, window, ban_duration);
        self
    }

    fn long_signal(
        &self,
        ip: IpAddr,
        count: u32,
        path: &str,
        now: DateTime<Utc>,
    ) -> DetectionSignal {
        let reason = format!(
            "HTTP login brute-force (slow): {count} POST requests to '{path}' from {ip} in {}",
            fmt_window(self.long.window()),
        );
        let evidence = format!(
            "{ip}:http_login_bruteforce:long:{count}:{}",
            now.timestamp() / 60
        );
        DetectionSignal {
            source_ip: Self::ip_to_net(ip),
            severity: 180,
            confidence: 0.90,
            reason,
            evidence_hash: *blake3::hash(evidence.as_bytes()).as_bytes(),
            suggested_action: Action::Ban(self.long.ban_duration()),
            detector_name: self.name().to_string(),
            timestamp: now,
        }
    }

    fn maybe_sweep(&self, now: DateTime<Utc>) {
        if self.events.fetch_add(1, Ordering::Relaxed) % SWEEP_EVERY != SWEEP_EVERY - 1 {
            return;
        }
        let cutoff =
            now - chrono::Duration::from_std(self.window).unwrap_or(chrono::Duration::zero());
        self.hits
            .retain(|_, d| d.back().is_some_and(|t| *t >= cutoff));
        self.subnet.sweep(now);
        self.long.sweep(now);
    }

    /// Record a POST in the subnet window; returns the subnet signal when
    /// the subnet threshold and the distinct-IP minimum are both reached.
    fn subnet_check(&self, ip: IpAddr, now: DateTime<Utc>, path: &str) -> Option<DetectionSignal> {
        if !self.subnet.is_enabled() {
            return None;
        }
        let subnet = subnet_of(ip, self.subnet_v4_prefix, self.subnet_v6_prefix)?;
        let fire = self.subnet.record(subnet, ip, now)?;
        let (count, distinct) = (fire.count, fire.distinct_ips);
        let reason = format!(
            "HTTP login brute-force (subnet): {count} POST requests to '{path}' from {distinct} addresses in {subnet} in {}",
            fmt_window(self.subnet.window()),
        );
        let evidence = format!(
            "{subnet}:http_login_bruteforce:subnet:{count}:{}",
            now.timestamp() / 60
        );
        Some(DetectionSignal {
            source_ip: subnet,
            severity: 180,
            confidence: 0.90,
            reason,
            evidence_hash: *blake3::hash(evidence.as_bytes()).as_bytes(),
            suggested_action: Action::Ban(self.subnet.ban_duration()),
            detector_name: self.name().to_string(),
            timestamp: now,
        })
    }

    fn ip_to_net(ip: IpAddr) -> IpNet {
        match ip {
            IpAddr::V4(v4) => IpNet::V4(ipnet::Ipv4Net::new(v4, 32).unwrap()),
            IpAddr::V6(v6) => IpNet::V6(ipnet::Ipv6Net::new(v6, 128).unwrap()),
        }
    }

    fn compute_evidence_hash(ip: &IpAddr, count: u32) -> [u8; 32] {
        let input = format!("{ip}:http_login_bruteforce:{count}");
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

    /// Check if the request path matches any monitored login endpoint:
    /// prefix of the raw target or of the normalised path, so `//xmlrpc.php`,
    /// `/%78mlrpc.php` and `/./xmlrpc.php` (all served as `/xmlrpc.php`)
    /// count too.
    fn matches_login_path(&self, request_path: &str) -> bool {
        let hit = |p: &str| self.paths.iter().any(|l| p.starts_with(l.as_str()));
        hit(request_path) || hit(&normalize_path(request_path))
    }
}

impl Default for HttpLoginBruteforceDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for HttpLoginBruteforceDetector {
    fn name(&self) -> &str {
        "http_login_bruteforce"
    }

    /// The first signal of [`Detector::process_multi`] (the subnet one when
    /// the subnet fires: it covers the member IP as well).
    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        self.process_multi(event).into_iter().next()
    }

    /// Subnet signal first, then the per-IP one. The per-IP counters see
    /// every POST even when the subnet fires, so a subnet signal dropped by
    /// the whitelist or the scoring engine's excluded networks never costs
    /// the member IP its count.
    fn process_multi(&self, event: &NormalizedEvent) -> Vec<DetectionSignal> {
        // Match all HTTP event types — the response status doesn't matter,
        // the attempt itself is what we're counting.
        match event.event_type {
            EventType::HttpRequest | EventType::Http4xx | EventType::Http5xx => {}
            _ => return Vec::new(),
        }

        // Only count POST requests (GET to view the login page is normal).
        let Some(method) = event.metadata.get("method") else {
            return Vec::new();
        };
        if !method.eq_ignore_ascii_case("POST") {
            return Vec::new();
        }

        let Some(request_path) = event.metadata.get("path") else {
            return Vec::new();
        };
        if !self.matches_login_path(request_path) {
            return Vec::new();
        }

        let ip = event.source_ip;
        let now = event.timestamp;
        self.maybe_sweep(now);

        let mut out = Vec::with_capacity(2);
        out.extend(self.subnet_check(ip, now, request_path));
        out.extend(self.host_check(ip, now, request_path));
        out
    }
}

impl HttpLoginBruteforceDetector {
    /// Per-IP short and long tiers.
    fn host_check(
        &self,
        ip: IpAddr,
        now: DateTime<Utc>,
        request_path: &str,
    ) -> Option<DetectionSignal> {
        let long_fired = self.long.record(ip, now);

        let mut deque = self.hits.entry(ip).or_default();
        deque.push_back(now);
        Self::prune_window(&mut deque, self.window, now);

        let count = deque.len() as u32;
        if count < self.threshold {
            drop(deque);
            return long_fired.map(|n| self.long_signal(ip, n, request_path, now));
        }
        drop(deque);
        self.long.forget(&ip);

        let reason = format!(
            "HTTP login brute-force: {} POST requests to '{}' from {} in {:?}",
            count, request_path, ip, self.window,
        );
        let evidence_hash = Self::compute_evidence_hash(&ip, count);

        Some(DetectionSignal {
            source_ip: Self::ip_to_net(ip),
            severity: 180,
            confidence: 0.90,
            reason,
            evidence_hash,
            suggested_action: Action::Ban(self.ban_duration),
            detector_name: self.name().to_string(),
            timestamp: now,
        })
    }
}

fn default_login_paths() -> Vec<String> {
    vec!["/wp-login.php".into(), "/xmlrpc.php".into()]
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn make_post_event(ip: &str, path: &str, ts: DateTime<Utc>) -> NormalizedEvent {
        let mut metadata = HashMap::new();
        metadata.insert("path".to_string(), path.to_string());
        metadata.insert("method".to_string(), "POST".to_string());
        metadata.insert("status_code".to_string(), "200".to_string());
        NormalizedEvent {
            timestamp: ts,
            source_ip: ip.parse().unwrap(),
            event_type: EventType::HttpRequest,
            source_name: "nginx".to_string(),
            raw_line: String::new(),
            metadata,
        }
    }

    fn make_get_event(ip: &str, path: &str, ts: DateTime<Utc>) -> NormalizedEvent {
        let mut metadata = HashMap::new();
        metadata.insert("path".to_string(), path.to_string());
        metadata.insert("method".to_string(), "GET".to_string());
        metadata.insert("status_code".to_string(), "200".to_string());
        NormalizedEvent {
            timestamp: ts,
            source_ip: ip.parse().unwrap(),
            event_type: EventType::HttpRequest,
            source_name: "nginx".to_string(),
            raw_line: String::new(),
            metadata,
        }
    }

    #[test]
    fn test_single_post_no_signal() {
        let mut det = HttpLoginBruteforceDetector::new();
        let ev = make_post_event("1.2.3.4", "/wp-login.php", Utc::now());
        assert!(det.process(&ev).is_none());
    }

    #[test]
    fn test_get_requests_ignored() {
        let mut det = HttpLoginBruteforceDetector::new();
        let now = Utc::now();
        for i in 0..10 {
            let ts = now + chrono::Duration::seconds(i);
            let ev = make_get_event("1.2.3.4", "/wp-login.php", ts);
            assert!(det.process(&ev).is_none(), "GET #{} should not trigger", i);
        }
    }

    #[test]
    fn test_threshold_triggers() {
        let mut det = HttpLoginBruteforceDetector::with_config(
            vec!["/wp-login.php".into()],
            5,
            Duration::from_secs(600),
            Duration::from_secs(86400),
        );
        let now = Utc::now();
        for i in 0..4 {
            let ts = now + chrono::Duration::seconds(i * 10);
            let ev = make_post_event("10.0.0.1", "/wp-login.php", ts);
            assert!(det.process(&ev).is_none(), "POST #{} before threshold", i);
        }
        // 5th POST should trigger
        let ev = make_post_event(
            "10.0.0.1",
            "/wp-login.php",
            now + chrono::Duration::seconds(50),
        );
        let signal = det.process(&ev);
        assert!(signal.is_some(), "5th POST should trigger detection");
        let s = signal.unwrap();
        assert_eq!(s.severity, 180);
        assert!(s.reason.contains("HTTP login brute-force"));
    }

    #[test]
    fn test_different_ips_independent() {
        let mut det = HttpLoginBruteforceDetector::with_config(
            vec!["/wp-login.php".into()],
            3,
            Duration::from_secs(600),
            Duration::from_secs(86400),
        );
        let now = Utc::now();

        // 2 POSTs from each IP — neither should trigger
        for i in 0..2 {
            let ts = now + chrono::Duration::seconds(i * 10);
            let ev1 = make_post_event("1.1.1.1", "/wp-login.php", ts);
            let ev2 = make_post_event("2.2.2.2", "/wp-login.php", ts);
            assert!(det.process(&ev1).is_none());
            assert!(det.process(&ev2).is_none());
        }
    }

    #[test]
    fn test_window_expiry() {
        let mut det = HttpLoginBruteforceDetector::with_config(
            vec!["/wp-login.php".into()],
            3,
            Duration::from_secs(60),
            Duration::from_secs(86400),
        );
        let now = Utc::now();

        // 2 POSTs now
        for i in 0..2 {
            let ts = now + chrono::Duration::seconds(i);
            let ev = make_post_event("10.0.0.1", "/wp-login.php", ts);
            assert!(det.process(&ev).is_none());
        }

        // 3rd POST 2 minutes later — first 2 should have expired
        let ev = make_post_event(
            "10.0.0.1",
            "/wp-login.php",
            now + chrono::Duration::seconds(121),
        );
        assert!(det.process(&ev).is_none(), "Old hits should have expired");
    }

    #[test]
    fn test_xmlrpc_detected() {
        let mut det = HttpLoginBruteforceDetector::with_config(
            vec!["/xmlrpc.php".into()],
            2,
            Duration::from_secs(600),
            Duration::from_secs(86400),
        );
        let now = Utc::now();
        let ev1 = make_post_event("5.5.5.5", "/xmlrpc.php", now);
        assert!(det.process(&ev1).is_none());
        let ev2 = make_post_event("5.5.5.5", "/xmlrpc.php", now + chrono::Duration::seconds(5));
        assert!(
            det.process(&ev2).is_some(),
            "2nd POST to xmlrpc should trigger"
        );
    }

    #[test]
    fn test_non_login_path_ignored() {
        let mut det = HttpLoginBruteforceDetector::new();
        let now = Utc::now();
        for i in 0..10 {
            let ts = now + chrono::Duration::seconds(i);
            let ev = make_post_event("1.2.3.4", "/contact-form", ts);
            assert!(det.process(&ev).is_none());
        }
    }

    #[test]
    fn test_http5xx_counted() {
        let mut det = HttpLoginBruteforceDetector::with_config(
            vec!["/wp-login.php".into()],
            2,
            Duration::from_secs(600),
            Duration::from_secs(86400),
        );
        let now = Utc::now();

        // POST returning 503 (Http5xx) should still be counted
        let mut metadata = HashMap::new();
        metadata.insert("path".to_string(), "/wp-login.php".to_string());
        metadata.insert("method".to_string(), "POST".to_string());
        metadata.insert("status_code".to_string(), "503".to_string());
        let ev1 = NormalizedEvent {
            timestamp: now,
            source_ip: "9.9.9.9".parse().unwrap(),
            event_type: EventType::Http5xx,
            source_name: "nginx".to_string(),
            raw_line: String::new(),
            metadata: metadata.clone(),
        };
        assert!(det.process(&ev1).is_none());

        let ev2 = NormalizedEvent {
            timestamp: now + chrono::Duration::seconds(5),
            source_ip: "9.9.9.9".parse().unwrap(),
            event_type: EventType::Http5xx,
            source_name: "nginx".to_string(),
            raw_line: String::new(),
            metadata,
        };
        assert!(det.process(&ev2).is_some());
    }

    fn rotating_subnet_detector() -> HttpLoginBruteforceDetector {
        HttpLoginBruteforceDetector::with_config(
            vec!["/wp-login.php".into()],
            5,
            Duration::from_secs(600),
            Duration::from_secs(86400),
        )
        .with_subnet_aggregation(24, 64, 20, 5)
    }

    #[test]
    fn subnet_aggregation_off_by_default() {
        let det = HttpLoginBruteforceDetector::new();
        let now = Utc::now();
        // 50 IPs × 1 POST each: never reaches the per-IP threshold.
        for i in 1..=50 {
            let ev = make_post_event(&format!("100.64.53.{i}"), "/wp-login.php", now);
            assert!(det.process(&ev).is_none());
        }
    }

    #[test]
    fn ua_rotating_botnet_in_one_slash24_bans_the_subnet() {
        let det = rotating_subnet_detector();
        let now = Utc::now();
        let mut fired = None;
        for i in 1..=50u32 {
            let ev = make_post_event(
                &format!("100.64.53.{i}"),
                "/wp-login.php",
                now + chrono::Duration::seconds(i as i64),
            );
            if let Some(s) = det.process(&ev) {
                fired = Some((i, s));
                break;
            }
        }
        let (at, signal) = fired.expect("subnet signal");
        assert_eq!(at, 20);
        // Truncated network, so the scoring bucket key is stable and the
        // ban covers the whole /24 (no /24 → /32 collapse).
        assert_eq!(signal.source_ip.to_string(), "100.64.53.0/24");
        assert_eq!(signal.source_ip.addr().to_string(), "100.64.53.0");
        assert!(signal.severity as f32 * signal.confidence >= 100.0);
        assert!(signal.reason.contains("20 addresses"));
    }

    #[test]
    fn single_noisy_host_does_not_ban_its_subnet() {
        let det = HttpLoginBruteforceDetector::with_config(
            vec!["/wp-login.php".into()],
            1000, // per-IP rule effectively off for this test
            Duration::from_secs(600),
            Duration::from_secs(86400),
        )
        .with_subnet_aggregation(24, 64, 20, 5);
        let now = Utc::now();
        for i in 0..40 {
            let ip = format!("100.64.53.{}", 1 + (i % 4)); // only 4 distinct IPs
            let ev = make_post_event(&ip, "/wp-login.php", now + chrono::Duration::seconds(i));
            assert!(det.process(&ev).is_none(), "below min_distinct_ips");
        }
    }

    #[test]
    fn subnet_window_expires() {
        let det = rotating_subnet_detector();
        let now = Utc::now();
        for i in 1..=19u32 {
            let ev = make_post_event(&format!("100.64.53.{i}"), "/wp-login.php", now);
            assert!(det.process(&ev).is_none());
        }
        // 11 minutes later the first 19 are out of the 10-minute window.
        let later = now + chrono::Duration::seconds(660);
        let ev = make_post_event("100.64.53.100", "/wp-login.php", later);
        assert!(det.process(&ev).is_none());
    }

    #[test]
    fn ipv6_subnet_aggregation() {
        let det = rotating_subnet_detector();
        let now = Utc::now();
        let mut last = None;
        for i in 1..=20u32 {
            let ev = make_post_event(&format!("2001:db8:7:7::{i:x}"), "/wp-login.php", now);
            last = det.process(&ev);
        }
        assert_eq!(
            last.expect("v6 subnet").source_ip.to_string(),
            "2001:db8:7:7::/64"
        );
    }

    /// Production 2026-11: WordPress login kits send ~20 POSTs per address in
    /// 1–3 min (banned on the 20th by the 20 / 1 h per-IP rule) and continue
    /// from the next address of the same /24 hours later. A 24 h subnet
    /// window bans the /24 during the second address's burst.
    #[test]
    fn subnet_window_and_ban_can_be_longer_than_the_per_ip_window() {
        let det = prod_short_tier()
            .with_subnet_aggregation(24, 64, 30, 2)
            .with_subnet_window(
                Some(Duration::from_secs(86_400)),
                Some(Duration::from_secs(172_800)),
            );
        let t0 = Utc::now();
        let mut delivered = 0;
        let mut subnet = None;
        'outer: for h in 0..20i64 {
            let ip = format!("100.64.86.{}", h + 1);
            for k in 0..20i64 {
                let ts = t0 + chrono::Duration::hours(2 * h) + chrono::Duration::seconds(6 * k);
                delivered += 1;
                let out = det.process_multi(&make_post_event(&ip, "/wp-login.php", ts));
                if let Some(s) = out.iter().find(|s| s.source_ip.prefix_len() == 24) {
                    subnet = Some(s.clone());
                    break 'outer;
                }
                if !out.is_empty() {
                    break; // host banned
                }
            }
        }
        let s = subnet.expect("subnet signal");
        assert_eq!(delivered, 30, "instead of 400");
        assert_eq!(s.source_ip.to_string(), "100.64.86.0/24");
        assert_eq!(
            s.suggested_action,
            Action::Ban(Duration::from_secs(172_800))
        );
        assert!(s.reason.contains("in 24h"), "{}", s.reason);

        // Without the explicit window the subnet tier follows the 1 h window.
        let det = prod_short_tier().with_subnet_aggregation(24, 64, 30, 2);
        for h in 0..20i64 {
            for k in 0..19i64 {
                let ts = t0 + chrono::Duration::hours(2 * h) + chrono::Duration::seconds(6 * k);
                let ev = make_post_event(&format!("100.64.87.{}", h + 1), "/wp-login.php", ts);
                assert!(det.process_multi(&ev).is_empty());
            }
        }
    }

    #[test]
    fn subnet_and_host_signals_are_both_emitted() {
        let det = rotating_subnet_detector(); // per IP 5, subnet 20 from 5 IPs
        let now = Utc::now();
        // 4 + 4 + 4 + 3 = 15 POSTs from four addresses.
        for i in 1..=4u32 {
            for k in 0..(if i == 4 { 3 } else { 4 }) {
                let ev = make_post_event(
                    &format!("100.64.88.{i}"),
                    "/wp-login.php",
                    now + chrono::Duration::seconds(k),
                );
                assert!(det.process_multi(&ev).is_empty());
            }
        }
        // 5th address: 4 POSTs, then the 5th is the 20th of the /24 *and* the
        // 5th of the address.
        let mut out = Vec::new();
        for k in 0..5 {
            out = det.process_multi(&make_post_event(
                "100.64.88.5",
                "/wp-login.php",
                now + chrono::Duration::seconds(k),
            ));
        }
        let nets: Vec<String> = out.iter().map(|s| s.source_ip.to_string()).collect();
        assert_eq!(nets, ["100.64.88.0/24", "100.64.88.5/32"]);
    }

    #[test]
    fn rewritten_login_paths_are_counted() {
        // 2026-10-22: 29.5k `POST //xmlrpc.php` went unnoticed; nginx merges
        // the slashes and WordPress serves the request.
        for path in [
            "//xmlrpc.php",
            "/%78mlrpc.php",
            "/./xmlrpc.php",
            "///wp-login.php",
            "/wp-content/../wp-login.php?redirect_to=%2Fwp-admin%2F",
        ] {
            let det = HttpLoginBruteforceDetector::new(); // 5 / 600 s
            let now = Utc::now();
            let mut last = None;
            for i in 0..5 {
                let ev = make_post_event("100.64.21.7", path, now + chrono::Duration::seconds(i));
                last = det.process(&ev);
            }
            let s = last.unwrap_or_else(|| panic!("{path}: 5th POST must signal"));
            // The reason keeps the raw path as evidence.
            assert!(s.reason.contains(path), "{path}: {}", s.reason);
        }
    }

    // --- Long (slow brute-force) tier ---

    /// Production config of the short tier (20 POSTs / 1 h, ban 24 h).
    fn prod_short_tier() -> HttpLoginBruteforceDetector {
        HttpLoginBruteforceDetector::with_config(
            default_login_paths(),
            20,
            Duration::from_secs(3600),
            Duration::from_secs(86_400),
        )
    }

    /// Production 2026-10: one IP sent 17–18 POSTs/h to wp-login.php for six
    /// days against a 20/h threshold and was never banned. The long tier
    /// (40 / 24 h) bans it on the 40th POST, after ~2.3 h, for 7 days.
    #[test]
    fn long_tier_catches_bot_staying_below_hourly_threshold() {
        let det = prod_short_tier();
        let t0 = Utc::now();
        let mut fired = None;
        // 18 POSTs per hour, evenly spaced (200 s apart).
        for i in 0..(18 * 24) {
            let ts = t0 + chrono::Duration::seconds(i * 200);
            if let Some(s) = det.process(&make_post_event("100.64.20.1", "/wp-login.php", ts)) {
                fired = Some((i + 1, s));
                break;
            }
        }
        let (n, s) = fired.expect("long tier fires");
        assert_eq!(n, 40);
        assert_eq!(
            s.suggested_action,
            Action::Ban(Duration::from_secs(DEFAULT_LONG_BAN_SECS))
        );
        assert!(
            s.reason.contains("(slow)") && s.reason.contains("24h"),
            "{}",
            s.reason
        );
        assert_eq!(s.source_ip.to_string(), "100.64.20.1/32");
    }

    /// Production 2026-10: a credential-stuffing bot ran one login cycle
    /// every ~12 min (one POST to the shop's loginPost) for 27 h. With the
    /// shop's login path configured and a 30 / 24 h long tier it is banned
    /// after 6 h; the short tier (5 / 10 min) never fires.
    #[test]
    fn long_tier_catches_shop_login_cycle_every_12_minutes() {
        let det = HttpLoginBruteforceDetector::with_config(
            vec!["/customer/account/loginPost".into()],
            5,
            Duration::from_secs(600),
            Duration::from_secs(86_400),
        )
        .with_long_window(
            30,
            Duration::from_secs(86_400),
            Duration::from_secs(604_800),
        );
        let t0 = Utc::now();
        let mut fired_after = None;
        for cycle in 0..126 {
            let ts = t0 + chrono::Duration::minutes(cycle * 12);
            if det
                .process(&make_post_event(
                    "100.64.21.1",
                    "/customer/account/loginPost/",
                    ts,
                ))
                .is_some()
            {
                fired_after = Some(ts - t0);
                break;
            }
        }
        let after = fired_after.expect("fires");
        assert_eq!(
            after,
            chrono::Duration::minutes(29 * 12),
            "30th cycle, ~6 h"
        );
    }

    #[test]
    fn long_tier_ignores_normal_editor_logins_and_can_be_disabled() {
        let det = HttpLoginBruteforceDetector::new();
        let t0 = Utc::now();
        // An editor logging in 6 times a day for 30 days.
        for day in 0..30 {
            for k in 0..6 {
                let ts = t0 + chrono::Duration::hours(day * 24 + k * 3);
                assert!(det
                    .process(&make_post_event("100.64.22.1", "/wp-login.php", ts))
                    .is_none());
            }
        }
        // Disabled: 4 POSTs/10 min forever never bans.
        let off = HttpLoginBruteforceDetector::new().with_long_window(
            0,
            Duration::from_secs(86_400),
            Duration::from_secs(1),
        );
        for i in 0..500 {
            let ts = t0 + chrono::Duration::seconds(i * 151);
            assert!(off
                .process(&make_post_event("100.64.22.2", "/wp-login.php", ts))
                .is_none());
        }
    }

    #[test]
    fn normalisation_does_not_widen_the_login_paths() {
        let det = HttpLoginBruteforceDetector::new();
        let now = Utc::now();
        for (i, path) in [
            "/blog//xmlrpc-guide",
            "/wp-loginx",
            "/%2Fcontact",
            "/x/xmlrpc.php",
        ]
        .iter()
        .cycle()
        .take(20)
        .enumerate()
        {
            let ev = make_post_event(
                "100.64.21.8",
                path,
                now + chrono::Duration::seconds(i as i64),
            );
            assert!(det.process(&ev).is_none(), "{path}");
        }
    }

    #[test]
    fn short_tier_ban_resets_long_tier() {
        let det = HttpLoginBruteforceDetector::new(); // short 5 / 10 min
        let t0 = Utc::now();
        // 30 slow POSTs, then a burst of 5 -> short tier.
        for i in 0..30 {
            assert!(det
                .process(&make_post_event(
                    "100.64.23.1",
                    "/wp-login.php",
                    t0 + chrono::Duration::minutes(i * 15)
                ))
                .is_none());
        }
        let burst = t0 + chrono::Duration::hours(8);
        let mut last = None;
        for i in 0..5 {
            last = det.process(&make_post_event(
                "100.64.23.1",
                "/wp-login.php",
                burst + chrono::Duration::seconds(i),
            ));
        }
        assert_eq!(
            last.expect("short tier").suggested_action,
            Action::Ban(Duration::from_secs(86_400))
        );
        // The long history was dropped: 9 more slow POSTs do not reach 40.
        for i in 1..=9 {
            assert!(det
                .process(&make_post_event(
                    "100.64.23.1",
                    "/wp-login.php",
                    burst + chrono::Duration::minutes(i * 15)
                ))
                .is_none());
        }
    }
}
