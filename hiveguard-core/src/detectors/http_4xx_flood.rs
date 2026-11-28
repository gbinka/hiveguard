use std::collections::VecDeque;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use ipnet::IpNet;

use crate::detector::Detector;
use crate::detectors::netkey::{source_key, FullSweepGate, DEFAULT_IPV6_PREFIX};
use crate::http_path::normalize_path;
use crate::models::{Action, DetectionSignal, EventType, NormalizedEvent};

/// Status codes never counted by default: nginx's 499 means the *client*
/// closed the connection (a phone scrolling past a gallery aborts dozens of
/// image downloads in a second) — it says nothing about the request being
/// hostile. 444 (nginx dropped the connection) is still counted.
pub fn default_ignore_statuses() -> Vec<u16> {
    vec![499]
}

/// Paths whose 4xx responses are not counted by default (prefixes of the
/// normalised path, case-insensitive). Browsers fetch these on their own
/// and many sites do not have them: Safari / iOS asks for several
/// `/apple-touch-icon*.png` variants per page view, so a few colleagues
/// behind one NAT address (an academic network, 2026-10) produced a 404
/// burst and a ban. `/.well-known/` as a whole is **not** listed — scanners
/// probe it for webshells (`/.well-known/core.php`) and ACME leftovers —
/// only the files that apps and browsers request automatically.
pub fn default_ignore_paths() -> Vec<String> {
    [
        "/apple-touch-icon",
        "/favicon.ico",
        "/browserconfig.xml",
        "/site.webmanifest",
        "/.well-known/apple-app-site-association",
        "/.well-known/assetlinks.json",
        "/.well-known/traffic-advice",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Default cap of sources tracked at once (plugin key `max_tracked_ips`).
pub const DEFAULT_MAX_TRACKED_IPS: usize = 50_000;

/// Sweep idle per-source state every this many counted events.
const SWEEP_EVERY: u64 = 4096;

/// HTTP 4xx flood detector.
///
/// Tracks 4xx error counts per IP in a sliding window.
/// Triggers when an IP exceeds the threshold within the window.
///
/// IPv6 sources are counted per `/ipv6_prefix` (default /64) and banned as
/// that prefix, so rotating addresses inside one /64 does not reset the
/// count. Memory is bounded: sources whose newest hit left the window are
/// swept every 4096 counted events, and at most `max_tracked_ips` sources are
/// tracked; when full (after a sweep) new sources are not counted (fail-open)
/// until room frees up.
pub struct Http4xxFloodDetector {
    threshold: u32,
    window: Duration,
    ban_duration: Duration,
    /// Status codes that are not counted (`status_code` metadata).
    ignore_statuses: Vec<u16>,
    /// Lower-cased prefixes of the normalised path that are not counted.
    ignore_paths: Vec<String>,
    /// Sliding window of 4xx timestamps per source key (at most
    /// `threshold` entries: the deque is dropped when the detector fires).
    hits: DashMap<IpAddr, VecDeque<DateTime<Utc>>>,
    /// IPv6 aggregation prefix (0/128 = per address).
    ipv6_prefix: u8,
    /// Cap of sources tracked at once.
    max_tracked_ips: usize,
    events: AtomicU64,
    full_sweep: FullSweepGate,
}

impl Http4xxFloodDetector {
    pub fn new() -> Self {
        Self {
            threshold: 50,
            window: Duration::from_secs(60),        // 1 min
            ban_duration: Duration::from_secs(3600), // 1h
            ignore_statuses: default_ignore_statuses(),
            ignore_paths: default_ignore_paths(),
            hits: DashMap::new(),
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
            ignore_statuses: default_ignore_statuses(),
            ignore_paths: default_ignore_paths(),
            hits: DashMap::new(),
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

    fn cutoff(&self, now: DateTime<Utc>) -> DateTime<Utc> {
        now - chrono::Duration::from_std(self.window).unwrap_or(chrono::Duration::zero())
    }

    fn maybe_sweep(&self, now: DateTime<Utc>) {
        if self.events.fetch_add(1, Ordering::Relaxed) % SWEEP_EVERY == SWEEP_EVERY - 1 {
            self.sweep(now);
        }
    }

    /// Drop sources whose newest hit left the window.
    fn sweep(&self, now: DateTime<Utc>) {
        let cutoff = self.cutoff(now);
        self.hits.retain(|_, d| d.back().is_some_and(|t| *t >= cutoff));
    }

    /// May `key` be tracked? When the map is full, sweeps (at most once per
    /// second, see [`FullSweepGate`]); fails open (source not counted) if it
    /// is still full of live sources.
    fn admit(&self, key: &IpAddr, now: DateTime<Utc>) -> bool {
        if self.hits.len() < self.max_tracked_ips || self.hits.contains_key(key) {
            return true;
        }
        if self.full_sweep.ready() {
            self.sweep(now);
        }
        self.hits.len() < self.max_tracked_ips
    }

    /// Replace the list of status codes that are not counted
    /// (default [`default_ignore_statuses`]; empty = count every 4xx).
    pub fn with_ignore_statuses(mut self, statuses: Vec<u16>) -> Self {
        self.ignore_statuses = statuses;
        self
    }

    /// Replace the list of ignored path prefixes (default
    /// [`default_ignore_paths`]; empty = count every path). Matched
    /// case-insensitively against the normalised path (query cut, slashes
    /// merged, one percent-decode, dot segments resolved).
    pub fn with_ignore_paths(mut self, paths: Vec<String>) -> Self {
        self.ignore_paths = paths
            .into_iter()
            .map(|p| p.trim().to_lowercase())
            .filter(|p| !p.is_empty())
            .collect();
        self
    }

    fn ignored_path(&self, event: &NormalizedEvent) -> bool {
        if self.ignore_paths.is_empty() {
            return false;
        }
        let Some(raw) = event.metadata.get("path") else {
            return false;
        };
        let path = normalize_path(raw).to_lowercase();
        self.ignore_paths
            .iter()
            .any(|p| path.starts_with(p.as_str()))
    }

    fn ignored_status(&self, event: &NormalizedEvent) -> bool {
        !self.ignore_statuses.is_empty()
            && event
                .metadata
                .get("status_code")
                .and_then(|s| s.trim().parse::<u16>().ok())
                .is_some_and(|code| self.ignore_statuses.contains(&code))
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

impl Default for Http4xxFloodDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for Http4xxFloodDetector {
    fn name(&self) -> &str {
        "http_4xx_flood"
    }

    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        if event.event_type != EventType::Http4xx
            || self.ignored_status(event)
            || self.ignored_path(event)
        {
            return None;
        }

        // IPv6: one key per /ipv6_prefix (address rotation inside a /64).
        let key: IpNet = source_key(event.source_ip, self.ipv6_prefix);
        let ip = key.addr();
        let now = event.timestamp;
        self.maybe_sweep(now);
        if !self.admit(&ip, now) {
            return None;
        }

        let mut deque = self.hits.entry(ip).or_default();
        deque.push_back(now);
        Self::prune_window(&mut deque, self.window, now);

        if deque.len() >= self.threshold as usize {
            let reason = format!(
                "HTTP 4xx flood: {} errors from {} in window",
                deque.len(),
                key
            );
            let evidence_hash = Self::compute_evidence_hash(&ip, &reason);
            drop(deque);
            self.hits.remove(&ip);
            return Some(DetectionSignal {
                source_ip: key,
                // 120 × 0.85 = 102 ≥ the default ban threshold (100): one
                // flood signal must ban on its own. With 0.8 it scored 96 and
                // needed a second signal inside the scoring window.
                severity: 120,
                confidence: 0.85,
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

    fn make_4xx_event(ip: &str, ts: DateTime<Utc>) -> NormalizedEvent {
        let mut metadata = HashMap::new();
        metadata.insert("path".to_string(), "/some/path".to_string());
        metadata.insert("status_code".to_string(), "404".to_string());
        NormalizedEvent {
            timestamp: ts,
            source_ip: ip.parse().unwrap(),
            event_type: EventType::Http4xx,
            source_name: "nginx".to_string(),
            raw_line: "GET /some/path 404".to_string(),
            metadata,
        }
    }

    #[test]
    fn forty_nine_requests_no_ban() {
        let mut det = Http4xxFloodDetector::new(); // threshold=50
        let ip = "10.0.0.1";
        let base = Utc::now();

        for i in 0..49 {
            let ts = base + chrono::Duration::seconds(i);
            assert!(det.process(&make_4xx_event(ip, ts)).is_none());
        }
    }

    #[test]
    fn fifty_requests_triggers_ban() {
        let mut det = Http4xxFloodDetector::new(); // threshold=50
        let ip = "10.0.0.1";
        let base = Utc::now();

        let mut signal = None;
        for i in 0..50 {
            let ts = base + chrono::Duration::seconds(i);
            if let Some(s) = det.process(&make_4xx_event(ip, ts)) {
                signal = Some(s);
            }
        }

        let s = signal.expect("should have triggered at 50");
        assert_eq!(s.severity, 120);
        assert_eq!(s.confidence, 0.85);
        assert!(s.severity as f32 * s.confidence >= 100.0, "single signal must reach the ban threshold");
        assert_eq!(s.suggested_action, Action::Ban(Duration::from_secs(3600)));
        assert_eq!(s.detector_name, "http_4xx_flood");
    }

    #[test]
    fn fifty_one_requests_triggers_ban() {
        let mut det = Http4xxFloodDetector::new(); // threshold=50
        let ip = "10.0.0.1";
        let base = Utc::now();

        let mut signal = None;
        for i in 0..51 {
            let ts = base + chrono::Duration::seconds(i);
            if let Some(s) = det.process(&make_4xx_event(ip, ts)) {
                signal = Some(s);
            }
        }
        assert!(signal.is_some(), "51 requests should trigger");
    }

    #[test]
    fn requests_outside_window_no_ban() {
        let mut det = Http4xxFloodDetector::new(); // threshold=50, window=60s
        let ip = "10.0.0.1";
        let base = Utc::now();

        // Send 50 requests spread over 120 seconds (2x the window)
        for i in 0..50 {
            let ts = base + chrono::Duration::milliseconds(i * 2400); // ~2.4s apart = 120s total
            assert!(
                det.process(&make_4xx_event(ip, ts)).is_none(),
                "should not trigger when spread over 2 minutes"
            );
        }
    }

    #[test]
    fn different_ips_independent() {
        let mut det = Http4xxFloodDetector::new(); // threshold=50
        let base = Utc::now();

        // 30 from each IP — neither reaches 50
        for i in 0..30 {
            let ts = base + chrono::Duration::seconds(i);
            assert!(det.process(&make_4xx_event("10.0.0.1", ts)).is_none());
            assert!(det.process(&make_4xx_event("10.0.0.2", ts)).is_none());
        }
    }

    #[test]
    fn http_request_event_ignored() {
        let mut det = Http4xxFloodDetector::new();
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
    fn http5xx_event_ignored() {
        let mut det = Http4xxFloodDetector::new();
        let event = NormalizedEvent {
            timestamp: Utc::now(),
            source_ip: "1.2.3.4".parse().unwrap(),
            event_type: EventType::Http5xx,
            source_name: "nginx".to_string(),
            raw_line: "GET /".to_string(),
            metadata: HashMap::new(),
        };
        assert!(det.process(&event).is_none());
    }

    #[test]
    fn auth_failure_event_ignored() {
        let mut det = Http4xxFloodDetector::new();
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
    fn custom_config_lower_threshold() {
        let mut det = Http4xxFloodDetector::with_config(
            10,
            Duration::from_secs(60),
            Duration::from_secs(7200),
        );
        let ip = "10.0.0.1";
        let base = Utc::now();

        let mut signal = None;
        for i in 0..10 {
            let ts = base + chrono::Duration::seconds(i);
            if let Some(s) = det.process(&make_4xx_event(ip, ts)) {
                signal = Some(s);
            }
        }

        let s = signal.expect("should trigger at custom threshold 10");
        assert_eq!(s.suggested_action, Action::Ban(Duration::from_secs(7200)));
    }

    #[test]
    fn window_resets_after_trigger() {
        let mut det = Http4xxFloodDetector::with_config(
            5,
            Duration::from_secs(60),
            Duration::from_secs(3600),
        );
        let ip = "10.0.0.1";
        let base = Utc::now();

        // Trigger with 5 events
        for i in 0..5 {
            let ts = base + chrono::Duration::seconds(i);
            det.process(&make_4xx_event(ip, ts));
        }

        // After trigger, 4 more should NOT trigger
        let base2 = base + chrono::Duration::seconds(10);
        for i in 0..4 {
            let ts = base2 + chrono::Duration::seconds(i);
            assert!(det.process(&make_4xx_event(ip, ts)).is_none());
        }

        // But 5th should trigger again
        let ts = base2 + chrono::Duration::seconds(4);
        let result = det.process(&make_4xx_event(ip, ts));
        assert!(result.is_some(), "should trigger again after reset");
    }

    #[test]
    fn ipv6_triggers() {
        let mut det = Http4xxFloodDetector::with_config(
            3,
            Duration::from_secs(60),
            Duration::from_secs(3600),
        );
        let ip = "2001:db8::1";
        let base = Utc::now();

        let mut signal = None;
        for i in 0..3 {
            let ts = base + chrono::Duration::seconds(i);
            if let Some(s) = det.process(&make_4xx_event(ip, ts)) {
                signal = Some(s);
            }
        }

        let s = signal.expect("IPv6 should trigger");
        assert!(s.source_ip.addr().to_string().contains("2001:db8"));
    }

    #[test]
    fn default_constructor() {
        let det = Http4xxFloodDetector::default();
        assert_eq!(det.threshold, 50);
        assert_eq!(det.window, Duration::from_secs(60));
        assert_eq!(det.ban_duration, Duration::from_secs(3600));
        assert_eq!(det.name(), "http_4xx_flood");
    }

    #[test]
    fn sliding_window_boundary() {
        let mut det = Http4xxFloodDetector::with_config(
            3,
            Duration::from_secs(60),
            Duration::from_secs(3600),
        );
        let ip = "10.0.0.1";
        let base = Utc::now();

        // Event at t=0
        det.process(&make_4xx_event(ip, base));
        // Event at t=30s
        det.process(&make_4xx_event(ip, base + chrono::Duration::seconds(30)));
        // Event at t=61s — first event pruned, only 2 in window
        let result = det.process(&make_4xx_event(ip, base + chrono::Duration::seconds(61)));
        assert!(result.is_none(), "first event should be pruned");
    }

    #[test]
    fn reason_contains_count_and_ip() {
        let mut det = Http4xxFloodDetector::with_config(
            3,
            Duration::from_secs(60),
            Duration::from_secs(3600),
        );
        let ip = "10.0.0.42";
        let base = Utc::now();

        let mut signal = None;
        for i in 0..3 {
            let ts = base + chrono::Duration::seconds(i);
            if let Some(s) = det.process(&make_4xx_event(ip, ts)) {
                signal = Some(s);
            }
        }

        let s = signal.unwrap();
        assert!(s.reason.contains("10.0.0.42"));
        assert!(s.reason.contains("HTTP 4xx flood"));
    }

    fn make_status_event(ip: &str, status: u16, ts: DateTime<Utc>) -> NormalizedEvent {
        let mut e = make_4xx_event(ip, ts);
        e.metadata
            .insert("status_code".to_string(), status.to_string());
        e
    }

    #[test]
    fn client_closed_499_is_not_counted_by_default() {
        // 2026-10-21: an iPhone scrolling a gallery aborted 102 image
        // downloads within a second (102 × 499) and got banned.
        let det = Http4xxFloodDetector::new();
        let base = Utc::now();
        for i in 0..150 {
            let ev = make_status_event(
                "100.64.30.1",
                499,
                base + chrono::Duration::milliseconds(i * 10),
            );
            assert!(det.process(&ev).is_none(), "499 #{i} must not count");
        }
        // 499s do not pre-fill the window either.
        for i in 0..49 {
            let ev = make_status_event(
                "100.64.30.1",
                404,
                base + chrono::Duration::milliseconds(2000 + i),
            );
            assert!(det.process(&ev).is_none());
        }
    }

    #[test]
    fn nginx_444_and_other_4xx_still_count() {
        let det = Http4xxFloodDetector::new();
        let base = Utc::now();
        let mut fired = false;
        for i in 0..50 {
            let status = if i % 2 == 0 { 444 } else { 400 };
            let ev = make_status_event(
                "100.64.30.2",
                status,
                base + chrono::Duration::milliseconds(i * 10),
            );
            fired |= det.process(&ev).is_some();
        }
        assert!(fired, "444/400 flood must still be detected");
    }

    #[test]
    fn ignore_statuses_is_configurable() {
        let base = Utc::now();
        // Empty list = historic behaviour, 499 counted.
        let det = Http4xxFloodDetector::new().with_ignore_statuses(Vec::new());
        let fired = (0..50).any(|i| {
            det.process(&make_status_event(
                "100.64.30.3",
                499,
                base + chrono::Duration::milliseconds(i),
            ))
            .is_some()
        });
        assert!(fired);
        // Custom list.
        let det = Http4xxFloodDetector::new().with_ignore_statuses(vec![404, 499]);
        assert!((0..100).all(|i| {
            det.process(&make_status_event(
                "100.64.30.4",
                404,
                base + chrono::Duration::milliseconds(i),
            ))
            .is_none()
        }));
        // Events without a status code are counted as before.
        let det = Http4xxFloodDetector::new();
        let fired = (0..50).any(|i| {
            let mut e = make_4xx_event("100.64.30.5", base + chrono::Duration::milliseconds(i));
            e.metadata.remove("status_code");
            det.process(&e).is_some()
        });
        assert!(fired);
    }

    fn path_event(ip: &str, path: &str, ts: DateTime<Utc>) -> NormalizedEvent {
        let mut e = make_4xx_event(ip, ts);
        e.metadata.insert("path".to_string(), path.to_string());
        e
    }

    /// 2026-10: Safari/iOS users behind one academic NAT address fetched
    /// every `/apple-touch-icon*.png` variant per page (404 each) and the
    /// address was banned.
    #[test]
    fn browser_icon_and_manifest_404s_are_not_counted() {
        let det = Http4xxFloodDetector::new();
        let base = Utc::now();
        let paths = [
            "/apple-touch-icon.png",
            "/apple-touch-icon-precomposed.png",
            "/apple-touch-icon-120x120.png",
            "/apple-touch-icon-120x120-precomposed.png",
            "/Apple-Touch-Icon.png",
            "//apple-touch-icon.png",
            "/favicon.ico",
            "/favicon.ico?v=2",
            "/browserconfig.xml",
            "/site.webmanifest",
            "/.well-known/apple-app-site-association",
            "/.well-known/assetlinks.json",
            "/.well-known/traffic-advice",
        ];
        for i in 0..300 {
            let ts = base + chrono::Duration::milliseconds(i * 100);
            let p = paths[i as usize % paths.len()];
            assert!(
                det.process(&path_event("100.64.70.1", p, ts)).is_none(),
                "{p}"
            );
        }
        // They do not pre-fill the window: 49 real 404s still do not ban.
        for i in 0..49 {
            let ts = base + chrono::Duration::milliseconds(30_000 + i);
            assert!(det.process(&path_event("100.64.70.1", "/x", ts)).is_none());
        }
    }

    #[test]
    fn well_known_probes_and_lookalikes_still_count() {
        let det = Http4xxFloodDetector::new();
        let base = Utc::now();
        let paths = [
            "/.well-known/core.php",
            "/.well-known/acme-challenge/x.php",
            "/.well-known/security.txt",
            "/img/apple-touch-icon.png",
            "/favicon.php",
        ];
        let fired = (0..50).any(|i| {
            let ts = base + chrono::Duration::milliseconds(i * 10);
            det.process(&path_event(
                "100.64.70.2",
                paths[i as usize % paths.len()],
                ts,
            ))
            .is_some()
        });
        assert!(fired, "scanner 404s under /.well-known/ must still count");
    }

    #[test]
    fn ignore_paths_is_configurable() {
        let base = Utc::now();
        let det = Http4xxFloodDetector::new().with_ignore_paths(vec![]);
        assert!((0..50).any(|i| det
            .process(&path_event(
                "100.64.70.3",
                "/apple-touch-icon.png",
                base + chrono::Duration::milliseconds(i)
            ))
            .is_some()));
        let det = Http4xxFloodDetector::new().with_ignore_paths(vec!["/Static/Thumbs/".into()]);
        assert!((0..200).all(|i| det
            .process(&path_event(
                "100.64.70.4",
                "/static/thumbs/a.jpg",
                base + chrono::Duration::milliseconds(i)
            ))
            .is_none()));
        // A replaced list no longer contains the defaults.
        assert!((0..50).any(|i| det
            .process(&path_event(
                "100.64.70.5",
                "/favicon.ico",
                base + chrono::Duration::milliseconds(i)
            ))
            .is_some()));
    }

    /// `i`-th address of 100.64.0.0/10 (100k addresses fit).
    fn nth_ip(i: u32) -> String {
        std::net::Ipv4Addr::from(u32::from(std::net::Ipv4Addr::new(100, 64, 0, 0)) + i).to_string()
    }

    #[test]
    fn flood_of_100k_sources_stays_under_the_cap() {
        let base = Utc::now();
        let det = Http4xxFloodDetector::new().with_max_tracked_ips(1_000);
        for i in 0..100_000u32 {
            let ts = base + chrono::Duration::milliseconds(i as i64 / 100);
            det.process(&make_4xx_event(&nth_ip(i), ts));
            assert!(det.hits.len() <= 1_000);
        }
        // Default cap.
        let det = Http4xxFloodDetector::new();
        for i in 0..100_000u32 {
            det.process(&make_4xx_event(&nth_ip(i), base));
        }
        assert!(det.hits.len() <= DEFAULT_MAX_TRACKED_IPS);
    }

    #[test]
    fn sweep_drops_sources_that_left_the_window() {
        let base = Utc::now();
        let det = Http4xxFloodDetector::new(); // window 60 s
        for i in 0..100u32 {
            det.process(&make_4xx_event(&nth_ip(i), base));
        }
        assert_eq!(det.hits.len(), 100);
        // The periodic sweep (every SWEEP_EVERY counted events) runs two
        // minutes later and removes all of them; one live source stays.
        let later = base + chrono::Duration::seconds(120);
        for _ in 0..SWEEP_EVERY {
            det.process(&make_4xx_event("100.65.0.1", later));
            det.hits.remove(&"100.65.0.1".parse::<IpAddr>().unwrap());
        }
        assert_eq!(det.hits.len(), 0, "expired sources swept");
    }

    #[test]
    fn full_map_admits_new_source_once_old_ones_expire() {
        let base = Utc::now();
        let det = Http4xxFloodDetector::with_config(3, Duration::from_secs(60), Duration::from_secs(3600))
            .with_max_tracked_ips(10);
        for i in 0..10u32 {
            det.process(&make_4xx_event(&nth_ip(i), base));
        }
        assert_eq!(det.hits.len(), 10);
        // Two minutes later the full map is swept, the old sources are gone
        // and the new one counts.
        let later = base + chrono::Duration::seconds(120);
        let fired = (0..3)
            .filter_map(|_| det.process(&make_4xx_event("100.65.0.1", later)))
            .count();
        assert_eq!(fired, 1);
    }

    #[test]
    fn full_map_of_live_sources_fails_open() {
        let base = Utc::now();
        let det = Http4xxFloodDetector::with_config(3, Duration::from_secs(60), Duration::from_secs(3600))
            .with_max_tracked_ips(10);
        for i in 0..10u32 {
            det.process(&make_4xx_event(&nth_ip(i), base));
        }
        assert!((0..3).all(|_| det.process(&make_4xx_event("100.65.0.1", base)).is_none()));
        assert_eq!(det.hits.len(), 10);
    }

    #[test]
    fn ipv6_rotation_inside_one_slash64_is_one_source() {
        let base = Utc::now();
        let det = Http4xxFloodDetector::with_config(5, Duration::from_secs(60), Duration::from_secs(3600));
        let signal = (1..=5)
            .filter_map(|i| det.process(&make_4xx_event(&format!("2001:db8:1:2::{i:x}"), base)))
            .next()
            .expect("five addresses of one /64 reach the threshold");
        assert_eq!(signal.source_ip.to_string(), "2001:db8:1:2::/64");
        assert!(signal.reason.contains("2001:db8:1:2::/64"));

        // ipv6_prefix 128: per address, no signal.
        let det = Http4xxFloodDetector::with_config(5, Duration::from_secs(60), Duration::from_secs(3600))
            .with_ipv6_prefix(128);
        assert!((1..=5).all(|i| det
            .process(&make_4xx_event(&format!("2001:db8:1:2::{i:x}"), base))
            .is_none()));
        // IPv4 stays per address.
        let s = (0..5)
            .filter_map(|_| det.process(&make_4xx_event("100.64.9.9", base)))
            .next()
            .unwrap();
        assert_eq!(s.source_ip.to_string(), "100.64.9.9/32");
    }
}
