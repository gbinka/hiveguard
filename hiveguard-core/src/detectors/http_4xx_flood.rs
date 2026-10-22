use std::collections::VecDeque;
use std::net::IpAddr;
use std::time::Duration;

use chrono::{DateTime, Utc};
use dashmap::DashMap;
use ipnet::IpNet;

use crate::detector::Detector;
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

/// HTTP 4xx flood detector.
///
/// Tracks 4xx error counts per IP in a sliding window.
/// Triggers when an IP exceeds the threshold within the window.
pub struct Http4xxFloodDetector {
    threshold: u32,
    window: Duration,
    ban_duration: Duration,
    /// Status codes that are not counted (`status_code` metadata).
    ignore_statuses: Vec<u16>,
    /// Lower-cased prefixes of the normalised path that are not counted.
    ignore_paths: Vec<String>,
    /// Sliding window of 4xx timestamps per IP
    hits: DashMap<IpAddr, VecDeque<DateTime<Utc>>>,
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
        }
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

    fn ip_to_net(ip: IpAddr) -> IpNet {
        match ip {
            IpAddr::V4(v4) => IpNet::V4(ipnet::Ipv4Net::new(v4, 32).unwrap()),
            IpAddr::V6(v6) => IpNet::V6(ipnet::Ipv6Net::new(v6, 128).unwrap()),
        }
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

        let ip = event.source_ip;
        let now = event.timestamp;

        let mut deque = self.hits.entry(ip).or_default();
        deque.push_back(now);
        Self::prune_window(&mut deque, self.window, now);

        if deque.len() >= self.threshold as usize {
            let reason = format!(
                "HTTP 4xx flood: {} errors from {} in window",
                deque.len(),
                ip
            );
            let evidence_hash = Self::compute_evidence_hash(&ip, &reason);
            deque.clear();
            return Some(DetectionSignal {
                source_ip: Self::ip_to_net(ip),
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
}
