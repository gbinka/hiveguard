//! HTTP authentication-failure detector (Basic Auth / token credential
//! stuffing).
//!
//! `http_login_bruteforce` counts POSTs to login forms; a panel protected by
//! HTTP Basic Auth is attacked with `GET` + `Authorization` header and answers
//! `401`, which it never sees. `http_4xx_flood` sees it but with one global
//! threshold (100 / 5 min in production) tuned for crawlers: credential
//! stuffing sessions of 64 attempts per address stayed below it.
//!
//! This detector counts responses with a status in `statuses` (default
//! `[401]`) per source — optionally only for some path prefixes and vhosts —
//! and bans a source that collects `threshold` of them within `window`
//! (default 10 in 600 s → 24 h). Addresses rotating inside one /24 are then
//! aggregated by the scoring engine's subnet escalation (detector name
//! `http_auth_failure` is in its default list).
//!
//! Memory: at most `threshold` u32 timestamps per source (see
//! [`RateTier`]), idle sources swept.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use ipnet::IpNet;

use crate::detector::Detector;
use crate::detectors::netkey::{source_key, DEFAULT_IPV6_PREFIX};
use crate::detectors::rate_tier::{fmt_window, RateTier};
use crate::models::{Action, DetectionSignal, EventType, NormalizedEvent};

pub const DETECTOR_NAME: &str = "http_auth_failure";

pub const DEFAULT_STATUSES: &[u16] = &[401];
pub const DEFAULT_THRESHOLD: u32 = 10;
pub const DEFAULT_WINDOW_SECS: u64 = 600;
pub const DEFAULT_BAN_SECS: u64 = 86_400;

/// Sweep idle sources every this many counted responses.
const SWEEP_EVERY: u64 = 4096;

/// Configuration of [`HttpAuthFailureDetector`].
#[derive(Debug, Clone)]
pub struct HttpAuthFailureConfig {
    /// Response statuses that count as a failed authentication.
    pub statuses: Vec<u16>,
    /// Count only requests whose path starts with one of these (empty = all).
    pub paths: Vec<String>,
    /// Count only these vhosts (`metadata["vhost"]`, case-insensitive exact;
    /// empty = all).
    pub vhosts: Vec<String>,
    pub threshold: u32,
    pub window: Duration,
    pub ban_duration: Duration,
    /// IPv6 counting/ban prefix (0/128 = per address).
    pub ipv6_prefix: u8,
}

impl Default for HttpAuthFailureConfig {
    fn default() -> Self {
        Self {
            statuses: DEFAULT_STATUSES.to_vec(),
            paths: Vec::new(),
            vhosts: Vec::new(),
            threshold: DEFAULT_THRESHOLD,
            window: Duration::from_secs(DEFAULT_WINDOW_SECS),
            ban_duration: Duration::from_secs(DEFAULT_BAN_SECS),
            ipv6_prefix: DEFAULT_IPV6_PREFIX,
        }
    }
}

pub struct HttpAuthFailureDetector {
    statuses: Vec<u16>,
    paths: Vec<String>,
    vhosts: Vec<String>,
    ipv6_prefix: u8,
    tier: RateTier,
    events: AtomicU64,
}

impl HttpAuthFailureDetector {
    pub fn new(cfg: HttpAuthFailureConfig) -> Self {
        Self {
            statuses: cfg.statuses,
            paths: cfg.paths,
            vhosts: cfg
                .vhosts
                .into_iter()
                .map(|v| v.to_ascii_lowercase())
                .collect(),
            ipv6_prefix: cfg.ipv6_prefix,
            tier: RateTier::new(cfg.threshold, cfg.window, cfg.ban_duration),
            events: AtomicU64::new(0),
        }
    }

    fn counts(&self, event: &NormalizedEvent) -> bool {
        let Some(status) = event
            .metadata
            .get("status_code")
            .and_then(|s| s.trim().parse::<u16>().ok())
        else {
            return false;
        };
        if !self.statuses.contains(&status) {
            return false;
        }
        if !self.paths.is_empty() {
            let path = event.metadata.get("path").map(String::as_str).unwrap_or("");
            if !self.paths.iter().any(|p| path.starts_with(p.as_str())) {
                return false;
            }
        }
        if !self.vhosts.is_empty() {
            let Some(vhost) = event.metadata.get("vhost") else {
                return false;
            };
            if !self.vhosts.iter().any(|v| v.eq_ignore_ascii_case(vhost)) {
                return false;
            }
        }
        true
    }

    fn maybe_sweep(&self, now: DateTime<Utc>) {
        if self.events.fetch_add(1, Ordering::Relaxed) % SWEEP_EVERY == SWEEP_EVERY - 1 {
            self.tier.sweep(now);
        }
    }

    /// Sources currently tracked (tests / introspection).
    pub fn tracked_sources(&self) -> usize {
        self.tier.tracked_keys()
    }
}

impl Default for HttpAuthFailureDetector {
    fn default() -> Self {
        Self::new(HttpAuthFailureConfig::default())
    }
}

impl Detector for HttpAuthFailureDetector {
    fn name(&self) -> &str {
        DETECTOR_NAME
    }

    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        match event.event_type {
            EventType::HttpRequest | EventType::Http4xx | EventType::Http5xx => {}
            _ => return None,
        }
        if !self.tier.is_enabled() || !self.counts(event) {
            return None;
        }
        let now = event.timestamp;
        self.maybe_sweep(now);
        let key: IpNet = source_key(event.source_ip, self.ipv6_prefix);
        let ip: IpAddr = key.addr();
        let count = self.tier.record(ip, now)?;
        let status = event
            .metadata
            .get("status_code")
            .map(String::as_str)
            .unwrap_or("?");
        let where_ = event
            .metadata
            .get("vhost")
            .map(|v| format!(" on {v}"))
            .unwrap_or_default();
        let reason = format!(
            "HTTP auth failures: {count} responses with status {status}{where_} for {key} in {}",
            fmt_window(self.tier.window()),
        );
        let evidence = format!("{key}:{DETECTOR_NAME}:{count}:{}", now.timestamp() / 60);
        Some(DetectionSignal {
            source_ip: key,
            // 180 × 0.9 = 162: bans on its own.
            severity: 180,
            confidence: 0.9,
            reason,
            evidence_hash: *blake3::hash(evidence.as_bytes()).as_bytes(),
            suggested_action: Action::Ban(self.tier.ban_duration()),
            detector_name: DETECTOR_NAME.to_string(),
            timestamp: now,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    fn req(
        ip: &str,
        status: u16,
        path: &str,
        vhost: Option<&str>,
        ts: DateTime<Utc>,
    ) -> NormalizedEvent {
        let mut metadata = HashMap::from([
            ("path".to_string(), path.to_string()),
            ("method".to_string(), "GET".to_string()),
            ("status_code".to_string(), status.to_string()),
            (
                "user_agent".to_string(),
                "Mozilla/5.0 Firefox/139.0".to_string(),
            ),
        ]);
        if let Some(v) = vhost {
            metadata.insert("vhost".to_string(), v.to_string());
        }
        NormalizedEvent {
            timestamp: ts,
            source_ip: ip.parse().unwrap(),
            event_type: if status >= 400 {
                EventType::Http4xx
            } else {
                EventType::HttpRequest
            },
            source_name: "nginx".to_string(),
            raw_line: String::new(),
            metadata,
        }
    }

    /// Production 2026-10: a Basic-Auth panel got 9.9k `401`s from 303
    /// addresses; sessions of 64 GETs in 2–5 min per address, then the next
    /// address. Each session is banned on its 10th attempt (~20 s in) for
    /// 24 h, so 54 of 64 attempts never reach the server.
    #[test]
    fn basic_auth_stuffing_session_is_banned_on_tenth_401() {
        let det = HttpAuthFailureDetector::default();
        let t0 = Utc::now();
        let mut fired = None;
        for i in 0..64 {
            // 64 attempts over ~150 s.
            let ts = t0 + chrono::Duration::milliseconds(i * 2350);
            if let Some(s) = det.process(&req(
                "100.64.70.5",
                401,
                "/",
                Some("panel.node-a.example.org"),
                ts,
            )) {
                fired = Some((i + 1, s));
                break;
            }
        }
        let (n, s) = fired.expect("bans");
        assert_eq!(n, 10);
        assert_eq!(s.detector_name, "http_auth_failure");
        assert_eq!(s.source_ip.to_string(), "100.64.70.5/32");
        assert_eq!(s.suggested_action, Action::Ban(Duration::from_secs(86_400)));
        assert!(
            s.reason.contains("status 401 on panel.node-a.example.org"),
            "{}",
            s.reason
        );
        assert!(s.severity as f32 * s.confidence >= 100.0);
    }

    #[test]
    fn slow_or_few_failures_and_other_statuses_do_not_ban() {
        let det = HttpAuthFailureDetector::default();
        let t0 = Utc::now();
        // A user mistyping the password 9 times, or one 401 per 2 minutes.
        for i in 0..9 {
            assert!(det
                .process(&req(
                    "100.64.71.1",
                    401,
                    "/",
                    None,
                    t0 + chrono::Duration::seconds(i)
                ))
                .is_none());
        }
        for i in 0..30 {
            assert!(det
                .process(&req(
                    "100.64.71.2",
                    401,
                    "/",
                    None,
                    t0 + chrono::Duration::seconds(i * 120)
                ))
                .is_none());
        }
        // 403/404 and successful requests are not authentication failures.
        for i in 0..50 {
            let ts = t0 + chrono::Duration::seconds(i);
            assert!(det
                .process(&req("100.64.71.3", 403, "/", None, ts))
                .is_none());
            assert!(det
                .process(&req("100.64.71.3", 404, "/", None, ts))
                .is_none());
            assert!(det
                .process(&req("100.64.71.3", 200, "/", None, ts))
                .is_none());
        }
    }

    #[test]
    fn path_vhost_and_status_filters() {
        let det = HttpAuthFailureDetector::new(HttpAuthFailureConfig {
            statuses: vec![401, 407],
            paths: vec!["/admin".into()],
            vhosts: vec!["Panel.Node-A.example.org".into()],
            threshold: 3,
            ..HttpAuthFailureConfig::default()
        });
        let t0 = Utc::now();
        // API on another vhost / path answering 401 to a bad token: ignored.
        for i in 0..20 {
            let ts = t0 + chrono::Duration::seconds(i);
            assert!(det
                .process(&req(
                    "100.64.72.1",
                    401,
                    "/api/v1/items",
                    Some("panel.node-a.example.org"),
                    ts
                ))
                .is_none());
            assert!(det
                .process(&req(
                    "100.64.72.1",
                    401,
                    "/admin/",
                    Some("shop.node-a.example.org"),
                    ts
                ))
                .is_none());
            assert!(det
                .process(&req("100.64.72.1", 401, "/admin/", None, ts))
                .is_none());
        }
        assert!(det
            .process(&req(
                "100.64.72.2",
                401,
                "/admin/",
                Some("panel.node-a.example.org"),
                t0
            ))
            .is_none());
        assert!(det
            .process(&req(
                "100.64.72.2",
                407,
                "/admin/x",
                Some("PANEL.node-a.example.org"),
                t0
            ))
            .is_none());
        assert!(det
            .process(&req(
                "100.64.72.2",
                401,
                "/admin",
                Some("panel.node-a.example.org"),
                t0
            ))
            .is_some());
    }

    #[test]
    fn ipv6_counted_per_slash64_and_threshold_zero_disables() {
        let det = HttpAuthFailureDetector::default();
        let t0 = Utc::now();
        let mut last = None;
        for i in 1..=10u8 {
            last = det.process(&req(&format!("2001:db8:70:1::{i:x}"), 401, "/", None, t0));
        }
        assert_eq!(
            last.expect("per /64").source_ip.to_string(),
            "2001:db8:70:1::/64"
        );

        let off = HttpAuthFailureDetector::new(HttpAuthFailureConfig {
            threshold: 0,
            ..Default::default()
        });
        for _ in 0..100 {
            assert!(off
                .process(&req("100.64.73.1", 401, "/", None, t0))
                .is_none());
        }
        assert_eq!(off.tracked_sources(), 0);
    }
}
