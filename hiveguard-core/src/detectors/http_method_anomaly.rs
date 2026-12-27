//! HTTP method anomaly detector (`detector.http_method_anomaly`).
//!
//! A website is read with `GET`, `HEAD`, `POST` and `OPTIONS`. Two tiers of
//! everything else:
//!
//! * **unknown** — a method no specification knows (`FOOBAR`): only a tool
//!   testing how the server reacts sends one. A full hit, by default one
//!   request is enough for a ban.
//! * **known** — `PUT`, `DELETE`, `PATCH`, WebDAV, `TRACE` …: upload and
//!   WebDAV probes, but also what real applications use. A partial
//!   hit, and **each method counts once per source and window**, so a client that
//!   repeats one method never adds up to a ban while a tool that walks
//!   through them does. Below `api_paths` (REST and WebDAV applications) such
//!   a request counts only when the server does not know the method there
//!   (405, 501); 401 and 403 count once whatever the method, because an
//!   integration with an expired token gets them for each of its calls, and
//!   the application's own answers (400, 404, 409, 422 …) not at all.
//!
//! `allowed_methods` is the per-site list of methods that are never looked
//! at. With `enforce: false` the signals carry severity 0: visible in the
//! threat list, worth nothing to the scoring engine.
//!
//! The access log placeholder `-` (a line without a readable request) and
//! binary garbage (TLS on the plain-HTTP port) are not methods; the 4xx
//! detectors deal with those.

use std::time::Duration;

use serde::Deserialize;

use crate::detector::Detector;
use crate::detectors::netkey::{source_key, validate_ipv6_prefix, DEFAULT_IPV6_PREFIX};
use crate::detectors::recent_marks::RecentMarks;
use crate::detectors::{FULL_STRENGTH, PARTIAL_STRENGTH};
use crate::http_path::normalize_path;
use crate::models::{Action, DetectionSignal, EventType, NormalizedEvent};

/// Name in `DetectionSignal::detector_name` / ban sources.
pub const DETECTOR_NAME: &str = "http_method_anomaly";

/// Registered or widely implemented methods outside the default allow-list
/// (HTTP, WebDAV and its extensions, cache purging, the HTTP/2 preface).
const KNOWN_METHODS: &[&str] = &[
    "GET", "HEAD", "POST", "OPTIONS", "PUT", "DELETE", "PATCH", "TRACE", "TRACK", "CONNECT",
    "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK", "SEARCH", "REPORT", "ACL",
    "MKCALENDAR", "BIND", "UNBIND", "REBIND", "LINK", "UNLINK", "CHECKIN", "CHECKOUT", "MERGE",
    "VERSION-CONTROL", "QUERY", "PURGE", "BAN", "PRI",
];

/// Longest piece of an unknown method copied into the reason.
const LABEL_MAX: usize = 16;

/// Tunables; the field names are the plugin's config keys.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct HttpMethodAnomalyConfig {
    /// `false` = report only (severity 0).
    pub enforce: bool,
    /// Methods never looked at (replaces the default list).
    pub allowed_methods: Vec<String>,
    /// Path prefixes of applications that use the known methods.
    pub api_paths: Vec<String>,
    pub confidence: f32,
    /// How long a known method of a source is remembered.
    pub window_secs: u64,
    pub ban_duration_secs: u64,
    /// Exact vhosts never inspected.
    pub ignore_vhosts: Vec<String>,
    /// IPv6 counting / ban prefix (0 = per address, else 48..=128).
    pub ipv6_prefix: u8,
    /// Max sources remembered.
    pub max_keys: usize,
}

impl Default for HttpMethodAnomalyConfig {
    fn default() -> Self {
        let list = |l: &[&str]| l.iter().map(|s| s.to_string()).collect();
        Self {
            enforce: true,
            allowed_methods: list(&["GET", "HEAD", "POST", "OPTIONS"]),
            api_paths: list(&[
                "/wp-json/", "/index.php/wp-json/", "/api/", "/rest/", "/index.php/rest/", "/jsonapi/",
                "/graphql", "/remote.php/", "/dav/", "/webdav/",
            ]),
            confidence: 0.9,
            window_secs: 1800,
            ban_duration_secs: 86_400,
            ignore_vhosts: Vec::new(),
            ipv6_prefix: DEFAULT_IPV6_PREFIX,
            max_keys: 20_000,
        }
    }
}

impl HttpMethodAnomalyConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(self.confidence > 0.0 && self.confidence <= 1.0) {
            return Err(format!("confidence must be in (0, 1], got {}", self.confidence));
        }
        if self.allowed_methods.is_empty() {
            return Err("allowed_methods must not be empty".into());
        }
        if !(10..=86_400).contains(&self.window_secs) {
            return Err(format!("window_secs must be in 10..=86400, got {}", self.window_secs));
        }
        if self.ban_duration_secs == 0 {
            return Err("ban_duration_secs must be >= 1".into());
        }
        if let Some(i) = self.api_paths.iter().position(|p| !p.starts_with('/') || p == "/") {
            return Err(format!("api_paths[{i}]: must start with '/' and be longer than '/'"));
        }
        validate_ipv6_prefix("ipv6_prefix", self.ipv6_prefix)?;
        if !(1..=10_000_000).contains(&self.max_keys) {
            return Err("max_keys must be in 1..=10000000".into());
        }
        Ok(())
    }
}

pub struct HttpMethodAnomalyDetector {
    cfg: HttpMethodAnomalyConfig,
    /// Known methods (index into [`KNOWN_METHODS`]) signalled per source.
    seen: RecentMarks,
}

/// A word a client meant as a method: starts with a letter, and only
/// letters, digits, `-` and `_`.
fn looks_like_method(m: &str) -> bool {
    m.starts_with(|c: char| c.is_ascii_alphabetic())
        && m.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
}

impl HttpMethodAnomalyDetector {
    pub fn new() -> Self {
        Self::with_config(HttpMethodAnomalyConfig::default()).expect("default config is valid")
    }

    pub fn with_config(mut cfg: HttpMethodAnomalyConfig) -> Result<Self, String> {
        cfg.validate()?;
        for p in &mut cfg.api_paths {
            p.make_ascii_lowercase();
        }
        let seen = RecentMarks::new(Duration::from_secs(cfg.window_secs), cfg.max_keys);
        Ok(Self { cfg, seen })
    }
}

impl Default for HttpMethodAnomalyDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for HttpMethodAnomalyDetector {
    fn name(&self) -> &str {
        DETECTOR_NAME
    }

    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        if !matches!(
            event.event_type,
            EventType::HttpRequest | EventType::Http4xx | EventType::Http5xx
        ) {
            return None;
        }
        let get = |k: &str| event.metadata.get(k).map(String::as_str).unwrap_or("");
        let method = get("method");
        // Methods are case-sensitive: `get` is not `GET`.
        if self.cfg.allowed_methods.iter().any(|m| m == method) || !looks_like_method(method) {
            return None;
        }
        if self.cfg.ignore_vhosts.iter().any(|v| v.eq_ignore_ascii_case(get("vhost"))) {
            return None;
        }
        let ts = event.timestamp;
        let key = source_key(event.source_ip, self.cfg.ipv6_prefix);
        let status: u16 = get("status_code").parse().unwrap_or(0);
        let (severity, what) = match KNOWN_METHODS.iter().position(|m| *m == method) {
            Some(known) => {
                let path = normalize_path(get("path")).to_ascii_lowercase();
                let api = self.cfg.api_paths.iter().any(|p| path.starts_with(p.as_str()));
                let mark = match status {
                    405 | 501 => known,
                    401 | 403 if api => KNOWN_METHODS.len(),
                    _ if api => return None,
                    _ => known,
                };
                if !self.seen.first(key, mark as u64, ts) {
                    return None;
                }
                (PARTIAL_STRENGTH, format!("unusual method {method}"))
            }
            None => {
                let label: String = method.chars().take(LABEL_MAX).collect();
                (FULL_STRENGTH, format!("unknown method '{label}'"))
            }
        };
        let (severity, action) = if self.cfg.enforce {
            (severity, Action::Ban(Duration::from_secs(self.cfg.ban_duration_secs)))
        } else {
            (0, Action::Observe)
        };
        let evidence = format!("{key}:{DETECTOR_NAME}:{method}");
        Some(DetectionSignal {
            source_ip: key,
            severity,
            confidence: self.cfg.confidence,
            reason: format!("HTTP method anomaly: {what} from {} (HTTP {status})", event.source_ip),
            evidence_hash: *blake3::hash(evidence.as_bytes()).as_bytes(),
            suggested_action: action,
            detector_name: DETECTOR_NAME.into(),
            timestamp: ts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detectors::payload_inspect::test_support::request;

    const IP: &str = "203.0.113.9";

    #[test]
    fn an_unknown_method_bans_at_any_status_and_path() {
        let d = HttpMethodAnomalyDetector::new();
        for (path, status) in
            [("/wp-cron.php", 200), ("/feed", 301), ("/wp-json/wp/v2/posts", 404), ("/readme.html", 501)]
        {
            let s = d.process(&request(IP, "FOOBAR", path, status, 0)).expect(path);
            assert_eq!(s.severity, FULL_STRENGTH);
        }
        assert!(d.process(&request(IP, "get", "/", 400, 0)).is_some());
    }

    #[test]
    fn walking_through_the_known_methods_adds_up() {
        let d = HttpMethodAnomalyDetector::new();
        let hits: Vec<_> = [
            ("DELETE", "/wp-cron.php", 200),
            ("PATCH", "/feed", 301),
            ("PROPFIND", "/", 200),
            ("PUT", "/wp-json/wp/v2/settings", 401),
        ]
        .iter()
        .enumerate()
        .map(|(i, (m, p, st))| d.process(&request(IP, m, p, *st, i as i64)).expect(m))
        .collect();
        assert!(hits.iter().all(|s| s.severity == PARTIAL_STRENGTH));
    }

    #[test]
    fn repeating_one_method_counts_once_per_window() {
        let d = HttpMethodAnomalyDetector::new();
        assert!(d.process(&request(IP, "PUT", "/x", 405, 0)).is_some());
        for s in 1..50 {
            assert!(d.process(&request(IP, "PUT", "/x", 405, s)).is_none());
        }
        assert!(d.process(&request("203.0.113.10", "PUT", "/x", 405, 50)).is_some());
        assert!(d.process(&request(IP, "PUT", "/x", 405, 1801)).is_some());
    }

    #[test]
    fn applications_keep_working() {
        let d = HttpMethodAnomalyDetector::new();
        for (m, p, st) in [
            ("GET", "/", 200),
            ("HEAD", "/", 200),
            ("POST", "/wp-login.php", 200),
            ("OPTIONS", "/wp-json/", 200),
            ("PUT", "/rest/default/V1/carts/mine/items/7", 200),
            ("DELETE", "/rest/default/V1/carts/mine/items/7", 200),
            ("PATCH", "/api/items/3", 204),
            ("PROPFIND", "/remote.php/dav/files/x", 207),
            ("PUT", "/wp-json/wp/v2/posts/4", 200),
            ("PUT", "/rest/V1/products/A", 400),
            ("DELETE", "/rest/V1/products/B", 404),
            ("PATCH", "/jsonapi/node/article/1", 200),
            ("DELETE", "/jsonapi/node/article/1", 204),
            ("DELETE", "/index.php/rest/V1/products/B", 200),
            ("-", "", 400),
            ("", "/", 200),
            ("\\x16\\x03\\x01", "\\x00", 400),
            ("{", "x", 400),
        ] {
            assert!(d.process(&request(IP, m, p, st, 0)).is_none(), "{m} {p}");
        }
    }

    #[test]
    fn an_expired_token_is_one_mark() {
        let d = HttpMethodAnomalyDetector::new();
        let marks = ["PUT", "DELETE", "PATCH", "PUT"]
            .iter()
            .filter(|m| d.process(&request(IP, m, "/rest/V1/products/A", 401, 0)).is_some())
            .count();
        assert_eq!(marks, 1);
        assert!(d.process(&request(IP, "PROPFIND", "/rest/V1/", 405, 1)).is_some());
    }

    #[test]
    fn the_config_decides() {
        let with = |cfg| HttpMethodAnomalyDetector::with_config(cfg).unwrap();
        let d = with(HttpMethodAnomalyConfig {
            allowed_methods: vec!["GET".into(), "PUT".into()],
            ..Default::default()
        });
        assert!(d.process(&request(IP, "PUT", "/x", 200, 0)).is_none());
        assert!(d.process(&request(IP, "POST", "/x", 200, 0)).is_some());

        let d = with(HttpMethodAnomalyConfig { enforce: false, ..Default::default() });
        let s = d.process(&request(IP, "FOOBAR", "/", 200, 0)).unwrap();
        assert_eq!((s.severity, s.suggested_action), (0, Action::Observe));

        let d = with(HttpMethodAnomalyConfig {
            ignore_vhosts: vec!["Blog.example.org".into()],
            ..Default::default()
        });
        assert!(d.process(&request(IP, "FOOBAR", "/", 200, 0)).is_none());

        for bad in [
            HttpMethodAnomalyConfig { confidence: 1.5, ..Default::default() },
            HttpMethodAnomalyConfig { allowed_methods: vec![], ..Default::default() },
            HttpMethodAnomalyConfig { window_secs: 1, ..Default::default() },
            HttpMethodAnomalyConfig { ban_duration_secs: 0, ..Default::default() },
            HttpMethodAnomalyConfig { api_paths: vec!["/".into()], ..Default::default() },
            HttpMethodAnomalyConfig { ipv6_prefix: 20, ..Default::default() },
            HttpMethodAnomalyConfig { max_keys: 0, ..Default::default() },
        ] {
            assert!(HttpMethodAnomalyDetector::with_config(bad.clone()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn memory_is_bounded() {
        let cfg = HttpMethodAnomalyConfig { max_keys: 100, ..Default::default() };
        let d = HttpMethodAnomalyDetector::with_config(cfg).unwrap();
        for i in 0..1000 {
            let ip = format!("10.0.{}.{}", i / 250, i % 250);
            assert!(d.process(&request(&ip, "PUT", "/x", 405, 0)).is_some());
        }
        assert!(d.seen.len() <= 100);
    }
}
