//! WordPress REST batch detector (`detector.wp_batch`).
//!
//! The batch endpoint (`/wp-json/batch/v1`, `?rest_route=/batch/v1`) is the
//! entry point of the unauthenticated WordPress core exploit chains of 2026.
//! Only the block / site editor of a logged-in user needs it. Web server
//! rules that look at the URL are bypassed in two ways seen in production:
//!
//! * the letters of the route are percent-encoded (`/b%61t%63%68/v1`);
//! * the URL is plain `/` and `rest_route` travels in the POST body, which no
//!   access log records.
//!
//! The access log still tells: WordPress answers a batch call with
//! `207 Multi-Status`, a status its front end uses for nothing else, and the
//! companion mu-plugin (`wp-guard`) answers a refused batch call with
//! `418`. One matching request is enough to fire:
//!
//! | rule | request |
//! |---|---|
//! | `encoded` | the decoded target names the batch route, the raw one does not |
//! | `hidden` | `POST` answered with a `batch_status` (207), URL names no batch route |
//! | `guard` | any request answered with a `guard_status` (418) |
//! | `visible` | the raw target names the batch route |
//!
//! `visible` and `guard` requests whose `Referer` is a `/wp-admin/` page look
//! like the editor and are only counted: a source fires after
//! `editor_max_requests` of them within `window_secs` (the header is trivial
//! to forge, so this is a budget, not an exemption). `encoded` and `hidden`
//! never come from the editor and ignore the `Referer`.
//!
//! `ignore_paths` lists path prefixes of other applications that answer POST
//! with 207 (WebDAV, bulk APIs, the WooCommerce Store API batch route); they
//! are exempt from the `hidden` rule only.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::Deserialize;

use crate::detector::Detector;
use crate::detectors::netkey::{source_key, validate_ipv6_prefix, DEFAULT_IPV6_PREFIX};
use crate::http_path::{decode_query, log_hex_to_percent, normalize_path_full, split_target};
use crate::models::{Action, DetectionSignal, EventType, NormalizedEvent};

/// Name in `DetectionSignal::detector_name` / ban sources.
pub const DETECTOR_NAME: &str = "wp_batch";

/// A source is signalled at most once per this many seconds (log lines still
/// queued when the ban lands would otherwise repeat the signal).
const QUIET_SECS: i64 = 60;
/// Entries inspected when a full map has to evict one.
const EVICT_SAMPLE: usize = 64;

/// Tunables of [`WpBatchDetector`]. Field names and units are the plugin's
/// config keys (`detector.wp_batch`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct WpBatchConfig {
    /// Ban duration (peers replicate bans of at most 24 h).
    pub ban_duration_secs: u64,
    /// Signal severity (confidence is 1.0).
    pub severity: u8,
    /// Statuses WordPress answers an executed batch call with.
    pub batch_status: Vec<u16>,
    /// Statuses only the `wp-guard` mu-plugin sends (empty = rule off).
    pub guard_status: Vec<u16>,
    /// Editor-looking requests tolerated per source and window.
    pub editor_max_requests: u32,
    /// Window of the editor budget (seconds).
    pub window_secs: u64,
    /// Path prefixes exempt from the `hidden` rule.
    pub ignore_paths: Vec<String>,
    /// Exact vhosts never inspected.
    pub ignore_vhosts: Vec<String>,
    /// IPv6 counting / ban prefix (0 = per address, else 48..=128).
    pub ipv6_prefix: u8,
    /// Max sources remembered.
    pub max_keys: usize,
}

impl Default for WpBatchConfig {
    fn default() -> Self {
        Self {
            ban_duration_secs: 86_400,
            severity: 200,
            batch_status: vec![207],
            guard_status: vec![418],
            editor_max_requests: 120,
            window_secs: 600,
            ignore_paths: ["/api/", "/wp-json/wc/store/", "/remote.php/", "/dav/"]
                .map(String::from)
                .to_vec(),
            ignore_vhosts: Vec::new(),
            ipv6_prefix: DEFAULT_IPV6_PREFIX,
            max_keys: 20_000,
        }
    }
}

impl WpBatchConfig {
    pub fn validate(&self) -> Result<(), String> {
        if self.ban_duration_secs == 0 {
            return Err("ban_duration_secs must be >= 1".into());
        }
        if self.severity == 0 {
            return Err("severity must be >= 1".into());
        }
        if !(10..=86_400).contains(&self.window_secs) {
            return Err(format!("window_secs must be in 10..=86400, got {}", self.window_secs));
        }
        for (k, list) in [("batch_status", &self.batch_status), ("guard_status", &self.guard_status)] {
            // An ordinary status here would ban ordinary visitors.
            if let Some(s) = list.iter().find(|s| !matches!(s, 207 | 418 | 460..=499)) {
                return Err(format!("{k}: only 207, 418 and 460..=499 are allowed, got {s}"));
            }
        }
        if let Some(i) = self.ignore_paths.iter().position(|p| !p.starts_with('/') || p == "/") {
            return Err(format!("ignore_paths[{i}]: must start with '/' and be longer than '/'"));
        }
        validate_ipv6_prefix("ipv6_prefix", self.ipv6_prefix)?;
        if !(1..=10_000_000).contains(&self.max_keys) {
            return Err("max_keys must be in 1..=10000000".into());
        }
        Ok(())
    }
}

/// Which rule matched (see the module documentation).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    Encoded,
    Hidden,
    Guard,
    Visible,
}

impl Rule {
    fn describe(self) -> &'static str {
        match self {
            Rule::Encoded => "encoded route in the URL",
            Rule::Hidden => "route hidden in the POST body",
            Rule::Guard => "refused by the WordPress guard",
            Rule::Visible => "anonymous batch request",
        }
    }
}

struct KeyState {
    window_start: DateTime<Utc>,
    editor: u32,
    last_seen: DateTime<Utc>,
    quiet_until: Option<DateTime<Utc>>,
}

pub struct WpBatchDetector {
    cfg: WpBatchConfig,
    keys: Mutex<HashMap<IpNet, KeyState>>,
}

/// Merge runs of `/` (`//batch//v1` → `/batch/v1`).
fn merge_slashes(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c != '/' || !out.ends_with('/') {
            out.push(c);
        }
    }
    out
}

/// `true` when a route value addresses the batch endpoint.
fn is_batch_route(value: &str) -> bool {
    let v = merge_slashes(value.trim_start());
    let v = v.strip_prefix('/').unwrap_or(&v);
    match v.strip_prefix("batch/v1") {
        Some(rest) => !rest.starts_with(|c: char| c.is_ascii_alphanumeric() || c == '-' || c == '_'),
        None => false,
    }
}

/// `true` when the decoded request target names the batch route: a path below
/// `wp-json`, or any query parameter whose value is the route (PHP folds
/// `rest.route`, `rest route` … into `rest_route`, so names are not compared).
fn names_batch_route(target: &str) -> bool {
    let target = log_hex_to_percent(target);
    let path = normalize_path_full(&target, 2).path.to_ascii_lowercase();
    if let Some(i) = path.find("wp-json/") {
        if is_batch_route(&path[i + "wp-json".len()..]) {
            return true;
        }
    }
    let (_, query) = split_target(&target);
    // Split before decoding, so an encoded `&` stays inside its value.
    query.split('&').any(|kv| {
        kv.split_once('=')
            .is_some_and(|(_, v)| is_batch_route(&decode_query(&decode_query(v)).to_ascii_lowercase()))
    })
}

/// `true` when the raw target shows the route to a URL-matching rule
/// (`/` may be written `%2F`, which every client library does in a query).
fn shows_batch_route(target: &str) -> bool {
    let t = merge_slashes(&target.to_ascii_lowercase().replace("%2f", "/"));
    t.contains("batch/v1")
}

/// `true` when the `Referer` is a page below `/wp-admin/`.
fn from_wp_admin(referer: &str) -> bool {
    normalize_path_full(referer, 1).path.contains("/wp-admin/")
}

impl WpBatchDetector {
    pub fn new() -> Self {
        Self::with_config(WpBatchConfig::default()).expect("default config is valid")
    }

    pub fn with_config(mut cfg: WpBatchConfig) -> Result<Self, String> {
        cfg.validate()?;
        for p in &mut cfg.ignore_paths {
            p.make_ascii_lowercase();
        }
        Ok(Self { cfg, keys: Mutex::new(HashMap::new()) })
    }

    pub fn config(&self) -> &WpBatchConfig {
        &self.cfg
    }

    /// Classify a request; `None` = not a batch call.
    pub fn classify(&self, method: &str, target: &str, status: u16) -> Option<Rule> {
        // Cheap pre-filter: nearly every request ends here.
        let odd_status =
            self.cfg.batch_status.contains(&status) || self.cfg.guard_status.contains(&status);
        let shown = shows_batch_route(target);
        if !odd_status && !shown && !target.contains('%') && !target.contains("\\x") {
            return None;
        }
        if names_batch_route(target) {
            return Some(if shown { Rule::Visible } else { Rule::Encoded });
        }
        if self.cfg.guard_status.contains(&status) {
            return Some(Rule::Guard);
        }
        if method.eq_ignore_ascii_case("POST") && self.cfg.batch_status.contains(&status) {
            let path = normalize_path_full(target, 1).path.to_ascii_lowercase();
            if !self.cfg.ignore_paths.iter().any(|p| path.starts_with(p.as_str())) {
                return Some(Rule::Hidden);
            }
        }
        None
    }

    fn make_room(&self, keys: &mut HashMap<IpNet, KeyState>, now: DateTime<Utc>) {
        if keys.len() < self.cfg.max_keys {
            return;
        }
        let window = chrono::Duration::seconds(self.cfg.window_secs as i64);
        keys.retain(|_, s| now - s.last_seen < window);
        if keys.len() < self.cfg.max_keys {
            return;
        }
        let victim = keys
            .iter()
            .take(EVICT_SAMPLE)
            .min_by_key(|(_, s)| s.last_seen)
            .map(|(k, _)| *k);
        if let Some(k) = victim {
            keys.remove(&k);
        }
    }
}

impl Default for WpBatchDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for WpBatchDetector {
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
        let status = get("status_code").parse().unwrap_or(0);
        let rule = self.classify(get("method"), get("path"), status)?;
        if !self.cfg.ignore_vhosts.is_empty()
            && self.cfg.ignore_vhosts.iter().any(|v| v.eq_ignore_ascii_case(get("vhost")))
        {
            return None;
        }

        let editor = matches!(rule, Rule::Visible | Rule::Guard) && from_wp_admin(get("referer"));
        let ts = event.timestamp;
        let key = source_key(event.source_ip, self.cfg.ipv6_prefix);
        let count = {
            let mut keys = self.keys.lock().unwrap_or_else(|e| e.into_inner());
            if !keys.contains_key(&key) {
                self.make_room(&mut keys, ts);
            }
            let st = keys.entry(key).or_insert(KeyState {
                window_start: ts,
                editor: 0,
                last_seen: ts,
                quiet_until: None,
            });
            st.last_seen = st.last_seen.max(ts);
            if st.quiet_until.is_some_and(|q| ts < q) {
                return None;
            }
            if editor {
                if ts - st.window_start >= chrono::Duration::seconds(self.cfg.window_secs as i64) {
                    st.window_start = ts;
                    st.editor = 0;
                }
                st.editor += 1;
                if st.editor <= self.cfg.editor_max_requests {
                    return None;
                }
            }
            st.quiet_until = Some(ts + chrono::Duration::seconds(QUIET_SECS));
            st.editor
        };

        let what = if editor {
            format!("{count} editor-like batch requests within {} s", self.cfg.window_secs)
        } else {
            rule.describe().to_string()
        };
        let reason = format!(
            "WordPress REST batch abuse: {what} (HTTP {status}), ban {} s",
            self.cfg.ban_duration_secs
        );
        let evidence = format!("{key}:{DETECTOR_NAME}:{rule:?}:{}", ts.timestamp() / QUIET_SECS);
        Some(DetectionSignal {
            source_ip: key,
            severity: self.cfg.severity,
            confidence: 1.0,
            reason,
            evidence_hash: *blake3::hash(evidence.as_bytes()).as_bytes(),
            suggested_action: Action::Ban(Duration::from_secs(self.cfg.ban_duration_secs)),
            detector_name: DETECTOR_NAME.into(),
            timestamp: ts,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn t0() -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000, 0).unwrap()
    }

    fn ev(ip: &str, method: &str, path: &str, status: u16, referer: &str, secs: i64) -> NormalizedEvent {
        let mut metadata = HashMap::new();
        metadata.insert("method".into(), method.into());
        metadata.insert("path".into(), path.into());
        metadata.insert("status_code".into(), status.to_string());
        metadata.insert("vhost".into(), "blog.example.org".into());
        if !referer.is_empty() {
            metadata.insert("referer".into(), referer.into());
        }
        NormalizedEvent {
            timestamp: t0() + chrono::Duration::seconds(secs),
            source_ip: ip.parse().unwrap(),
            event_type: match status {
                400..=499 => EventType::Http4xx,
                500..=599 => EventType::Http5xx,
                _ => EventType::HttpRequest,
            },
            source_name: "nginx".into(),
            raw_line: String::new(),
            metadata,
        }
    }

    #[test]
    fn route_in_the_post_body_is_seen_through_the_207() {
        let d = WpBatchDetector::new();
        for p in ["/", "/index.php", "/?_r=0fb24769", "/about/", "/blog/"] {
            assert_eq!(d.classify("POST", p, 207), Some(Rule::Hidden), "{p}");
        }
        let s = d.process(&ev("203.0.113.9", "POST", "/", 207, "", 0)).expect("first request fires");
        assert_eq!(s.source_ip.to_string(), "203.0.113.9/32");
        assert_eq!(s.suggested_action, Action::Ban(Duration::from_secs(86_400)));
        assert!(s.severity as f32 * s.confidence >= 100.0, "bans on its own");
        // a forged editor Referer does not help
        assert!(d
            .process(&ev("203.0.113.10", "POST", "/", 207, "https://blog.example.org/wp-admin/post.php", 0))
            .is_some());
    }

    #[test]
    fn encoded_routes_are_seen_at_any_status() {
        let d = WpBatchDetector::new();
        for p in [
            "https://blog.example.org/?%72est_ro%75t%65=/%62%61tc%68/v1&_r=0fb24769",
            "https://blog.example.org/?res%74_ro%75te=%2f%62a%74%63h%2fv1&_r=b98fb90a",
            "/?rest%5fr%6fute=/%62%61%74ch/v1",
            "/?rest.route=/b%61tch/v1",
            "/wp-json/b%61tch/v1",
            "/wp-json/batch/%76%31",
            "/index.php/wp-json/%2562atch/v1",
            "/?rest_route=/b\\x61tch/v1",
        ] {
            for st in [207, 403, 200] {
                assert_eq!(d.classify("POST", p, st), Some(Rule::Encoded), "{p} {st}");
            }
        }
    }

    #[test]
    fn plain_batch_requests_are_visible() {
        let d = WpBatchDetector::new();
        for p in [
            "/wp-json/batch/v1",
            "/wp-json/batch/v1/",
            "/wp-json/batch/v1?_locale=user",
            "//wp-json//batch//v1",
            "/blog/index.php/wp-json/batch/v1",
            "/?rest_route=/batch/v1",
            "/?rest_route=%2Fbatch%2Fv1&_locale=user",
            "/index.php?rest_route=//Batch/V1",
        ] {
            assert_eq!(d.classify("POST", p, 403), Some(Rule::Visible), "{p}");
        }
        assert!(d.process(&ev("203.0.113.9", "POST", "/wp-json/batch/v1", 403, "", 0)).is_some());
        assert!(d
            .process(&ev("203.0.113.8", "GET", "/?rest_route=/batch/v1", 404, "https://evil.example/", 0))
            .is_some());
    }

    #[test]
    fn ordinary_traffic_never_matches() {
        let d = WpBatchDetector::new();
        for (m, p, st) in [
            ("GET", "/", 200),
            ("POST", "/", 200),
            ("POST", "/", 403),
            ("POST", "/wp-login.php", 302),
            ("POST", "/wp-admin/admin-ajax.php", 200),
            ("GET", "/docs/batch/v1", 200),
            ("GET", "/wp-json/batch/v10", 404),
            ("GET", "/wp-json/wp/v2/posts?search=a%20b", 200),
            ("GET", "/wp-content/uploads/za%C5%BC%C3%B3%C5%82%C4%87.jpg", 200),
            ("GET", "/login?redirect_to=https%3A%2F%2Fx.example%2Fwp-json%2Fbatch%2Fv1", 200),
            // WooCommerce checkout of an anonymous customer
            ("POST", "/wp-json/wc/store/v1/batch?_locale=site", 207),
            // WebDAV and bulk APIs
            ("PROPFIND", "/", 207),
            ("POST", "/remote.php/dav/bulk", 207),
            ("POST", "/api/items/bulk", 207),
        ] {
            assert_eq!(d.classify(m, p, st), None, "{m} {p} {st}");
        }
    }

    #[test]
    fn search_for_the_route_text() {
        // A parameter whose whole value is the route counts whatever its name
        // (PHP name folding); longer texts mentioning it do not.
        let d = WpBatchDetector::new();
        assert_eq!(d.classify("GET", "/?s=wordpress+batch%2Fv1+api", 200), None);
        assert_eq!(d.classify("GET", "/?s=batch%2Fv1", 200), Some(Rule::Visible));
    }

    #[test]
    fn editor_requests_have_a_budget() {
        let cfg = WpBatchConfig { editor_max_requests: 5, window_secs: 60, ..Default::default() };
        let d = WpBatchDetector::with_config(cfg).unwrap();
        let r = "https://blog.example.org/wp-admin/site-editor.php";
        let hit = |s| d.process(&ev("198.51.100.4", "POST", "/wp-json/batch/v1?_locale=user", 207, r, s));
        for i in 0..5 {
            assert!(hit(i).is_none(), "{i}");
        }
        // a new window starts a new budget
        for i in 0..5 {
            assert!(hit(70 + i).is_none(), "{i}");
        }
        let s = hit(76).expect("sixth request in the window fires");
        assert!(s.reason.contains("editor-like"), "{}", s.reason);
    }

    #[test]
    fn guard_status_fires_and_respects_the_editor_budget() {
        let d = WpBatchDetector::new();
        assert!(d.process(&ev("203.0.113.9", "POST", "/", 418, "", 0)).is_some());
        let r = "https://blog.example.org/wp-admin/post.php?post=3&action=edit";
        assert!(d.process(&ev("203.0.113.10", "POST", "/wp-json/x", 418, r, 0)).is_none());
        let off = WpBatchConfig { guard_status: vec![], ..Default::default() };
        let d = WpBatchDetector::with_config(off).unwrap();
        assert_eq!(d.classify("POST", "/", 418), None);
    }

    #[test]
    fn one_signal_per_minute_and_ipv6_per_64() {
        let d = WpBatchDetector::new();
        let s = d.process(&ev("2001:db8:1:2::5", "POST", "/", 207, "", 0)).unwrap();
        assert_eq!(s.source_ip.to_string(), "2001:db8:1:2::/64");
        assert!(d.process(&ev("2001:db8:1:2::6", "POST", "/", 207, "", 30)).is_none());
        assert!(d.process(&ev("2001:db8:1:2::7", "POST", "/", 207, "", 61)).is_some());
    }

    #[test]
    fn ignored_vhost_and_other_events() {
        let cfg = WpBatchConfig { ignore_vhosts: vec!["Blog.Example.org".into()], ..Default::default() };
        let d = WpBatchDetector::with_config(cfg).unwrap();
        assert!(d.process(&ev("203.0.113.9", "POST", "/", 207, "", 0)).is_none());
        let d = WpBatchDetector::new();
        let mut e = ev("203.0.113.9", "POST", "/", 207, "", 0);
        e.event_type = EventType::AuthFailure;
        assert!(d.process(&e).is_none());
    }

    #[test]
    fn map_stays_bounded() {
        let cfg = WpBatchConfig { max_keys: 100, ..Default::default() };
        let d = WpBatchDetector::with_config(cfg).unwrap();
        for i in 0..1000 {
            let ip = format!("10.0.{}.{}", i / 250, i % 250);
            assert!(d.process(&ev(&ip, "POST", "/", 207, "", 0)).is_some());
        }
        assert!(d.keys.lock().unwrap().len() <= 100);
    }

    #[test]
    fn dangerous_config_is_refused() {
        for bad in [
            WpBatchConfig { batch_status: vec![200], ..Default::default() },
            WpBatchConfig { guard_status: vec![403], ..Default::default() },
            WpBatchConfig { ban_duration_secs: 0, ..Default::default() },
            WpBatchConfig { severity: 0, ..Default::default() },
            WpBatchConfig { window_secs: 1, ..Default::default() },
            WpBatchConfig { ignore_paths: vec!["/".into()], ..Default::default() },
            WpBatchConfig { ipv6_prefix: 32, ..Default::default() },
            WpBatchConfig { max_keys: 0, ..Default::default() },
        ] {
            assert!(WpBatchDetector::with_config(bad.clone()).is_err(), "{bad:?}");
        }
    }
}
