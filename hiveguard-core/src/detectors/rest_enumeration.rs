//! WordPress REST API mapping detector (`detector.rest_enumeration`).
//!
//! `/wp-json/` looks like one ordinary application path to the rules about
//! known paths, and a server rule that hides `/wp-json/wp/v2/users` leaves
//! the same accounts readable through `/wp-json/wp/v2/posts?author=N`. What
//! gives a tool away is breadth, whatever the answers were:
//!
//! * **endpoints** — `min_endpoints` different `wp/v2` collections (`posts`,
//!   `settings`, `block-types` …) asked by one source within `window_secs`.
//!   A theme needs a few, crawlers in our logs reached 6, scanners 36.
//! * **accounts** — `min_accounts` different account ids, asked as
//!   `users/N` or through the `author` filter of any collection.
//!
//! One series is low-weight evidence that does not ban by itself; the next
//! one (as many *new* endpoints or accounts again) adds to it.
//!
//! **The block editor** asks for as many collections as a scanner. A source
//! is an editor of a site for `editor_memory_secs` once that site *served*
//! it a dashboard screen (`/wp-admin/post.php` with 200, which an anonymous
//! client never gets). The `Referer` is not believed.
//!
//! Both spellings of a route count: `/wp-json/wp/v2/…` and
//! `?rest_route=/wp/v2/…`. Sites (vhosts) are counted separately.

use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::Deserialize;

use crate::detector::Detector;
use crate::detectors::netkey::{source_key, validate_ipv6_prefix, DEFAULT_IPV6_PREFIX};
use crate::detectors::path_probe::{is_rest_path, is_wp_admin_screen, php_name_is};
use crate::detectors::ua_ignore::{default_ignore_user_agent_asns, UaIgnore};
use crate::detectors::webshell_probe::default_webshell_ignore_user_agents;
use crate::detectors::FULL_STRENGTH;
use crate::http_path::{decode_query, normalize_path, split_target};
use crate::models::{Action, DetectionSignal, EventType, NormalizedEvent};

/// Name in `DetectionSignal::detector_name` / ban sources.
pub const DETECTOR_NAME: &str = "rest_enumeration";

/// Endpoints / accounts remembered per source and site (oldest dropped).
const MAX_MARKS: usize = 64;
/// Entries inspected when a full map has to evict one.
const EVICT_SAMPLE: usize = 64;
/// Longest collection name looked at.
const MAX_NAME: usize = 64;

/// Tunables; the field names are the plugin's config keys. The weight of a
/// signal is set in `scoring.default` (`detector_severities`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RestEnumerationConfig {
    pub window_secs: u64,
    /// Different `wp/v2` collections that make a series (0 = off).
    pub min_endpoints: usize,
    /// Different account ids that make a series (0 = off).
    pub min_accounts: usize,
    pub confidence: f32,
    pub ban_duration_secs: u64,
    /// How long a served dashboard screen marks an editor (0 = never).
    pub editor_memory_secs: u64,
    /// Case-insensitive crawler User-Agent substrings, see [`UaIgnore`].
    pub ignore_user_agents: Vec<String>,
    pub ignore_user_agents_asns: Vec<u32>,
    pub ignore_user_agents_unverified: bool,
    /// Exact vhosts never inspected.
    pub ignore_vhosts: Vec<String>,
    /// IPv6 counting / ban prefix (0 = per address, else 48..=128).
    pub ipv6_prefix: u8,
    /// Max (source, site) pairs remembered.
    pub max_keys: usize,
}

impl Default for RestEnumerationConfig {
    fn default() -> Self {
        Self {
            window_secs: 1800,
            min_endpoints: 10,
            min_accounts: 5,
            confidence: 0.9,
            ban_duration_secs: 21_600,
            editor_memory_secs: 43_200,
            ignore_user_agents: default_webshell_ignore_user_agents(),
            ignore_user_agents_asns: default_ignore_user_agent_asns(),
            ignore_user_agents_unverified: true,
            ignore_vhosts: Vec::new(),
            ipv6_prefix: DEFAULT_IPV6_PREFIX,
            max_keys: 20_000,
        }
    }
}

impl RestEnumerationConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(10..=86_400).contains(&self.window_secs) {
            return Err(format!("window_secs must be in 10..=86400, got {}", self.window_secs));
        }
        for (key, n) in [("min_endpoints", self.min_endpoints), ("min_accounts", self.min_accounts)] {
            if n == 1 || n > MAX_MARKS / 2 {
                return Err(format!("{key} must be 0 (off) or 2..={}, got {n}", MAX_MARKS / 2));
            }
        }
        if !(self.confidence > 0.0 && self.confidence <= 1.0) {
            return Err(format!("confidence must be in (0, 1], got {}", self.confidence));
        }
        if self.ban_duration_secs == 0 {
            return Err("ban_duration_secs must be >= 1".into());
        }
        if self.editor_memory_secs > 604_800 {
            return Err("editor_memory_secs must be in 0..=604800".into());
        }
        validate_ipv6_prefix("ipv6_prefix", self.ipv6_prefix)?;
        if !(1..=10_000_000).contains(&self.max_keys) {
            return Err("max_keys must be in 1..=10000000".into());
        }
        Ok(())
    }
}

/// Different things asked within the window, and how many of them are new
/// since the last signal.
#[derive(Default)]
struct Series {
    marks: Vec<(u64, DateTime<Utc>)>,
    pending: usize,
}

impl Series {
    fn add(&mut self, mark: u64, now: DateTime<Utc>) {
        if let Some(m) = self.marks.iter_mut().find(|(m, _)| *m == mark) {
            m.1 = now;
            return;
        }
        if self.marks.len() >= MAX_MARKS {
            if let Some(i) = (0..self.marks.len()).min_by_key(|i| self.marks[*i].1) {
                self.marks.swap_remove(i);
            }
        }
        self.marks.push((mark, now));
        self.pending += 1;
    }

    /// A series of `min` is complete: `Some(distinct marks in the window)`.
    fn complete(&mut self, min: usize) -> Option<usize> {
        if min == 0 || self.pending < min || self.marks.len() < min {
            return None;
        }
        self.pending = 0;
        Some(self.marks.len())
    }
}

struct Source {
    endpoints: Series,
    accounts: Series,
    editor_until: Option<DateTime<Utc>>,
    last: DateTime<Utc>,
}

pub struct RestEnumerationDetector {
    cfg: RestEnumerationConfig,
    ua_ignore: UaIgnore,
    sources: Mutex<HashMap<(IpNet, u64), Source>>,
}

fn hash_of(v: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

/// What a request asks of the `wp/v2` API.
#[derive(Debug, PartialEq, Eq)]
struct Asked {
    collection: String,
    accounts: Vec<String>,
}

fn asked(target: &str) -> Option<Asked> {
    const NAMESPACE: &str = "/wp/v2/";
    // Cheap gate: almost no request is one of these, however encoded.
    let raw = target.to_ascii_lowercase();
    if !(raw.contains("wp") || raw.contains("rest") || raw.contains('%')) {
        return None;
    }
    let (_, query) = split_target(target);
    let params: Vec<(String, String)> = query
        .split('&')
        .filter(|kv| !kv.is_empty())
        .map(|kv| {
            let (k, v) = kv.split_once('=').unwrap_or((kv, ""));
            (decode_query(k), decode_query(v).to_lowercase())
        })
        .collect();
    // The query wins over the path, the last value of a name over the others.
    let route = params
        .iter()
        .rev()
        .find(|(k, _)| php_name_is(k, "rest_route"))
        .map(|(_, v)| v.clone())
        .filter(|v| !v.is_empty());
    let route = match route {
        Some(r) => normalize_path(&r).into_owned(),
        None => {
            let path = normalize_path(target).to_lowercase();
            if !is_rest_path(path.trim_end_matches('/')) {
                return None;
            }
            path.split_once("/wp-json")?.1.to_string()
        }
    };
    let tail = route.strip_prefix(NAMESPACE)?;
    let name_len = tail
        .bytes()
        .take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        .count();
    if !(1..=MAX_NAME).contains(&name_len) {
        return None;
    }
    let (collection, rest) = tail.split_at(name_len);
    fn id(s: &str) -> Option<String> {
        let digits: String = s.trim().chars().take_while(char::is_ascii_digit).collect();
        let n = digits.trim_start_matches('0');
        (!n.is_empty() && n.len() <= 12).then(|| n.to_string())
    }
    let mut accounts: Vec<String> = Vec::new();
    if collection == "users" {
        accounts.extend(rest.strip_prefix('/').and_then(id));
    } else {
        for (k, v) in &params {
            // `author=1,2`, `author[]=1`, `author[0]=1`
            if php_name_is(k.split_once('[').map_or(k.as_str(), |(base, _)| base), "author") {
                accounts.extend(v.split([',', ' ']).filter_map(id).take(MAX_MARKS));
            }
        }
    }
    Some(Asked { collection: collection.to_string(), accounts })
}

impl RestEnumerationDetector {
    pub fn new() -> Self {
        Self::with_config(RestEnumerationConfig::default()).expect("default config is valid")
    }

    pub fn with_config(cfg: RestEnumerationConfig) -> Result<Self, String> {
        cfg.validate()?;
        let ua_ignore = UaIgnore::new(
            &cfg.ignore_user_agents,
            &cfg.ignore_user_agents_asns,
            cfg.ignore_user_agents_unverified,
        );
        Ok(Self { cfg, ua_ignore, sources: Mutex::new(HashMap::new()) })
    }

    /// The entry of `key`, making room for it in a full map.
    fn entry<'a>(
        &self,
        sources: &'a mut HashMap<(IpNet, u64), Source>,
        key: (IpNet, u64),
        now: DateTime<Utc>,
    ) -> &'a mut Source {
        let max = self.cfg.max_keys;
        if !sources.contains_key(&key) && sources.len() >= max {
            let window = chrono::Duration::seconds(self.cfg.window_secs as i64);
            sources
                .retain(|_, s| now - s.last < window || s.editor_until.is_some_and(|t| t > now));
            // Still full of live sources: free a tenth, so that the scan
            // above does not run for every new one.
            let excess = (sources.len() + 1).saturating_sub(max);
            if excess > 0 {
                for _ in 0..(max / 10).max(excess) {
                    let oldest =
                        sources.iter().take(EVICT_SAMPLE).min_by_key(|(_, s)| s.last).map(|(k, _)| *k);
                    let Some(k) = oldest else { break };
                    sources.remove(&k);
                }
            }
        }
        sources.entry(key).or_insert_with(|| Source {
            endpoints: Series::default(),
            accounts: Series::default(),
            editor_until: None,
            last: now,
        })
    }
}

impl Default for RestEnumerationDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for RestEnumerationDetector {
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
        let target = get("path");
        let status: u16 = get("status_code").parse().unwrap_or(0);
        let editor = self.cfg.editor_memory_secs > 0 && status == 200 && is_wp_admin_screen(target);
        // Slowed down, given up or a dead backend: says nothing new.
        let asked = if matches!(status, 429 | 499 | 502..=504) { None } else { asked(target) };
        if !editor && asked.is_none() {
            return None;
        }
        let vhost = get("vhost").to_ascii_lowercase();
        if self.cfg.ignore_vhosts.iter().any(|v| v.eq_ignore_ascii_case(&vhost))
            || self.ua_ignore.exempt(get("user_agent"), event)
        {
            return None;
        }
        let now = event.timestamp;
        let source = source_key(event.source_ip, self.cfg.ipv6_prefix);
        let mut sources = self.sources.lock().unwrap_or_else(|e| e.into_inner());
        let src = self.entry(&mut sources, (source, hash_of(&vhost)), now);
        src.last = now;
        if editor {
            let ttl = chrono::Duration::seconds(self.cfg.editor_memory_secs as i64);
            src.editor_until = Some(now + ttl);
            // What was asked before the screen was the editor's as well.
            (src.endpoints, src.accounts) = Default::default();
            return None;
        }
        if src.editor_until.is_some_and(|t| t > now) {
            return None;
        }
        let asked = asked?;
        let window = chrono::Duration::seconds(self.cfg.window_secs as i64);
        for s in [&mut src.endpoints, &mut src.accounts] {
            s.marks.retain(|(_, t)| now - *t < window);
        }
        src.endpoints.add(hash_of(&asked.collection), now);
        for a in &asked.accounts {
            src.accounts.add(hash_of(a), now);
        }
        let what = if let Some(n) = src.accounts.complete(self.cfg.min_accounts) {
            format!("{n} accounts")
        } else {
            let n = src.endpoints.complete(self.cfg.min_endpoints)?;
            format!("{n} wp/v2 endpoints")
        };
        drop(sources);

        let evidence = format!("{source}:{DETECTOR_NAME}:{what}:{}", now.timestamp());
        Some(DetectionSignal {
            source_ip: source,
            severity: FULL_STRENGTH,
            confidence: self.cfg.confidence,
            reason: format!(
                "WordPress REST enumeration: {what} asked by {} within {} min",
                event.source_ip,
                self.cfg.window_secs.div_ceil(60),
            ),
            evidence_hash: *blake3::hash(evidence.as_bytes()).as_bytes(),
            suggested_action: Action::Ban(Duration::from_secs(self.cfg.ban_duration_secs)),
            detector_name: DETECTOR_NAME.into(),
            timestamp: now,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::detectors::payload_inspect::test_support::request;

    const IP: &str = "203.0.113.9";
    /// Collections WordPress registers, as a scanner walks them.
    const ROUTES: [&str; 24] = [
        "posts", "pages", "media", "types", "statuses", "taxonomies", "categories", "tags", "users",
        "comments", "search", "settings", "themes", "plugins", "blocks", "block-types", "templates",
        "template-parts", "navigation", "sidebars", "widgets", "menus", "menu-items", "font-families",
    ];

    fn walk(d: &RestEnumerationDetector, prefix: &str, status: u16, step: i64) -> Vec<usize> {
        ROUTES
            .iter()
            .enumerate()
            .filter(|(i, r)| {
                d.process(&request(IP, "GET", &format!("{prefix}{r}"), status, *i as i64 * step))
                    .is_some()
            })
            .map(|(i, _)| i + 1)
            .collect()
    }

    #[test]
    fn mapping_the_api_signals_per_ten_new_endpoints() {
        for prefix in [
            "/wp-json/wp/v2/",
            "/?rest_route=/wp/v2/",
            "/index.php?rest_route=%2Fwp%2Fv2%2F",
            "//WP-JSON/wp//v2/",
            "/index.php/wp-json/wp/v2/",
            "/%77p-json/wp/v2/",
        ] {
            for status in [200, 401, 404] {
                let d = RestEnumerationDetector::new();
                assert_eq!(walk(&d, prefix, status, 1), [10, 20], "{prefix} {status}");
            }
        }
    }

    #[test]
    fn reasons_name_the_kind() {
        let d = RestEnumerationDetector::new();
        let s = ROUTES
            .iter()
            .find_map(|r| d.process(&request(IP, "GET", &format!("/wp-json/wp/v2/{r}"), 200, 0)))
            .unwrap();
        assert_eq!(s.reason, "WordPress REST enumeration: 10 wp/v2 endpoints asked by 203.0.113.9 within 30 min");
        assert_eq!((s.severity, s.source_ip.to_string().as_str()), (FULL_STRENGTH, "203.0.113.9/32"));
    }

    #[test]
    fn the_author_filter_walks_accounts_around_a_blocked_users_route() {
        // `/wp-json/wp/v2/users` is refused, the filter answers 200.
        let d = RestEnumerationDetector::new();
        let hits: Vec<i64> = (1..=10)
            .filter(|i| {
                d.process(&request(IP, "GET", &format!("/wp-json/wp/v2/posts?author={i}"), 200, *i))
                    .is_some()
            })
            .collect();
        assert_eq!(hits, [5, 10]);
        // Every spelling is the same walk, and leading zeros are one account.
        let d = RestEnumerationDetector::new();
        let send = |t: &str| d.process(&request(IP, "GET", t, 200, 0)).map(|s| s.reason);
        for t in [
            "/wp-json/wp/v2/posts?author=1",
            "/wp-json/wp/v2/posts?author=01",
            "/wp-json/wp/v2/pages?author[]=2",
            "/wp-json/wp/v2/users/3",
            "/?rest_route=/wp/v2/media&author%5B0%5D=4",
        ] {
            assert_eq!(send(t), None, "{t}");
        }
        assert!(send("/wp-json/wp/v2/posts?author=5").unwrap().contains(": 5 accounts asked"));
        let d = RestEnumerationDetector::new();
        assert!(d.process(&request(IP, "GET", "/wp-json/wp/v2/posts?author=1,2,3,4,5", 200, 0)).is_some());
    }

    #[test]
    fn an_editor_is_known_by_the_screen_it_was_served() {
        let d = RestEnumerationDetector::new();
        assert!(d.process(&request(IP, "GET", "/wp-admin/post.php?post=4&action=edit", 200, 0)).is_none());
        assert!(walk(&d, "/wp-json/wp/v2/", 200, 60).is_empty());
        assert!((1..30).all(|i| d
            .process(&request(IP, "GET", &format!("/wp-json/wp/v2/users/{i}"), 200, 1500))
            .is_none()));
        // Not for ever, not for another site, not for somebody else.
        let later = |i: usize| request(IP, "GET", &format!("/wp-json/wp/v2/{}", ROUTES[i]), 200, 50_000);
        assert!((0..10).any(|i| d.process(&later(i)).is_some()));
        // A login redirect, a Referer or an encoded screen prove nothing.
        for (t, status) in [("/wp-admin/post.php", 302), ("/search/wp-admin/post.php", 200), ("/wp-admin/", 200)] {
            let d = RestEnumerationDetector::new();
            d.process(&request(IP, "GET", t, status, 0));
            assert_eq!(walk(&d, "/wp-json/wp/v2/", 200, 1), [10, 20], "{t} {status}");
        }
        let d = RestEnumerationDetector::new();
        let hits = ROUTES.iter().filter(|r| {
            let mut e = request(IP, "GET", &format!("/wp-json/wp/v2/{r}"), 200, 0);
            e.metadata.insert("referer".into(), "https://blog.example.org/wp-admin/post.php".into());
            d.process(&e).is_some()
        });
        assert_eq!(hits.count(), 2);
    }

    #[test]
    fn visitors_and_applications_are_left_alone() {
        let d = RestEnumerationDetector::new();
        for i in 0..300 {
            for t in [
                format!("/wp-json/wp/v2/posts/{i}"),
                format!("/wp-json/wp/v2/media/{i}"),
                format!("/wp-json/wp/v2/posts?page={i}&author=3"),
                format!("/wp-json/contact-form-7/v1/contact-forms/{i}/feedback"),
                format!("/wp-json/wc/store/v1/products/{i}"),
                format!("/api/wp/v2/{i}"),
                format!("/search/wp-json/wp/v2/x{i}"),
                format!("/?author={i}"),
                format!("/?s=/wp/v2/{i}"),
            ] {
                assert!(d.process(&request(IP, "GET", &t, 200, i)).is_none(), "{t}");
            }
        }
        // Too slow to be a series.
        assert!(walk(&RestEnumerationDetector::new(), "/wp-json/wp/v2/", 200, 300).is_empty());
        // Refused by a rate limit.
        assert!(walk(&RestEnumerationDetector::new(), "/wp-json/wp/v2/", 429, 1).is_empty());
    }

    #[test]
    fn verified_crawlers_and_ignored_sites() {
        let d = RestEnumerationDetector::new();
        let bot = |asn: &str| {
            ROUTES.iter().any(|r| {
                let mut e = request(IP, "GET", &format!("/wp-json/wp/v2/{r}"), 200, 0);
                e.metadata.insert("user_agent".into(), "Mozilla/5.0 (compatible; Googlebot/2.1)".into());
                e.metadata.insert("geo_asn".into(), asn.into());
                d.process(&e).is_some()
            })
        };
        assert!(!bot("15169"));
        assert!(bot("64496"));
        let cfg = RestEnumerationConfig {
            ignore_vhosts: vec!["Blog.example.org".into()],
            ..Default::default()
        };
        assert!(walk(&RestEnumerationDetector::with_config(cfg).unwrap(), "/wp-json/wp/v2/", 200, 1).is_empty());
    }

    #[test]
    fn config_is_validated_and_memory_bounded() {
        for bad in [
            RestEnumerationConfig { window_secs: 1, ..Default::default() },
            RestEnumerationConfig { min_endpoints: 1, ..Default::default() },
            RestEnumerationConfig { min_accounts: 33, ..Default::default() },
            RestEnumerationConfig { confidence: 0.0, ..Default::default() },
            RestEnumerationConfig { ban_duration_secs: 0, ..Default::default() },
            RestEnumerationConfig { ipv6_prefix: 32, ..Default::default() },
            RestEnumerationConfig { max_keys: 0, ..Default::default() },
        ] {
            assert!(RestEnumerationDetector::with_config(bad.clone()).is_err(), "{bad:?}");
        }
        let cfg = RestEnumerationConfig { max_keys: 100, min_endpoints: 0, ..Default::default() };
        let d = RestEnumerationDetector::with_config(cfg).unwrap();
        for i in 0..1000 {
            let ip = format!("198.18.{}.{}", i / 250, i % 250);
            assert!(d.process(&request(&ip, "GET", "/wp-json/wp/v2/posts", 200, 0)).is_none());
        }
        assert!(d.sources.lock().unwrap().len() <= 100);
        assert!(walk(&d, "/wp-json/wp/v2/", 200, 1).is_empty(), "0 = off");
    }
}
