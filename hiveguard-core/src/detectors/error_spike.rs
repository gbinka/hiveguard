//! Server error spike detector (`detector.error_spike`).
//!
//! A series of `5xx` answers to one source means its requests reach
//! application code and break it: direct calls of include files, malformed
//! parameters, odd methods. Visitors rarely see more than one.
//!
//! Errors are counted per IPv4 /24 (IPv6 /64) over `window_secs`, so a tool
//! that rotates inside its subnet is one source; the signal is about the
//! single address that completed the count, and only if at least two of the
//! errors are its own. It fires at `min_5xx` errors on `min_distinct_paths`
//! different paths, and again after every further `min_5xx` that include as
//! many *new* paths, with a strength that grows by `strength_step` per extra
//! error up to `max_strength`. With the defaults the first signal (90 points)
//! does not ban by itself, the second one does.
//!
//! New paths, because a client can also be the victim: a shop integration or
//! an administrator retrying two broken pages all night breaks nothing new.
//! Paths that differ only in numbers (`/orders/17`, `/orders/18`) are one.
//!
//! **An outage must not ban the visitors.** Three guards: `502`, `503` and
//! `504` are not counted by default (a dead or overloaded backend, a
//! maintenance page); errors that `outage_min_sources` different sources see
//! on one vhost within the window are the site's fault and are ignored; and
//! verified crawlers (see [`UaIgnore`]), which walk a broken site page by
//! page, are never counted.

use std::collections::{HashMap, VecDeque};
use std::hash::{DefaultHasher, Hash, Hasher};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::Deserialize;

use crate::detector::Detector;
use crate::detectors::netkey::{
    source_key, subnet_of, validate_ipv6_prefix, validate_v4_subnet_prefix, DEFAULT_IPV6_PREFIX,
};
use crate::detectors::ua_ignore::{default_ignore_user_agent_asns, UaIgnore};
use crate::detectors::webshell_probe::default_webshell_ignore_user_agents;
use crate::detectors::FULL_STRENGTH;
use crate::http_path::normalize_path;
use crate::models::{Action, DetectionSignal, EventType, NormalizedEvent};

/// Name in `DetectionSignal::detector_name` / ban sources.
pub const DETECTOR_NAME: &str = "error_spike";

/// Errors remembered per source (oldest dropped first).
const MAX_ERRORS: usize = 512;
/// Errors the signalled address itself must have caused.
const MIN_OWN_ERRORS: usize = 2;
/// Vhosts and sources per vhost remembered for the outage guard.
const MAX_VHOSTS: usize = 1024;
/// Entries inspected when a full map has to evict one.
const EVICT_SAMPLE: usize = 64;

/// Tunables; the field names are the plugin's config keys.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ErrorSpikeConfig {
    pub window_secs: u64,
    pub min_5xx: usize,
    pub min_distinct_paths: usize,
    /// Added to the strength of a signal (100) per error above `min_5xx`.
    pub strength_step: u8,
    pub max_strength: u8,
    pub confidence: f32,
    pub ban_duration_secs: u64,
    /// 5xx statuses not counted.
    pub ignore_statuses: Vec<u16>,
    /// Sources with errors on one vhost that make it an outage (0 = off).
    pub outage_min_sources: usize,
    /// Case-insensitive crawler User-Agent substrings, see [`UaIgnore`].
    pub ignore_user_agents: Vec<String>,
    pub ignore_user_agents_asns: Vec<u32>,
    pub ignore_user_agents_unverified: bool,
    /// Exact vhosts never inspected.
    pub ignore_vhosts: Vec<String>,
    /// IPv4 counting prefix (0 or 32 = per address, else 16..=31).
    pub ipv4_prefix: u8,
    /// IPv6 counting / ban prefix (0 = per address, else 48..=128).
    pub ipv6_prefix: u8,
    /// Max sources remembered.
    pub max_keys: usize,
}

impl Default for ErrorSpikeConfig {
    fn default() -> Self {
        Self {
            window_secs: 1800,
            min_5xx: 4,
            min_distinct_paths: 2,
            strength_step: 10,
            max_strength: 200,
            confidence: 0.9,
            ban_duration_secs: 21_600,
            ignore_statuses: vec![502, 503, 504],
            outage_min_sources: 5,
            ignore_user_agents: default_webshell_ignore_user_agents(),
            ignore_user_agents_asns: default_ignore_user_agent_asns(),
            ignore_user_agents_unverified: true,
            ignore_vhosts: Vec::new(),
            ipv4_prefix: 24,
            ipv6_prefix: DEFAULT_IPV6_PREFIX,
            max_keys: 20_000,
        }
    }
}

impl ErrorSpikeConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(10..=86_400).contains(&self.window_secs) {
            return Err(format!("window_secs must be in 10..=86400, got {}", self.window_secs));
        }
        if !(2..=MAX_ERRORS / 2).contains(&self.min_5xx) {
            return Err(format!("min_5xx must be in 2..={}, got {}", MAX_ERRORS / 2, self.min_5xx));
        }
        if !(1..=self.min_5xx).contains(&self.min_distinct_paths) {
            return Err("min_distinct_paths must be in 1..=min_5xx".into());
        }
        if self.max_strength < FULL_STRENGTH {
            return Err(format!("max_strength must be >= {FULL_STRENGTH}"));
        }
        if !(self.confidence > 0.0 && self.confidence <= 1.0) {
            return Err(format!("confidence must be in (0, 1], got {}", self.confidence));
        }
        if self.ban_duration_secs == 0 {
            return Err("ban_duration_secs must be >= 1".into());
        }
        if let Some(s) = self.ignore_statuses.iter().find(|s| !(500..=599).contains(*s)) {
            return Err(format!("ignore_statuses: {s} is not a 5xx status"));
        }
        if self.outage_min_sources == 1 {
            return Err("outage_min_sources must be 0 (off) or >= 2".into());
        }
        validate_v4_subnet_prefix("ipv4_prefix", self.ipv4_prefix)?;
        validate_ipv6_prefix("ipv6_prefix", self.ipv6_prefix)?;
        if !(1..=10_000_000).contains(&self.max_keys) {
            return Err("max_keys must be in 1..=10000000".into());
        }
        Ok(())
    }
}

struct Error {
    at: DateTime<Utc>,
    path: u64,
    ip: IpAddr,
    /// Part of a signal already sent.
    told: bool,
}

/// The path without its numbers.
fn path_shape(target: &str) -> String {
    let mut out = String::with_capacity(target.len());
    for c in normalize_path(target).chars() {
        if !c.is_ascii_digit() {
            out.push(c);
        } else if !out.ends_with('0') {
            out.push('0');
        }
    }
    out
}

struct Source {
    errors: VecDeque<Error>,
    /// Errors since the last signal (or since the series began).
    pending: usize,
}

#[derive(Default)]
struct Inner {
    sources: HashMap<IpNet, Source>,
    /// Per vhost: sources that saw an error, and when last.
    vhosts: HashMap<String, HashMap<IpNet, DateTime<Utc>>>,
}

pub struct ErrorSpikeDetector {
    cfg: ErrorSpikeConfig,
    ua_ignore: UaIgnore,
    inner: Mutex<Inner>,
}

impl ErrorSpikeDetector {
    pub fn new() -> Self {
        Self::with_config(ErrorSpikeConfig::default()).expect("default config is valid")
    }

    pub fn with_config(cfg: ErrorSpikeConfig) -> Result<Self, String> {
        cfg.validate()?;
        let ua_ignore = UaIgnore::new(
            &cfg.ignore_user_agents,
            &cfg.ignore_user_agents_asns,
            cfg.ignore_user_agents_unverified,
        );
        Ok(Self { cfg, ua_ignore, inner: Mutex::new(Inner::default()) })
    }

    /// Record the error for the outage guard; `true` while the vhost fails
    /// for everybody.
    fn outage(&self, inner: &mut Inner, vhost: &str, key: IpNet, now: DateTime<Utc>) -> bool {
        let limit = self.cfg.outage_min_sources;
        if limit == 0 {
            return false;
        }
        let window = chrono::Duration::seconds(self.cfg.window_secs as i64);
        if !inner.vhosts.contains_key(vhost) {
            if inner.vhosts.len() >= MAX_VHOSTS {
                inner.vhosts.retain(|_, s| s.values().any(|t| now - *t < window));
                if inner.vhosts.len() >= MAX_VHOSTS {
                    // Client-chosen host names: start over rather than grow.
                    inner.vhosts.clear();
                }
            }
            inner.vhosts.insert(vhost.to_string(), HashMap::new());
        }
        let Some(sources) = inner.vhosts.get_mut(vhost) else { return false };
        sources.retain(|_, t| now - *t < window);
        // More than `limit` sources need not be told apart, but those kept
        // must stay fresh.
        if sources.len() >= limit * 2 && !sources.contains_key(&key) {
            if let Some(oldest) = sources.iter().min_by_key(|(_, t)| **t).map(|(k, _)| *k) {
                sources.remove(&oldest);
            }
        }
        sources.insert(key, now);
        sources.len() >= limit
    }

    fn make_room(&self, inner: &mut Inner, now: DateTime<Utc>) {
        if inner.sources.len() < self.cfg.max_keys {
            return;
        }
        let window = chrono::Duration::seconds(self.cfg.window_secs as i64);
        let last = |s: &Source| s.errors.back().map(|e| e.at);
        inner.sources.retain(|_, s| last(s).is_some_and(|t| now - t < window));
        if inner.sources.len() >= self.cfg.max_keys {
            let oldest = inner
                .sources
                .iter()
                .take(EVICT_SAMPLE)
                .min_by_key(|(_, s)| last(s))
                .map(|(k, _)| *k);
            if let Some(k) = oldest {
                inner.sources.remove(&k);
            }
        }
    }
}

impl Default for ErrorSpikeDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for ErrorSpikeDetector {
    fn name(&self) -> &str {
        DETECTOR_NAME
    }

    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        if event.event_type != EventType::Http5xx {
            return None;
        }
        let get = |k: &str| event.metadata.get(k).map(String::as_str).unwrap_or("");
        let status: u16 = get("status_code").parse().unwrap_or(500);
        let vhost = get("vhost");
        if self.cfg.ignore_statuses.contains(&status)
            || self.cfg.ignore_vhosts.iter().any(|v| v.eq_ignore_ascii_case(vhost))
            || self.ua_ignore.exempt(get("user_agent"), event)
        {
            return None;
        }
        let now = event.timestamp;
        let ip = event.source_ip;
        let subject = source_key(ip, self.cfg.ipv6_prefix);
        let key = match ip {
            IpAddr::V4(_) => subnet_of(ip, self.cfg.ipv4_prefix, 0).unwrap_or(subject),
            IpAddr::V6(_) => subject,
        };
        let mut h = DefaultHasher::new();
        (vhost, path_shape(get("path"))).hash(&mut h);

        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if self.outage(&mut inner, vhost, key, now) {
            return None;
        }
        if !inner.sources.contains_key(&key) {
            self.make_room(&mut inner, now);
        }
        let src = inner
            .sources
            .entry(key)
            .or_insert_with(|| Source { errors: VecDeque::new(), pending: 0 });
        let window = chrono::Duration::seconds(self.cfg.window_secs as i64);
        src.errors.retain(|e| now - e.at < window);
        if src.errors.len() >= MAX_ERRORS {
            src.errors.pop_front();
        }
        let path = h.finish();
        // A known path stays known when its first errors leave the buffer.
        let told = src.errors.iter().any(|e| e.told && e.path == path);
        src.errors.push_back(Error { at: now, path, ip, told });
        src.pending += 1;
        let count = src.errors.len();
        if count < self.cfg.min_5xx || src.pending < self.cfg.min_5xx {
            return None;
        }
        let mut paths: Vec<u64> = src.errors.iter().map(|e| e.path).collect();
        paths.sort_unstable();
        paths.dedup();
        let own = src.errors.iter().filter(|e| source_key(e.ip, self.cfg.ipv6_prefix) == subject);
        let new = paths
            .iter()
            .filter(|p| !src.errors.iter().any(|e| e.told && e.path == **p))
            .count();
        if new < self.cfg.min_distinct_paths || own.count() < MIN_OWN_ERRORS {
            return None;
        }
        src.pending = 0;
        src.errors.iter_mut().for_each(|e| e.told = true);
        drop(inner);

        // Reloading one broken page adds errors, not weight: at most as many
        // extra errors count as the additional paths would need by themselves.
        let more_paths = paths.len() - self.cfg.min_distinct_paths;
        let extra = (count - self.cfg.min_5xx)
            .min(more_paths * self.cfg.min_5xx / self.cfg.min_distinct_paths)
            as u32;
        let severity = (FULL_STRENGTH as u32 + extra * self.cfg.strength_step as u32)
            .min(self.cfg.max_strength as u32) as u8;
        let evidence = format!("{key}:{DETECTOR_NAME}:{count}:{}", now.timestamp());
        Some(DetectionSignal {
            source_ip: subject,
            severity,
            confidence: self.cfg.confidence,
            reason: format!(
                "Server error spike: {count} 5xx answers on {} paths to {key} within {} min, last to {ip} (HTTP {status})",
                paths.len(),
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

    fn err(ip: &str, path: &str, status: u16, secs: i64) -> NormalizedEvent {
        request(ip, "GET", path, status, secs)
    }

    /// Paths that differ in more than a number.
    fn page(i: usize) -> String {
        let letter = |n: usize| (b'a' + (n % 26) as u8) as char;
        format!("/{}{}{}", letter(i / 676), letter(i / 26), letter(i))
    }

    #[test]
    fn retrying_what_is_broken_is_no_attack() {
        // A shop integration against two failing endpoints, all night.
        let d = ErrorSpikeDetector::new();
        let signals = (0..600)
            .filter(|i| {
                let t = if i % 2 == 0 { "/rest/V1/orders/" } else { "/rest/V1/invoices/" };
                d.process(&err(IP, &format!("{t}{i}"), 500, i * 2)).is_some()
            })
            .count();
        assert_eq!(signals, 1, "90 points, no ban");
        // An administrator reloads a broken page, then opens another one.
        let d = ErrorSpikeDetector::new();
        for i in 0..8 {
            assert!(d.process(&err(IP, "/wp-admin/edit.php", 500, i)).is_none());
        }
        let s = d.process(&err(IP, "/wp-admin/upload.php", 500, 9)).expect("two paths");
        assert_eq!(s.severity, FULL_STRENGTH);
    }

    #[test]
    fn broken_endpoints_of_the_lab_run() {
        // Four HTTP 500 within three minutes, two files called directly.
        let d = ErrorSpikeDetector::new();
        assert!(d.process(&err(IP, "/wp-config-sample.php", 500, 0)).is_none());
        assert!(d.process(&err(IP, "/wp-config-sample.php", 500, 7)).is_none());
        assert!(d.process(&err(IP, "/wp-content/themes/x/functions.php", 500, 78)).is_none());
        let s = d.process(&err(IP, "/wp-content/themes/x/functions.php", 500, 169)).expect("4th");
        assert_eq!(s.source_ip.to_string(), "203.0.113.9/32");
        assert_eq!(s.severity, FULL_STRENGTH);
        // FOOBAR answered 501 counts as well; the next signal is heavier.
        for i in 0..3 {
            assert!(d.process(&err(IP, "/readme.html", 501, 200 + i)).is_none());
        }
        let s = d.process(&err(IP, "/wp-settings.php", 500, 210)).expect("8th");
        assert_eq!(s.severity, 140);
    }

    #[test]
    fn strength_is_capped() {
        let d = ErrorSpikeDetector::new();
        let max = (0..200)
            .filter_map(|i| d.process(&err(IP, &page(i as usize), 500, i)))
            .map(|s| s.severity)
            .max();
        assert_eq!(max, Some(200));
        // A full buffer keeps the pace of one signal per `min_5xx` errors.
        let n = (0..1200).filter_map(|i| d.process(&err(IP, &page(200 + i as usize), 500, 200 + i / 4))).count();
        assert_eq!(n, 300);
    }

    #[test]
    fn one_page_reloaded_is_a_visitor() {
        let d = ErrorSpikeDetector::new();
        for i in 0..50 {
            assert!(d.process(&err(IP, "/checkout?step=2", 500, i)).is_none());
        }
    }

    #[test]
    fn an_outage_is_not_an_attack() {
        // Everybody gets 500 on every page.
        let d = ErrorSpikeDetector::new();
        let mut signals = 0;
        for i in 0..2000 {
            let ip = format!("198.18.{}.7", i % 40);
            signals += d.process(&err(&ip, &page(i as usize % 9), 500, i / 4)).is_some() as u32;
        }
        assert_eq!(signals, 0);
        // A dead backend is not counted at all.
        let d = ErrorSpikeDetector::new();
        for (i, st) in [502, 503, 504].iter().cycle().take(60).enumerate() {
            assert!(d.process(&err(IP, &page(i as usize), *st, i as i64)).is_none());
        }
        // Another vhost's outage does not hide an attack here.
        let d = ErrorSpikeDetector::new();
        for i in 0..20 {
            let mut e = err(&format!("198.18.{i}.7"), "/", 500, 0);
            e.metadata.insert("vhost".into(), "broken.example.org".into());
            d.process(&e);
        }
        assert!((0..4).any(|i| d.process(&err(IP, &page(i as usize), 500, i)).is_some()));
    }

    #[test]
    fn a_subnet_is_one_source_but_only_an_active_member_is_named() {
        let d = ErrorSpikeDetector::new();
        let send = |host: u8, i: i64| {
            d.process(&err(&format!("203.0.113.{host}"), &page(i as usize), 500, i))
        };
        assert!(send(1, 0).is_none());
        assert!(send(2, 1).is_none());
        assert!(send(3, 2).is_none());
        assert!(send(4, 3).is_none(), "fourth error, but the first one of this host");
        assert_eq!(send(2, 4).expect("second own error").source_ip.to_string(), "203.0.113.2/32");
        let cfg = ErrorSpikeConfig { ipv4_prefix: 32, ..Default::default() };
        let d = ErrorSpikeDetector::with_config(cfg).unwrap();
        for i in 0..12 {
            let ip = format!("203.0.113.{}", i % 4);
            assert!(d.process(&err(&ip, &page(i as usize), 500, i)).is_none());
        }
    }

    #[test]
    fn slow_errors_leave_the_window() {
        let d = ErrorSpikeDetector::new();
        for i in 0..40 {
            assert!(d.process(&err(IP, &page(i as usize), 500, i * 700)).is_none(), "{i}");
        }
    }

    #[test]
    fn verified_crawlers_are_left_alone() {
        let d = ErrorSpikeDetector::new();
        let bot = |i: i64, asn: &str| {
            let mut e = err(IP, &page(i as usize), 500, i);
            e.metadata.insert("user_agent".into(), "Mozilla/5.0 (compatible; Googlebot/2.1)".into());
            e.metadata.insert("geo_asn".into(), asn.into());
            d.process(&e).is_some()
        };
        assert!(!(0..20).any(|i| bot(i, "15169")));
        assert!((20..40).any(|i| bot(i, "64496")), "a copied User-Agent is no exemption");
    }

    #[test]
    fn config_is_validated_and_memory_bounded() {
        for bad in [
            ErrorSpikeConfig { window_secs: 1, ..Default::default() },
            ErrorSpikeConfig { min_5xx: 1, ..Default::default() },
            ErrorSpikeConfig { min_distinct_paths: 9, ..Default::default() },
            ErrorSpikeConfig { max_strength: 50, ..Default::default() },
            ErrorSpikeConfig { confidence: 0.0, ..Default::default() },
            ErrorSpikeConfig { ban_duration_secs: 0, ..Default::default() },
            ErrorSpikeConfig { ignore_statuses: vec![404], ..Default::default() },
            ErrorSpikeConfig { outage_min_sources: 1, ..Default::default() },
            ErrorSpikeConfig { ipv4_prefix: 8, ..Default::default() },
            ErrorSpikeConfig { ipv6_prefix: 32, ..Default::default() },
            ErrorSpikeConfig { max_keys: 0, ..Default::default() },
        ] {
            assert!(ErrorSpikeDetector::with_config(bad.clone()).is_err(), "{bad:?}");
        }
        let cfg = ErrorSpikeConfig { max_keys: 50, outage_min_sources: 0, ..Default::default() };
        let d = ErrorSpikeDetector::with_config(cfg).unwrap();
        for i in 0..3000 {
            let mut e = err(&format!("10.{}.{}.1", i / 250, i % 250), "/x", 500, 0);
            e.metadata.insert("vhost".into(), format!("h{i}.example.org"));
            d.process(&e);
        }
        assert!(d.inner.lock().unwrap().sources.len() <= 50);
    }
}
