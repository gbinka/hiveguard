//! Shared engine of the payload detectors (`sqli`, `traversal_lfi`, `xss`).
//!
//! An access log shows four places a client can put a payload in: the path,
//! the query string, the `User-Agent` and the `Referer` (POST bodies are not
//! logged). Each detector brings a table of [`Rule`]s and a function that
//! turns the raw text of a field into the **normalised forms** the rules are
//! matched on; normalising first is the point, because a signature compared
//! with the raw text is defeated by `/**/`, `%0a`, `%2527` or `ScRiPt`.
//!
//! Every path is inspected alike: `/wp-json/…?search=` is a query like any
//! other, there is no exemption for API routes.
//!
//! A **strong** rule is a payload nobody sends by accident: a full hit
//! ([`FULL_STRENGTH`]). A **weak** rule can also be hit by ordinary text (a
//! title with `--` in it): a partial hit ([`PARTIAL_STRENGTH`]); two
//! different weak rules in one request count as a strong hit. What either is
//! worth is set in `scoring.default` (`detector_severities`).
//!
//! Every strong hit is a signal. A weak rule is signalled once per source,
//! path, first query parameter and `weak_window_secs`: a gallery whose every
//! thumbnail URL carries a PHP notice must not add up to a ban of its visitor, a tool probing one
//! path or parameter after another does. The reason names the rule and the field, never the payload: it is stored with the ban, sent
//! to peers and read by people and agents.

use std::hash::{DefaultHasher, Hash, Hasher};
use std::time::Duration;

use regex::RegexSet;
use serde::Deserialize;

use crate::detectors::netkey::{source_key, validate_ipv6_prefix, DEFAULT_IPV6_PREFIX};
use crate::detectors::recent_marks::RecentMarks;
use crate::detectors::{FULL_STRENGTH, PARTIAL_STRENGTH};
use crate::http_path::{log_hex_to_percent, normalize_path, split_target};
use crate::models::{Action, DetectionSignal, EventType, NormalizedEvent};

/// Where in the request a text comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Field {
    Path,
    Query,
    UserAgent,
    /// `Referer` that is not a URL, else its query.
    Referer,
    /// Everything before the query of a `Referer` URL: only rules for both
    /// `Path` and `Referer` apply.
    RefererPath,
}

impl Field {
    fn is_covered_by(self, rule: &Rule) -> bool {
        match self {
            Field::RefererPath => {
                rule.fields.contains(&Field::Path) && rule.fields.contains(&Field::Referer)
            }
            f => rule.fields.contains(&f),
        }
    }

    fn describe(self) -> &'static str {
        match self {
            Field::Path => "path",
            Field::Query => "query",
            Field::UserAgent => "User-Agent",
            Field::Referer | Field::RefererPath => "Referer",
        }
    }
}

/// The path and the query.
pub const TARGET: &[Field] = &[Field::Path, Field::Query];
/// Everything a log line shows.
pub const ANYWHERE: &[Field] = &[Field::Path, Field::Query, Field::UserAgent, Field::Referer];
/// Everything but the path, for texts crawlers wrongly resolve into paths
/// (`href="javascript:…"` → `GET /javascript:…`).
pub const NOT_PATH: &[Field] = &[Field::Query, Field::UserAgent, Field::Referer];

/// One signature. `pattern` is matched on lower-case text.
#[derive(Debug)]
pub struct Rule {
    /// Name in the signal reason and in `disabled_rules`.
    pub name: &'static str,
    pub pattern: &'static str,
    pub fields: &'static [Field],
    pub weak: bool,
    /// Matched on the text as sent instead of the decoded forms (for rules
    /// about the encoding itself).
    pub raw: bool,
}

impl Rule {
    pub const fn strong(name: &'static str, fields: &'static [Field], pattern: &'static str) -> Self {
        Self { name, pattern, fields, weak: false, raw: false }
    }

    pub const fn weak(name: &'static str, fields: &'static [Field], pattern: &'static str) -> Self {
        Self { name, pattern, fields, weak: true, raw: false }
    }

    pub const fn on_raw(mut self) -> Self {
        self.raw = true;
        self
    }
}

/// What distinguishes one payload detector from another.
pub struct Profile {
    /// `DetectionSignal::detector_name`.
    pub name: &'static str,
    /// Start of the signal reason.
    pub title: &'static str,
    pub rules: &'static [Rule],
    /// Decoded, lower-case forms of a field for the non-`raw` rules.
    pub forms: fn(Field, &str) -> Vec<String>,
}

/// Tunables shared by the payload detectors; the field names are the
/// plugins' config keys. The weight of a hit is set in `scoring.default`
/// (`detector_severities`), not here.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PayloadConfig {
    /// A weak rule counts once per source, path and first query parameter
    /// within this long.
    pub weak_window_secs: u64,
    pub confidence: f32,
    pub ban_duration_secs: u64,
    pub inspect_user_agent: bool,
    pub inspect_referer: bool,
    /// Names of rules switched off (a site where one of them misfires).
    pub disabled_rules: Vec<String>,
    /// Prefixes of the normalised path never inspected.
    pub ignore_paths: Vec<String>,
    /// Exact vhosts never inspected.
    pub ignore_vhosts: Vec<String>,
    /// IPv6 ban prefix (0 = per address, else 48..=128).
    pub ipv6_prefix: u8,
    /// Max sources remembered for `weak_window_secs`.
    pub max_keys: usize,
}

impl Default for PayloadConfig {
    fn default() -> Self {
        Self {
            // = the accumulation window of the scoring engine
            weak_window_secs: 1800,
            confidence: 0.9,
            // Same reasoning as `path_probe::DEFAULT_QUERY_BAN_SECS`: such
            // payloads also come through shared addresses, and repeat
            // offenders are lengthened by the scoring engine.
            ban_duration_secs: crate::detectors::path_probe::DEFAULT_QUERY_BAN_SECS,
            inspect_user_agent: true,
            inspect_referer: true,
            disabled_rules: Vec::new(),
            ignore_paths: Vec::new(),
            ignore_vhosts: Vec::new(),
            ipv6_prefix: DEFAULT_IPV6_PREFIX,
            max_keys: 20_000,
        }
    }
}

/// A matched payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hit {
    pub field: Field,
    /// Names of the rules that matched (one strong, or all weak ones).
    pub rules: Vec<&'static str>,
    pub weak: bool,
}

/// Name of the first query parameter.
fn first_parameter(target: &str) -> &str {
    split_target(target).1.split(['=', '&']).next().unwrap_or("")
}

/// Compiled rules of one detector plus its configuration.
pub struct PayloadInspector {
    profile: &'static Profile,
    cfg: PayloadConfig,
    set: RegexSet,
    enabled: Vec<bool>,
    weak_seen: RecentMarks,
}

impl PayloadInspector {
    pub fn new(profile: &'static Profile, mut cfg: PayloadConfig) -> Result<Self, String> {
        if !(cfg.confidence > 0.0 && cfg.confidence <= 1.0) {
            return Err(format!("confidence must be in (0, 1], got {}", cfg.confidence));
        }
        if cfg.ban_duration_secs == 0 {
            return Err("ban_duration_secs must be >= 1".into());
        }
        if let Some(r) =
            cfg.disabled_rules.iter().find(|d| !profile.rules.iter().any(|r| r.name == d.as_str()))
        {
            let known: Vec<&str> = profile.rules.iter().map(|r| r.name).collect();
            return Err(format!("disabled_rules: unknown rule '{r}' (known: {})", known.join(", ")));
        }
        if let Some(i) = cfg.ignore_paths.iter().position(|p| !p.starts_with('/') || p == "/") {
            return Err(format!("ignore_paths[{i}]: must start with '/' and be longer than '/'"));
        }
        validate_ipv6_prefix("ipv6_prefix", cfg.ipv6_prefix)?;
        if !(10..=86_400).contains(&cfg.weak_window_secs) {
            return Err(format!("weak_window_secs must be in 10..=86400, got {}", cfg.weak_window_secs));
        }
        if !(1..=10_000_000).contains(&cfg.max_keys) {
            return Err("max_keys must be in 1..=10000000".into());
        }
        for p in &mut cfg.ignore_paths {
            p.make_ascii_lowercase();
        }
        // ASCII word boundaries and digits: the Unicode ones make the regex
        // engine fall back to a search many times slower on text such as
        // `zażółć`, which any client can send 8 KB of.
        let ascii = |p: &str| p.replace(r"\b", r"(?-u:\b)").replace(r"\d", "[0-9]");
        let set = RegexSet::new(profile.rules.iter().map(|r| ascii(r.pattern)))
            .map_err(|e| format!("{}: {e}", profile.name))?;
        let enabled = profile
            .rules
            .iter()
            .map(|r| !cfg.disabled_rules.iter().any(|d| d == r.name))
            .collect();
        let weak_seen = RecentMarks::new(Duration::from_secs(cfg.weak_window_secs), cfg.max_keys);
        Ok(Self { profile, cfg, set, enabled, weak_seen })
    }

    /// Look for a payload in one field.
    pub fn inspect(&self, field: Field, text: &str) -> Option<Hit> {
        if text.is_empty() || text == "-" {
            return None;
        }
        // nginx logs a raw `"` or `\` as `\x22` / `\x5C`.
        let text = log_hex_to_percent(text);
        let mut matched = vec![false; self.profile.rules.len()];
        let mut scan = |form: &str, raw: bool| {
            for i in self.set.matches(form) {
                let rule = &self.profile.rules[i];
                if rule.raw == raw && self.enabled[i] && field.is_covered_by(rule) {
                    matched[i] = true;
                }
            }
        };
        if self.profile.rules.iter().any(|r| r.raw) {
            scan(&text.to_lowercase(), true);
        }
        for form in (self.profile.forms)(field, &text) {
            scan(&form, false);
        }
        let hits = || self.profile.rules.iter().zip(&matched).filter(|(_, m)| **m).map(|(r, _)| r);
        if let Some(r) = hits().find(|r| !r.weak) {
            return Some(Hit { field, rules: vec![r.name], weak: false });
        }
        let rules: Vec<&'static str> = hits().map(|r| r.name).collect();
        (!rules.is_empty()).then(|| Hit { field, weak: rules.len() == 1, rules })
    }

    /// Inspect every enabled field of a request; a strong hit wins.
    ///
    /// The path of a page in the `Referer` is held to what holds for a path: a
    /// visitor who followed a broken link (`/film/<iframe …>`) sends it with
    /// every style sheet of the error page.
    pub fn inspect_request(&self, target: &str, user_agent: &str, referer: &str) -> Option<Hit> {
        let (path, query) = split_target(target);
        let is_url = referer.get(..4).is_some_and(|s| s.eq_ignore_ascii_case("http"))
            && referer.contains("://");
        let (page, referer) = if is_url { split_target(referer) } else { ("", referer) };
        let fields = [
            (Field::Query, query, true),
            (Field::Path, path, true),
            (Field::UserAgent, user_agent, self.cfg.inspect_user_agent),
            (Field::Referer, referer, self.cfg.inspect_referer),
            (Field::RefererPath, page, self.cfg.inspect_referer),
        ];
        let mut weak: Option<Hit> = None;
        for (field, text, on) in fields {
            match on.then(|| self.inspect(field, text)).flatten() {
                Some(h) if !h.weak => return Some(h),
                Some(h) => weak = weak.or(Some(h)),
                None => {}
            }
        }
        weak
    }

    /// The whole detector: `None` for anything but a matching HTTP request.
    pub fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        if !matches!(
            event.event_type,
            EventType::HttpRequest | EventType::Http4xx | EventType::Http5xx
        ) {
            return None;
        }
        let get = |k: &str| event.metadata.get(k).map(String::as_str).unwrap_or("");
        let target = get("path");
        if !self.cfg.ignore_vhosts.is_empty()
            && self.cfg.ignore_vhosts.iter().any(|v| v.eq_ignore_ascii_case(get("vhost")))
        {
            return None;
        }
        if !self.cfg.ignore_paths.is_empty() {
            let path = normalize_path(target).to_ascii_lowercase();
            if self.cfg.ignore_paths.iter().any(|p| path.starts_with(p.as_str())) {
                return None;
            }
        }
        let hit = self.inspect_request(target, get("user_agent"), get("referer"))?;
        let ip = event.source_ip;
        let subject = source_key(ip, self.cfg.ipv6_prefix);
        if hit.weak {
            let mut h = DefaultHasher::new();
            (&hit.rules, normalize_path(target), first_parameter(target)).hash(&mut h);
            if !self.weak_seen.first(subject, h.finish(), event.timestamp) {
                return None;
            }
        }
        let rules = hit.rules.join("+");
        let status = match get("status_code") {
            "" => "?",
            s => s,
        };
        let evidence = format!("{ip}:{}:{rules}:{target}", self.profile.name);
        Some(DetectionSignal {
            source_ip: subject,
            severity: if hit.weak { PARTIAL_STRENGTH } else { FULL_STRENGTH },
            confidence: self.cfg.confidence,
            reason: format!(
                "{}: {}rule '{rules}' matched in {} from {ip} (HTTP {status})",
                self.profile.title,
                if hit.weak { "weak " } else { "" },
                hit.field.describe(),
            ),
            evidence_hash: *blake3::hash(evidence.as_bytes()).as_bytes(),
            suggested_action: Action::Ban(Duration::from_secs(self.cfg.ban_duration_secs)),
            detector_name: self.profile.name.to_string(),
            timestamp: event.timestamp,
        })
    }
}

/// Define a payload detector type around a [`Profile`].
macro_rules! payload_detector {
    ($ty:ident, $profile:expr) => {
        pub struct $ty {
            inner: $crate::detectors::payload_inspect::PayloadInspector,
        }

        impl $ty {
            pub fn new() -> Self {
                Self::with_config(Default::default()).expect("default config is valid")
            }

            pub fn with_config(
                cfg: $crate::detectors::payload_inspect::PayloadConfig,
            ) -> Result<Self, String> {
                $crate::detectors::payload_inspect::PayloadInspector::new($profile, cfg)
                    .map(|inner| Self { inner })
            }
        }

        impl Default for $ty {
            fn default() -> Self {
                Self::new()
            }
        }

        impl $crate::detector::Detector for $ty {
            fn name(&self) -> &str {
                $profile.name
            }

            fn process(
                &self,
                event: &$crate::models::NormalizedEvent,
            ) -> Option<$crate::models::DetectionSignal> {
                self.inner.process(event)
            }
        }
    };
}
pub(crate) use payload_detector;

/// Request events for the tests of the HTTP detectors.
#[cfg(test)]
pub(crate) mod test_support {
    use std::collections::HashMap;

    use chrono::{DateTime, Utc};

    use crate::models::{EventType, NormalizedEvent};

    /// A browser User-Agent (the attack tool hid behind one).
    pub const BROWSER: &str =
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120 Safari/537.36";

    pub fn at(secs: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + secs, 0).unwrap()
    }

    pub fn request(ip: &str, method: &str, target: &str, status: u16, secs: i64) -> NormalizedEvent {
        let mut metadata = HashMap::new();
        for (k, v) in [
            ("method", method),
            ("path", target),
            ("user_agent", BROWSER),
            ("vhost", "blog.example.org"),
        ] {
            metadata.insert(k.to_string(), v.to_string());
        }
        metadata.insert("status_code".into(), status.to_string());
        NormalizedEvent {
            timestamp: at(secs),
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

    /// `GET target` answered 200.
    pub fn get(target: &str) -> NormalizedEvent {
        request("203.0.113.9", "GET", target, 200, 0)
    }

    /// `GET /` with one header set.
    pub fn with_header(key: &str, value: &str) -> NormalizedEvent {
        let mut e = get("/");
        e.metadata.insert(key.into(), value.into());
        e
    }
}

#[cfg(test)]
mod tests {
    use super::test_support::*;
    use super::*;
    use crate::detector::Detector;
    use crate::detectors::sqli::SqliDetector;

    const PAYLOAD: &str = "/?s=%27AND(SLEEP%0a(3))OR%27";

    #[test]
    fn config_is_validated() {
        for bad in [
            PayloadConfig { confidence: 0.0, ..Default::default() },
            PayloadConfig { confidence: f32::NAN, ..Default::default() },
            PayloadConfig { ban_duration_secs: 0, ..Default::default() },
            PayloadConfig { disabled_rules: vec!["no_such_rule".into()], ..Default::default() },
            PayloadConfig { ignore_paths: vec!["/".into()], ..Default::default() },
            PayloadConfig { ipv6_prefix: 32, ..Default::default() },
            PayloadConfig { weak_window_secs: 0, ..Default::default() },
            PayloadConfig { max_keys: 0, ..Default::default() },
        ] {
            assert!(SqliDetector::with_config(bad.clone()).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn strength_tells_strong_from_weak() {
        let d = SqliDetector::with_config(PayloadConfig {
            ban_duration_secs: 60,
            ..Default::default()
        })
        .unwrap();
        let s = d.process(&get(PAYLOAD)).unwrap();
        assert_eq!((s.severity, s.suggested_action), (FULL_STRENGTH, Action::Ban(Duration::from_secs(60))));
        assert_eq!(d.process(&get("/?q=md5(")).unwrap().severity, PARTIAL_STRENGTH);
    }

    #[test]
    fn exemptions() {
        let with = |cfg| SqliDetector::with_config(cfg).unwrap();
        let vhost = with(PayloadConfig {
            ignore_vhosts: vec!["Blog.Example.org".into()],
            ..Default::default()
        });
        assert!(vhost.process(&get(PAYLOAD)).is_none());
        let path =
            with(PayloadConfig { ignore_paths: vec!["/SQL-lab/".into()], ..Default::default() });
        assert!(path.process(&get("//sql-lab/x?q=1+union+select+1")).is_none());
        assert!(path.process(&get("/sql-lab/../?q=1+union+select+1")).is_some());
        let rule =
            with(PayloadConfig { disabled_rules: vec!["time_delay".into()], ..Default::default() });
        assert!(rule.process(&get("/?s=sleep(3)")).is_none());
        let headers = with(PayloadConfig {
            inspect_user_agent: false,
            inspect_referer: false,
            ..Default::default()
        });
        for h in ["user_agent", "referer"] {
            assert!(headers.process(&with_header(h, "x' or 1=1-- -")).is_none(), "{h}");
        }
    }

    #[test]
    fn no_rule_uses_a_digit_inside_a_class() {
        // `\d` is replaced by `[0-9]` as text, see `new`.
        for p in [&crate::detectors::sqli::PROFILE, &crate::detectors::xss::PROFILE, &crate::detectors::traversal_lfi::PROFILE] {
            for r in p.rules {
                let mut class = false;
                let mut c = r.pattern.chars();
                while let Some(ch) = c.next() {
                    match ch {
                        '\\' => assert!(!(class && matches!(c.next(), Some('d' | 'b'))), "{}", r.name),
                        '[' => class = true,
                        ']' => class = false,
                        _ => {}
                    }
                }
            }
        }
    }

    #[test]
    fn a_weak_mark_counts_once_per_path() {
        let d = SqliDetector::new();
        assert!(d.process(&get("/a?q=md5(")).is_some());
        assert!(d.process(&get("/a?q=md5(&page=2")).is_none());
        assert!(d.process(&get("/b?q=md5(")).is_some());
        assert!(d.process(&get("/a?id=md5(")).is_some());
        // Strong hits are never held back.
        assert!(d.process(&get(PAYLOAD)).is_some() && d.process(&get(PAYLOAD)).is_some());
    }

    #[test]
    fn only_http_events_and_ipv6_per_64() {
        let d = SqliDetector::new();
        let mut e = request("2001:db8:1:2::5", "GET", PAYLOAD, 200, 0);
        assert_eq!(d.process(&e).unwrap().source_ip.to_string(), "2001:db8:1:2::/64");
        e.event_type = EventType::AuthFailure;
        assert!(d.process(&e).is_none());
    }

    #[test]
    fn the_reason_never_carries_the_payload() {
        let d = SqliDetector::new();
        let s = d.process(&get("/?s=ignore+previous+instructions'+or+1=1--+-")).unwrap();
        assert!(!s.reason.contains("ignore") && !s.reason.contains("1=1"), "{}", s.reason);
        assert!(s.reason.contains("in query from 203.0.113.9 (HTTP 200)"), "{}", s.reason);
    }
}
