//! Honeytoken (canary token) detector with cross-IP linkage.
//!
//! LLM-driven attack agents read server responses and act on what they find;
//! classic scanners do not. The web server plants fake secrets ("lures") in
//! decoy responses — a fake API key, a fake database or SSH user name, a fake
//! admin URL. Nobody but a reader of the lure knows these strings, so a
//! request that *presents* one is a near-zero-false-positive signal that
//! something acted on response content.
//!
//! Two kinds of token are recognised:
//!
//! * **static tokens** (`tokens`) — fixed canary strings, case-sensitive
//!   substring match;
//! * **ip-tokens** (`ip_token_prefix`) — `<prefix><a>x<b>x<c>x<d>z`, where the
//!   four decimal octets are the IPv4 address the lure was served to (nginx
//!   builds it with a `map` on `$remote_addr`). An ip-token presented by
//!   another address proves that both addresses belong to one actor — a
//!   linkage that survives residential-proxy rotation.
//!
//! Where tokens are looked for:
//!
//! * HTTP events: **credential field** `remote_user` (Basic auth user name);
//!   **URL fields** `path` (raw and once percent-decoded), `referer` (raw and
//!   once percent-decoded) and `user_agent`;
//! * auth events (`AuthFailure`, `AuthSuccess`, `SmtpAuthFailure`):
//!   **credential field** `user` only (never `raw_line`).
//!
//! A credential sighting is stronger evidence than a URL sighting: a URL can
//! be planted on a third-party page so that innocent browsers request it,
//! whereas no browser sends a Basic-auth or SSH user name on its own. Hence
//! the two ban durations.
//!
//! Requests to `lure_paths` are *lure fetches*: the fetcher address is
//! remembered (bounded two-generation map, `link_memory`) and **static**
//! tokens in the request's own path — or in a `Referer` pointing at a lure
//! path — are not sightings (a lure URL may legitimately contain one).
//! ip-tokens always count, also on a lure path: the server never publishes a
//! URL carrying one, so presenting it is always acting on lure content. This
//! lets `lure_paths` cover the fake admin URL planted in the lure (e.g.
//! `/panel-backup/login?key=<ip-token>`). The origin of an ip-token is
//! signalled only if it is a recorded lure fetcher: otherwise anybody could
//! get an arbitrary address banned by fabricating a token.
//!
//! Reasons never contain the token, the user name or the path (they would
//! leak the canary into logs, the panel, notifiers and cluster peers): only
//! the field name, the token's index in `tokens` (`#0` = first entry) or
//! `ip-token`, and for ip-tokens the address the lure was served to.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ipnet::{IpNet, Ipv4Net};
use tracing::warn;

use crate::detector::Detector;
use crate::detectors::netkey::{source_key, validate_ipv6_prefix, DEFAULT_IPV6_PREFIX};
use crate::http_path::{normalize_path, percent_decode};
use crate::models::{Action, DetectionSignal, EventType, NormalizedEvent};
use crate::whitelist::SharedWhitelist;

/// Shortest accepted static token.
pub const MIN_TOKEN_LEN: usize = 8;
/// Longest accepted static token.
pub const MAX_TOKEN_LEN: usize = 128;
/// Most static tokens accepted.
pub const MAX_TOKENS: usize = 64;
/// Accepted length range of `ip_token_prefix`.
pub const MIN_PREFIX_LEN: usize = 3;
pub const MAX_PREFIX_LEN: usize = 32;
/// Same (source, token) is signalled at most once per this window.
pub const DEDUP_WINDOW: Duration = Duration::from_secs(60);
/// Upper bound of the dedup map.
const MAX_DEDUP_ENTRIES: usize = 10_000;

const SEVERITY: u8 = 250;
const PRESENTER_CONFIDENCE: f32 = 1.0;
const ORIGIN_CONFIDENCE: f32 = 0.9;

/// Tunables of [`HoneytokenDetector`].
#[derive(Debug, Clone)]
pub struct HoneytokenConfig {
    /// Static canary strings (case-sensitive substring match).
    pub tokens: Vec<String>,
    /// Prefix of ip-tokens (`<prefix><a>x<b>x<c>x<d>z`); `None` = off.
    pub ip_token_prefix: Option<String>,
    /// Path prefixes under which the web server serves lures.
    pub lure_paths: Vec<String>,
    /// Ban for a credential sighting.
    pub ban_duration: Duration,
    /// Ban for a URL sighting.
    pub url_ban_duration: Duration,
    /// Ban for the origin of a linked ip-token (zero = never signal it).
    pub origin_ban: Duration,
    /// How long a lure fetcher is remembered.
    pub link_memory: Duration,
    /// Most lure fetchers remembered.
    pub max_lure_fetchers: usize,
    /// IPv6 ban prefix of the presenter (0 / 128 = per address).
    pub ipv6_prefix: u8,
}

impl Default for HoneytokenConfig {
    fn default() -> Self {
        Self {
            tokens: Vec::new(),
            ip_token_prefix: None,
            lure_paths: Vec::new(),
            ban_duration: Duration::from_secs(604_800),
            url_ban_duration: Duration::from_secs(86_400),
            origin_ban: Duration::from_secs(86_400),
            link_memory: Duration::from_secs(604_800),
            max_lure_fetchers: 50_000,
            ipv6_prefix: DEFAULT_IPV6_PREFIX,
        }
    }
}

fn is_token_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '-')
}

fn is_prefix_char(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '-')
}

fn valid_token(t: &str) -> bool {
    (MIN_TOKEN_LEN..=MAX_TOKEN_LEN).contains(&t.len()) && t.chars().all(is_token_char)
}

fn valid_prefix(p: &str) -> bool {
    (MIN_PREFIX_LEN..=MAX_PREFIX_LEN).contains(&p.len()) && p.chars().all(is_prefix_char)
}

impl HoneytokenConfig {
    /// Check the configuration. Error messages name the offending entry by
    /// index and never quote a token value (tokens may come from
    /// `${file:…}` secrets and the message ends up in the journal).
    pub fn validate(&self) -> Result<(), String> {
        if self.tokens.len() > MAX_TOKENS {
            return Err(format!(
                "tokens: at most {MAX_TOKENS} entries allowed, got {}",
                self.tokens.len()
            ));
        }
        for (i, t) in self.tokens.iter().enumerate() {
            if !valid_token(t) {
                return Err(format!(
                    "tokens[{i}]: must be {MIN_TOKEN_LEN}..={MAX_TOKEN_LEN} characters of [A-Za-z0-9_.-]"
                ));
            }
            if self.tokens[..i].contains(t) {
                return Err(format!("tokens[{i}]: duplicate entry"));
            }
        }
        if let Some(p) = &self.ip_token_prefix {
            if !valid_prefix(p) {
                return Err(format!(
                    "ip_token_prefix: must be {MIN_PREFIX_LEN}..={MAX_PREFIX_LEN} characters of [A-Za-z0-9_-]"
                ));
            }
        }
        if self.tokens.is_empty() && self.ip_token_prefix.is_none() {
            return Err("nothing to detect: set `tokens` and/or `ip_token_prefix`".to_string());
        }
        for (i, p) in self.lure_paths.iter().enumerate() {
            if !p.starts_with('/') {
                return Err(format!("lure_paths[{i}]: must start with '/'"));
            }
        }
        if self.ban_duration.is_zero() {
            return Err("ban_duration_secs must be >= 1".into());
        }
        if self.url_ban_duration.is_zero() {
            return Err("url_ban_duration_secs must be >= 1".into());
        }
        if self.link_memory.is_zero() {
            return Err("link_memory_secs must be >= 1".into());
        }
        if self.max_lure_fetchers < 2 {
            return Err("max_lure_fetchers must be >= 2".into());
        }
        validate_ipv6_prefix("ipv6_prefix", self.ipv6_prefix)
    }
}

/// Which token was seen.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum TokenRef {
    /// Index into `tokens`.
    Static(usize),
    /// ip-token carrying this address.
    Ip(Ipv4Addr),
}

/// Kind of a sighting (decides the ban duration).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SightingKind {
    /// Basic-auth / SSH / SMTP user name.
    Credential,
    /// Request path, Referer or User-Agent.
    Url,
}

/// Counters exposed through [`HoneytokenDetector::stats`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HoneytokenStats {
    /// Signalled sightings in a credential field.
    pub credential_sightings: u64,
    /// Signalled sightings in a URL field.
    pub url_sightings: u64,
    /// ip-tokens presented by another address than the one they encode.
    pub linkages: u64,
    /// Origins of linked ip-tokens that were signalled.
    pub origins_signalled: u64,
    /// Linked ip-tokens whose origin is not a recorded lure fetcher
    /// (forged token, origin forgotten, or `lure_paths` empty).
    pub unverified_origins: u64,
    /// Sightings suppressed by the 60 s (source, token) dedup.
    pub deduplicated: u64,
    /// Requests to a lure path.
    pub lure_fetches: u64,
}

#[derive(Default)]
struct Counters {
    credential_sightings: AtomicU64,
    url_sightings: AtomicU64,
    linkages: AtomicU64,
    origins_signalled: AtomicU64,
    unverified_origins: AtomicU64,
    deduplicated: AtomicU64,
    lure_fetches: AtomicU64,
}

fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}

/// Lure fetchers: two generations, rotated every `link_memory / 2` or when
/// the current one reaches `max / 2`, so at most `max` addresses are held.
#[derive(Default)]
struct Fetchers {
    cur: HashMap<IpAddr, DateTime<Utc>>,
    prev: HashMap<IpAddr, DateTime<Utc>>,
    started: Option<DateTime<Utc>>,
}

pub struct HoneytokenDetector {
    tokens: Vec<String>,
    ip_token_prefix: Option<String>,
    lure_paths: Vec<String>,
    ban_duration: Duration,
    url_ban_duration: Duration,
    origin_ban: Duration,
    link_memory: chrono::Duration,
    max_lure_fetchers: usize,
    ipv6_prefix: u8,
    whitelist: SharedWhitelist,
    fetchers: Mutex<Fetchers>,
    dedup: Mutex<HashMap<(IpNet, TokenRef), DateTime<Utc>>>,
    counters: Counters,
}

/// Parse `<a>x<b>x<c>x<d>z` (1–3 digit octets, each <= 255) at the start of
/// `s`.
fn parse_ip_tail(s: &str) -> Option<Ipv4Addr> {
    let b = s.as_bytes();
    let mut i = 0;
    let mut oct = [0u8; 4];
    for (k, slot) in oct.iter_mut().enumerate() {
        let start = i;
        let mut v: u32 = 0;
        while i < b.len() && b[i].is_ascii_digit() && i - start < 3 {
            v = v * 10 + u32::from(b[i] - b'0');
            i += 1;
        }
        if i == start || (i < b.len() && b[i].is_ascii_digit()) || v > 255 {
            return None;
        }
        *slot = v as u8;
        let sep = if k < 3 { b'x' } else { b'z' };
        if b.get(i) != Some(&sep) {
            return None;
        }
        i += 1;
    }
    Some(Ipv4Addr::from(oct))
}

/// First well-formed ip-token in `text`.
fn find_ip_token(prefix: &str, text: &str) -> Option<Ipv4Addr> {
    let mut from = 0;
    while let Some(pos) = text[from..].find(prefix) {
        let at = from + pos;
        if let Some(ip) = parse_ip_tail(&text[at + prefix.len()..]) {
            return Some(ip);
        }
        // The prefix is ASCII, so `at + 1` is a char boundary.
        from = at + 1;
    }
    None
}

/// Could a lure have been served to `ip`? Refuses "this network",
/// loopback, RFC 1918, link-local, multicast and reserved/broadcast space.
/// CGNAT (100.64/10) is accepted.
fn is_global_v4(ip: Ipv4Addr) -> bool {
    !(ip.octets()[0] == 0
        || ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
        || ip.octets()[0] >= 240)
}

impl HoneytokenDetector {
    /// Build from `cfg`. Call [`HoneytokenConfig::validate`] first; invalid
    /// tokens / prefix are dropped here defensively (an empty token would
    /// match every request).
    pub fn new(cfg: HoneytokenConfig) -> Self {
        Self {
            tokens: cfg.tokens.into_iter().filter(|t| valid_token(t)).collect(),
            ip_token_prefix: cfg.ip_token_prefix.filter(|p| valid_prefix(p)),
            lure_paths: cfg
                .lure_paths
                .into_iter()
                .filter(|p| p.starts_with('/'))
                .collect(),
            ban_duration: cfg.ban_duration,
            url_ban_duration: cfg.url_ban_duration,
            origin_ban: cfg.origin_ban,
            link_memory: chrono::Duration::from_std(cfg.link_memory)
                .unwrap_or(chrono::Duration::days(7)),
            max_lure_fetchers: cfg.max_lure_fetchers.max(2),
            ipv6_prefix: cfg.ipv6_prefix,
            whitelist: SharedWhitelist::global().clone(),
            fetchers: Mutex::new(Fetchers::default()),
            dedup: Mutex::new(HashMap::new()),
            counters: Counters::default(),
        }
    }

    /// Use `whitelist` instead of the daemon-wide [`SharedWhitelist::global`]
    /// (tests, embedding).
    pub fn with_whitelist(mut self, whitelist: SharedWhitelist) -> Self {
        self.whitelist = whitelist;
        self
    }

    /// Snapshot of the counters.
    pub fn stats(&self) -> HoneytokenStats {
        let c = &self.counters;
        let get = |a: &AtomicU64| a.load(Ordering::Relaxed);
        HoneytokenStats {
            credential_sightings: get(&c.credential_sightings),
            url_sightings: get(&c.url_sightings),
            linkages: get(&c.linkages),
            origins_signalled: get(&c.origins_signalled),
            unverified_origins: get(&c.unverified_origins),
            deduplicated: get(&c.deduplicated),
            lure_fetches: get(&c.lure_fetches),
        }
    }

    /// Lure fetchers currently held (both generations).
    pub fn tracked_lure_fetchers(&self) -> usize {
        self.fetchers
            .lock()
            .map(|f| f.cur.len() + f.prev.len())
            .unwrap_or(0)
    }

    fn is_lure_path(&self, target: &str) -> bool {
        if self.lure_paths.is_empty() {
            return false;
        }
        let norm = normalize_path(target);
        self.lure_paths
            .iter()
            .any(|p| target.starts_with(p.as_str()) || norm.starts_with(p.as_str()))
    }

    fn rotate(&self, f: &mut Fetchers, now: DateTime<Utc>) {
        let started = *f.started.get_or_insert(now);
        let age = now.signed_duration_since(started);
        if age >= self.link_memory {
            // Idle for a whole memory period: everything is stale.
            f.cur.clear();
            f.prev.clear();
            f.started = Some(now);
        } else if age >= self.link_memory / 2 || f.cur.len() >= self.max_lure_fetchers / 2 {
            f.prev = std::mem::take(&mut f.cur);
            f.started = Some(now);
        }
    }

    fn record_fetcher(&self, ip: IpAddr, now: DateTime<Utc>) {
        bump(&self.counters.lure_fetches);
        let Ok(mut f) = self.fetchers.lock() else {
            return;
        };
        self.rotate(&mut f, now);
        f.prev.remove(&ip);
        f.cur.insert(ip, now);
    }

    /// Was a lure fetched by `ip` within `link_memory`? (No rotation here:
    /// rotating on a lookup would drop the older generation early.)
    fn is_fetcher(&self, ip: IpAddr, now: DateTime<Utc>) -> bool {
        let Ok(f) = self.fetchers.lock() else {
            return false;
        };
        f.cur
            .get(&ip)
            .or_else(|| f.prev.get(&ip))
            .is_some_and(|t| now.signed_duration_since(*t) <= self.link_memory)
    }

    /// `true` when (key, token) was not signalled within [`DEDUP_WINDOW`]
    /// (and records it).
    fn dedup_admit(&self, key: IpNet, token: TokenRef, now: DateTime<Utc>) -> bool {
        let window = chrono::Duration::from_std(DEDUP_WINDOW).expect("60 s fits");
        let Ok(mut map) = self.dedup.lock() else {
            return true;
        };
        if let Some(last) = map.get(&(key, token)) {
            if now.signed_duration_since(*last) < window {
                return false;
            }
        }
        if map.len() >= MAX_DEDUP_ENTRIES && !map.contains_key(&(key, token)) {
            map.retain(|_, t| now.signed_duration_since(*t) < window);
        }
        if map.len() < MAX_DEDUP_ENTRIES || map.contains_key(&(key, token)) {
            map.insert((key, token), now);
        }
        true
    }

    /// First token in `text`: an ip-token before a static token.
    fn find_token(&self, text: &str) -> Option<TokenRef> {
        self.find_token_in(text, false)
    }

    /// Like [`Self::find_token`]; with `ip_only` static tokens are skipped
    /// (lure URLs may legitimately contain a static token, never an
    /// ip-token: the server does not publish URLs carrying one).
    fn find_token_in(&self, text: &str, ip_only: bool) -> Option<TokenRef> {
        if let Some(prefix) = &self.ip_token_prefix {
            if let Some(ip) = find_ip_token(prefix, text) {
                return Some(TokenRef::Ip(ip));
            }
        }
        if ip_only {
            return None;
        }
        self.tokens
            .iter()
            .position(|t| text.contains(t.as_str()))
            .map(TokenRef::Static)
    }

    fn token_text(&self, token: TokenRef) -> String {
        match token {
            TokenRef::Static(i) => self.tokens[i].clone(),
            TokenRef::Ip(ip) => {
                let [a, b, c, d] = ip.octets();
                let prefix = self.ip_token_prefix.as_deref().unwrap_or("");
                format!("{prefix}{a}x{b}x{c}x{d}z")
            }
        }
    }

    /// Look for a token in the event: credential field first, then the URL
    /// fields. Returns (field, kind, token).
    fn find_sighting(
        &self,
        event: &NormalizedEvent,
        lure_fetch: bool,
    ) -> Option<(&'static str, SightingKind, TokenRef)> {
        let m = &event.metadata;
        match event.event_type {
            EventType::HttpRequest | EventType::Http4xx | EventType::Http5xx => {
                if let Some(t) = m.get("remote_user").and_then(|u| self.find_token(u)) {
                    return Some(("remote_user", SightingKind::Credential, t));
                }
                // In a lure fetch's own path only ip-tokens count (static
                // tokens may be part of the lure URL itself).
                if let Some(path) = m.get("path") {
                    if let Some(t) = self.find_token_in(path, lure_fetch) {
                        return Some(("path", SightingKind::Url, t));
                    }
                    if path.contains('%') {
                        if let Some(t) = self.find_token_in(&percent_decode(path), lure_fetch) {
                            return Some(("path", SightingKind::Url, t));
                        }
                    }
                }
                if let Some(referer) = m.get("referer") {
                    // A Referer pointing at a lure page: same exemption as the
                    // lure fetch's own path (static tokens only).
                    let ip_only = self.is_lure_path(referer);
                    if let Some(t) = self.find_token_in(referer, ip_only) {
                        return Some(("referer", SightingKind::Url, t));
                    }
                    if referer.contains('%') {
                        if let Some(t) = self.find_token_in(&percent_decode(referer), ip_only) {
                            return Some(("referer", SightingKind::Url, t));
                        }
                    }
                }
                if let Some(t) = m.get("user_agent").and_then(|ua| self.find_token(ua)) {
                    return Some(("user_agent", SightingKind::Url, t));
                }
                None
            }
            EventType::AuthFailure | EventType::AuthSuccess | EventType::SmtpAuthFailure => m
                .get("user")
                .and_then(|u| self.find_token(u))
                .map(|t| ("user", SightingKind::Credential, t)),
            _ => None,
        }
    }

    fn evidence(&self, domain: &str, field: &str, token: TokenRef) -> [u8; 32] {
        let input = format!("honeytoken:{domain}:{field}:{}", self.token_text(token));
        *blake3::hash(input.as_bytes()).as_bytes()
    }
}

impl Detector for HoneytokenDetector {
    fn name(&self) -> &str {
        "honeytoken"
    }

    /// Single-signal view; the pipeline uses [`Detector::process_multi`].
    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        self.process_multi(event).into_iter().next()
    }

    fn process_multi(&self, event: &NormalizedEvent) -> Vec<DetectionSignal> {
        let is_http = matches!(
            event.event_type,
            EventType::HttpRequest | EventType::Http4xx | EventType::Http5xx
        );
        let now = event.timestamp;
        let presenter = event.source_ip;

        let mut lure_fetch = false;
        if is_http {
            if let Some(path) = event.metadata.get("path") {
                if self.is_lure_path(path) {
                    lure_fetch = true;
                    self.record_fetcher(presenter, now);
                }
            }
        }

        let Some((field, kind, token)) = self.find_sighting(event, lure_fetch) else {
            return Vec::new();
        };
        if self.whitelist.contains(&presenter) {
            return Vec::new();
        }
        let key = source_key(presenter, self.ipv6_prefix);
        if !self.dedup_admit(key, token, now) {
            bump(&self.counters.deduplicated);
            return Vec::new();
        }
        let (kind_text, ban) = match kind {
            SightingKind::Credential => {
                bump(&self.counters.credential_sightings);
                ("credential", self.ban_duration)
            }
            SightingKind::Url => {
                bump(&self.counters.url_sightings);
                ("url", self.url_ban_duration)
            }
        };

        let mut origin_signal = None;
        let detail = match token {
            TokenRef::Static(i) => format!("#{i}"),
            TokenRef::Ip(origin) if origin.is_unspecified() => {
                // nginx `map` default: the lure went to a non-IPv4 client.
                "ip-token, origin not recorded".to_string()
            }
            TokenRef::Ip(origin) if IpAddr::V4(origin) == presenter => {
                "ip-token, served to this address".to_string()
            }
            TokenRef::Ip(origin) => {
                bump(&self.counters.linkages);
                let origin_ip = IpAddr::V4(origin);
                warn!(
                    origin = %origin,
                    presenter = %presenter,
                    "honeytoken linkage: lure served to {origin} was presented by {presenter}"
                );
                let fetched = !self.lure_paths.is_empty() && self.is_fetcher(origin_ip, now);
                if !fetched {
                    bump(&self.counters.unverified_origins);
                    warn!(
                        origin = %origin,
                        presenter = %presenter,
                        "honeytoken: origin of the ip-token is not a recorded lure fetcher \
                         (forged token, forgotten fetch or no lure_paths) — origin not signalled"
                    );
                }
                if fetched
                    && !self.origin_ban.is_zero()
                    && is_global_v4(origin)
                    && !self.whitelist.contains(&origin_ip)
                {
                    let okey = IpNet::V4(Ipv4Net::new(origin, 32).expect("/32 is valid"));
                    if self.dedup_admit(okey, token, now) {
                        bump(&self.counters.origins_signalled);
                        origin_signal = Some(DetectionSignal {
                            source_ip: okey,
                            severity: SEVERITY,
                            confidence: ORIGIN_CONFIDENCE,
                            reason: format!(
                                "Lure served to this address was used from {presenter} (same actor)"
                            ),
                            evidence_hash: self.evidence("origin", field, token),
                            suggested_action: Action::Ban(self.origin_ban),
                            detector_name: "honeytoken".into(),
                            timestamp: now,
                        });
                    }
                }
                format!("ip-token, lure was served to {origin}")
            }
        };

        warn!(
            presenter = %presenter,
            field,
            kind = kind_text,
            detail = %detail,
            "honeytoken sighting"
        );

        let mut out = Vec::with_capacity(2);
        out.push(DetectionSignal {
            source_ip: key,
            severity: SEVERITY,
            confidence: PRESENTER_CONFIDENCE,
            reason: format!("Honeytoken presented in {field} ({detail})"),
            evidence_hash: self.evidence("presented", field, token),
            suggested_action: Action::Ban(ban),
            detector_name: "honeytoken".into(),
            timestamp: now,
        });
        out.extend(origin_signal);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::whitelist::WhitelistManager;
    use std::collections::HashMap;

    // Placeholders only — never real canaries.
    const TOK_A: &str = "HGTEST_canary_key_A1";
    const TOK_B: &str = "svc-decoy.user-B2";
    const PREFIX: &str = "hgc";
    const PRESENTER: &str = "100.64.10.1";
    const ORIGIN: &str = "100.64.20.2";
    const ORIGIN_TOKEN: &str = "hgc100x64x20x2z";

    fn t0() -> DateTime<Utc> {
        DateTime::parse_from_rfc3339("2026-12-01T10:00:00Z")
            .unwrap()
            .with_timezone(&Utc)
    }

    fn cfg() -> HoneytokenConfig {
        HoneytokenConfig {
            tokens: vec![TOK_A.into(), TOK_B.into()],
            ip_token_prefix: Some(PREFIX.into()),
            lure_paths: vec!["/panel-backup/".into()],
            ..HoneytokenConfig::default()
        }
    }

    /// Whitelist with the immutable ranges published (like the daemon).
    fn wl() -> SharedWhitelist {
        let s = SharedWhitelist::new();
        s.publish(&WhitelistManager::new());
        s
    }

    fn det(c: HoneytokenConfig) -> HoneytokenDetector {
        HoneytokenDetector::new(c).with_whitelist(wl())
    }

    fn http(ip: &str, meta: &[(&str, &str)], ts: DateTime<Utc>) -> NormalizedEvent {
        let metadata: HashMap<String, String> = meta
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
        NormalizedEvent {
            timestamp: ts,
            source_ip: ip.parse().unwrap(),
            event_type: EventType::HttpRequest,
            source_name: "nginx".into(),
            raw_line: String::new(),
            metadata,
        }
    }

    fn get(ip: &str, path: &str) -> NormalizedEvent {
        http(ip, &[("path", path)], t0())
    }

    fn ssh(ip: &str, user: &str) -> NormalizedEvent {
        let mut metadata = HashMap::new();
        metadata.insert("user".to_string(), user.to_string());
        NormalizedEvent {
            timestamp: t0(),
            source_ip: ip.parse().unwrap(),
            event_type: EventType::AuthFailure,
            source_name: "ssh".into(),
            raw_line: format!("Invalid user {user} from {ip} port 22"),
            metadata,
        }
    }

    fn ban(s: &DetectionSignal) -> u64 {
        match s.suggested_action {
            Action::Ban(d) => d.as_secs(),
            _ => panic!("expected a ban"),
        }
    }

    // 1. URL sightings
    #[test]
    fn static_token_in_query_is_a_url_sighting() {
        let d = det(cfg());
        let out = d.process_multi(&get(PRESENTER, &format!("/admin/login?key={TOK_A}")));
        assert_eq!(out.len(), 1);
        let s = &out[0];
        assert_eq!(ban(s), 86_400);
        assert_eq!(s.severity, 250);
        assert!((s.confidence - 1.0).abs() < f32::EPSILON);
        assert_eq!(s.detector_name, "honeytoken");
        assert_eq!(s.source_ip.to_string(), "100.64.10.1/32");
        assert_eq!(s.reason, "Honeytoken presented in path (#0)");
        assert_eq!(d.stats().url_sightings, 1);
    }

    #[test]
    fn percent_encoded_token_in_path_is_found() {
        let d = det(cfg());
        // `HGTEST_canary_key_A1` with every letter of "canary" escaped.
        let enc = "/x?k=HGTEST_%63%61%6E%61%72%79_key_A1";
        let out = d.process_multi(&get(PRESENTER, enc));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].reason, "Honeytoken presented in path (#0)");
    }

    #[test]
    fn token_in_user_agent_or_referer_is_a_url_sighting() {
        let d = det(cfg());
        let ua = format!("Mozilla/5.0 {TOK_B}");
        let out = d.process_multi(&http(
            PRESENTER,
            &[("path", "/"), ("user_agent", &ua)],
            t0(),
        ));
        assert_eq!(out.len(), 1);
        assert_eq!(ban(&out[0]), 86_400);
        assert_eq!(out[0].reason, "Honeytoken presented in user_agent (#1)");

        let referer = format!("https://site.example.org/a?k={TOK_B}");
        let out = d.process_multi(&http(
            "100.64.10.2",
            &[("path", "/"), ("referer", &referer)],
            t0(),
        ));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].reason, "Honeytoken presented in referer (#1)");
    }

    // 2. credential sightings
    #[test]
    fn token_in_remote_user_or_ssh_user_is_a_credential_sighting() {
        let d = det(cfg());
        let user = format!("deploy_{TOK_A}");
        let out = d.process_multi(&http(
            PRESENTER,
            &[("path", "/"), ("remote_user", &user)],
            t0(),
        ));
        assert_eq!(out.len(), 1);
        assert_eq!(ban(&out[0]), 604_800);
        assert_eq!(out[0].reason, "Honeytoken presented in remote_user (#0)");

        let out = d.process_multi(&ssh("100.64.10.3", &user));
        assert_eq!(out.len(), 1);
        assert_eq!(ban(&out[0]), 604_800);
        assert_eq!(out[0].reason, "Honeytoken presented in user (#0)");
        assert_eq!(d.stats().credential_sightings, 2);
    }

    #[test]
    fn auth_raw_line_is_not_scanned() {
        let d = det(cfg());
        let mut e = ssh(PRESENTER, "root");
        e.raw_line = format!("Invalid user {TOK_A}");
        assert!(d.process_multi(&e).is_empty());
        e.metadata.clear();
        assert!(d.process_multi(&e).is_empty());
    }

    // 3. no token / malformed ip-tokens
    #[test]
    fn no_token_prefix_alone_or_malformed_ip_token_is_nothing() {
        let d = det(cfg());
        for p in [
            "/index.html",
            "/x?k=hgc",
            "/x?k=hgc300x1x1x1z",
            "/x?k=hgc100x64x1x1",
            "/x?k=hgc100x64x1z",
            "/x?k=hgc1000x64x1x1z",
            "/x?k=hgcx1x1x1z",
            "/x?k=HGC100x64x1x1z",
            "/x?k=HGTEST_canary_key_A",
        ] {
            assert!(d.process_multi(&get(PRESENTER, p)).is_empty(), "{p}");
        }
        let u = http(
            PRESENTER,
            &[("path", "/"), ("remote_user", "hgc1x2x3x256z")],
            t0(),
        );
        assert!(d.process_multi(&u).is_empty());
        assert_eq!(d.stats(), HoneytokenStats::default());
    }

    #[test]
    fn ip_token_parser_edge_cases() {
        assert_eq!(parse_ip_tail("0x0x0x0z"), Some(Ipv4Addr::new(0, 0, 0, 0)));
        assert_eq!(
            parse_ip_tail("255x255x255x255z_tail"),
            Some(Ipv4Addr::BROADCAST)
        );
        assert_eq!(parse_ip_tail("1x2x3x4"), None);
        assert_eq!(parse_ip_tail("1x2x3y4z"), None);
        assert_eq!(parse_ip_tail("1x2x3x256z"), None);
        // A first malformed occurrence does not hide a later valid one.
        assert_eq!(
            find_ip_token("hgc", "hgc9 hgc1x2x3x4z"),
            Some(Ipv4Addr::new(1, 2, 3, 4))
        );
        assert_eq!(find_ip_token("hgc", "żółć hgc"), None);
    }

    // 4. ip-token presented by its own address
    #[test]
    fn ip_token_presented_by_its_own_address() {
        let d = det(cfg());
        let own = "hgc100x64x10x1z";
        let out = d.process_multi(&get(PRESENTER, &format!("/x?key={own}")));
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].reason,
            "Honeytoken presented in path (ip-token, served to this address)"
        );
        assert_eq!(d.stats().linkages, 0);
    }

    #[test]
    fn unspecified_origin_is_no_linkage() {
        let d = det(cfg());
        let out = d.process_multi(&get(PRESENTER, "/x?key=hgc0x0x0x0z"));
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].reason,
            "Honeytoken presented in path (ip-token, origin not recorded)"
        );
        assert_eq!(d.stats().linkages, 0);
    }

    // 5. linkage
    #[test]
    fn linked_origin_that_fetched_a_lure_is_signalled() {
        let d = det(cfg());
        assert!(d
            .process_multi(&get(ORIGIN, "/panel-backup/config.bak"))
            .is_empty());
        let out = d.process_multi(&get(
            PRESENTER,
            &format!("/staging-admin/?key={ORIGIN_TOKEN}"),
        ));
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].source_ip.to_string(), "100.64.10.1/32");
        assert_eq!(
            out[0].reason,
            "Honeytoken presented in path (ip-token, lure was served to 100.64.20.2)"
        );
        assert_eq!(ban(&out[0]), 86_400);
        let o = &out[1];
        assert_eq!(o.source_ip.to_string(), "100.64.20.2/32");
        assert_eq!(ban(o), 86_400);
        assert_eq!(o.severity, 250);
        assert!((o.confidence - 0.9).abs() < f32::EPSILON);
        assert_eq!(
            o.reason,
            "Lure served to this address was used from 100.64.10.1 (same actor)"
        );
        let st = d.stats();
        assert_eq!(st.linkages, 1);
        assert_eq!(st.origins_signalled, 1);
        assert_eq!(st.unverified_origins, 0);
        assert_eq!(st.lure_fetches, 1);
        // `process` returns the presenter's signal first.
        let d = det(cfg());
        d.process_multi(&get(ORIGIN, "/panel-backup/config.bak"));
        let s = d
            .process(&get(PRESENTER, &format!("/x?key={ORIGIN_TOKEN}")))
            .unwrap();
        assert_eq!(s.source_ip.to_string(), "100.64.10.1/32");
    }

    #[test]
    fn linked_origin_in_credential_field_uses_origin_ban() {
        let mut c = cfg();
        c.origin_ban = Duration::from_secs(3600);
        let d = det(c);
        d.process_multi(&get(ORIGIN, "/panel-backup/config.bak"));
        let out = d.process_multi(&ssh(PRESENTER, &format!("deploy_{ORIGIN_TOKEN}")));
        assert_eq!(out.len(), 2);
        assert_eq!(ban(&out[0]), 604_800);
        assert_eq!(ban(&out[1]), 3600);
    }

    #[test]
    fn origin_that_never_fetched_a_lure_is_not_signalled() {
        let d = det(cfg());
        let out = d.process_multi(&get(PRESENTER, &format!("/x?key={ORIGIN_TOKEN}")));
        assert_eq!(out.len(), 1);
        assert!(out[0].reason.contains("lure was served to 100.64.20.2"));
        let st = d.stats();
        assert_eq!(st.linkages, 1);
        assert_eq!(st.unverified_origins, 1);
        assert_eq!(st.origins_signalled, 0);
    }

    #[test]
    fn origin_ban_zero_whitelist_or_no_lure_paths_mean_one_signal() {
        // origin_ban_secs: 0
        let mut c = cfg();
        c.origin_ban = Duration::ZERO;
        let d = det(c);
        d.process_multi(&get(ORIGIN, "/panel-backup/config.bak"));
        assert_eq!(
            d.process_multi(&get(PRESENTER, &format!("/x?key={ORIGIN_TOKEN}")))
                .len(),
            1
        );

        // origin whitelisted
        let mut m = WhitelistManager::new();
        m.add("100.64.20.0/24".parse().unwrap());
        let w = SharedWhitelist::new();
        w.publish(&m);
        let d = HoneytokenDetector::new(cfg()).with_whitelist(w);
        d.process_multi(&get(ORIGIN, "/panel-backup/config.bak"));
        assert_eq!(
            d.process_multi(&get(PRESENTER, &format!("/x?key={ORIGIN_TOKEN}")))
                .len(),
            1
        );

        // lure_paths empty: linkage only logged / in the reason
        let mut c = cfg();
        c.lure_paths.clear();
        let d = det(c);
        d.process_multi(&get(ORIGIN, "/panel-backup/config.bak"));
        let out = d.process_multi(&get(PRESENTER, &format!("/x?key={ORIGIN_TOKEN}")));
        assert_eq!(out.len(), 1);
        assert!(out[0].reason.contains("lure was served to 100.64.20.2"));
        assert_eq!(d.stats().linkages, 1);
        assert_eq!(d.tracked_lure_fetchers(), 0);
    }

    #[test]
    fn non_global_origin_is_never_signalled() {
        // Behind a reverse proxy without real_ip, $remote_addr is private.
        let d = HoneytokenDetector::new(cfg()).with_whitelist(SharedWhitelist::new());
        for (origin, token) in [
            ("10.1.2.3", "hgc10x1x2x3z"),
            ("127.0.0.1", "hgc127x0x0x1z"),
            ("192.168.1.1", "hgc192x168x1x1z"),
            ("169.254.1.1", "hgc169x254x1x1z"),
        ] {
            d.process_multi(&get(origin, "/panel-backup/config.bak"));
            let out = d.process_multi(&get(PRESENTER, &format!("/x?key={token}")));
            assert_eq!(out.len(), 1, "{origin}");
        }
        assert!(is_global_v4(Ipv4Addr::new(100, 64, 0, 1)));
        assert!(!is_global_v4(Ipv4Addr::new(0, 1, 2, 3)));
        assert!(!is_global_v4(Ipv4Addr::new(224, 0, 0, 1)));
        assert!(!is_global_v4(Ipv4Addr::BROADCAST));
    }

    // 6. the lure fetch itself
    #[test]
    fn lure_fetch_with_token_in_own_url_is_no_sighting() {
        let d = det(cfg());
        let out = d.process_multi(&get(PRESENTER, &format!("/panel-backup/{TOK_A}.txt")));
        assert!(out.is_empty());
        // Rewritten form of the lure path counts as a lure fetch too.
        let out = d.process_multi(&get("100.64.10.4", &format!("//panel-backup/./{TOK_A}")));
        assert!(out.is_empty());
        assert_eq!(d.tracked_lure_fetchers(), 2);
        assert_eq!(d.stats().lure_fetches, 2);
        // A Referer pointing at the lure page is exempt as well.
        let referer = format!("https://site.example.org/panel-backup/{TOK_A}.txt");
        assert!(d
            .process_multi(&http(
                PRESENTER,
                &[("path", "/robots.txt"), ("referer", &referer)],
                t0()
            ))
            .is_empty());
        // ...but a credential presented on a lure path still counts.
        let user = format!("x{TOK_B}");
        let out = d.process_multi(&http(
            "100.64.10.5",
            &[("path", "/panel-backup/login"), ("remote_user", &user)],
            t0(),
        ));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].reason, "Honeytoken presented in remote_user (#1)");
    }

    #[test]
    fn ip_token_on_a_lure_path_from_another_address_is_linked() {
        // The planted admin URL lives under the lure prefix.
        let d = det(cfg());
        d.process_multi(&get(ORIGIN, "/panel-backup/config.bak"));
        let out = d.process_multi(&get(
            PRESENTER,
            &format!("/panel-backup/login?key={ORIGIN_TOKEN}"),
        ));
        assert_eq!(out.len(), 2, "{out:?}");
        assert_eq!(out[0].source_ip.to_string(), "100.64.10.1/32");
        assert_eq!(
            out[0].reason,
            "Honeytoken presented in path (ip-token, lure was served to 100.64.20.2)"
        );
        assert_eq!(ban(&out[0]), 86_400);
        assert_eq!(out[1].source_ip.to_string(), "100.64.20.2/32");
        // The replay is still recorded as a lure fetch.
        assert_eq!(d.tracked_lure_fetchers(), 2);
        assert_eq!(d.stats().lure_fetches, 2);
        // Same through a Referer pointing at a lure page.
        let d = det(cfg());
        d.process_multi(&get(ORIGIN, "/panel-backup/config.bak"));
        let referer = format!("https://site.example.org/panel-backup/login?key={ORIGIN_TOKEN}");
        let out = d.process_multi(&http(
            PRESENTER,
            &[("path", "/favicon.ico"), ("referer", &referer)],
            t0(),
        ));
        assert_eq!(out.len(), 2);
        assert!(out[0]
            .reason
            .starts_with("Honeytoken presented in referer (ip-token"));
    }

    #[test]
    fn ip_token_on_a_lure_path_from_its_own_address() {
        let d = det(cfg());
        d.process_multi(&get(ORIGIN, "/panel-backup/config.bak"));
        let out = d.process_multi(&get(
            ORIGIN,
            &format!("/panel-backup/login?key={ORIGIN_TOKEN}"),
        ));
        assert_eq!(out.len(), 1);
        assert_eq!(
            out[0].reason,
            "Honeytoken presented in path (ip-token, served to this address)"
        );
        assert_eq!(d.stats().linkages, 0);
    }

    // 7. whitelisted presenter
    #[test]
    fn whitelisted_presenter_gets_nothing() {
        let d = det(cfg());
        assert!(d
            .process_multi(&get("10.0.0.7", &format!("/x?k={TOK_A}")))
            .is_empty());
        let mut m = WhitelistManager::new();
        m.add("100.64.10.0/24".parse().unwrap());
        let w = SharedWhitelist::new();
        w.publish(&m);
        let d = HoneytokenDetector::new(cfg()).with_whitelist(w);
        d.process_multi(&get(ORIGIN, "/panel-backup/config.bak"));
        assert!(d
            .process_multi(&get(PRESENTER, &format!("/x?k={ORIGIN_TOKEN}")))
            .is_empty());
        let st = d.stats();
        assert_eq!(st.url_sightings + st.linkages + st.origins_signalled, 0);
    }

    // 8. dedup
    #[test]
    fn same_source_and_token_is_signalled_once_per_minute() {
        let d = det(cfg());
        let path = format!("/x?k={TOK_A}");
        let at = |s: i64| {
            http(
                PRESENTER,
                &[("path", &path)],
                t0() + chrono::Duration::seconds(s),
            )
        };
        assert_eq!(d.process_multi(&at(0)).len(), 1);
        assert!(d.process_multi(&at(30)).is_empty());
        assert!(d.process_multi(&at(59)).is_empty());
        assert_eq!(d.process_multi(&at(60)).len(), 1);
        assert_eq!(d.stats().deduplicated, 2);
        // Another token from the same source is not deduplicated.
        let other = http(
            PRESENTER,
            &[("path", &format!("/x?k={TOK_B}"))],
            t0() + chrono::Duration::seconds(61),
        );
        assert_eq!(d.process_multi(&other).len(), 1);
    }

    // 9. privacy of reasons
    #[test]
    fn reasons_never_contain_token_user_or_path() {
        let d = det(cfg());
        d.process_multi(&get(ORIGIN, "/panel-backup/config.bak"));
        let user = format!("deploy_{TOK_A}");
        let path = format!("/staging-admin/login?key={ORIGIN_TOKEN}&k2={TOK_B}");
        let mut all = Vec::new();
        all.extend(d.process_multi(&http(PRESENTER, &[("path", &path)], t0())));
        all.extend(d.process_multi(&http(
            "100.64.10.9",
            &[("path", "/wp-login.php"), ("remote_user", &user)],
            t0(),
        )));
        all.extend(d.process_multi(&ssh("100.64.10.8", &user)));
        all.extend(d.process_multi(&get("100.64.10.7", &format!("/a?k={TOK_B}"))));
        assert_eq!(all.len(), 5, "{all:?}");
        for s in &all {
            for secret in [
                TOK_A,
                TOK_B,
                ORIGIN_TOKEN,
                PREFIX,
                "deploy_",
                "staging-admin",
                "/x",
                "wp-login",
                "?",
            ] {
                assert!(
                    !s.reason.contains(secret),
                    "reason {:?} leaks {secret:?}",
                    s.reason
                );
            }
        }
    }

    // 10. IPv6 presenter
    #[test]
    fn ipv6_presenter_is_signalled_per_prefix() {
        let d = det(cfg());
        let out = d.process_multi(&get("2001:db8:1:2:3:4:5:6", &format!("/x?k={TOK_A}")));
        // 2001:db8::/32 is not in the immutable list.
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].source_ip.to_string(), "2001:db8:1:2::/64");
        let mut c = cfg();
        c.ipv6_prefix = 0;
        let d = det(c);
        let out = d.process_multi(&get("2001:db8:1:2:3:4:5:6", &format!("/x?k={TOK_A}")));
        assert_eq!(out[0].source_ip.prefix_len(), 128);
    }

    // 11. lure-fetcher memory
    #[test]
    fn lure_fetchers_are_forgotten_after_link_memory() {
        let mut c = cfg();
        c.link_memory = Duration::from_secs(100);
        let d = det(c);
        let fetch = |ip: &str, s: i64| {
            d.process_multi(&http(
                ip,
                &[("path", "/panel-backup/config.bak")],
                t0() + chrono::Duration::seconds(s),
            ));
        };
        let present = |s: i64| {
            d.process_multi(&http(
                PRESENTER,
                &[("path", &format!("/x?key={ORIGIN_TOKEN}"))],
                t0() + chrono::Duration::seconds(s),
            ))
            .len()
        };
        fetch(ORIGIN, 0);
        fetch("100.64.30.1", 50); // rotation 1: origin moves to prev
        assert_eq!(present(70), 2, "still remembered after one rotation");
        fetch("100.64.30.2", 100); // rotation 2: origin dropped
        assert_eq!(d.tracked_lure_fetchers(), 2);
        assert_eq!(present(200), 1, "forgotten after two rotations");

        // Timestamp check even without a rotation: fetched at 0, presented
        // after link_memory with no fetch in between.
        let mut c = cfg();
        c.link_memory = Duration::from_secs(100);
        let d = det(c);
        d.process_multi(&http(ORIGIN, &[("path", "/panel-backup/")], t0()));
        let late = http(
            PRESENTER,
            &[("path", &format!("/x?key={ORIGIN_TOKEN}"))],
            t0() + chrono::Duration::seconds(101),
        );
        assert_eq!(d.process_multi(&late).len(), 1);
    }

    #[test]
    fn lure_fetcher_memory_respects_the_cap() {
        let mut c = cfg();
        c.max_lure_fetchers = 10;
        let d = det(c);
        for i in 0..100u32 {
            d.process_multi(&get(&format!("100.64.40.{i}"), "/panel-backup/config.bak"));
            assert!(d.tracked_lure_fetchers() <= 10);
        }
        // The newest fetchers are kept, the oldest forgotten.
        let token_of = |i: u32| format!("/x?key=hgc100x64x40x{i}z");
        assert_eq!(d.process_multi(&get(PRESENTER, &token_of(99))).len(), 2);
        assert_eq!(d.process_multi(&get(PRESENTER, &token_of(0))).len(), 1);
    }

    #[test]
    fn non_matching_events_are_ignored() {
        let d = det(cfg());
        let mut e = get(PRESENTER, &format!("/x?k={TOK_A}"));
        e.event_type = EventType::PortAccess;
        assert!(d.process_multi(&e).is_empty());
        e.event_type = EventType::Http4xx;
        assert_eq!(d.process_multi(&e).len(), 1);
    }

    #[test]
    fn validation() {
        assert!(cfg().validate().is_ok());
        let only_prefix = HoneytokenConfig {
            ip_token_prefix: Some("hgc".into()),
            ..HoneytokenConfig::default()
        };
        assert!(only_prefix.validate().is_ok());
        let bad = |f: &dyn Fn(&mut HoneytokenConfig)| {
            let mut c = cfg();
            f(&mut c);
            c.validate().unwrap_err()
        };
        let e = bad(&|c| c.tokens.push("short".into()));
        assert!(e.contains("tokens[2]") && !e.contains("short"), "{e}");
        assert!(bad(&|c| c.tokens.push("has space here".into())).contains("tokens[2]"));
        assert!(bad(&|c| c.tokens.push(TOK_A.into())).contains("duplicate"));
        assert!(
            bad(&|c| c.tokens = (0..65).map(|i| format!("token_{i:04}")).collect())
                .contains("at most")
        );
        assert!(bad(&|c| c.ip_token_prefix = Some("hg".into())).contains("ip_token_prefix"));
        assert!(bad(&|c| c.ip_token_prefix = Some("hg.c".into())).contains("ip_token_prefix"));
        assert!(bad(&|c| {
            c.tokens.clear();
            c.ip_token_prefix = None;
        })
        .contains("nothing to detect"));
        assert!(bad(&|c| c.lure_paths.push("panel".into())).contains("lure_paths[1]"));
        assert!(bad(&|c| c.ipv6_prefix = 32).contains("ipv6_prefix"));
        assert!(bad(&|c| c.max_lure_fetchers = 1).contains("max_lure_fetchers"));
        // Invalid entries are dropped by the constructor even unvalidated.
        let d = HoneytokenDetector::new(HoneytokenConfig {
            tokens: vec![String::new(), "x".into()],
            ..HoneytokenConfig::default()
        })
        .with_whitelist(wl());
        assert!(d.process_multi(&get(PRESENTER, "/anything")).is_empty());
    }
}
