//! User-Agent rotation detector (`detector.ua_rotation`).
//!
//! Scrapers that sit behind a block of addresses often send a *different*
//! User-Agent with almost every request, so that per-UA detectors
//! (`campaign`, `distributed_scan`'s `(vhost, UA)` groups) never see two
//! requests with one fingerprint. Real
//! clients do the opposite: one browser sends many requests (page, assets,
//! XHR) with one User-Agent, and modern browsers report frozen, shared
//! UA strings, so even a busy NAT or a mobile-carrier /24 yields few distinct
//! strings per request.
//!
//! The detector therefore counts, per source key, the requests and the
//! distinct User-Agents of a sliding window and fires when *both* the number
//! of distinct UAs and the share `distinct UAs / requests` are high:
//!
//! * **address level** — the source address (IPv4 /32, IPv6 `ipv6_prefix`,
//!   default /64): `ip_min_user_agents` distinct UAs and a share of at least
//!   `ip_min_ratio`; bans that key.
//! * **subnet level** — the /`subnet_v4_prefix` (default /24) or
//!   /`subnet_v6_prefix` (default /48): `subnet_min_user_agents` distinct UAs
//!   from at least `subnet_min_addresses` addresses and a share of at least
//!   `subnet_min_ratio`; bans the subnet. This catches the slow form (each
//!   address a few requests an hour, the block as a whole tens).
//!
//! * **identity mixing** (address level) — a short pool is enough to dodge
//!   the share test above when the tool keeps the pool small (five to twenty
//!   real browser strings, one drawn per request, as agentic attack
//!   frameworks do). So a third test looks at what the address *does* with
//!   its identities: `mix_min_user_agents` distinct **browser** User-Agents
//!   in at least `mix_min_requests` requests to at least `mix_min_paths`
//!   distinct paths, while almost none of its requests carries a Referer
//!   (`mix_max_referer_ratio`) or fetches a stylesheet, image or font
//!   (`mix_max_asset_ratio`). People behind one NAT do show several
//!   browsers, but every page they open pulls assets and sends Referers, so
//!   both shares are far above the limits; several people opening the same
//!   linked document give one path, and documents (pdf, docx, ...) count
//!   like assets. The hit is a ban when at least `mix_min_error_ratio` of
//!   the address's requests were answered with a client error (4xx other
//!   than 429 and 499) on at least `mix_min_error_paths` different paths: a
//!   tool feeling its way around. An address that mixes identities but is
//!   served what it asks for (a crawler in disguise, including the ones
//!   large platforms run) only gets a scored signal (`mix_score_severity`,
//!   below the ban threshold on its own) that bans together with any other
//!   evidence in the scoring window. Server errors never count: an outage
//!   must not ban the crawlers that happen to be visiting.
//!
//! The window is kept as two generations of `window_secs` each (the current
//! and the previous one), so what is counted spans between one and two
//! windows. Per key at most `max_tracked_user_agents` UA hashes (and as many
//! member hashes) are remembered per generation; the maps hold at most
//! `max_keys` entries each and drop the least recently seen sixteenth when
//! full (a flood of new keys cannot blind the detector for the keys that
//! matter, and both memory and the cost per event stay bounded).
//!
//! After a key fires it is quiet for `window_secs` (one signal per window;
//! the ban stops the traffic anyway). The whitelist is applied by the
//! scoring engine, so a subnet that contains a whitelisted address is never
//! banned.

use std::collections::hash_map::DefaultHasher;
use std::collections::HashMap;
use std::hash::{Hash, Hasher};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::Deserialize;

use crate::detector::Detector;
use crate::detectors::distributed_scan::is_declared_bot;
use crate::detectors::netkey::{
    source_key, subnet_of, validate_ipv6_prefix, validate_v4_subnet_prefix,
};
use crate::models::{Action, DetectionSignal, EventType, NormalizedEvent};

/// Name in `DetectionSignal::detector_name` / ban sources.
pub const DETECTOR_NAME: &str = "ua_rotation";

/// Sweep stale keys every this many processed events.
const SWEEP_EVERY: u64 = 4096;
/// Share of a full map freed at once (1/n).
const EVICT_SHARE: usize = 16;
/// Distinct path hashes remembered per address and generation.
const MIX_MAX_PATHS: usize = 32;
/// Extensions of what a page pulls in and a tool does not ask for. Scripts
/// are left out on purpose: reading a site's JavaScript is reconnaissance.
const ASSET_EXTENSIONS: &[&str] = &[
    "css", "png", "jpg", "jpeg", "gif", "svg", "webp", "avif", "ico", "woff", "woff2", "ttf",
    "eot", "otf", "mp4", "webm", "mp3", "ogg", "wav", "m4a",
    // Documents count like assets: people behind one address open links to
    // them straight from a mail or a chat, with no Referer and no page.
    "pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "odt", "ods", "odp", "rtf", "epub",
    "mobi", "djvu", "zip", "rar", "7z", "gz",
];
/// Shortest gap between two scored identity-mixing signals for one address
/// (scoring windows are 20-30 min, cutoff inclusive; two inside one window
/// would be a ban).
const MIX_SCORE_MIN_GAP_SECS: i64 = 2100;
/// Distinct paths answered with a client error remembered per address.
const MIX_MAX_ERROR_PATHS: usize = 8;

/// What one request adds to the identity-mixing view of its address.
#[derive(Clone, Copy)]
struct Shape {
    /// Hash of the User-Agent when it is a browser string.
    browser_ua: Option<u64>,
    path: u64,
    has_referer: bool,
    is_asset: bool,
    /// The request was answered with a client error (4xx other than 429 and
    /// 499): the address asked for something that is not there or not allowed.
    is_error: bool,
}

/// A status that says the client asked for something wrong. 429 (we slowed
/// it down), 499 (it hung up) and 5xx (our fault) say nothing about it.
fn is_client_error(status: u16) -> bool {
    (400..500).contains(&status) && status != 429 && status != 499
}

/// A browser User-Agent as a person's browser sends it (not a declared bot
/// or fetcher that merely starts with `Mozilla/5.0`).
fn is_browser_ua(ua: &str) -> bool {
    if !ua.starts_with("Mozilla/5.0 (") || is_declared_bot(ua) {
        return false;
    }
    let has_engine = ua.contains("Chrome/") || ua.contains("Firefox/") || ua.contains("Safari/");
    let l = ua.to_ascii_lowercase();
    has_engine && !["http://", "https://", "headless", "bot", "crawl", "spider"].iter().any(|m| l.contains(m))
}

fn is_asset_path(path: &str) -> bool {
    let p = path.split(['?', '#']).next().unwrap_or(path);
    let name = p.rsplit('/').next().unwrap_or(p);
    name.rsplit_once('.').is_some_and(|(_, ext)| {
        let e = ext.to_ascii_lowercase();
        ASSET_EXTENSIONS.contains(&e.as_str())
    })
}

/// Tunables of [`UaRotationDetector`]. Field names and units are the plugin's
/// config keys (`detector.ua_rotation`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct UaRotationConfig {
    /// Length of one window generation (seconds).
    pub window_secs: u64,
    /// Address level: distinct User-Agents needed (0 = address level off).
    pub ip_min_user_agents: usize,
    /// Address level: minimum `distinct UAs / requests`.
    pub ip_min_ratio: f64,
    /// Subnet level: distinct User-Agents needed (0 = subnet level off).
    pub subnet_min_user_agents: usize,
    /// Subnet level: distinct source addresses needed.
    pub subnet_min_addresses: usize,
    /// Subnet level: minimum `distinct UAs / requests`.
    pub subnet_min_ratio: f64,
    /// IPv4 subnet prefix (16..=32).
    pub subnet_v4_prefix: u8,
    /// IPv6 subnet prefix (48..=128).
    pub subnet_v6_prefix: u8,
    /// IPv6 address-level key (0 = per address, else 48..=128).
    pub ipv6_prefix: u8,
    /// Identity mixing: distinct browser User-Agents needed from one address
    /// (0 = off).
    pub mix_min_user_agents: usize,
    /// Identity mixing: requests needed.
    pub mix_min_requests: u64,
    /// Identity mixing: distinct paths (query ignored) needed.
    pub mix_min_paths: usize,
    /// Identity mixing: highest share of requests with a Referer.
    pub mix_max_referer_ratio: f64,
    /// Identity mixing: highest share of stylesheet / image / font requests.
    pub mix_max_asset_ratio: f64,
    /// Identity mixing: share of client-error answers (4xx other than 429 and
    /// 499) from which the hit bans on its own.
    pub mix_min_error_ratio: f64,
    /// Identity mixing: distinct paths answered with a client error needed
    /// for the ban as well (0 = none; one broken link opened by many people
    /// is one path).
    pub mix_min_error_paths: usize,
    /// Identity mixing: severity of the scored signal for an address below
    /// `mix_min_error_ratio` (0 = no signal).
    pub mix_score_severity: u8,
    /// Ban for an address-level hit.
    pub ban_duration_secs: u64,
    /// Ban for a subnet-level hit.
    pub subnet_ban_duration_secs: u64,
    /// Signal severity (the scoring engine multiplies by confidence 0.8).
    pub severity: u8,
    /// Case-insensitive User-Agent substrings never counted.
    pub ignore_user_agents: Vec<String>,
    /// Exact vhosts never counted.
    pub ignore_vhosts: Vec<String>,
    /// Max keys per level.
    pub max_keys: usize,
    /// Max UA (and member) hashes remembered per key and generation.
    pub max_tracked_user_agents: usize,
}

impl Default for UaRotationConfig {
    fn default() -> Self {
        Self {
            window_secs: 3600,
            ip_min_user_agents: 15,
            ip_min_ratio: 0.4,
            subnet_min_user_agents: 20,
            subnet_min_addresses: 3,
            subnet_min_ratio: 0.3,
            subnet_v4_prefix: 24,
            subnet_v6_prefix: 48,
            ipv6_prefix: 64,
            mix_min_user_agents: 5,
            mix_min_requests: 8,
            mix_min_paths: 5,
            mix_max_referer_ratio: 0.1,
            mix_max_asset_ratio: 0.1,
            mix_min_error_ratio: 0.1,
            mix_min_error_paths: 3,
            mix_score_severity: 100,
            ban_duration_secs: 21_600,
            subnet_ban_duration_secs: 21_600,
            severity: 150,
            ignore_user_agents: Vec::new(),
            ignore_vhosts: Vec::new(),
            max_keys: 50_000,
            max_tracked_user_agents: 128,
        }
    }
}

impl UaRotationConfig {
    pub fn validate(&self) -> Result<(), String> {
        if !(60..=86_400).contains(&self.window_secs) {
            return Err(format!("window_secs must be in 60..=86400, got {}", self.window_secs));
        }
        if self.ip_min_user_agents == 0 && self.subnet_min_user_agents == 0 && self.mix_min_user_agents == 0 {
            return Err("ip_min_user_agents, subnet_min_user_agents and mix_min_user_agents are all 0 (detector would never fire)".into());
        }
        for (k, v) in [
            ("mix_max_referer_ratio", self.mix_max_referer_ratio),
            ("mix_max_asset_ratio", self.mix_max_asset_ratio),
            ("mix_min_error_ratio", self.mix_min_error_ratio),
        ] {
            if !(0.0..=1.0).contains(&v) {
                return Err(format!("{k} must be in [0, 1], got {v}"));
            }
        }
        if self.mix_min_user_agents > 0 {
            if self.mix_min_requests < self.mix_min_user_agents as u64 {
                return Err(format!(
                    "mix_min_requests ({}) must be >= mix_min_user_agents ({})",
                    self.mix_min_requests, self.mix_min_user_agents
                ));
            }
            if self.mix_min_error_paths > MIX_MAX_ERROR_PATHS {
                return Err(format!(
                    "mix_min_error_paths must be in 0..={MIX_MAX_ERROR_PATHS}, got {}",
                    self.mix_min_error_paths
                ));
            }
            if !(1..=MIX_MAX_PATHS).contains(&self.mix_min_paths) {
                return Err(format!("mix_min_paths must be in 1..={MIX_MAX_PATHS}, got {}", self.mix_min_paths));
            }
        }
        for (k, v) in [("ip_min_ratio", self.ip_min_ratio), ("subnet_min_ratio", self.subnet_min_ratio)] {
            if !(v > 0.0 && v <= 1.0) {
                return Err(format!("{k} must be in (0, 1], got {v}"));
            }
        }
        for (k, v) in [
            ("ip_min_user_agents", self.ip_min_user_agents),
            ("subnet_min_user_agents", self.subnet_min_user_agents),
            ("mix_min_user_agents", self.mix_min_user_agents),
        ] {
            if v == 1 {
                return Err(format!("{k} must be 0 (off) or >= 2"));
            }
            if v > self.max_tracked_user_agents {
                return Err(format!(
                    "{k} ({v}) exceeds max_tracked_user_agents ({})",
                    self.max_tracked_user_agents
                ));
            }
        }
        if self.subnet_min_user_agents > 0
            && !(1..=self.max_tracked_user_agents).contains(&self.subnet_min_addresses)
        {
            return Err(format!(
                "subnet_min_addresses must be in 1..=max_tracked_user_agents, got {}",
                self.subnet_min_addresses
            ));
        }
        if self.subnet_v4_prefix == 0 {
            return Err("subnet_v4_prefix must be 16..=32".into());
        }
        validate_v4_subnet_prefix("subnet_v4_prefix", self.subnet_v4_prefix)?;
        if self.subnet_v6_prefix == 0 {
            return Err("subnet_v6_prefix must be 48..=128".into());
        }
        validate_ipv6_prefix("subnet_v6_prefix", self.subnet_v6_prefix)?;
        validate_ipv6_prefix("ipv6_prefix", self.ipv6_prefix)?;
        if self.ban_duration_secs == 0 || self.subnet_ban_duration_secs == 0 {
            return Err("ban durations must be >= 1".into());
        }
        if self.severity == 0 {
            return Err("severity must be >= 1".into());
        }
        if !(1..=10_000_000).contains(&self.max_keys) {
            return Err("max_keys must be in 1..=10000000".into());
        }
        if !(2..=4096).contains(&self.max_tracked_user_agents) {
            return Err("max_tracked_user_agents must be in 2..=4096".into());
        }
        Ok(())
    }
}

/// Small sorted set of hashes, bounded by its callers (at most
/// `max_tracked_user_agents` entries). Most keys are addresses seen once or
/// twice: an empty set costs 24 bytes and no allocation, where a `HashSet`
/// takes 48 bytes plus at least one table per set.
#[derive(Default)]
struct HashBag(Vec<u64>);

impl HashBag {
    fn len(&self) -> usize {
        self.0.len()
    }

    fn contains(&self, v: u64) -> bool {
        self.0.binary_search(&v).is_ok()
    }

    /// Insert `v` unless `cap` values are already held.
    fn insert(&mut self, v: u64, cap: usize) {
        if self.0.len() >= cap {
            return;
        }
        if let Err(i) = self.0.binary_search(&v) {
            if self.0.capacity() == 0 {
                self.0.reserve_exact(2);
            }
            self.0.insert(i, v);
        }
    }

    fn union_len(&self, other: Option<&Self>) -> usize {
        self.len() + other.map_or(0, |o| o.0.iter().filter(|x| !self.contains(**x)).count())
    }
}

/// One window generation of a key.
struct Gen {
    start: DateTime<Utc>,
    requests: u64,
    uas: HashBag,
    members: HashBag,
    /// Identity mixing (address level only).
    browser_uas: HashBag,
    paths: HashBag,
    with_referer: u64,
    assets: u64,
    errors: u64,
    error_paths: HashBag,
}

impl Gen {
    fn new(start: DateTime<Utc>) -> Self {
        Self {
            start,
            requests: 0,
            uas: HashBag::default(),
            members: HashBag::default(),
            browser_uas: HashBag::default(),
            paths: HashBag::default(),
            with_referer: 0,
            assets: 0,
            errors: 0,
            error_paths: HashBag::default(),
        }
    }
}

struct KeyState {
    cur: Gen,
    /// Boxed: most keys never live through a second window.
    prev: Option<Box<Gen>>,
    last_seen: DateTime<Utc>,
    quiet_until: Option<DateTime<Utc>>,
    /// The scored identity-mixing signal was sent; none until then.
    mix_scored_until: Option<DateTime<Utc>>,
}

/// Counts over both generations.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Tally {
    pub requests: u64,
    pub user_agents: usize,
    pub members: usize,
    /// Identity mixing (address level; 0 for subnets).
    pub browser_user_agents: usize,
    pub paths: usize,
    pub with_referer: u64,
    pub assets: u64,
    pub errors: u64,
    pub error_paths: usize,
}

impl KeyState {
    fn new(ts: DateTime<Utc>) -> Self {
        Self { cur: Gen::new(ts), prev: None, last_seen: ts, quiet_until: None, mix_scored_until: None }
    }

    fn roll(&mut self, ts: DateTime<Utc>, window: chrono::Duration) {
        if ts - self.cur.start < window {
            return;
        }
        let fresh = Gen::new(ts);
        let old = std::mem::replace(&mut self.cur, fresh);
        // The old generation still overlaps [ts - window, ts) only if it
        // started less than two windows ago.
        self.prev = (ts - old.start < window * 2).then(|| Box::new(old));
    }

    fn add(&mut self, ua: u64, member: Option<u64>, shape: Option<Shape>, cap: usize) {
        let cur = &mut self.cur;
        cur.requests += 1;
        cur.uas.insert(ua, cap);
        if let Some(sh) = shape {
            if let Some(b) = sh.browser_ua {
                cur.browser_uas.insert(b, cap);
            }
            cur.paths.insert(sh.path, MIX_MAX_PATHS);
            cur.with_referer += u64::from(sh.has_referer);
            cur.assets += u64::from(sh.is_asset);
            if sh.is_error {
                cur.errors += 1;
                cur.error_paths.insert(sh.path, MIX_MAX_ERROR_PATHS);
            }
        }
        if let Some(m) = member {
            cur.members.insert(m, cap);
        }
    }

    fn tally(&self) -> Tally {
        let prev = self.prev.as_deref();
        Tally {
            requests: self.cur.requests + prev.map_or(0, |p| p.requests),
            user_agents: self.cur.uas.union_len(prev.map(|p| &p.uas)),
            members: self.cur.members.union_len(prev.map(|p| &p.members)),
            browser_user_agents: self.cur.browser_uas.union_len(prev.map(|p| &p.browser_uas)),
            paths: self.cur.paths.union_len(prev.map(|p| &p.paths)),
            with_referer: self.cur.with_referer + prev.map_or(0, |p| p.with_referer),
            assets: self.cur.assets + prev.map_or(0, |p| p.assets),
            errors: self.cur.errors + prev.map_or(0, |p| p.errors),
            error_paths: self.cur.error_paths.union_len(prev.map(|p| &p.error_paths)),
        }
    }
}

#[derive(Default)]
struct Maps {
    ips: HashMap<IpNet, KeyState>,
    subnets: HashMap<IpNet, KeyState>,
}

/// Counters for metrics / tests.
#[derive(Debug, Default)]
pub struct UaRotationStats {
    pub events: AtomicU64,
    pub ip_signals: AtomicU64,
    pub mix_signals: AtomicU64,
    pub mix_scored: AtomicU64,
    pub subnet_signals: AtomicU64,
    pub evictions: AtomicU64,
}

pub struct UaRotationDetector {
    cfg: UaRotationConfig,
    window: chrono::Duration,
    ignore_lower: Vec<String>,
    maps: Mutex<Maps>,
    pub stats: UaRotationStats,
}

fn hash_of<T: Hash + ?Sized>(v: &T) -> u64 {
    let mut h = DefaultHasher::new();
    v.hash(&mut h);
    h.finish()
}

fn fmt_secs(s: u64) -> String {
    if s % 3600 == 0 {
        format!("{}h", s / 3600)
    } else if s % 60 == 0 {
        format!("{}m", s / 60)
    } else {
        format!("{s}s")
    }
}

impl UaRotationDetector {
    pub fn new() -> Self {
        Self::with_config(UaRotationConfig::default()).expect("default config is valid")
    }

    pub fn with_config(cfg: UaRotationConfig) -> Result<Self, String> {
        cfg.validate()?;
        Ok(Self {
            window: chrono::Duration::seconds(cfg.window_secs as i64),
            ignore_lower: cfg
                .ignore_user_agents
                .iter()
                .map(|s| s.to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect(),
            cfg,
            maps: Mutex::new(Maps::default()),
            stats: UaRotationStats::default(),
        })
    }

    pub fn config(&self) -> &UaRotationConfig {
        &self.cfg
    }

    /// Current tally of a key (`/32`, `/64`, `/24`, …) — for tests and tools.
    pub fn tally(&self, key: &IpNet) -> Option<Tally> {
        let maps = self.maps.lock().unwrap_or_else(|e| e.into_inner());
        maps.ips.get(key).or_else(|| maps.subnets.get(key)).map(KeyState::tally)
    }

    /// Number of tracked keys (address level, subnet level).
    pub fn key_counts(&self) -> (usize, usize) {
        let maps = self.maps.lock().unwrap_or_else(|e| e.into_inner());
        (maps.ips.len(), maps.subnets.len())
    }

    fn sweep(map: &mut HashMap<IpNet, KeyState>, now: DateTime<Utc>, stale: chrono::Duration) {
        map.retain(|_, s| now - s.last_seen < stale);
    }

    /// Make room in a full map: drop stale keys and, when that frees less than
    /// 1/`EVICT_SHARE` of it, the least recently seen ones up to that share.
    /// Every full pass frees a fixed share, so the cost per new key stays
    /// constant however many addresses an attack brings.
    fn make_room(&self, map: &mut HashMap<IpNet, KeyState>, now: DateTime<Utc>) {
        if map.len() < self.cfg.max_keys {
            return;
        }
        Self::sweep(map, now, self.window * 2);
        let keep = self.cfg.max_keys - (self.cfg.max_keys / EVICT_SHARE).max(1);
        if map.len() <= keep {
            return;
        }
        let mut excess = map.len() - keep;
        self.stats.evictions.fetch_add(excess as u64, Ordering::Relaxed);
        let mut seen: Vec<DateTime<Utc>> = map.values().map(|s| s.last_seen).collect();
        let cutoff = *seen.select_nth_unstable(excess - 1).1;
        // Strictly older keys first, then as many of the ties as needed.
        map.retain(|_, s| {
            let drop = s.last_seen < cutoff;
            excess -= usize::from(drop);
            !drop
        });
        map.retain(|_, s| {
            let drop = excess > 0 && s.last_seen == cutoff;
            excess -= usize::from(drop);
            !drop
        });
    }

    /// Update one key; returns its tally when it is not in its quiet period.
    fn bump(
        &self,
        map: &mut HashMap<IpNet, KeyState>,
        key: IpNet,
        ts: DateTime<Utc>,
        ua: u64,
        member: Option<u64>,
        shape: Option<Shape>,
    ) -> Option<Tally> {
        if !map.contains_key(&key) {
            self.make_room(map, ts);
        }
        let st = map.entry(key).or_insert_with(|| KeyState::new(ts));
        st.roll(ts, self.window);
        st.add(ua, member, shape, self.cfg.max_tracked_user_agents);
        if ts > st.last_seen {
            st.last_seen = ts;
        }
        if st.quiet_until.is_some_and(|q| ts < q) {
            return None;
        }
        Some(st.tally())
    }

    fn quiet(&self, map: &mut HashMap<IpNet, KeyState>, key: &IpNet, ts: DateTime<Utc>) {
        if let Some(st) = map.get_mut(key) {
            st.quiet_until = Some(ts + self.window);
        }
    }

    fn signal(&self, target: IpNet, t: Tally, ts: DateTime<Utc>, subnet: bool) -> DetectionSignal {
        let ban = if subnet { self.cfg.subnet_ban_duration_secs } else { self.cfg.ban_duration_secs };
        let level = if subnet { "subnet" } else { "address" };
        let members = if subnet { format!(" ({} addresses)", t.members) } else { String::new() };
        let reason = format!(
            "User-Agent rotation ({level}): {} distinct User-Agents in {} requests from {target}{members} within {}-{}, ban {}",
            t.user_agents,
            t.requests,
            fmt_secs(self.cfg.window_secs),
            fmt_secs(self.cfg.window_secs * 2),
            fmt_secs(ban),
        );
        let evidence = format!(
            "{target}:{DETECTOR_NAME}:{level}:{}:{}:{}",
            t.user_agents,
            t.requests,
            ts.timestamp() / 60
        );
        DetectionSignal {
            source_ip: target,
            severity: self.cfg.severity,
            confidence: 0.8,
            reason,
            evidence_hash: *blake3::hash(evidence.as_bytes()).as_bytes(),
            suggested_action: Action::Ban(Duration::from_secs(ban)),
            detector_name: DETECTOR_NAME.into(),
            timestamp: ts,
        }
    }

    fn mix_signal(&self, target: IpNet, t: Tally, ts: DateTime<Utc>, severity: u8) -> DetectionSignal {
        let ban = self.cfg.ban_duration_secs;
        let reason = format!(
            "User-Agent rotation (identity mixing): {} browser identities in {} requests to {} paths from {target}, {} with a Referer, {} page assets or documents, {} answered 4xx on {} paths, within {}-{}, ban {}",
            t.browser_user_agents,
            t.requests,
            t.paths,
            t.with_referer,
            t.assets,
            t.errors,
            t.error_paths,
            fmt_secs(self.cfg.window_secs),
            fmt_secs(self.cfg.window_secs * 2),
            fmt_secs(ban),
        );
        let evidence = format!(
            "{target}:{DETECTOR_NAME}:mix:{severity}:{}:{}:{}",
            t.browser_user_agents,
            t.requests,
            ts.timestamp() / 60
        );
        DetectionSignal {
            source_ip: target,
            severity,
            confidence: 0.8,
            reason,
            evidence_hash: *blake3::hash(evidence.as_bytes()).as_bytes(),
            suggested_action: Action::Ban(Duration::from_secs(ban)),
            detector_name: DETECTOR_NAME.into(),
            timestamp: ts,
        }
    }

    fn ignored(&self, event: &NormalizedEvent, ua: &str) -> bool {
        if !self.cfg.ignore_vhosts.is_empty() {
            if let Some(v) = event.metadata.get("vhost") {
                if self.cfg.ignore_vhosts.iter().any(|x| x.eq_ignore_ascii_case(v)) {
                    return true;
                }
            }
        }
        if !self.ignore_lower.is_empty() {
            let lower = ua.to_ascii_lowercase();
            if self.ignore_lower.iter().any(|p| lower.contains(p.as_str())) {
                return true;
            }
        }
        false
    }
}

impl Default for UaRotationDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for UaRotationDetector {
    fn name(&self) -> &str {
        DETECTOR_NAME
    }

    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        match event.event_type {
            EventType::HttpRequest | EventType::Http4xx | EventType::Http5xx => {}
            _ => return None,
        }
        let ua = event
            .metadata
            .get("user_agent")
            .map(|s| s.trim())
            .filter(|s| !s.is_empty() && *s != "-")
            .unwrap_or("");
        if self.ignored(event, ua) {
            return None;
        }
        let ts = event.timestamp;
        let n = self.stats.events.fetch_add(1, Ordering::Relaxed);
        let ua_h = hash_of(ua);
        let ip: IpAddr = event.source_ip;
        let cfg = &self.cfg;

        let mut maps = self.maps.lock().unwrap_or_else(|e| e.into_inner());
        if n % SWEEP_EVERY == SWEEP_EVERY - 1 {
            let stale = self.window * 2;
            Self::sweep(&mut maps.ips, ts, stale);
            Self::sweep(&mut maps.subnets, ts, stale);
        }

        // Subnet first: a subnet ban covers the address as well.
        if cfg.subnet_min_user_agents > 0 {
            if let Some(subnet) = subnet_of(ip, cfg.subnet_v4_prefix, cfg.subnet_v6_prefix) {
                let member = hash_of(&source_key(ip, cfg.ipv6_prefix));
                if let Some(t) = self.bump(&mut maps.subnets, subnet, ts, ua_h, Some(member), None) {
                    if t.user_agents >= cfg.subnet_min_user_agents
                        && t.members >= cfg.subnet_min_addresses
                        && t.user_agents as f64 >= cfg.subnet_min_ratio * t.requests as f64
                    {
                        self.quiet(&mut maps.subnets, &subnet, ts);
                        self.stats.subnet_signals.fetch_add(1, Ordering::Relaxed);
                        return Some(self.signal(subnet, t, ts, true));
                    }
                }
            }
        }

        if cfg.ip_min_user_agents > 0 || cfg.mix_min_user_agents > 0 {
            let key = source_key(ip, cfg.ipv6_prefix);
            let shape = (cfg.mix_min_user_agents > 0).then(|| {
                let path = event.metadata.get("path").map_or("", String::as_str);
                let path_only = path.split(['?', '#']).next().unwrap_or(path);
                Shape {
                    browser_ua: is_browser_ua(ua).then_some(ua_h),
                    path: hash_of(path_only),
                    has_referer: event
                        .metadata
                        .get("referer")
                        .is_some_and(|r| !r.trim().is_empty() && r.trim() != "-"),
                    is_asset: is_asset_path(path_only),
                    is_error: event
                        .metadata
                        .get("status_code")
                        .and_then(|s| s.parse::<u16>().ok())
                        .map_or(matches!(event.event_type, EventType::Http4xx), is_client_error),
                }
            });
            if let Some(t) = self.bump(&mut maps.ips, key, ts, ua_h, None, shape) {
                if cfg.ip_min_user_agents > 0
                    && t.user_agents >= cfg.ip_min_user_agents
                    && t.user_agents as f64 >= cfg.ip_min_ratio * t.requests as f64
                {
                    self.quiet(&mut maps.ips, &key, ts);
                    self.stats.ip_signals.fetch_add(1, Ordering::Relaxed);
                    return Some(self.signal(key, t, ts, false));
                }
                if cfg.mix_min_user_agents > 0
                    && t.browser_user_agents >= cfg.mix_min_user_agents
                    && t.requests >= cfg.mix_min_requests
                    && t.paths >= cfg.mix_min_paths
                    && t.with_referer as f64 <= cfg.mix_max_referer_ratio * t.requests as f64
                    && t.assets as f64 <= cfg.mix_max_asset_ratio * t.requests as f64
                {
                    if t.errors as f64 >= cfg.mix_min_error_ratio * t.requests as f64
                        && t.error_paths >= cfg.mix_min_error_paths
                    {
                        self.quiet(&mut maps.ips, &key, ts);
                        self.stats.mix_signals.fetch_add(1, Ordering::Relaxed);
                        return Some(self.mix_signal(key, t, ts, cfg.severity));
                    }
                    // Served everything it asked for: score once per window,
                    // and stay able to ban if errors follow.
                    if cfg.mix_score_severity > 0 {
                        if let Some(st) = maps.ips.get_mut(&key) {
                            if st.mix_scored_until.is_none_or(|u| ts >= u) {
                                // Not sooner than a scoring window later: the
                                // scoring engine adds up every signal it gets.
                                st.mix_scored_until =
                                    Some(ts + self.window.max(chrono::Duration::seconds(MIX_SCORE_MIN_GAP_SECS)));
                                self.stats.mix_scored.fetch_add(1, Ordering::Relaxed);
                                return Some(self.mix_signal(key, t, ts, cfg.mix_score_severity));
                            }
                        }
                    }
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap as Map;

    fn ev(ip: &str, ua: &str, ts: DateTime<Utc>) -> NormalizedEvent {
        let mut metadata = Map::new();
        metadata.insert("path".to_string(), "/catalog/item".to_string());
        metadata.insert("status_code".to_string(), "200".to_string());
        metadata.insert("user_agent".to_string(), ua.to_string());
        metadata.insert("vhost".to_string(), "shop.example".to_string());
        NormalizedEvent {
            timestamp: ts,
            source_ip: ip.parse().unwrap(),
            event_type: EventType::HttpRequest,
            source_name: "nginx".into(),
            raw_line: String::new(),
            metadata,
        }
    }

    fn chrome(v: u32) -> String {
        format!(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{v}.0.{}.0 Safari/537.36",
            v * 7 % 1000
        )
    }

    fn t0() -> DateTime<Utc> {
        DateTime::from_timestamp(1_766_000_000, 0).unwrap()
    }

    fn secs(n: i64) -> chrono::Duration {
        chrono::Duration::seconds(n)
    }

    #[test]
    fn default_config_is_valid() {
        UaRotationConfig::default().validate().unwrap();
    }

    #[test]
    fn rejects_bad_config() {
        let bad = [
            UaRotationConfig { window_secs: 10, ..Default::default() },
            UaRotationConfig { ip_min_user_agents: 0, subnet_min_user_agents: 0, mix_min_user_agents: 0, ..Default::default() },
            UaRotationConfig { ip_min_ratio: 0.0, ..Default::default() },
            UaRotationConfig { subnet_min_ratio: 1.5, ..Default::default() },
            UaRotationConfig { ip_min_user_agents: 1, ..Default::default() },
            UaRotationConfig { subnet_min_user_agents: 500, ..Default::default() },
            UaRotationConfig { subnet_v4_prefix: 8, ..Default::default() },
            UaRotationConfig { subnet_v6_prefix: 32, ..Default::default() },
            UaRotationConfig { ipv6_prefix: 40, ..Default::default() },
            UaRotationConfig { ban_duration_secs: 0, ..Default::default() },
            UaRotationConfig { max_keys: 0, ..Default::default() },
            UaRotationConfig { subnet_min_addresses: 0, ..Default::default() },
        ];
        for c in bad {
            assert!(c.validate().is_err(), "{c:?}");
        }
    }

    /// The slow scraper pattern: ~20 addresses of one /24, each a few
    /// requests an hour, nearly every request with a new User-Agent.
    #[test]
    fn slow_subnet_rotation_bans_the_subnet() {
        let d = UaRotationDetector::new();
        let mut fired = None;
        for i in 0..60u32 {
            let ip = format!("203.0.113.{}", 10 + i % 20);
            let ts = t0() + secs(i as i64 * 60);
            if let Some(s) = d.process(&ev(&ip, &chrome(100 + i), ts)) {
                fired = Some((i, s));
                break;
            }
        }
        let (i, s) = fired.expect("subnet fires");
        assert_eq!(i, 19, "fires at the 20th distinct UA");
        assert_eq!(s.source_ip, "203.0.113.0/24".parse::<IpNet>().unwrap());
        assert_eq!(s.detector_name, "ua_rotation");
        assert_eq!(s.suggested_action, Action::Ban(Duration::from_secs(21_600)));
        assert!(s.severity as f32 * s.confidence >= 100.0, "bans on its own");
        assert!(s.reason.contains("20 distinct User-Agents in 20 requests"), "{}", s.reason);
    }

    /// One address rotating fast fires at address level (its /24 has only one
    /// member, so the subnet level stays silent).
    #[test]
    fn single_address_rotation_bans_the_address() {
        let d = UaRotationDetector::new();
        let mut out = vec![];
        for i in 0..30u32 {
            if let Some(s) = d.process(&ev("198.51.100.7", &chrome(100 + i), t0() + secs(i as i64 * 30))) {
                out.push(s);
            }
        }
        assert_eq!(out.len(), 1, "one signal per window");
        assert_eq!(out[0].source_ip, "198.51.100.7/32".parse::<IpNet>().unwrap());
        assert!(out[0].reason.contains("(address)"));
    }

    /// A busy NAT / carrier block: many real users, each browsing several
    /// pages with one (often identical, frozen) User-Agent.
    #[test]
    fn many_real_users_behind_one_subnet_do_not_fire() {
        let d = UaRotationDetector::new();
        let mut t = t0();
        for user in 0..60u32 {
            let ip = format!("192.0.2.{}", user % 30);
            // 40 users share 8 frozen strings, 20 have their own.
            let ua = if user < 40 { chrome(150 + user % 8) } else { chrome(300 + user) };
            for _ in 0..6 {
                t += secs(5);
                assert!(d.process(&ev(&ip, &ua, t)).is_none());
            }
        }
        let tally = d.tally(&"192.0.2.0/24".parse().unwrap()).unwrap();
        assert_eq!(tally.requests, 360);
        assert_eq!(tally.user_agents, 28);
    }

    /// The share guard alone: many distinct UAs but many more requests.
    #[test]
    fn low_share_does_not_fire() {
        let d = UaRotationDetector::new();
        for i in 0..400u32 {
            // each UA used for ten consecutive requests: 40 UAs, share 0.1
            let ua = chrome(100 + (i / 10) % 40);
            assert!(d.process(&ev("192.0.2.9", &ua, t0() + secs(i as i64 * 5))).is_none());
        }
    }

    #[test]
    fn subnet_needs_several_addresses() {
        let cfg = UaRotationConfig { ip_min_user_agents: 0, ..Default::default() };
        let d = UaRotationDetector::with_config(cfg).unwrap();
        for i in 0..40u32 {
            let ip = format!("203.0.113.{}", 1 + i % 2);
            assert!(d.process(&ev(&ip, &chrome(100 + i), t0() + secs(i as i64))).is_none());
        }
    }

    #[test]
    fn old_generations_expire() {
        let d = UaRotationDetector::new();
        // 14 distinct UAs, then a pause of two windows, then 14 more: never 15
        // within the counted span.
        for i in 0..14u32 {
            assert!(d.process(&ev("198.51.100.8", &chrome(100 + i), t0() + secs(i as i64))).is_none());
        }
        let later = t0() + secs(2 * 3600 + 10);
        for i in 0..14u32 {
            assert!(d
                .process(&ev("198.51.100.8", &chrome(200 + i), later + secs(i as i64)))
                .is_none());
        }
        // Within one window + previous generation they add up.
        let d = UaRotationDetector::new();
        for i in 0..14u32 {
            assert!(d.process(&ev("198.51.100.9", &chrome(100 + i), t0() + secs(i as i64))).is_none());
        }
        let next = t0() + secs(3600 + 60);
        assert!(d.process(&ev("198.51.100.9", &chrome(999), next)).is_some());
    }

    #[test]
    fn quiet_after_firing_then_fires_again() {
        let d = UaRotationDetector::new();
        let mut hits = vec![];
        for i in 0..400u32 {
            let ts = t0() + secs(i as i64 * 30); // 200 min
            if let Some(s) = d.process(&ev("198.51.100.10", &chrome(100 + i), ts)) {
                hits.push(s.timestamp);
            }
        }
        assert!(hits.len() >= 2, "{hits:?}");
        assert!(hits[1] - hits[0] >= secs(3600));
    }

    #[test]
    fn ignore_lists_and_non_http_events() {
        let cfg = UaRotationConfig {
            ignore_user_agents: vec!["MyMonitor".into()],
            ignore_vhosts: vec!["SHOP.example".into()],
            ..Default::default()
        };
        let d = UaRotationDetector::with_config(cfg).unwrap();
        for i in 0..40u32 {
            assert!(d.process(&ev("198.51.100.11", &chrome(100 + i), t0() + secs(i as i64))).is_none());
        }
        let cfg = UaRotationConfig { ignore_user_agents: vec!["mymonitor".into()], ..Default::default() };
        let d = UaRotationDetector::with_config(cfg).unwrap();
        for i in 0..40u32 {
            let ua = format!("MyMonitor/{i}");
            assert!(d.process(&ev("198.51.100.12", &ua, t0() + secs(i as i64))).is_none());
        }
        let mut e = ev("198.51.100.13", "x", t0());
        e.event_type = EventType::AuthFailure;
        assert!(d.process(&e).is_none());
    }

    #[test]
    fn ipv6_rotation_inside_a_64_counts_as_one_address() {
        let cfg = UaRotationConfig { subnet_min_user_agents: 0, ..Default::default() };
        let d = UaRotationDetector::with_config(cfg).unwrap();
        let mut fired = None;
        for i in 0..20u32 {
            let ip = format!("2001:db8:1:2::{:x}", i + 1);
            if let Some(s) = d.process(&ev(&ip, &chrome(100 + i), t0() + secs(i as i64))) {
                fired = Some(s);
                break;
            }
        }
        assert_eq!(fired.unwrap().source_ip, "2001:db8:1:2::/64".parse::<IpNet>().unwrap());
    }

    #[test]
    fn maps_stay_bounded() {
        let cfg = UaRotationConfig { max_keys: 100, ..Default::default() };
        let d = UaRotationDetector::with_config(cfg).unwrap();
        for i in 0..5000u32 {
            let ip = format!("10.{}.{}.{}", i / 65536 % 256, i / 256 % 256, i % 256);
            d.process(&ev(&ip, "ua", t0() + secs(i as i64 / 100)));
        }
        let (a, s) = d.key_counts();
        assert!(a <= 100 && s <= 100, "{a} {s}");
        assert!(d.stats.evictions.load(Ordering::Relaxed) > 0);
        // A rotating subnet arriving after the flood is still tracked.
        let mut fired = false;
        for i in 0..30u32 {
            let ip = format!("203.0.113.{}", 10 + i % 10);
            fired |= d.process(&ev(&ip, &chrome(500 + i), t0() + secs(60 + i as i64))).is_some();
        }
        assert!(fired);
    }

    #[test]
    fn a_full_map_drops_the_oldest_keys_in_batches() {
        let cfg = UaRotationConfig { max_keys: 160, ..Default::default() };
        let d = UaRotationDetector::with_config(cfg).unwrap();
        let ip = |i: u32| format!("10.0.{}.{}", i / 250, i % 250 + 1);
        for i in 0..160u32 {
            d.process(&ev(&ip(i), "ua", t0() + secs(i as i64)));
        }
        assert_eq!(d.key_counts().0, 160);
        // The oldest address comes back just before the map overflows.
        d.process(&ev(&ip(0), "ua", t0() + secs(200)));
        d.process(&ev(&ip(160), "ua", t0() + secs(201)));
        assert_eq!(d.key_counts().0, 151, "a sixteenth goes at once");
        assert_eq!(d.stats.evictions.load(Ordering::Relaxed), 10);
        let held = |i: u32| d.tally(&format!("{}/32", ip(i)).parse().unwrap()).is_some();
        assert!(held(0) && held(160) && held(11));
        assert!((1..=10).all(|i| !held(i)));
    }

    #[test]
    fn keys_of_one_instant_are_evicted_down_to_the_share_only() {
        let cfg = UaRotationConfig { max_keys: 160, ..Default::default() };
        let d = UaRotationDetector::with_config(cfg).unwrap();
        for i in 0..161u32 {
            d.process(&ev(&format!("10.0.{}.{}", i / 250, i % 250 + 1), "ua", t0()));
        }
        assert_eq!(d.key_counts().0, 151);
    }

    #[test]
    fn hash_bag_behaves_like_a_capped_set() {
        let mut b = HashBag::default();
        for v in [5u64, 1, 9, 5, 1, 7, 3] {
            b.insert(v, 4);
        }
        assert_eq!(b.0, vec![1, 5, 7, 9]);
        let mut o = HashBag::default();
        o.insert(9, 4);
        o.insert(10, 4);
        assert_eq!(b.union_len(Some(&o)), 5);
        assert_eq!(b.union_len(None), 4);
    }

    #[test]
    fn tracked_user_agents_are_capped() {
        let cfg = UaRotationConfig {
            ip_min_user_agents: 0,
            subnet_min_user_agents: 0,
            mix_min_user_agents: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_err());
        let cfg = UaRotationConfig { max_tracked_user_agents: 20, ..Default::default() };
        let d = UaRotationDetector::with_config(cfg).unwrap();
        for i in 0..19u32 {
            d.process(&ev("198.51.100.14", &chrome(100 + i), t0() + secs(i as i64)));
        }
        // address level fired at 15 and went quiet; the tally keeps counting up to the cap
        for i in 0..50u32 {
            d.process(&ev("198.51.100.14", &chrome(300 + i), t0() + secs(100 + i as i64)));
        }
        let t = d.tally(&"198.51.100.14/32".parse().unwrap()).unwrap();
        assert_eq!(t.user_agents, 20);
    }

    #[test]
    fn config_deserializes_and_rejects_unknown_keys() {
        let c: UaRotationConfig =
            serde_json::from_value(serde_json::json!({"window_secs": 1800, "subnet_min_user_agents": 30}))
                .unwrap();
        assert_eq!(c.window_secs, 1800);
        assert_eq!(c.ip_min_user_agents, 15);
        assert!(serde_json::from_value::<UaRotationConfig>(serde_json::json!({"windw": 1})).is_err());
    }

    const POOL: [&str; 6] = [
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/156.0.0.0 Safari/537.36",
        "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/155.0.0.0 Safari/537.36",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:159.0) Gecko/20100101 Firefox/159.0",
        "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/27.1 Safari/605.1.15",
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36 Edg/157.0.0.0",
    ];

    fn shaped(ip: &str, ua: &str, path: &str, referer: Option<&str>, ts: DateTime<Utc>) -> NormalizedEvent {
        shaped_st(ip, ua, path, referer, 404, ts)
    }

    fn shaped_st(ip: &str, ua: &str, path: &str, referer: Option<&str>, status: u16, ts: DateTime<Utc>) -> NormalizedEvent {
        let mut e = ev(ip, ua, ts);
        e.metadata.insert("status_code".into(), status.to_string());
        if status >= 400 {
            e.event_type = EventType::Http4xx;
        }
        e.metadata.insert("path".into(), path.into());
        if let Some(r) = referer {
            e.metadata.insert("referer".into(), r.into());
        }
        e
    }

    #[test]
    fn a_small_browser_pool_without_assets_or_referers_is_identity_mixing() {
        let d = UaRotationDetector::new();
        let mut fired = None;
        // Six identities, far below ip_min_user_agents (15): the share test
        // alone never fires here.
        for i in 0..30u32 {
            let ua = POOL[(i as usize * 5 + 1) % POOL.len()];
            let path = format!("/api/v{}/item?id={i}", i % 9);
            let s = d.process(&shaped("100.64.3.3", ua, &path, None, t0() + secs(i as i64)));
            if s.is_some() {
                fired = s.map(|s| (i, s));
                break;
            }
        }
        let (at, s) = fired.expect("identity mixing fires");
        assert!(at < 12, "fired at request {at}");
        assert!(s.reason.contains("identity mixing"), "{}", s.reason);
        assert_eq!(s.source_ip.to_string(), "100.64.3.3/32");
        assert_eq!(s.severity, d.config().severity);
        assert_eq!(d.stats.mix_signals.load(Ordering::Relaxed), 1);
        // Quiet for a window afterwards.
        assert!(d.process(&shaped("100.64.3.3", POOL[0], "/x9", None, t0() + secs(60))).is_none());
    }

    #[test]
    fn a_disguised_crawler_that_is_served_everything_only_scores() {
        let d = UaRotationDetector::new();
        let mut signals = Vec::new();
        // 60 live pages over half an hour, six identities, no Referer, no assets.
        for i in 0..60usize {
            let ua = POOL[(i * 5 + 1) % POOL.len()];
            let path = format!("/produkt/{i}.html");
            if let Some(s) = d.process(&shaped_st("100.64.3.8", ua, &path, None, 200, t0() + secs(i as i64 * 30))) {
                signals.push(s);
            }
        }
        assert_eq!(signals.len(), 1, "one scored signal per window");
        let points = signals[0].severity as f32 * signals[0].confidence;
        assert!(points < 100.0, "must not ban alone: {points}");
        assert_eq!(d.stats.mix_signals.load(Ordering::Relaxed), 0);
        assert_eq!(d.stats.mix_scored.load(Ordering::Relaxed), 1);
        // The same address then starts to draw errors: now it is a ban.
        let mut banned = None;
        for i in 0..40usize {
            let ua = POOL[i % POOL.len()];
            let path = format!("/admin/probe-{i}");
            if let Some(s) = d.process(&shaped_st("100.64.3.8", ua, &path, None, 404, t0() + secs(1800 + i as i64))) {
                banned = Some(s);
                break;
            }
        }
        let s = banned.expect("errors upgrade the hit to a ban");
        assert_eq!(s.severity, d.config().severity);
        assert_eq!(d.stats.mix_signals.load(Ordering::Relaxed), 1);

        // No error requirement at all: every identity-mixing address is a ban.
        let strict = UaRotationDetector::with_config(UaRotationConfig {
            mix_min_error_ratio: 0.0,
            mix_min_error_paths: 0,
            ..Default::default()
        })
        .unwrap();
        let mut first = None;
        for i in 0..20usize {
            let ua = POOL[(i * 5 + 1) % POOL.len()];
            if let Some(s) = strict.process(&shaped_st("100.64.3.9", ua, &format!("/p/{i}"), None, 200, t0() + secs(i as i64))) {
                first = Some(s);
                break;
            }
        }
        assert_eq!(first.expect("fires").severity, strict.config().severity);
    }

    #[test]
    fn a_shared_address_opening_mailed_documents_is_not_identity_mixing() {
        // A class behind one campus address opens five documents from a
        // mail: six browsers, no Referer, no page around them, one dead link.
        let d = UaRotationDetector::new();
        let docs = ["/files/sylabus.pdf", "/files/lista.docx", "/files/plan.pdf", "/files/wzor.odt", "/files/stary.pdf"];
        for i in 0..24usize {
            let doc = docs[i % docs.len()];
            let status = if doc == "/files/stary.pdf" { 404 } else { 200 };
            let e = shaped_st("100.64.3.20", POOL[i % 6], doc, None, status, t0() + secs(i as i64 * 20));
            assert!(d.process(&e).is_none(), "request {i} for {doc}");
        }
    }

    #[test]
    fn one_dead_link_or_an_outage_does_not_turn_a_served_crawler_into_a_ban() {
        let d = UaRotationDetector::new();
        let mut out = Vec::new();
        // Live pages, plus the same dead link again and again, plus rate
        // limiting, hang-ups and a server outage.
        for i in 0..80usize {
            let ua = POOL[(i * 5 + 1) % POOL.len()];
            let (path, status) = match i % 8 {
                3 => ("/promocja/stara".to_string(), 404),
                5 => (format!("/produkt/{i}.html"), 503),
                6 => (format!("/produkt/{i}.html"), 429),
                7 => (format!("/produkt/{i}.html"), 499),
                _ => (format!("/produkt/{i}.html"), 200),
            };
            if let Some(s) = d.process(&shaped_st("100.64.3.21", ua, &path, None, status, t0() + secs(i as i64 * 20))) {
                out.push(s);
            }
        }
        assert!(!out.is_empty(), "still scored as a disguised crawler");
        for s in &out {
            assert!((s.severity as f32 * s.confidence) < 100.0, "{}", s.reason);
        }
        assert_eq!(d.stats.mix_signals.load(Ordering::Relaxed), 0);
        // Client errors on three different paths are what a probing tool draws.
        let mut banned = false;
        for (i, p) in ["/admin/", "/api/v1/users", "/backup.zip.bak", "/debug/vars"].iter().enumerate() {
            let e = shaped_st("100.64.3.21", POOL[i], p, None, 404, t0() + secs(1700 + i as i64));
            banned |= d.process(&e).is_some_and(|s| s.severity == d.config().severity);
        }
        assert!(banned);
    }

    #[test]
    fn people_behind_one_nat_are_not_identity_mixing() {
        let d = UaRotationDetector::new();
        // Six browsers, each opens a page (no Referer) and the page pulls
        // assets and a script with a Referer.
        let mut n = 0;
        for (b, ua) in POOL.iter().enumerate() {
            let page = format!("/aktualnosci/wpis-{b}");
            let referer = format!("https://site.example/aktualnosci/wpis-{b}");
            let mut reqs: Vec<(String, Option<&str>)> = vec![(page, None)];
            for a in ["/css/site.css", "/js/app.js", "/img/logo.png", "/img/photo.jpg", "/fonts/a.woff2"] {
                reqs.push((a.to_string(), Some(referer.as_str())));
            }
            for (p, r) in reqs {
                n += 1;
                assert!(d.process(&shaped("100.64.3.4", ua, &p, r, t0() + secs(n))).is_none(), "{p}");
            }
        }
        assert_eq!(d.stats.mix_signals.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn many_browsers_opening_one_linked_document_are_not_identity_mixing() {
        let d = UaRotationDetector::new();
        // A mailed link, warm caches: one path, no Referer, no assets.
        for i in 0..40usize {
            let ua = POOL[i % POOL.len()];
            assert!(d
                .process(&shaped("100.64.3.5", ua, "/files/harmonogram.pdf", None, t0() + secs(i as i64 * 30)))
                .is_none());
        }
        // Tools with non-browser User-Agents are the share test's business.
        let d = UaRotationDetector::new();
        for i in 0..40usize {
            let ua = format!("fetcher-{}/1.0", i % 6);
            assert!(d
                .process(&shaped("100.64.3.6", &ua, &format!("/p/{i}"), None, t0() + secs(i as i64)))
                .is_none());
        }
    }

    #[test]
    fn identity_mixing_can_be_switched_off_and_is_validated() {
        let d = UaRotationDetector::with_config(UaRotationConfig { mix_min_user_agents: 0, ..Default::default() }).unwrap();
        for i in 0..40usize {
            let ua = POOL[i % POOL.len()];
            assert!(d.process(&shaped("100.64.3.7", ua, &format!("/p/{i}"), None, t0() + secs(i as i64))).is_none());
        }
        let bad = UaRotationConfig { mix_min_requests: 2, ..Default::default() };
        assert!(bad.validate().is_err());
        let bad = UaRotationConfig { mix_max_asset_ratio: 1.5, ..Default::default() };
        assert!(bad.validate().is_err());
        let only_mix = UaRotationConfig { ip_min_user_agents: 0, subnet_min_user_agents: 0, ..Default::default() };
        assert!(only_mix.validate().is_ok());
    }

    #[test]
    fn client_error_statuses() {
        for s in [400, 401, 403, 404, 405, 410, 418, 444] {
            assert!(is_client_error(s), "{s}");
        }
        for s in [200, 301, 304, 429, 499, 500, 502, 503] {
            assert!(!is_client_error(s), "{s}");
        }
        assert!(is_asset_path("/files/Sylabus.PDF"));
        assert!(is_asset_path("/a/b/raport.docx?v=2"));
        assert!(!is_asset_path("/printpdf/123"));
    }

    #[test]
    fn browser_and_asset_classification() {
        assert!(is_browser_ua(POOL[0]) && is_browser_ua(POOL[3]) && is_browser_ua(POOL[4]));
        for ua in [
            "Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)",
            "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/159.0.8154.6 Safari/537.36",
            "curl/8.7.1",
            "Mozilla/5.0",
            "",
        ] {
            assert!(!is_browser_ua(ua), "{ua}");
        }
        assert!(is_asset_path("/a/b/site.CSS") && is_asset_path("/img/x.png?v=2"));
        assert!(!is_asset_path("/js/app.js") && !is_asset_path("/kontakt") && !is_asset_path("/v1.2/users"));
    }
}
