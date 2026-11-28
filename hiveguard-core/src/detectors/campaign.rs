//! Cross-IP campaign detector (distributed low-and-slow credential stuffing).
//!
//! Every other HTTP detector is keyed by source IP, so a botnet / residential
//! proxy pool that spreads `POST /wp-login.php` over thousands of addresses
//! (a handful of requests per IP per day, all answered `200`) stays invisible.
//! This detector instead keys requests to *sensitive endpoints* by a
//! **fingerprint** shared by all participants:
//!
//! * `ua` key — `(User-Agent, method, endpoint)`: catches a pool driven by one
//!   tool (e.g. `Goosee-Audit/1.0` on 1612 IPs);
//! * optional `vhost` key — `(vhost, method, endpoint)`: catches a pool with
//!   randomised User-Agents aimed at one site (needs the trailing `"$host"`
//!   field in the nginx log, exposed as `metadata["vhost"]`).
//!
//! When one key collects `>= min_distinct_ips` distinct IPs **and**
//! `>= min_requests` requests inside the sliding `window`, the campaign becomes
//! *hot* for `hot_duration` (extended by every further hit). While hot:
//!
//! * the IP of every new matching request is signalled on its first hit;
//! * all IPs already seen in the window are signalled retroactively
//!   ("retro bans"), drained at most `retro_batch` per processed event so a
//!   large campaign does not stall the pipeline with hundreds of nft syncs.
//!
//! Signals are always host-scoped (`/32`, `/128`), never subnets.
//! Successful WordPress logins answer `302`; with `ignore_redirects` (default)
//! `3xx` responses neither count nor get banned. Known-good User-Agents
//! (`ignore_user_agents`, case-insensitive substrings) are skipped entirely,
//! but only from a verified source (ASN check, see [`UaIgnore`]).
//!
//! A *failed* WordPress login answers `200` like an attack, and a stock
//! browser User-Agent is shared by many real users. On such a **shared**
//! fingerprint (a common browser UA, or the vhost key) a participant seen
//! fewer than `participant_min_requests` times gets `single_hit_ban_duration`
//! only, its next attempt during the hot period the full `ban_duration`; so a
//! hot browser fingerprint cannot turn one mistyped password into a 24 h
//! replicated ban. Tool fingerprints (`Goosee-Audit/1.0`, empty UA, …) keep
//! the full ban on the first hit.
//! Memory is bounded by `max_keys`, `max_hits_per_key`, the per-campaign
//! flagged-set cap and the retro queue cap.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ipnet::IpNet;

use crate::detector::Detector;
use crate::detectors::ua_ignore::{default_ignore_user_agent_asns, UaIgnore};
use crate::http_path::normalize_path;
use crate::models::{Action, DetectionSignal, EventType, NormalizedEvent};

/// Sweep idle keys every this many matching events.
const SWEEP_EVERY: u64 = 4096;
/// Upper bound of IPs remembered as "already signalled" per hot campaign.
const MAX_FLAGGED_PER_KEY: usize = 50_000;
/// Upper bound of the global retro-ban queue.
const MAX_PENDING: usize = 20_000;

/// Tunables of [`CampaignDetector`].
#[derive(Debug, Clone)]
pub struct CampaignConfig {
    /// Sensitive endpoints (prefix match on the path without query string).
    pub paths: Vec<String>,
    /// HTTP methods that count (case-insensitive).
    pub methods: Vec<String>,
    /// Sliding window for the trigger counters.
    pub window: Duration,
    /// Distinct source IPs per fingerprint needed to flag a campaign.
    pub min_distinct_ips: usize,
    /// Requests per fingerprint needed to flag a campaign.
    pub min_requests: usize,
    /// How long a flagged campaign stays hot after its last hit.
    pub hot_duration: Duration,
    /// Ban duration suggested for participants.
    pub ban_duration: Duration,
    /// Case-insensitive User-Agent substrings that are never counted —
    /// only when the source is verified (see [`UaIgnore`]).
    pub ignore_user_agents: Vec<String>,
    /// ASNs that verify an `ignore_user_agents` match (empty = no check).
    pub ignore_user_agents_asns: Vec<u32>,
    /// Honour an `ignore_user_agents` match when the event has no ASN
    /// (GeoIP disabled), i.e. without verification.
    pub ignore_user_agents_unverified: bool,
    /// Hits a participant of a *shared* fingerprint (a common browser
    /// User-Agent, or the vhost key) needs before the full `ban_duration`.
    /// Below that it gets `single_hit_ban_duration`. 1 = full ban on the
    /// first hit for every fingerprint (pre-2026-11 behaviour).
    pub participant_min_requests: usize,
    /// Ban for a shared-fingerprint participant seen fewer than
    /// `participant_min_requests` times (one mistyped WordPress password
    /// answers `200` too).
    pub single_hit_ban_duration: Duration,
    /// Hosts (vhost metadata, lower-case, exact) that are never counted.
    pub ignore_vhosts: Vec<String>,
    /// Skip `3xx` responses (successful WordPress logins redirect).
    pub ignore_redirects: bool,
    /// Distinct IPs per `(vhost, endpoint)` regardless of UA (0 = off).
    pub vhost_min_distinct_ips: usize,
    /// Signal the IPs seen before the campaign was flagged.
    pub retro_ban: bool,
    /// Max retro signals queued per campaign trigger.
    pub max_retro_bans: usize,
    /// Max retro signals emitted per processed event.
    pub retro_batch: usize,
    /// Max fingerprints tracked at once.
    pub max_keys: usize,
    /// Max remembered hits per fingerprint (oldest dropped first).
    pub max_hits_per_key: usize,
}

pub fn default_campaign_paths() -> Vec<String> {
    vec!["/wp-login.php".into(), "/xmlrpc.php".into()]
}

pub fn default_campaign_ignore_user_agents() -> Vec<String> {
    [
        "Googlebot",
        "bingbot",
        "Jetpack",
        "WordPress/",
        "UptimeRobot",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

impl Default for CampaignConfig {
    fn default() -> Self {
        Self {
            paths: default_campaign_paths(),
            methods: vec!["POST".into()],
            window: Duration::from_secs(1800),
            min_distinct_ips: 20,
            min_requests: 30,
            hot_duration: Duration::from_secs(6 * 3600),
            ban_duration: Duration::from_secs(24 * 3600),
            ignore_user_agents: default_campaign_ignore_user_agents(),
            ignore_user_agents_asns: default_ignore_user_agent_asns(),
            ignore_user_agents_unverified: true,
            participant_min_requests: 2,
            single_hit_ban_duration: Duration::from_secs(3600),
            ignore_vhosts: Vec::new(),
            ignore_redirects: true,
            vhost_min_distinct_ips: 0,
            retro_ban: true,
            max_retro_bans: 2000,
            retro_batch: 32,
            max_keys: 5000,
            max_hits_per_key: 4096,
        }
    }
}

/// A stock desktop/mobile browser User-Agent (`Mozilla/5.0 (...) ... Chrome/...`,
/// `Firefox/...`, `Safari/...`). Since Chrome's UA reduction millions of real
/// users send byte-identical strings, so such a fingerprint is shared with
/// legitimate visitors who may mistype a password while a campaign using the
/// same string is hot. Tool fingerprints (`Goosee-Audit/1.0`,
/// `python-requests/...`, empty UA) are not.
pub fn is_common_browser_ua(ua: &str) -> bool {
    let l = ua.trim().to_ascii_lowercase();
    l.starts_with("mozilla/5.0 (")
        && ["chrome/", "firefox/", "safari/", "edg/", "opr/"]
            .iter()
            .any(|t| l.contains(t))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeyKind {
    UserAgent,
    Vhost,
}

struct KeyState {
    kind: KeyKind,
    /// Human-readable fingerprint for the ban reason.
    label: String,
    hits: VecDeque<(DateTime<Utc>, IpAddr)>,
    ip_counts: HashMap<IpAddr, u32>,
    last_seen: DateTime<Utc>,
    hot_until: Option<DateTime<Utc>>,
    /// IPs given the full ban during the current hot period.
    flagged: HashSet<IpAddr>,
    /// Shared fingerprint (common browser UA or vhost key): participants
    /// need `participant_min_requests` hits for the full ban.
    shared: bool,
    /// Shared fingerprint: IPs given the short ban so far → hits counted.
    short: HashMap<IpAddr, u32>,
}

impl KeyState {
    fn new(kind: KeyKind, label: String, shared: bool, now: DateTime<Utc>) -> Self {
        Self {
            kind,
            label,
            hits: VecDeque::new(),
            ip_counts: HashMap::new(),
            last_seen: now,
            hot_until: None,
            flagged: HashSet::new(),
            shared,
            short: HashMap::new(),
        }
    }

    fn signalled(&self) -> usize {
        self.flagged.len() + self.short.len()
    }

    fn pop_front(&mut self) {
        if let Some((_, ip)) = self.hits.pop_front() {
            if let Some(c) = self.ip_counts.get_mut(&ip) {
                *c -= 1;
                if *c == 0 {
                    self.ip_counts.remove(&ip);
                }
            }
        }
    }

    fn prune(&mut self, cutoff: DateTime<Utc>) {
        while matches!(self.hits.front(), Some((t, _)) if *t < cutoff) {
            self.pop_front();
        }
    }

    fn is_hot(&self, now: DateTime<Utc>) -> bool {
        matches!(self.hot_until, Some(t) if t >= now)
    }
}

struct Pending {
    ip: IpAddr,
    reason: String,
    ban: Duration,
}

#[derive(Default)]
struct Inner {
    keys: HashMap<String, KeyState>,
    pending: VecDeque<Pending>,
    matched_events: u64,
}

/// See the module documentation.
pub struct CampaignDetector {
    cfg: CampaignConfig,
    methods_upper: Vec<String>,
    ua_ignore: UaIgnore,
    inner: Mutex<Inner>,
}

impl CampaignDetector {
    pub fn new() -> Self {
        Self::with_config(CampaignConfig::default())
    }

    pub fn with_config(cfg: CampaignConfig) -> Self {
        let methods_upper = cfg.methods.iter().map(|m| m.to_ascii_uppercase()).collect();
        let ua_ignore = UaIgnore::new(
            &cfg.ignore_user_agents,
            &cfg.ignore_user_agents_asns,
            cfg.ignore_user_agents_unverified,
        );
        let mut cfg = cfg;
        cfg.participant_min_requests = cfg.participant_min_requests.max(1);
        cfg.ignore_vhosts = cfg
            .ignore_vhosts
            .iter()
            .map(|v| v.to_ascii_lowercase())
            .collect();
        cfg.max_keys = cfg.max_keys.max(1);
        cfg.max_hits_per_key = cfg.max_hits_per_key.max(1);
        cfg.retro_batch = cfg.retro_batch.max(1);
        Self {
            cfg,
            methods_upper,
            ua_ignore,
            inner: Mutex::new(Inner::default()),
        }
    }

    fn host_net(ip: IpAddr) -> IpNet {
        IpNet::from(ip)
    }

    fn signal(
        &self,
        ip: IpAddr,
        reason: &str,
        ban: Duration,
        ts: DateTime<Utc>,
    ) -> DetectionSignal {
        let evidence = format!("{ip}:campaign:{reason}");
        DetectionSignal {
            source_ip: Self::host_net(ip),
            severity: 200,
            confidence: 0.9,
            reason: reason.to_string(),
            evidence_hash: *blake3::hash(evidence.as_bytes()).as_bytes(),
            suggested_action: Action::Ban(ban),
            detector_name: "campaign".into(),
            timestamp: ts,
        }
    }

    /// The configured endpoint matched by `path` (query string ignored):
    /// prefix of the raw path or of the normalised one (`//xmlrpc.php`,
    /// `/%78mlrpc.php` → `/xmlrpc.php`), so rewritten forms share the
    /// campaign fingerprint of the canonical endpoint.
    fn matched_endpoint<'a>(&'a self, path: &str) -> Option<&'a str> {
        let find = |path: &str| {
            self.cfg
                .paths
                .iter()
                .find(|p| {
                    path.len() >= p.len()
                        && path.as_bytes()[..p.len()].eq_ignore_ascii_case(p.as_bytes())
                })
                .map(String::as_str)
        };
        let raw = path.split(['?', '#']).next().unwrap_or(path);
        find(raw).or_else(|| find(&normalize_path(path)))
    }

    fn truncate(s: &str, max: usize) -> &str {
        match s.char_indices().nth(max) {
            Some((i, _)) => &s[..i],
            None => s,
        }
    }

    fn sweep(&self, inner: &mut Inner, now: DateTime<Utc>) {
        let idle =
            chrono::Duration::from_std(self.cfg.window).unwrap_or(chrono::Duration::hours(1));
        inner
            .keys
            .retain(|_, k| k.is_hot(now) || now.signed_duration_since(k.last_seen) < idle);
    }

    /// Make room for one more key: drop idle keys, then the least recently
    /// seen non-hot key, then the least recently seen key.
    fn make_room(&self, inner: &mut Inner, now: DateTime<Utc>) {
        if inner.keys.len() < self.cfg.max_keys {
            return;
        }
        self.sweep(inner, now);
        while inner.keys.len() >= self.cfg.max_keys {
            let victim = inner
                .keys
                .iter()
                .min_by_key(|(_, k)| (k.is_hot(now), k.last_seen))
                .map(|(key, _)| key.clone());
            match victim {
                Some(v) => {
                    inner.keys.remove(&v);
                }
                None => break,
            }
        }
    }

    /// Record one hit for `key` and return the signals it produces.
    ///
    /// `shared`: the fingerprint is one many legitimate clients share (a
    /// common browser User-Agent, the vhost key). A participant of such a
    /// key seen fewer than `participant_min_requests` times gets only
    /// `single_hit_ban_duration`; its next attempt during the hot period
    /// earns the full `ban_duration`.
    #[allow(clippy::too_many_arguments)]
    fn hit(
        &self,
        inner: &mut Inner,
        key: String,
        kind: KeyKind,
        label: String,
        shared: bool,
        min_ips: usize,
        ip: IpAddr,
        now: DateTime<Utc>,
        out: &mut Vec<DetectionSignal>,
    ) {
        if !inner.keys.contains_key(&key) {
            self.make_room(inner, now);
        }
        let window =
            chrono::Duration::from_std(self.cfg.window).unwrap_or(chrono::Duration::minutes(30));
        let hot =
            chrono::Duration::from_std(self.cfg.hot_duration).unwrap_or(chrono::Duration::hours(6));
        let max_hits = self.cfg.max_hits_per_key;
        let need = self.cfg.participant_min_requests as u32;
        let full_ban = self.cfg.ban_duration;
        let short_ban = self.cfg.single_hit_ban_duration.min(full_ban);

        let state = inner
            .keys
            .entry(key)
            .or_insert_with(|| KeyState::new(kind, label, shared, now));
        state.prune(now - window);
        if state.hits.len() >= max_hits {
            state.pop_front();
        }
        state.hits.push_back((now, ip));
        *state.ip_counts.entry(ip).or_insert(0) += 1;
        state.last_seen = now;

        if state.hot_until.is_some() && !state.is_hot(now) {
            // Previous hot period expired: start fresh.
            state.hot_until = None;
            state.flagged.clear();
            state.short.clear();
        }

        let kind_label = match state.kind {
            KeyKind::UserAgent => "fingerprint",
            KeyKind::Vhost => "vhost",
        };
        let cautious = state.shared && need > 1;

        if state.is_hot(now) {
            state.hot_until = Some(now + hot);
            if state.flagged.contains(&ip) {
                return;
            }
            let window_hits = state.ip_counts.get(&ip).copied().unwrap_or(1);
            let attempts = match state.short.get_mut(&ip) {
                Some(c) => {
                    *c = (*c + 1).max(window_hits);
                    *c
                }
                None => window_hits,
            };
            if !cautious || attempts >= need {
                let was_short = state.short.remove(&ip).is_some();
                if was_short || state.signalled() < MAX_FLAGGED_PER_KEY {
                    state.flagged.insert(ip);
                    let reason = if was_short {
                        format!(
                            "Distributed login campaign ({kind_label} {}) — repeat participant ({attempts} attempts)",
                            state.label
                        )
                    } else {
                        format!(
                            "Distributed login campaign ({kind_label} {}) — new participant",
                            state.label
                        )
                    };
                    out.push(self.signal(ip, &reason, full_ban, now));
                }
            } else if !state.short.contains_key(&ip) && state.signalled() < MAX_FLAGGED_PER_KEY {
                state.short.insert(ip, attempts);
                let reason = format!(
                    "Distributed login campaign ({kind_label} {}) — new participant, single attempt on a shared fingerprint",
                    state.label
                );
                out.push(self.signal(ip, &reason, short_ban, now));
            }
            return;
        }

        let distinct = state.ip_counts.len();
        let requests = state.hits.len();
        if distinct < min_ips || requests < self.cfg.min_requests {
            return;
        }

        // Campaign flagged.
        state.hot_until = Some(now + hot);
        let reason = format!(
            "Distributed login campaign ({kind_label} {}): {} IPs / {} requests in {}s",
            state.label,
            distinct,
            requests,
            self.cfg.window.as_secs()
        );
        // Ban length for a participant with `n` hits in the window.
        let ban_for = |n: u32| {
            if cautious && n < need {
                (short_ban, true)
            } else {
                (full_ban, false)
            }
        };
        let own = state.ip_counts.get(&ip).copied().unwrap_or(1);
        let (ban, is_short) = ban_for(own);
        if is_short {
            state.short.insert(ip, own);
        } else {
            state.flagged.insert(ip);
        }
        out.push(self.signal(ip, &reason, ban, now));

        if self.cfg.retro_ban {
            let participants: Vec<(IpAddr, u32)> = state
                .ip_counts
                .iter()
                .map(|(p, c)| (*p, *c))
                .filter(|(p, _)| *p != ip)
                .take(self.cfg.max_retro_bans)
                .collect();
            for (p, n) in participants {
                if state.signalled() >= MAX_FLAGGED_PER_KEY || inner.pending.len() >= MAX_PENDING {
                    break;
                }
                let (ban, is_short) = ban_for(n);
                let fresh = if is_short {
                    state.short.insert(p, n).is_none()
                } else {
                    state.flagged.insert(p)
                };
                if fresh {
                    inner.pending.push_back(Pending {
                        ip: p,
                        reason: reason.clone(),
                        ban,
                    });
                }
            }
        }
    }

    /// Number of fingerprints currently tracked (tests / introspection).
    pub fn tracked_keys(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .keys
            .len()
    }

    /// Number of queued retro signals (tests / introspection).
    pub fn pending_retro(&self) -> usize {
        self.inner
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .pending
            .len()
    }
}

impl Default for CampaignDetector {
    fn default() -> Self {
        Self::new()
    }
}

impl Detector for CampaignDetector {
    fn name(&self) -> &str {
        "campaign"
    }

    /// Single-signal view; the pipeline uses [`Detector::process_multi`].
    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        self.process_multi(event).into_iter().next()
    }

    fn process_multi(&self, event: &NormalizedEvent) -> Vec<DetectionSignal> {
        let mut out = Vec::new();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = event.timestamp;

        // Drain queued retro signals on every event (any source), bounded.
        for _ in 0..self.cfg.retro_batch {
            match inner.pending.pop_front() {
                Some(p) => out.push(self.signal(p.ip, &p.reason, p.ban, now)),
                None => break,
            }
        }

        if matches!(
            event.event_type,
            EventType::HttpRequest | EventType::Http4xx | EventType::Http5xx
        ) {
            self.process_http(&mut inner, event, &mut out);
        }
        drop(inner);

        if out.len() > 1 {
            let mut seen = HashSet::new();
            out.retain(|s| seen.insert(s.source_ip));
        }
        out
    }
}

impl CampaignDetector {
    fn process_http(
        &self,
        inner: &mut Inner,
        event: &NormalizedEvent,
        out: &mut Vec<DetectionSignal>,
    ) {
        let Some(method) = event.metadata.get("method") else {
            return;
        };
        let method = method.to_ascii_uppercase();
        if !self.methods_upper.contains(&method) {
            return;
        }
        let Some(endpoint) = event
            .metadata
            .get("path")
            .and_then(|p| self.matched_endpoint(p))
        else {
            return;
        };
        if self.cfg.ignore_redirects {
            if let Some(code) = event
                .metadata
                .get("status_code")
                .and_then(|s| s.parse::<u16>().ok())
            {
                if (300..400).contains(&code) {
                    return;
                }
            }
        }
        let ua = event
            .metadata
            .get("user_agent")
            .map(String::as_str)
            .unwrap_or("");
        if self.ua_ignore.exempt(ua, event) {
            return;
        }
        let vhost = event.metadata.get("vhost").map(|v| v.to_ascii_lowercase());
        if let Some(ref v) = vhost {
            if self.cfg.ignore_vhosts.iter().any(|i| i == v) {
                return;
            }
        }

        let now = event.timestamp;
        let ip = event.source_ip;
        inner.matched_events += 1;
        if inner.matched_events.is_multiple_of(SWEEP_EVERY) {
            self.sweep(inner, now);
        }

        let ua_norm = if ua.trim().is_empty() { "-" } else { ua.trim() };
        let endpoint = endpoint.to_ascii_lowercase();
        let ua_key = format!("ua\u{1f}{method}\u{1f}{endpoint}\u{1f}{ua_norm}");
        let ua_label = format!("UA='{}' {method} {endpoint}", Self::truncate(ua_norm, 80));
        self.hit(
            inner,
            ua_key,
            KeyKind::UserAgent,
            ua_label,
            is_common_browser_ua(ua_norm),
            self.cfg.min_distinct_ips,
            ip,
            now,
            out,
        );

        if self.cfg.vhost_min_distinct_ips > 0 {
            if let Some(v) = vhost {
                let key = format!("vh\u{1f}{method}\u{1f}{endpoint}\u{1f}{v}");
                let label = format!("{method} {v}{endpoint}");
                self.hit(
                    inner,
                    key,
                    KeyKind::Vhost,
                    label,
                    true,
                    self.cfg.vhost_min_distinct_ips,
                    ip,
                    now,
                    out,
                );
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap as Map;
    use std::net::Ipv4Addr;

    const GOOSEE: &str = "Goosee-Audit/1.0 (+internal-security-audit)";

    fn login(ip: IpAddr, ts: DateTime<Utc>, ua: &str, status: u16, vhost: &str) -> NormalizedEvent {
        let mut metadata = Map::new();
        metadata.insert("method".into(), "POST".into());
        metadata.insert("path".into(), "/wp-login.php".into());
        metadata.insert("user_agent".into(), ua.into());
        metadata.insert("status_code".into(), status.to_string());
        metadata.insert("vhost".into(), vhost.into());
        NormalizedEvent {
            timestamp: ts,
            source_ip: ip,
            event_type: EventType::HttpRequest,
            source_name: "nginx".into(),
            raw_line: String::new(),
            metadata,
        }
    }

    /// Residential-pool style address: spread over many /24s (~2 per /24).
    fn pool_ip(i: u32) -> IpAddr {
        let blocks = [(65u8, 111u8), (104, 207), (209, 50), (216, 26)];
        let (a, b) = blocks[(i % 4) as usize];
        let n = i / 4;
        IpAddr::V4(Ipv4Addr::new(
            a,
            b,
            (n / 2 % 250) as u8,
            (n % 2 * 100 + n / 500) as u8 + 1,
        ))
    }

    fn base() -> DateTime<Utc> {
        "2026-10-09T10:43:00Z".parse().unwrap()
    }

    /// Scenario A: 7 bursts × ~427 POSTs over ~10 min, every 3.5 h, from a
    /// pool of 1612 IPs (≤ 6 hits per IP), one shared UA, all 200.
    #[test]
    fn scenario_a_goosee_campaign_is_caught_and_participants_banned() {
        let d = CampaignDetector::new();
        let mut banned: HashSet<IpAddr> = HashSet::new();
        let mut first_ban_at: Option<DateTime<Utc>> = None;
        let mut total = 0u32;
        for burst in 0..7u32 {
            let start = base() + chrono::Duration::minutes(210 * burst as i64);
            for k in 0..427u32 {
                let ip = pool_ip((burst * 427 + k) % 1612);
                let ts = start + chrono::Duration::milliseconds(k as i64 * 1405); // ~10 min
                total += 1;
                for s in d.process_multi(&login(ip, ts, GOOSEE, 200, "site-a.example.org")) {
                    assert_eq!(
                        s.source_ip.prefix_len(),
                        32,
                        "campaign bans are host-scoped"
                    );
                    assert_eq!(s.detector_name, "campaign");
                    assert!(s.severity as f32 * s.confidence >= 100.0);
                    first_ban_at.get_or_insert(ts);
                    banned.insert(s.source_ip.addr());
                }
            }
        }
        // Flagged within the first burst after min_distinct_ips (20) distinct IPs → ~28 s.
        let t = first_ban_at.expect("campaign must be flagged");
        eprintln!(
            "scenario A: first ban after {}s, {} IPs banned of {} requests",
            (t - base()).num_seconds(),
            banned.len(),
            total
        );
        assert!(
            t - base() < chrono::Duration::minutes(1),
            "flagged after {:?}",
            t - base()
        );
        // Every pool member that showed up gets banned (retro + on first hit while hot).
        assert_eq!(banned.len(), 1612.min(total as usize));
        assert_eq!(d.pending_retro(), 0);
    }

    #[test]
    fn retro_bans_are_drained_in_batches() {
        let cfg = CampaignConfig {
            min_distinct_ips: 100,
            min_requests: 100,
            retro_batch: 10,
            ..Default::default()
        };
        let d = CampaignDetector::with_config(cfg);
        let mut n = 0;
        for i in 0..99u32 {
            n += d
                .process_multi(&login(pool_ip(i), base(), GOOSEE, 200, "a.pl"))
                .len();
        }
        assert_eq!(n, 0);
        let out = d.process_multi(&login(pool_ip(99), base(), GOOSEE, 200, "a.pl"));
        assert_eq!(out.len(), 1, "trigger event signals only its own IP");
        assert_eq!(d.pending_retro(), 99);
        // Any later event (even unrelated) drains up to retro_batch.
        let mut other = login(pool_ip(5000), base(), "Mozilla/5.0", 200, "a.pl");
        other.metadata.insert("method".into(), "GET".into());
        assert_eq!(d.process_multi(&other).len(), 10);
        assert_eq!(d.pending_retro(), 89);
    }

    #[test]
    fn below_threshold_no_signal() {
        let d = CampaignDetector::new();
        for i in 0..19u32 {
            for r in 0..3 {
                let ts = base() + chrono::Duration::seconds((i * 3 + r) as i64);
                assert!(d
                    .process_multi(&login(pool_ip(i), ts, GOOSEE, 200, "a.pl"))
                    .is_empty());
            }
        }
    }

    #[test]
    fn spread_beyond_window_no_signal() {
        let d = CampaignDetector::new();
        // 40 IPs, but one every 2 minutes → at most 15 in any 30-min window.
        for i in 0..40u32 {
            let ts = base() + chrono::Duration::minutes(2 * i as i64);
            assert!(d
                .process_multi(&login(pool_ip(i), ts, GOOSEE, 200, "a.pl"))
                .is_empty());
        }
    }

    #[test]
    fn successful_logins_and_known_good_uas_are_ignored() {
        let mut cfg = CampaignConfig::default();
        cfg.ignore_user_agents.push("site-monitor".into());
        let d = CampaignDetector::with_config(cfg);
        for i in 0..100u32 {
            let ip = pool_ip(i);
            assert!(d
                .process_multi(&login(ip, base(), GOOSEE, 302, "a.pl"))
                .is_empty());
            let wp = "WordPress/6.6.2; https://site-a.example.org";
            assert!(d
                .process_multi(&login(ip, base(), wp, 200, "a.pl"))
                .is_empty());
            assert!(d
                .process_multi(&login(ip, base(), "site-monitor/1.0", 200, "a.pl"))
                .is_empty());
        }
        assert_eq!(d.tracked_keys(), 0);
    }

    #[test]
    fn get_requests_do_not_count() {
        let d = CampaignDetector::new();
        for i in 0..100u32 {
            let mut e = login(pool_ip(i), base(), GOOSEE, 200, "a.pl");
            e.metadata.insert("method".into(), "GET".into());
            assert!(d.process_multi(&e).is_empty());
        }
    }

    #[test]
    fn vhost_key_catches_randomised_user_agents() {
        let cfg = CampaignConfig {
            vhost_min_distinct_ips: 25,
            ..Default::default()
        };
        let d = CampaignDetector::with_config(cfg);
        let mut fired = 0;
        for i in 0..40u32 {
            let ua = format!("Mozilla/5.0 (X11; rv:{i}.0) Gecko/20100101 Firefox/{i}.0");
            let ts = base() + chrono::Duration::seconds(i as i64 * 5);
            fired += d
                .process_multi(&login(pool_ip(i), ts, &ua, 200, "site-a.example.org"))
                .len();
        }
        // Flagged at the 30th request (min_requests), 29 retro queued + new ones.
        assert!(fired >= 11, "fired {fired}");
        // Off by default.
        let d = CampaignDetector::new();
        for i in 0..40u32 {
            let ua = format!("UA-{i}");
            assert!(d
                .process_multi(&login(pool_ip(i), base(), &ua, 200, "site-a.example.org"))
                .is_empty());
        }
    }

    #[test]
    fn hot_campaign_expires() {
        let cfg = CampaignConfig {
            hot_duration: Duration::from_secs(3600),
            retro_ban: false,
            ..Default::default()
        };
        let d = CampaignDetector::with_config(cfg);
        for i in 0..30u32 {
            d.process_multi(&login(pool_ip(i), base(), GOOSEE, 200, "a.pl"));
        }
        // Still hot after 50 min → new IP banned on first hit.
        let t1 = base() + chrono::Duration::minutes(50);
        assert_eq!(
            d.process_multi(&login(pool_ip(500), t1, GOOSEE, 200, "a.pl"))
                .len(),
            1
        );
        // Same IP again → not re-signalled.
        assert!(d
            .process_multi(&login(pool_ip(500), t1, GOOSEE, 200, "a.pl"))
            .is_empty());
        // 2 h of silence → cold; a single new IP does not trigger.
        let t2 = t1 + chrono::Duration::hours(2);
        assert!(d
            .process_multi(&login(pool_ip(600), t2, GOOSEE, 200, "a.pl"))
            .is_empty());
    }

    #[test]
    fn memory_is_bounded() {
        let cfg = CampaignConfig {
            max_keys: 50,
            max_hits_per_key: 16,
            ..Default::default()
        };
        let d = CampaignDetector::with_config(cfg);
        for i in 0..5000u32 {
            let ua = format!("random-ua-{i}");
            d.process_multi(&login(pool_ip(i), base(), &ua, 200, "a.pl"));
        }
        assert!(d.tracked_keys() <= 50);
        for i in 0..5000u32 {
            d.process_multi(&login(pool_ip(i), base(), "one-ua", 200, "a.pl"));
        }
        let inner = d.inner.lock().unwrap();
        assert!(inner
            .keys
            .values()
            .all(|k| k.hits.len() <= 16 && k.ip_counts.len() <= 16));
    }

    #[test]
    fn query_string_and_case_do_not_split_fingerprint() {
        let d = CampaignDetector::with_config(CampaignConfig {
            min_distinct_ips: 3,
            min_requests: 3,
            ..Default::default()
        });
        let mut e1 = login(pool_ip(1), base(), GOOSEE, 200, "a.pl");
        e1.metadata
            .insert("path".into(), "/WP-LOGIN.php?redirect_to=x".into());
        let mut e2 = login(pool_ip(2), base(), GOOSEE, 200, "b.pl");
        e2.metadata.insert("method".into(), "post".into());
        let e3 = login(pool_ip(3), base(), GOOSEE, 200, "c.pl");
        assert!(d.process_multi(&e1).is_empty());
        assert!(d.process_multi(&e2).is_empty());
        assert_eq!(d.process_multi(&e3).len(), 1);
        assert_eq!(d.tracked_keys(), 1);
    }

    #[test]
    fn rewritten_paths_join_the_canonical_endpoint() {
        // 2026-10-22: a GCP fleet used `POST //xmlrpc.php` to slip past the
        // prefix match.
        let d = CampaignDetector::with_config(CampaignConfig {
            min_distinct_ips: 3,
            min_requests: 3,
            ..Default::default()
        });
        let mut out = Vec::new();
        for (i, path) in ["//xmlrpc.php", "/%78mlrpc.php", "/./xmlrpc.php"]
            .iter()
            .enumerate()
        {
            let mut e = login(pool_ip(i as u32 + 1), base(), GOOSEE, 200, "a.pl");
            e.metadata.insert("path".into(), (*path).into());
            out = d.process_multi(&e);
        }
        assert_eq!(out.len(), 1, "third rewritten POST completes the campaign");
        assert_eq!(d.tracked_keys(), 1);
        // Multi-byte paths must not panic in the prefix comparison.
        let d = CampaignDetector::new();
        let mut e = login(pool_ip(9), base(), GOOSEE, 200, "a.pl");
        e.metadata.insert("path".into(), "/żółć-gęślą-jaźń".into());
        assert!(d.process_multi(&e).is_empty());
    }

    // --- A-08 (audit 2026-11-20): shared fingerprints, verified UA exemptions ---

    const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 \
                          (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36";

    fn cgnat(i: u32) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(
            100,
            64 + (i / 65_536 % 64) as u8,
            (i / 256 % 256) as u8,
            (i % 256) as u8,
        ))
    }

    fn ban_of(s: &DetectionSignal) -> Duration {
        match s.suggested_action {
            Action::Ban(d) => d,
            _ => panic!("campaign always suggests a ban"),
        }
    }

    const DAY: Duration = Duration::from_secs(24 * 3600);
    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn browser_ua_detection() {
        assert!(is_common_browser_ua(CHROME));
        assert!(is_common_browser_ua(
            "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0"
        ));
        assert!(is_common_browser_ua(
            "Mozilla/5.0 (iPhone; CPU iPhone OS 17_6 like Mac OS X) AppleWebKit/605.1.15 \
             (KHTML, like Gecko) Version/17.6 Mobile/15E148 Safari/604.1"
        ));
        assert!(!is_common_browser_ua(GOOSEE));
        assert!(!is_common_browser_ua("python-requests/2.32.3"));
        assert!(!is_common_browser_ua("-"));
        assert!(!is_common_browser_ua("Mozilla/5.0"));
    }

    /// A botnet posting with the stock Chrome UA keeps the fingerprint hot; a
    /// real user with the same Chrome who mistypes the password once (WP
    /// answers 200) gets only the short ban, a second attempt the full one.
    #[test]
    fn poisoned_browser_fingerprint_gives_single_attempt_only_a_short_ban() {
        let d = CampaignDetector::with_config(CampaignConfig {
            retro_ban: false,
            ..Default::default()
        });
        for i in 0..30u32 {
            let ts = base() + chrono::Duration::seconds(i as i64);
            d.process_multi(&login(cgnat(i), ts, CHROME, 200, "a.pl"));
        }
        let user = cgnat(10_000);
        let t1 = base() + chrono::Duration::minutes(5);
        let out = d.process_multi(&login(user, t1, CHROME, 200, "a.pl"));
        assert_eq!(out.len(), 1);
        assert_eq!(
            ban_of(&out[0]),
            HOUR,
            "single failed login → short ban only"
        );
        // Same IP again (e.g. after the short ban expired) → full ban.
        let t2 = t1 + chrono::Duration::minutes(70);
        let out = d.process_multi(&login(user, t2, CHROME, 200, "a.pl"));
        assert_eq!(out.len(), 1);
        assert_eq!(ban_of(&out[0]), DAY);
        assert!(out[0].reason.contains("repeat participant"));
        // And never again during this hot period.
        assert!(d
            .process_multi(&login(user, t2, CHROME, 200, "a.pl"))
            .is_empty());
        // Successful login (302) of another Chrome user is still ignored.
        assert!(d
            .process_multi(&login(cgnat(10_001), t2, CHROME, 302, "a.pl"))
            .is_empty());
    }

    /// Retro bans on a browser fingerprint: single-hit IPs short, repeat full.
    #[test]
    fn retro_bans_on_browser_fingerprint_are_graded() {
        let d = CampaignDetector::with_config(CampaignConfig {
            retro_batch: 1000,
            ..Default::default()
        });
        let mut out = Vec::new();
        // 15 IPs with two attempts, then single-attempt IPs: the 20th
        // distinct IP triggers, later ones join while hot.
        for i in 0..15u32 {
            for _ in 0..2 {
                out.extend(d.process_multi(&login(cgnat(i), base(), CHROME, 200, "a.pl")));
            }
        }
        for i in 15..30u32 {
            out.extend(d.process_multi(&login(cgnat(i), base(), CHROME, 200, "a.pl")));
        }
        // Drain retro queue.
        let mut other = login(cgnat(9999), base(), CHROME, 200, "a.pl");
        other.metadata.insert("method".into(), "GET".into());
        out.extend(d.process_multi(&other));
        let by_ip: HashMap<IpAddr, Duration> = out
            .iter()
            .map(|s| (s.source_ip.addr(), ban_of(s)))
            .collect();
        assert_eq!(by_ip.len(), 30, "every participant signalled once");
        for i in 0..15u32 {
            assert_eq!(by_ip[&cgnat(i)], DAY, "repeat participant {i}");
        }
        for i in 15..30u32 {
            assert_eq!(by_ip[&cgnat(i)], HOUR, "single-attempt participant {i}");
        }
    }

    /// Production shape (node-a, ~830 bans/day): distributed WP brute force,
    /// 1–2 requests per IP, one shared *tool* UA. Every participant must
    /// still get the full ban on its first request.
    #[test]
    fn tool_fingerprint_campaign_one_or_two_requests_per_ip_full_bans() {
        let d = CampaignDetector::new();
        let ua = "Mozilla/5.0 (compatible; wp-checker/2.0)";
        assert!(!is_common_browser_ua(ua));
        let mut bans: HashMap<IpAddr, Duration> = HashMap::new();
        let mut t = base();
        for i in 0..900u32 {
            let reps = 1 + i % 2;
            for _ in 0..reps {
                t += chrono::Duration::seconds(20);
                for s in d.process_multi(&login(cgnat(i), t, ua, 200, "site-a.example.org")) {
                    assert!(bans.insert(s.source_ip.addr(), ban_of(&s)).is_none());
                }
            }
        }
        // Flush the retro queue.
        for _ in 0..10 {
            let mut e = login(cgnat(99_999), t, ua, 200, "a.pl");
            e.metadata.insert("method".into(), "GET".into());
            for s in d.process_multi(&e) {
                bans.insert(s.source_ip.addr(), ban_of(&s));
            }
        }
        assert_eq!(bans.len(), 900);
        assert!(bans.values().all(|b| *b == DAY));
    }

    /// The same campaign with a stock browser UA: still every IP blocked on
    /// its first attempt (short ban), escalated to the full ban on the next.
    #[test]
    fn browser_fingerprint_campaign_still_blocks_every_participant() {
        let d = CampaignDetector::new();
        let mut first: HashMap<IpAddr, Duration> = HashMap::new();
        let mut t = base();
        for i in 0..300u32 {
            t += chrono::Duration::seconds(20);
            for s in d.process_multi(&login(cgnat(i), t, CHROME, 200, "a.pl")) {
                first.entry(s.source_ip.addr()).or_insert(ban_of(&s));
            }
        }
        let mut e = login(cgnat(99_999), t, CHROME, 200, "a.pl");
        e.metadata.insert("method".into(), "GET".into());
        for s in d.process_multi(&e) {
            first.entry(s.source_ip.addr()).or_insert(ban_of(&s));
        }
        assert_eq!(first.len(), 300);
        assert!(first.values().all(|b| *b == HOUR));
        // Second wave, 2 h later (short bans expired): all escalate to 24 h.
        let mut second = 0;
        for i in 0..300u32 {
            let ts = t + chrono::Duration::hours(2) + chrono::Duration::seconds(i as i64);
            for s in d.process_multi(&login(cgnat(i), ts, CHROME, 200, "a.pl")) {
                assert_eq!(ban_of(&s), DAY);
                second += 1;
            }
        }
        assert_eq!(second, 300);
    }

    #[test]
    fn participant_min_requests_one_restores_full_ban_on_first_hit() {
        let d = CampaignDetector::with_config(CampaignConfig {
            participant_min_requests: 1,
            retro_ban: false,
            ..Default::default()
        });
        for i in 0..30u32 {
            d.process_multi(&login(cgnat(i), base(), CHROME, 200, "a.pl"));
        }
        let out = d.process_multi(&login(cgnat(500), base(), CHROME, 200, "a.pl"));
        assert_eq!(out.len(), 1);
        assert_eq!(ban_of(&out[0]), DAY);
    }

    /// `ignore_user_agents` is no bypass when the ASN contradicts the UA.
    #[test]
    fn spoofed_ignored_ua_is_counted_when_asn_does_not_match() {
        let ua = "Jetpack by WordPress.com";
        let with_asn = |ip: IpAddr, asn: &str| {
            let mut e = login(ip, base(), ua, 200, "a.pl");
            e.metadata.insert("geo_asn".into(), asn.into());
            e
        };
        // Verified (Automattic AS2635) → ignored.
        let d = CampaignDetector::new();
        for i in 0..100u32 {
            assert!(d.process_multi(&with_asn(cgnat(i), "2635")).is_empty());
        }
        assert_eq!(d.tracked_keys(), 0);
        // Spoofed from a hosting ASN → counted, campaign flagged.
        let d = CampaignDetector::new();
        let fired: usize = (0..30u32)
            .map(|i| d.process_multi(&with_asn(cgnat(i), "64496")).len())
            .sum();
        assert!(fired >= 1);
        // No ASN (GeoIP off): legacy substring match by default …
        let d = CampaignDetector::new();
        for i in 0..100u32 {
            assert!(d
                .process_multi(&login(cgnat(i), base(), ua, 200, "a.pl"))
                .is_empty());
        }
        // … or counted when unverified matches are disabled.
        let d = CampaignDetector::with_config(CampaignConfig {
            ignore_user_agents_unverified: false,
            ..Default::default()
        });
        let fired: usize = (0..30u32)
            .map(|i| {
                d.process_multi(&login(cgnat(i), base(), ua, 200, "a.pl"))
                    .len()
            })
            .sum();
        assert!(fired >= 1);
    }
}
