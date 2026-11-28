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
//! Optional tiers (all off by default):
//!
//! * **Subnet** (`subnet_threshold` > 0): failures from one IPv4 /24 (IPv6
//!   /64) within `subnet_window` (default 24 h) from at least
//!   `subnet_min_distinct_ips` addresses ban the whole subnet. Production
//!   2026-11: every address made exactly 10 tries in ~40 s and left; the next
//!   address of the same /24 came ~2 h later, so neither the per-source
//!   counter (fires on the 10th try) nor the 1 h scoring escalation helped.
//! * **Distinct usernames** (`distinct_users_threshold` /
//!   `subnet_distinct_users_threshold` > 0): a source (or subnet) trying that
//!   many different Basic-Auth usernames (`metadata["remote_user"]`, nginx
//!   `$remote_user`) is banned before it reaches the volume threshold.
//!
//! The subnet and username tiers ignore anonymous failures (`remote_user`
//! `-`): a browser's first request to a Basic-Auth area carries no
//! credentials and is always answered `401`, so legitimate visitors of a
//! shared network would otherwise add up over 24 h. Events without a
//! `remote_user` key (other log formats) are counted.
//!
//! Memory: at most `threshold` u32 timestamps per source (see
//! [`RateTier`]); the optional tiers keep at most `threshold × 4 + slack`
//! small entries per key (see [`SubnetTier`], [`DistinctTier`]); idle keys
//! are swept.

use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use chrono::{DateTime, Utc};
use ipnet::IpNet;

use crate::detector::Detector;
use crate::detectors::netkey::{source_key, subnet_of, DEFAULT_IPV6_PREFIX};
use crate::detectors::rate_tier::{fmt_window, RateTier};
use crate::detectors::subnet_tier::{DistinctTier, SubnetTier};
use crate::models::{Action, DetectionSignal, EventType, NormalizedEvent};

pub const DETECTOR_NAME: &str = "http_auth_failure";

pub const DEFAULT_STATUSES: &[u16] = &[401];
pub const DEFAULT_THRESHOLD: u32 = 10;
pub const DEFAULT_WINDOW_SECS: u64 = 600;
pub const DEFAULT_BAN_SECS: u64 = 86_400;

/// Subnet tier defaults (used once `subnet_threshold` > 0).
pub const DEFAULT_SUBNET_WINDOW_SECS: u64 = 86_400;
pub const DEFAULT_SUBNET_V4_PREFIX: u8 = 24;
pub const DEFAULT_SUBNET_V6_PREFIX: u8 = 64;
pub const DEFAULT_SUBNET_MIN_DISTINCT_IPS: usize = 3;

/// Metadata key with the Basic-Auth user name (nginx `$remote_user`).
pub const REMOTE_USER_KEY: &str = "remote_user";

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
    /// Failures per source within `window` (0 = per-source count off).
    pub threshold: u32,
    pub window: Duration,
    pub ban_duration: Duration,
    /// IPv6 counting/ban prefix (0/128 = per address).
    pub ipv6_prefix: u8,
    /// Credentialed failures from one subnet within `subnet_window` that ban
    /// the subnet (0 = off).
    pub subnet_threshold: u32,
    pub subnet_window: Duration,
    pub subnet_ban_duration: Duration,
    /// Subnet prefixes (0 = off for that family).
    pub subnet_v4_prefix: u8,
    pub subnet_v6_prefix: u8,
    /// Distinct addresses a subnet tier needs before it fires.
    pub subnet_min_distinct_ips: usize,
    /// Distinct usernames from one source within `window` (0 = off).
    pub distinct_users_threshold: u32,
    /// Distinct usernames from one subnet within `subnet_window` (0 = off).
    pub subnet_distinct_users_threshold: u32,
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
            subnet_threshold: 0,
            subnet_window: Duration::from_secs(DEFAULT_SUBNET_WINDOW_SECS),
            subnet_ban_duration: Duration::from_secs(DEFAULT_BAN_SECS),
            subnet_v4_prefix: DEFAULT_SUBNET_V4_PREFIX,
            subnet_v6_prefix: DEFAULT_SUBNET_V6_PREFIX,
            subnet_min_distinct_ips: DEFAULT_SUBNET_MIN_DISTINCT_IPS,
            distinct_users_threshold: 0,
            subnet_distinct_users_threshold: 0,
        }
    }
}

pub struct HttpAuthFailureDetector {
    statuses: Vec<u16>,
    paths: Vec<String>,
    vhosts: Vec<String>,
    ipv6_prefix: u8,
    tier: RateTier,
    subnet_v4_prefix: u8,
    subnet_v6_prefix: u8,
    subnet: SubnetTier,
    users: DistinctTier,
    subnet_users: DistinctTier,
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
            subnet_v4_prefix: cfg.subnet_v4_prefix,
            subnet_v6_prefix: cfg.subnet_v6_prefix,
            subnet: SubnetTier::new(
                cfg.subnet_threshold,
                cfg.subnet_min_distinct_ips,
                cfg.subnet_window,
                cfg.subnet_ban_duration,
            ),
            users: DistinctTier::new(cfg.distinct_users_threshold, 1, cfg.window),
            subnet_users: DistinctTier::new(
                cfg.subnet_distinct_users_threshold,
                cfg.subnet_min_distinct_ips,
                cfg.subnet_window,
            ),
            events: AtomicU64::new(0),
        }
    }

    fn any_tier_enabled(&self) -> bool {
        self.tier.is_enabled()
            || self.subnet.is_enabled()
            || self.users.is_enabled()
            || self.subnet_users.is_enabled()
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
            self.subnet.sweep(now);
            self.users.sweep(now);
            self.subnet_users.sweep(now);
        }
    }

    /// Sources currently tracked (tests / introspection).
    pub fn tracked_sources(&self) -> usize {
        self.tier.tracked_keys()
    }

    /// Subnets currently tracked by the subnet tiers (tests / introspection).
    pub fn tracked_subnets(&self) -> usize {
        self.subnet.tracked_keys() + self.subnet_users.tracked_keys()
    }

    fn signal(
        &self,
        source_ip: IpNet,
        reason: String,
        evidence: String,
        ban: Duration,
        now: DateTime<Utc>,
    ) -> DetectionSignal {
        DetectionSignal {
            source_ip,
            // 180 × 0.9 = 162: bans on its own.
            severity: 180,
            confidence: 0.9,
            reason,
            evidence_hash: *blake3::hash(evidence.as_bytes()).as_bytes(),
            suggested_action: Action::Ban(ban),
            detector_name: DETECTOR_NAME.to_string(),
            timestamp: now,
        }
    }

    /// Subnet tiers (credentialed failures only); at most one signal.
    fn subnet_signal(
        &self,
        ip: IpAddr,
        user: Option<&str>,
        status: &str,
        where_: &str,
        now: DateTime<Utc>,
    ) -> Option<DetectionSignal> {
        if !self.subnet.is_enabled() && !self.subnet_users.is_enabled() {
            return None;
        }
        let subnet = subnet_of(ip, self.subnet_v4_prefix, self.subnet_v6_prefix)?;
        if let Some(fire) = self.subnet.record(subnet, ip, now) {
            self.subnet_users.forget(&subnet);
            return Some(self.signal(
                subnet,
                format!(
                    "HTTP auth failures (subnet): {} responses with status {status}{where_} from {} addresses in {subnet} in {}",
                    fire.count,
                    fire.distinct_ips,
                    fmt_window(self.subnet.window()),
                ),
                format!(
                    "{subnet}:{DETECTOR_NAME}:subnet:{}:{}",
                    fire.count,
                    now.timestamp() / 60
                ),
                self.subnet.ban_duration(),
                now,
            ));
        }
        let fire = self.subnet_users.record(subnet, user?, ip, now)?;
        self.subnet.forget(&subnet);
        Some(self.signal(
            subnet,
            format!(
                "HTTP auth failures (subnet): {} distinct usernames{where_} from {} addresses in {subnet} in {}",
                fire.values,
                fire.distinct_ips,
                fmt_window(self.subnet_users.window()),
            ),
            format!(
                "{subnet}:{DETECTOR_NAME}:subnet-users:{}:{}",
                fire.values,
                now.timestamp() / 60
            ),
            self.subnet.ban_duration(),
            now,
        ))
    }

    /// Per-source tiers (volume, then distinct usernames); at most one signal.
    fn source_signal(
        &self,
        ip: IpAddr,
        user: Option<&str>,
        status: &str,
        where_: &str,
        now: DateTime<Utc>,
    ) -> Option<DetectionSignal> {
        let key: IpNet = source_key(ip, self.ipv6_prefix);
        if let Some(count) = self.tier.record(key.addr(), now) {
            self.users.forget(&key);
            return Some(self.signal(
                key,
                format!(
                    "HTTP auth failures: {count} responses with status {status}{where_} for {key} in {}",
                    fmt_window(self.tier.window()),
                ),
                format!("{key}:{DETECTOR_NAME}:{count}:{}", now.timestamp() / 60),
                self.tier.ban_duration(),
                now,
            ));
        }
        let fire = self.users.record(key, user?, ip, now)?;
        self.tier.forget(&key.addr());
        Some(self.signal(
            key,
            format!(
                "HTTP auth failures: {} distinct usernames{where_} for {key} in {}",
                fire.values,
                fmt_window(self.users.window()),
            ),
            format!(
                "{key}:{DETECTOR_NAME}:users:{}:{}",
                fire.values,
                now.timestamp() / 60
            ),
            self.tier.ban_duration(),
            now,
        ))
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

    /// The first signal of [`Detector::process_multi`] (the subnet one when
    /// a subnet tier fires; it covers the source).
    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        self.process_multi(event).into_iter().next()
    }

    /// Up to two signals per event: a subnet signal (subnet tiers) and a
    /// source signal (per-source count or distinct usernames). Both are
    /// emitted so that a subnet signal dropped by the whitelist or by the
    /// scoring engine's excluded networks never costs the source its count.
    fn process_multi(&self, event: &NormalizedEvent) -> Vec<DetectionSignal> {
        match event.event_type {
            EventType::HttpRequest | EventType::Http4xx | EventType::Http5xx => {}
            _ => return Vec::new(),
        }
        if !self.any_tier_enabled() || !self.counts(event) {
            return Vec::new();
        }
        let now = event.timestamp;
        self.maybe_sweep(now);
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
        // `-` = the request carried no credentials (browser challenge).
        let user = event.metadata.get(REMOTE_USER_KEY).map(|u| u.trim());
        let anonymous = matches!(user, Some("") | Some("-"));
        let user = user.filter(|_| !anonymous);
        let mut out = Vec::with_capacity(2);
        if !anonymous {
            out.extend(self.subnet_signal(event.source_ip, user, status, &where_, now));
        }
        out.extend(self.source_signal(event.source_ip, user, status, &where_, now));
        out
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

    // --- Subnet and distinct-username tiers ---

    /// A 401 carrying Basic-Auth credentials for `user` (`-` = none).
    fn cred(ip: &str, user: &str, ts: DateTime<Utc>) -> NormalizedEvent {
        let mut ev = req(ip, 401, "/", Some("panel.node-a.example.org"), ts);
        ev.metadata
            .insert(REMOTE_USER_KEY.to_string(), user.to_string());
        ev
    }

    fn subnet_cfg(threshold: u32, min_ips: usize) -> HttpAuthFailureConfig {
        HttpAuthFailureConfig {
            subnet_threshold: threshold,
            subnet_min_distinct_ips: min_ips,
            ..HttpAuthFailureConfig::default()
        }
    }

    /// Replays the 2026-11 pattern: each address of one /24 makes exactly 10
    /// tries with different usernames in ~40 s and leaves; the next address
    /// arrives 2 h later. Returns (tries that reached the server, first
    /// subnet signal).
    fn replay_rotation(
        det: &HttpAuthFailureDetector,
        net: &str,
        hosts: u8,
    ) -> (usize, Option<DetectionSignal>) {
        let t0 = Utc::now();
        let mut delivered = 0;
        let mut host_bans = 0;
        for h in 0..hosts {
            let ip = format!("{net}.{}", h + 1);
            for k in 0..10i64 {
                let ts =
                    t0 + chrono::Duration::hours(2 * h as i64) + chrono::Duration::seconds(4 * k);
                delivered += 1;
                let out = det.process_multi(&cred(&ip, &format!("user{h}-{k}"), ts));
                if let Some(s) = out.iter().find(|s| s.source_ip.prefix_len() < 32) {
                    return (delivered, Some(s.clone()));
                }
                if !out.is_empty() {
                    host_bans += 1;
                    break; // host banned: its remaining tries are dropped
                }
            }
        }
        assert_eq!(host_bans, hosts as usize, "every host banned on its own");
        (delivered, None)
    }

    #[test]
    fn subnet_tier_is_off_by_default() {
        let det = HttpAuthFailureDetector::default();
        let (delivered, subnet) = replay_rotation(&det, "100.64.74", 30);
        assert!(subnet.is_none());
        assert_eq!(delivered, 300, "10 tries per address, as in production");
        assert_eq!(det.tracked_subnets(), 0);
    }

    #[test]
    fn rotating_slash24_over_hours_is_banned_as_a_subnet() {
        let det = HttpAuthFailureDetector::new(subnet_cfg(15, 2));
        let (delivered, subnet) = replay_rotation(&det, "100.64.75", 60);
        let s = subnet.expect("subnet signal");
        // Host 1: 10 tries (banned), host 2 (2 h later): 5 tries -> 15.
        assert_eq!(delivered, 15, "instead of 600");
        assert_eq!(s.source_ip.to_string(), "100.64.75.0/24");
        assert_eq!(s.source_ip.addr().to_string(), "100.64.75.0");
        assert_eq!(s.detector_name, DETECTOR_NAME);
        assert_eq!(s.suggested_action, Action::Ban(Duration::from_secs(86_400)));
        assert!(s.severity as f32 * s.confidence >= 100.0);
        assert!(
            s.reason.contains("(subnet)")
                && s.reason.contains("from 2 addresses")
                && s.reason.contains("24h"),
            "{}",
            s.reason
        );
    }

    #[test]
    fn subnet_tier_needs_distinct_addresses_and_its_window() {
        let det = HttpAuthFailureDetector::new(HttpAuthFailureConfig {
            threshold: 1000, // per-source count out of the way
            ..subnet_cfg(15, 3)
        });
        let t0 = Utc::now();
        // Two addresses, 100 failures: below the 3-address minimum.
        for i in 0..100 {
            let ip = format!("100.64.76.{}", 1 + i % 2);
            assert!(det
                .process(&cred(&ip, "admin", t0 + chrono::Duration::seconds(i)))
                .is_none());
        }
        // Three addresses, 5 tries each but 25 h apart: never 15 in 24 h.
        for h in 0..3i64 {
            for k in 0..5 {
                let ts = t0 + chrono::Duration::hours(25 * (h + 1)) + chrono::Duration::seconds(k);
                assert!(det
                    .process(&cred(&format!("100.64.77.{}", h + 1), "admin", ts))
                    .is_none());
            }
        }
    }

    #[test]
    fn anonymous_challenges_do_not_count_for_the_subnet() {
        let det = HttpAuthFailureDetector::new(subnet_cfg(15, 2));
        let t0 = Utc::now();
        // 200 visitors of one /24 opening the panel: each browser's first
        // request has no credentials (`-`) and gets 401.
        for i in 1..=200u32 {
            let ip = format!("100.64.78.{}", i % 250 + 1);
            assert!(det
                .process(&cred(
                    &ip,
                    "-",
                    t0 + chrono::Duration::seconds(i as i64 * 60)
                ))
                .is_none());
        }
        assert_eq!(det.tracked_subnets(), 0);
        // Sources that do not log the user at all are counted.
        let mut last = None;
        for i in 1..=15u8 {
            let ip = format!("100.64.79.{}", i % 2 + 1);
            last = det.process(&req(
                &ip,
                401,
                "/",
                None,
                t0 + chrono::Duration::hours(i as i64),
            ));
        }
        assert_eq!(
            last.expect("no remote_user key").source_ip.to_string(),
            "100.64.79.0/24"
        );
    }

    #[test]
    fn ipv6_subnet_is_a_slash64_or_the_configured_prefix() {
        let mk = |v6: u8| {
            HttpAuthFailureDetector::new(HttpAuthFailureConfig {
                subnet_v6_prefix: v6,
                ..subnet_cfg(10, 3)
            })
        };
        let t0 = Utc::now();
        // Four addresses of one /64, 3 tries each 3 h apart: the per-/64
        // source count (10 in 10 min) never fires, the 24 h subnet tier does.
        for (v6, net) in [(64u8, "2001:db8:80:1::/64"), (48, "2001:db8:80::/48")] {
            let det = mk(v6);
            let mut fired = None;
            'outer: for h in 0..4i64 {
                for k in 0..3 {
                    let ts = t0 + chrono::Duration::hours(3 * h) + chrono::Duration::seconds(k);
                    let ip = if v6 == 64 {
                        format!("2001:db8:80:1::{:x}", h + 1)
                    } else {
                        format!("2001:db8:80:{:x}::1", h + 1)
                    };
                    if let Some(s) = det.process(&cred(&ip, "root", ts)) {
                        fired = Some(s);
                        break 'outer;
                    }
                }
            }
            assert_eq!(fired.expect("v6 subnet").source_ip.to_string(), net);
        }
        // subnet_v6_prefix 0: IPv6 never aggregated.
        let det = mk(0);
        for i in 0..40u32 {
            let ip = format!("2001:db8:81:{:x}::1", i % 8);
            let s = det.process(&cred(
                &ip,
                "root",
                t0 + chrono::Duration::minutes(i as i64 * 30),
            ));
            assert!(s.is_none_or(|s| s.source_ip.prefix_len() == 64));
        }
    }

    #[test]
    fn distinct_usernames_ban_a_source_before_the_volume_threshold() {
        let det = HttpAuthFailureDetector::new(HttpAuthFailureConfig {
            distinct_users_threshold: 4,
            ..HttpAuthFailureConfig::default()
        });
        let t0 = Utc::now();
        // A user retrying one (or two) usernames: only the volume rule.
        for i in 0..9 {
            let u = if i % 2 == 0 { "editor" } else { "Editor" };
            assert!(det
                .process(&cred("100.64.82.1", u, t0 + chrono::Duration::seconds(i)))
                .is_none());
        }
        // A stuffing session: 4th distinct username bans the source.
        let mut fired = None;
        for (i, u) in ["admin", "root", "test", "info", "user"].iter().enumerate() {
            if let Some(s) = det.process(&cred(
                "100.64.82.2",
                u,
                t0 + chrono::Duration::seconds(i as i64),
            )) {
                fired = Some((i + 1, s));
                break;
            }
        }
        let (n, s) = fired.expect("users tier");
        assert_eq!(n, 4);
        assert_eq!(s.source_ip.to_string(), "100.64.82.2/32");
        assert!(s.reason.contains("4 distinct usernames"), "{}", s.reason);
        assert!(
            !s.reason.contains("admin"),
            "usernames are not echoed: {}",
            s.reason
        );
        assert_eq!(s.suggested_action, Action::Ban(Duration::from_secs(86_400)));
    }

    #[test]
    fn distinct_usernames_across_a_subnet() {
        let det = HttpAuthFailureDetector::new(HttpAuthFailureConfig {
            subnet_distinct_users_threshold: 6,
            subnet_min_distinct_ips: 2,
            ..HttpAuthFailureConfig::default()
        });
        let t0 = Utc::now();
        // Three addresses, two usernames each, hours apart.
        let mut last = None;
        for h in 0..3i64 {
            for k in 0..2 {
                let ts = t0 + chrono::Duration::hours(3 * h) + chrono::Duration::seconds(k);
                last = det.process(&cred(
                    &format!("100.64.83.{}", h + 1),
                    &format!("u{h}{k}"),
                    ts,
                ));
            }
        }
        let s = last.expect("subnet users tier");
        assert_eq!(s.source_ip.to_string(), "100.64.83.0/24");
        assert!(s.reason.contains("6 distinct usernames"), "{}", s.reason);
    }

    #[test]
    fn subnet_and_source_signals_are_both_emitted() {
        let det = HttpAuthFailureDetector::new(subnet_cfg(20, 2));
        let t0 = Utc::now();
        for i in 0..10 {
            det.process_multi(&cred("100.64.84.1", "a", t0 + chrono::Duration::seconds(i)));
        }
        let mut both = Vec::new();
        for i in 0..10 {
            both = det.process_multi(&cred(
                "100.64.84.2",
                "a",
                t0 + chrono::Duration::seconds(20 + i),
            ));
        }
        // The 20th failure in the /24 is also the 10th of 100.64.84.2.
        let nets: Vec<String> = both.iter().map(|s| s.source_ip.to_string()).collect();
        assert_eq!(nets, ["100.64.84.0/24", "100.64.84.2/32"]);
    }
}
