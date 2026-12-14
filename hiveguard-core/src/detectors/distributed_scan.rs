//! Distributed scan detector: stitches one logical path scan back together
//! across many source addresses with a sequential probability ratio test.
//!
//! Agentic scanners send one scan through a rotating residential-proxy
//! egress: almost every request comes from a different address (bursts of a
//! few requests about 1 s apart, then a pause of ~30 s), so per-address and
//! per-/24 counters never fire. Single addresses that probe many missing
//! paths stay under the raw 4xx threshold of `http_4xx_flood` (deliberately
//! high, raw 4xx counts are false-positive prone), and slow scans (one probe
//! every ten minutes) under every short window.
//!
//! **Evidence.** A request with a *dead* status (`dead_statuses`, default
//! 400/403/404/405/444) for a path template that has never been *live*
//! (2xx/304) on that vhost within `live_memory_secs` is one unit of evidence
//! ("novel dead"); a live request is counter-evidence. Templates collapse
//! numeric ids (`/p/123` and `/p/456` are both `/p/#`; a file-like segment is
//! judged by its stem and keeps its extension: `/12345678.html` → `/#.html`,
//! while `/bak2017.tgz` stays as it is). Assets, well-known
//! files, sitemaps and broken-link artifacts (`mailto:` resolved as a
//! relative URL …) and non-origin-form request targets (`-`, `*`,
//! `host:443`, TLS bytes sent to the HTTP port) never count, nor do
//! whitelisted sources and exempt crawler User-Agents ([`UaIgnore`]). A
//! dead link followed from a same-site page that the same source loaded
//! (Referer) is treated gently (a few free at the source level; no
//! participant ban through a key), an unverified Referer counts.
//! Self-declared crawlers (a User-Agent with an info URL — spoofable) are
//! observed at the source level, never at the vhost level, and their group
//! fires only when its sources are spread like a rotating egress.
//!
//! **Test.** Wald's sequential probability ratio test in CUSUM form (the TRW
//! idea of Jung, Paxson, Berger and Balakrishnan, 2004): every novel dead
//! observation adds `a = ln(θ1/θ0)`, every live one subtracts
//! `b = ln((1-θ0)/(1-θ1))` (floored at 0), and the score leaks
//! `h / window` per second, so a change is detected at any time. A score of
//! `h = ln((1-β)/α)` decides "scan". Each accumulator keeps a *fast*
//! (`window_secs`) and a *slow* (`slow_window_secs`) score. Both are capped
//! at `2h` when evidence is added (CUSUM cap), so after the evidence stops
//! the alarm condition ends within one horizon (fast: `window_secs`, slow:
//! `slow_window_secs`) instead of days after a long scan.
//!
//! **Virtual sessions** (levels):
//!
//! * `source` — one source key (IPv4 address, IPv6 `/ipv6_prefix`). Classic
//!   TRW, but over *distinct* never-live paths. Fires when a score reaches
//!   `h` and at least `source_min_paths` distinct dead templates fall inside
//!   that horizon; the source is signalled (full ban).
//! * `group` — all sources sharing `(vhost, User-Agent)`: the stitched
//!   session of a rotating-proxy scan. First-contact semantics: each source
//!   contributes counter-evidence at most once (its first live request), so
//!   one browsing user cannot erase the evidence of many probes. Fires when
//!   a score reaches `h` and enough sources, /24 (/48) networks and distinct
//!   paths are inside the horizon; the group then stays *hot* for
//!   `hot_secs`. While hot, a dead observation extends the hot period only
//!   if the firing condition holds again (score `>= h` and the minima
//!   inside that horizon), so background 404s on a popular User-Agent do not
//!   keep a key hot. When a hot period ends the episode is closed: later
//!   firings count only dead requests after that moment, so a finished scan
//!   does not lend its evidence to unrelated 404s hours later.
//!   Participants that never made a live request are
//!   signalled: at every (re-)fire the *recent* ones (a dead request inside
//!   the fast window, whatever horizon fired) and multi-path probers
//!   (`participant_min_paths` distinct paths inside the firing horizon) are
//!   queued retroactively (a bounded queue drained a few per event, as in
//!   [`super::campaign`]); older single-path exits are not (a rotating exit
//!   seen hours ago is likely somebody else's address by now). While hot,
//!   a first-time source is signalled on its first dead request.
//!   Participants with fewer than `participant_min_paths` paths get the
//!   short `participant_ban_secs`
//!   (rotating residential exits are shared with innocent users);
//!   `participant_ban_secs: 0` (conservative mode) does not signal them at
//!   all until they reach `participant_min_paths` while the key is hot.
//! * `vhost` — all sources on a vhost. **State only, never signals**:
//!   unrelated background noise on a quiet vhost looks like a distributed
//!   scan, so it only raises the under-attack state.
//!
//! [`DistributedScanDetector::evaluate`] (called from a timer by the plugin)
//! expires hot keys and reports the under-attack state; the plugin turns it
//! into a flag file, a gauge and WARN lines (see `detector.distributed_scan`).
//! The state is raised only by keys that (re-)fired on the **fast** horizon
//! within `hot_secs`: it is meant for burst-speed scans (operators wire it to
//! a challenge for every visitor), while a slow persistent distributed scan
//! is handled by participant bans and a log line. `state_on_slow: true`
//! lets slow-horizon firings raise it too. Vhost keys only have the fast
//! horizon.
//!
//! Memory is bounded (`max_sources`, `max_keys`, `max_sources_per_key`,
//! `max_live_paths`, the retro queue and fixed per-entry caps); only `u64`
//! hashes of paths are stored (keyed with a per-instance [`RandomState`])
//! plus a few short sample strings for ban reasons. All windows run on event
//! timestamps; only `evaluate` takes the wall clock.

use std::collections::{HashMap, HashSet, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::Deserialize;

use crate::detector::Detector;
use crate::detectors::campaign::default_campaign_ignore_user_agents;
use crate::detectors::http_flood::default_ignore_extensions;
use crate::detectors::netkey::{
    source_key, subnet_of, validate_ipv6_prefix, FullSweepGate, DEFAULT_IPV6_PREFIX,
};
use crate::detectors::ua_ignore::{default_ignore_user_agent_asns, UaIgnore};
use crate::http_path::normalize_path;
use crate::models::{Action, DetectionSignal, EventType, NormalizedEvent};
use crate::whitelist::SharedWhitelist;

/// `DetectionSignal::detector_name` of this detector.
pub const DETECTOR_NAME: &str = "distributed_scan";
/// Idle sweep every this many observations.
const SWEEP_EVERY: u64 = 4096;
/// Live / dead templates remembered per source at level `source`.
const SOURCE_PATH_CAP: usize = 64;
/// Dead templates remembered per source entry of a group / vhost key.
const ENTRY_DEAD_CAP: usize = 16;
/// Upper bound of the global retro-signal queue.
const MAX_PENDING: usize = 20_000;
/// Sample strings (paths, User-Agent) are cut to this many characters.
const SAMPLE_CHARS: usize = 80;
/// Path samples kept per source (level `source`) and per key.
const SOURCE_SAMPLES: usize = 3;
const KEY_SAMPLES: usize = 5;
/// Path samples quoted in one ban reason.
const REASON_SAMPLES: usize = 3;
/// Severity / confidence of the signals (130 × 0.9 = 117, 130 × 0.85 =
/// 110.5: each bans on its own at the default scoring threshold of 100).
const SEVERITY: u8 = 130;
const SOURCE_CONFIDENCE: f32 = 0.9;
const GROUP_CONFIDENCE: f32 = 0.85;
/// Sliding window of the signal budgets.
const BUDGET_WINDOW_SECS: f64 = 3600.0;
/// Live templates per source remembered for Referer verification.
const SOURCE_RECENT_LIVE: usize = 16;
/// Keys with more entries than this evaluate their firing condition at
/// most once per [`STATS_MIN_INTERVAL_SECS`] of event time (the statistics
/// walk every entry; a flood must not turn each dead request into a full
/// scan of the key). Smaller keys are evaluated on every dead request.
const STATS_EXACT_ENTRIES: usize = 64;
const STATS_MIN_INTERVAL_SECS: f64 = 1.0;
/// A full map is swept down to this share of its bound (lowest scores out).
const EVICT_TO: f64 = 0.9;
/// Between sweeps a full map makes room for a new entry by evicting the
/// lowest-score cold entry among this many (sampled eviction).
const EVICT_SAMPLE: usize = 8;
/// The random start of an eviction sample lies within this many entries
/// (bounds the cost: hashbrown iterators have no fast `nth`).
const EVICT_SAMPLE_SPAN: usize = 4096;
/// Dead requests with a verified same-site Referer that one source may have
/// exempted at the source level; later ones count (a scanner that fetched a
/// page cannot keep presenting it as Referer).
const REFERER_EXEMPT_PER_SOURCE: u8 = 3;
/// Eviction order: least recently used first, where every source of a key
/// beyond the first (every dead path of a source beyond the first) counts
/// as this many seconds of recency. Junk keys of a random-User-Agent flood
/// hold one source each and go first; a campaign's key gains a source per
/// rotating exit and buys time; a fresh key is never behind older junk.
const EVICT_BONUS_SECS: f64 = 60.0;

fn evict_rank(last: f64, extra: usize) -> f64 {
    last + EVICT_BONUS_SECS * extra.saturating_sub(1) as f64
}
/// `evaluate` sweeps idle state at most this often (seconds of `now`).
const EVAL_SWEEP_SECS: f64 = 60.0;

/// Default `ignore_paths`: well-known files that crawlers request blindly.
pub fn default_scan_ignore_paths() -> Vec<String> {
    [
        "/robots.txt",
        "/favicon.ico",
        "/ads.txt",
        "/app-ads.txt",
        "/sellers.json",
        "/.well-known/",
        "/apple-touch-icon",
        "/llms.txt",
        "/llms-full.txt",
        "/ai.txt",
        "/humans.txt",
        "/security.txt",
        "/browserconfig.xml",
        "/manifest.json",
        "/site.webmanifest",
    ]
    .iter()
    .map(|s| s.to_string())
    .collect()
}

/// Default `dead_statuses`.
pub fn default_dead_statuses() -> Vec<u16> {
    vec![400, 403, 404, 405, 444]
}

/// Tunables of [`DistributedScanDetector`]. Field names and units are the
/// plugin's config keys (`detector.distributed_scan`), so the same JSON
/// object configures both (the plugin adds `flag_file` and
/// `eval_interval_secs`).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct DistributedScanConfig {
    /// Fast horizon of the sequential test (seconds).
    pub window_secs: u64,
    /// Slow horizon (seconds); 0 disables it. Must exceed `window_secs`.
    pub slow_window_secs: u64,
    /// How long a group / vhost key stays hot after its last dead request.
    pub hot_secs: u64,
    /// Statuses that count as "dead" (400..=599).
    pub dead_statuses: Vec<u16>,
    /// θ0: share of dead requests of a benign session.
    pub p_dead_benign: f64,
    /// θ1: share of dead requests of a scan.
    pub p_dead_scan: f64,
    /// α of the test.
    pub false_positive_rate: f64,
    /// β of the test.
    pub miss_rate: f64,
    /// Distinct dead templates a single source needs (0 = level off).
    pub source_min_paths: usize,
    /// Group level minima (`group_min_sources: 0` = level off).
    pub group_min_sources: usize,
    pub group_min_networks: usize,
    pub group_min_paths: usize,
    /// Vhost level minima (`vhost_min_sources: 0` = level off).
    pub vhost_min_sources: usize,
    pub vhost_min_networks: usize,
    pub vhost_min_paths: usize,
    /// Dead templates a group participant needs for the full ban.
    pub participant_min_paths: usize,
    /// Full ban (level `source`, group participants with enough paths).
    pub ban_duration_secs: u64,
    /// Ban of a group participant below `participant_min_paths`; 0 =
    /// conservative mode: such participants are not signalled at all until
    /// they reach `participant_min_paths` while the key is hot.
    pub participant_ban_secs: u64,
    /// Signal budget per sliding hour, separately for the source level and
    /// for every group key (beyond: dropped, counted). A noisy decoy scan
    /// therefore cannot spend the budget of another scan.
    pub max_signals_per_hour: usize,
    /// Budget of all signals together per sliding hour (bounds the firewall
    /// load of a campaign through very many keys).
    pub max_total_signals_per_hour: usize,
    /// Retro signals emitted per processed event.
    pub retro_batch: usize,
    /// Retro signals queued per group trigger.
    pub max_retro_bans: usize,
    /// Case-insensitive User-Agent substrings skipped (verified by ASN).
    pub ignore_user_agents: Vec<String>,
    pub extra_ignore_user_agents: Vec<String>,
    pub ignore_user_agents_asns: Vec<u32>,
    pub ignore_user_agents_unverified: bool,
    /// User-Agents carrying an info URL (`http://` / `https://`) —
    /// self-declared crawlers — never take part in the vhost level, and
    /// their group fires only when its sources are spread over at least
    /// `declared_bot_min_networks` networks with at most 4 sources per 3
    /// networks (a rotating residential egress, not a crawler's own ranges).
    /// They are always observed at the source level: the info URL is
    /// spoofable and must not hide a scan.
    pub ignore_declared_bots: bool,
    /// See `ignore_declared_bots`.
    pub declared_bot_min_networks: usize,
    /// Path suffixes never counted (case-insensitive).
    pub ignore_extensions: Vec<String>,
    pub extra_ignore_extensions: Vec<String>,
    /// Path prefixes never counted (case-insensitive).
    pub ignore_paths: Vec<String>,
    pub extra_ignore_paths: Vec<String>,
    /// A dead request linked from another page of the same site that the
    /// same source loaded (a live request for the Referer's template) is a
    /// clicked broken link: free at the source level for the first
    /// `REFERER_EXEMPT_PER_SOURCE` of a source, and in group / vhost keys it
    /// makes the source a live first contact (never a participant) while
    /// still counting as evidence. An unverified Referer counts normally.
    /// With the source level off (`source_min_paths: 0`) the Referer cannot
    /// be verified and is trusted.
    pub trust_same_site_referer: bool,
    /// How long a template seen live stays "not novel" (two generations).
    pub live_memory_secs: u64,
    /// Bound of remembered live templates (all vhosts).
    pub max_live_paths: usize,
    /// IPv6 sources are aggregated per this prefix (0 = per address).
    pub ipv6_prefix: u8,
    /// Bound of tracked sources (level `source`; group / vhost entries are
    /// bounded by twice this number in total).
    pub max_sources: usize,
    /// Bound of group + vhost keys.
    pub max_keys: usize,
    /// Bound of source entries per group / vhost key.
    pub max_sources_per_key: usize,
    /// Let a slow-horizon firing raise the under-attack state too (default:
    /// only fast-horizon firings do; slow ones still turn the key hot and
    /// signal participants).
    pub state_on_slow: bool,
}

impl Default for DistributedScanConfig {
    fn default() -> Self {
        Self {
            window_secs: 600,
            slow_window_secs: 21_600,
            hot_secs: 3600,
            dead_statuses: default_dead_statuses(),
            p_dead_benign: 0.15,
            p_dead_scan: 0.75,
            false_positive_rate: 0.0001,
            miss_rate: 0.05,
            source_min_paths: 6,
            group_min_sources: 4,
            group_min_networks: 3,
            group_min_paths: 5,
            vhost_min_sources: 8,
            vhost_min_networks: 6,
            vhost_min_paths: 10,
            participant_min_paths: 2,
            ban_duration_secs: 86_400,
            participant_ban_secs: 3600,
            max_signals_per_hour: 600,
            max_total_signals_per_hour: 3000,
            retro_batch: 20,
            max_retro_bans: 500,
            ignore_user_agents: default_campaign_ignore_user_agents(),
            extra_ignore_user_agents: Vec::new(),
            ignore_user_agents_asns: default_ignore_user_agent_asns(),
            ignore_user_agents_unverified: true,
            ignore_declared_bots: true,
            declared_bot_min_networks: 10,
            ignore_extensions: default_ignore_extensions(),
            extra_ignore_extensions: Vec::new(),
            ignore_paths: default_scan_ignore_paths(),
            extra_ignore_paths: Vec::new(),
            trust_same_site_referer: true,
            live_memory_secs: 7 * 86_400,
            max_live_paths: 400_000,
            ipv6_prefix: DEFAULT_IPV6_PREFIX,
            max_sources: 100_000,
            max_keys: 20_000,
            max_sources_per_key: 512,
            state_on_slow: false,
        }
    }
}

impl DistributedScanConfig {
    /// Check value ranges and relations; the error names the offending key.
    pub fn validate(&self) -> Result<(), String> {
        let unit = |key: &str, v: f64| {
            if v.is_finite() && v > 0.0 && v < 1.0 {
                Ok(())
            } else {
                Err(format!("{key} must be strictly between 0 and 1, got {v}"))
            }
        };
        unit("p_dead_benign", self.p_dead_benign)?;
        unit("p_dead_scan", self.p_dead_scan)?;
        unit("false_positive_rate", self.false_positive_rate)?;
        unit("miss_rate", self.miss_rate)?;
        if self.p_dead_benign >= self.p_dead_scan {
            return Err(format!(
                "p_dead_benign ({}) must be < p_dead_scan ({})",
                self.p_dead_benign, self.p_dead_scan
            ));
        }
        if self.false_positive_rate >= 1.0 - self.miss_rate {
            return Err(format!(
                "false_positive_rate ({}) must be < 1 - miss_rate ({}): the decision threshold would not be positive",
                self.false_positive_rate,
                1.0 - self.miss_rate
            ));
        }
        if self.window_secs == 0 {
            return Err("window_secs must be > 0".into());
        }
        if self.slow_window_secs != 0 && self.slow_window_secs <= self.window_secs {
            return Err(format!(
                "slow_window_secs ({}) must be 0 (off) or > window_secs ({})",
                self.slow_window_secs, self.window_secs
            ));
        }
        if self.hot_secs == 0 {
            return Err("hot_secs must be > 0".into());
        }
        if self.dead_statuses.is_empty() {
            return Err("dead_statuses must list at least one status".into());
        }
        if let Some(s) = self
            .dead_statuses
            .iter()
            .find(|s| !(400..=599).contains(*s))
        {
            return Err(format!("dead_statuses: {s} is not in 400..=599"));
        }
        if self.source_min_paths > SOURCE_PATH_CAP {
            return Err(format!(
                "source_min_paths must be <= {SOURCE_PATH_CAP} (dead paths remembered per source)"
            ));
        }
        if self.participant_min_paths == 0 || self.participant_min_paths > ENTRY_DEAD_CAP {
            return Err(format!(
                "participant_min_paths must be in 1..={ENTRY_DEAD_CAP}"
            ));
        }
        if self.ban_duration_secs == 0 {
            return Err("ban_duration_secs must be > 0".into());
        }
        if self.retro_batch == 0 {
            return Err("retro_batch must be > 0".into());
        }
        if self.live_memory_secs < 2 {
            return Err("live_memory_secs must be >= 2".into());
        }
        if self.max_live_paths < 2 {
            return Err("max_live_paths must be >= 2".into());
        }
        if self.max_sources == 0 || self.max_keys == 0 || self.max_sources_per_key == 0 {
            return Err("max_sources, max_keys and max_sources_per_key must be > 0".into());
        }
        if self.group_min_sources > self.max_sources_per_key
            || self.vhost_min_sources > self.max_sources_per_key
        {
            return Err(format!(
                "group_min_sources / vhost_min_sources must be <= max_sources_per_key ({})",
                self.max_sources_per_key
            ));
        }
        validate_ipv6_prefix("ipv6_prefix", self.ipv6_prefix)?;
        Ok(())
    }
}

/// Level of a virtual session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScanLevel {
    Source,
    Group,
    Vhost,
}

impl ScanLevel {
    pub fn as_str(self) -> &'static str {
        match self {
            ScanLevel::Source => "source",
            ScanLevel::Group => "group",
            ScanLevel::Vhost => "vhost",
        }
    }
}

/// Description of a hot key (for the WARN line of an `On` transition).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HotKey {
    pub level: ScanLevel,
    pub vhost: String,
    /// User-Agent of a group key (cut to 80 characters); empty for vhost.
    pub user_agent: String,
    /// Sources / networks / distinct paths inside the horizon that fired.
    pub sources: usize,
    pub networks: usize,
    pub paths: usize,
    /// Source entries with a dead request in the key now.
    pub participants: usize,
    /// Horizon of the last (re-)fire in seconds.
    pub horizon_secs: u64,
    /// Up to 5 recent path templates (sanitised).
    pub samples: Vec<String>,
}

impl std::fmt::Display for HotKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let vhost = if self.vhost.is_empty() {
            "(no vhost)"
        } else {
            &self.vhost
        };
        write!(f, "{} {}", self.level.as_str(), vhost)?;
        if self.level == ScanLevel::Group {
            write!(f, " UA \"{}\"", self.user_agent)?;
        }
        write!(
            f,
            ": {} sources / {} networks / {} paths in {}s, {} participants",
            self.sources, self.networks, self.paths, self.horizon_secs, self.participants
        )?;
        if !self.samples.is_empty() {
            write!(f, ", e.g. {}", self.samples.join(", "))?;
        }
        Ok(())
    }
}

/// A state change reported by [`DistributedScanDetector::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanTransition {
    /// A key raised the state: under attack (`hottest` = the alarm key
    /// with the most participants).
    On { hottest: HotKey },
    /// The last alarm key expired: back to normal.
    Off { duration_secs: u64 },
}

/// Result of one evaluation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScanStatus {
    /// Some key raises the state (`alarm_keys > 0`).
    pub under_attack: bool,
    /// All hot keys, whichever horizon fired them.
    pub hot_groups: usize,
    pub hot_vhosts: usize,
    /// Hot keys that raise the state: fired on the fast horizon within
    /// `hot_secs` (or any hot key with `state_on_slow`).
    pub alarm_keys: usize,
    /// Source entries with a dead request in hot keys (upper bound: one
    /// source may sit in a hot group and a hot vhost key).
    pub participants: usize,
    pub transition: Option<ScanTransition>,
}

/// Counters for logs and tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScanCounters {
    /// HTTP events seen.
    pub events: u64,
    /// Events that became an observation (after every skip rule).
    pub observations: u64,
    pub signals_emitted: u64,
    /// Signals dropped by `max_signals_per_hour`.
    pub signals_suppressed: u64,
    pub source_signals: u64,
    pub group_signals: u64,
    /// Times a group / vhost key turned hot (monotonic).
    pub keys_turned_hot: u64,
    /// Of those, times a key turned hot on the slow horizon only, without
    /// raising the state (`state_on_slow: false`).
    pub quiet_keys_turned_hot: u64,
    /// Hot keys at the last `evaluate`.
    pub hot_keys: usize,
    pub tracked_sources: usize,
    pub tracked_keys: usize,
    pub pending_retro: usize,
    /// Same-site Referers that were not trusted: the source never loaded
    /// the referring page (forged Referer or page served from cache).
    pub referers_unverified: u64,
    /// Sources / keys evicted (lowest score first) from a full map.
    pub evicted: u64,
}

/// Derived, immutable parameters.
struct Params {
    a: f64,
    b: f64,
    h: f64,
    /// Score cap (`2h`): the alarm condition ends at most one horizon after
    /// the evidence stops, however long the scan ran.
    cap: f64,
    window: f64,
    /// 0 = slow horizon disabled.
    slow_window: f64,
    hot: f64,
    /// Idle limit of sweeps: `max(window, slow_window)`.
    idle: f64,
    live_half: f64,
    live_full: f64,
    ban: Duration,
    participant_ban: Duration,
    ignore_extensions: Vec<String>,
    ignore_paths: Vec<String>,
}

#[derive(Debug, Clone, Copy, Default)]
struct Scores {
    fast: f64,
    slow: f64,
    last: Option<f64>,
}

impl Scores {
    /// Leak `h / horizon` per second since the last observation. Out of
    /// order timestamps leak nothing and do not move `last` back.
    fn decay(&mut self, t: f64, p: &Params) {
        if let Some(last) = self.last {
            let dt = (t - last).max(0.0);
            self.fast = (self.fast - p.h / p.window * dt).max(0.0);
            self.slow = if p.slow_window > 0.0 {
                (self.slow - p.h / p.slow_window * dt).max(0.0)
            } else {
                0.0
            };
            self.last = Some(last.max(t));
        } else {
            self.last = Some(t);
        }
    }

    /// Add one unit of evidence, capped at `2h` (CUSUM cap).
    fn evidence(&mut self, p: &Params) {
        self.fast = (self.fast + p.a).min(p.cap);
        if p.slow_window > 0.0 {
            self.slow = (self.slow + p.a).min(p.cap);
        }
    }

    fn counter_evidence(&mut self, p: &Params) {
        self.fast = (self.fast - p.b).max(0.0);
        self.slow = (self.slow - p.b).max(0.0);
    }

    /// Larger of both scores as they would be at `t` (no mutation).
    fn peek_max(&self, t: f64, p: &Params) -> f64 {
        let mut s = *self;
        s.decay(t, p);
        s.fast.max(s.slow)
    }
}

struct SourceState {
    scores: Scores,
    live: Vec<u64>,
    /// Recent live `(vhost, template)` hashes, for Referer verification.
    recent_live: VecDeque<u64>,
    /// Dead requests exempted at this level by a verified Referer.
    referer_exempt: u8,
    dead: Vec<(u64, f64)>,
    samples: VecDeque<Box<str>>,
    last: f64,
    /// No further signal for this source before this time.
    quiet_until: f64,
}

struct Entry {
    addr: IpAddr,
    live: bool,
    dead: Vec<(u64, f64)>,
    last: f64,
    signalled: bool,
    /// First dead template of this source in the key (for the reason).
    sample: Option<Box<str>>,
}

#[derive(Debug, Clone, Copy)]
struct FireStats {
    sources: usize,
    networks: usize,
    paths: usize,
    horizon_secs: u64,
}

struct KeyState {
    level: ScanLevel,
    vhost: Box<str>,
    /// Sanitised, cut User-Agent (group keys).
    ua: Box<str>,
    scores: Scores,
    hot_until: Option<f64>,
    /// Set by fast-horizon (re-)fires only: the key raises the state until
    /// then (`alarm_until <= hot_until`).
    alarm_until: Option<f64>,
    entries: HashMap<IpNet, Entry>,
    last: f64,
    samples: VecDeque<Box<str>>,
    /// Statistics of the last firing (reasons while hot, `On` description).
    fired: Option<FireStats>,
    /// End of the last hot period. A finished episode does not lend its
    /// evidence to the next one: the firing minima and the retro pass only
    /// count dead requests after this time, so a few unrelated 404s on a
    /// busy User-Agent cannot re-ignite a key hours after a scan ended.
    episode_floor: f64,
    /// Event time of the last evaluation of the firing condition.
    last_stats: f64,
}

impl KeyState {
    fn is_hot(&self, t: f64) -> bool {
        self.hot_until.is_some_and(|hu| hu >= t)
    }

    /// Close an expired hot period (no-op while hot or never hot).
    fn close_expired(&mut self, t: f64) {
        if let Some(hu) = self.hot_until {
            if hu < t {
                self.hot_until = None;
                self.alarm_until = None;
                self.episode_floor = hu;
            }
        }
    }
}

struct Pending {
    /// Group key whose budget the signal spends.
    key: u64,
    source: IpNet,
    reason: String,
    ban: Duration,
}

/// Signal output side: budget, counters, retro queue.
#[derive(Default)]
struct Emitter {
    /// Source-level budget.
    budget: VecDeque<f64>,
    /// Per group key budgets.
    key_budgets: HashMap<u64, VecDeque<f64>>,
    /// All signals.
    total: VecDeque<f64>,
    counters: ScanCounters,
    pending: VecDeque<Pending>,
}

#[derive(Default)]
struct Inner {
    sources: HashMap<IpNet, SourceState>,
    keys: HashMap<u64, KeyState>,
    total_entries: usize,
    live_cur: HashSet<u64>,
    live_prev: HashSet<u64>,
    live_started: Option<f64>,
    em: Emitter,
    on: bool,
    on_since: f64,
    last_eval_sweep: Option<f64>,
    /// Sequence number feeding the random start of sampled evictions.
    evict_seq: u64,
}

/// One accepted request.
struct Obs {
    t: f64,
    ts: DateTime<Utc>,
    ip: IpAddr,
    source: IpNet,
    vhost: String,
    ua: String,
    template: String,
    /// Hash of the template (per-key distinct counting).
    th: u64,
    /// Hash of `(vhost, template)` (live memory, Referer verification).
    live_hash: u64,
    /// Self-declared crawler (`ignore_declared_bots`).
    declared_bot: bool,
    /// Dead request with a same-site Referer that this source loaded.
    referer_ok: bool,
    dead: bool,
}

/// See the module documentation.
pub struct DistributedScanDetector {
    cfg: DistributedScanConfig,
    p: Params,
    ua_ignore: UaIgnore,
    whitelist: SharedWhitelist,
    hasher: RandomState,
    source_gate: FullSweepGate,
    key_gate: FullSweepGate,
    entry_gate: FullSweepGate,
    inner: Mutex<Inner>,
}

/// Most recent live `(vhost, template)` hashes of a source (LRU ring).
fn remember_live(s: &mut SourceState, h: u64) {
    if let Some(i) = s.recent_live.iter().position(|x| *x == h) {
        s.recent_live.remove(i);
    } else if s.recent_live.len() >= SOURCE_RECENT_LIVE {
        s.recent_live.pop_front();
    }
    s.recent_live.push_back(h);
}

fn new_source(t: f64) -> SourceState {
    SourceState {
        scores: Scores::default(),
        live: Vec::new(),
        recent_live: VecDeque::new(),
        referer_exempt: 0,
        dead: Vec::new(),
        samples: VecDeque::new(),
        last: t,
        quiet_until: f64::NEG_INFINITY,
    }
}

/// Event time in fractional seconds.
fn secs(ts: DateTime<Utc>) -> f64 {
    ts.timestamp() as f64 + f64::from(ts.timestamp_subsec_millis()) / 1000.0
}

/// Cut to [`SAMPLE_CHARS`] characters and replace control characters (log
/// content is attacker-controlled).
fn sanitize(s: &str) -> String {
    s.chars()
        .take(SAMPLE_CHARS)
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// A path segment that is an id: all ASCII digits, or ≥ 8 characters of
/// which at least a third are digits (hashes, dated slugs, tokens).
fn is_id_segment(seg: &str) -> bool {
    if seg.is_empty() {
        return false;
    }
    let len = seg.chars().count();
    let digits = seg.chars().filter(|c| c.is_ascii_digit()).count();
    digits == len || (len >= 8 && digits * 3 >= len)
}

/// Split a file-like segment into stem and extension: the part after the
/// last `.` when it is 1–5 ASCII alphanumerics with at least one letter
/// (`2024.zip` → `2024` + `zip`; `1.2.3` and `12.50` have no extension).
fn split_extension(seg: &str) -> Option<(&str, &str)> {
    let (stem, ext) = seg.rsplit_once('.')?;
    let ok = !stem.is_empty()
        && (1..=5).contains(&ext.len())
        && ext.bytes().all(|b| b.is_ascii_alphanumeric())
        && ext.bytes().any(|b| b.is_ascii_alphabetic());
    ok.then_some((stem, ext))
}

/// Path template: [`normalize_path`], id segments → `#`, trailing `/`
/// trimmed, empty → `/`. Case is preserved.
///
/// A file-like segment is judged by its stem and keeps its extension
/// (`/12345678.html` → `/#.html`, `/2024.zip` → `/#.zip`): the digits of an
/// extension-bearing name such as `bak2017.tgz` must not make a short file
/// name look like an id, or a scan for numbered backup files would collapse
/// into one template — and into the template of numeric page ids.
pub fn path_template(path: &str) -> String {
    let p = normalize_path(path);
    let mut out = String::with_capacity(p.len());
    for (i, seg) in p.split('/').enumerate() {
        if i > 0 {
            out.push('/');
        }
        match split_extension(seg) {
            Some((stem, ext)) if is_id_segment(stem) => {
                out.push_str("#.");
                out.push_str(ext);
            }
            Some(_) => out.push_str(seg),
            None if is_id_segment(seg) => out.push('#'),
            None => out.push_str(seg),
        }
    }
    let trimmed = out.trim_end_matches('/');
    if trimmed.is_empty() {
        "/".to_string()
    } else {
        trimmed.to_string()
    }
}

/// A self-declared crawler: the User-Agent carries an info URL. Spoofable.
pub fn is_declared_bot(ua: &str) -> bool {
    let l = ua.to_ascii_lowercase();
    l.contains("http://") || l.contains("https://")
}

/// A crawler resolving a `mailto:` / `javascript:` / bare host name link as
/// a relative URL. `low` is the lower-cased path, `last` its last segment.
fn is_link_artifact(low: &str, last: &str) -> bool {
    if last.contains('@')
        || ["www.", "void(", "javascript", "mailto", "tel:", "data:"]
            .iter()
            .any(|p| last.starts_with(p))
        || low.contains("http:/")
        || low.contains("https:/")
    {
        return true;
    }
    [".pl", ".com", ".org", ".net", ".eu"]
        .iter()
        .find_map(|suffix| last.strip_suffix(suffix))
        .is_some_and(|stem| stem.contains('.'))
}

fn strip_prefix_ci<'a>(s: &'a str, prefix: &str) -> Option<&'a str> {
    if s.len() >= prefix.len()
        && s.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
    {
        Some(&s[prefix.len()..])
    } else {
        None
    }
}

/// Host (lower-case, port and user info stripped) and path of an absolute
/// `http(s)://` Referer.
fn split_referer(referer: &str) -> Option<(String, &str)> {
    let r = referer.trim();
    let rest = strip_prefix_ci(r, "https://").or_else(|| strip_prefix_ci(r, "http://"))?;
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    let authority = authority.rsplit('@').next().unwrap_or(authority);
    let host = if authority.starts_with('[') {
        match authority.find(']') {
            Some(i) => &authority[..=i],
            None => authority,
        }
    } else {
        authority.split(':').next().unwrap_or(authority)
    };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let path = if tail.starts_with('/') { tail } else { "/" };
    Some((host, path))
}

impl DistributedScanDetector {
    /// Validate `cfg` and build the detector (daemon-wide whitelist; see
    /// [`Self::with_whitelist`]).
    pub fn new(cfg: DistributedScanConfig) -> Result<Self, String> {
        Self::with_config_and_whitelist(cfg, SharedWhitelist::global().clone())
    }

    /// Validate `cfg` and build the detector with an explicit whitelist
    /// handle (tests, embedding, offline replay).
    pub fn with_config_and_whitelist(
        cfg: DistributedScanConfig,
        whitelist: SharedWhitelist,
    ) -> Result<Self, String> {
        cfg.validate()?;
        let (t0, t1) = (cfg.p_dead_benign, cfg.p_dead_scan);
        let lower = |v: &[String], extra: &[String]| -> Vec<String> {
            v.iter()
                .chain(extra)
                .map(|s| s.trim().to_ascii_lowercase())
                .filter(|s| !s.is_empty())
                .collect()
        };
        let ignore_extensions = lower(&cfg.ignore_extensions, &cfg.extra_ignore_extensions);
        let ignore_paths = lower(&cfg.ignore_paths, &cfg.extra_ignore_paths);
        let mut uas = cfg.ignore_user_agents.clone();
        uas.extend(cfg.extra_ignore_user_agents.iter().cloned());
        let ua_ignore = UaIgnore::new(
            &uas,
            &cfg.ignore_user_agents_asns,
            cfg.ignore_user_agents_unverified,
        );
        let window = cfg.window_secs as f64;
        let slow_window = cfg.slow_window_secs as f64;
        let ban = Duration::from_secs(cfg.ban_duration_secs);
        let h = ((1.0 - cfg.miss_rate) / cfg.false_positive_rate).ln();
        let p = Params {
            a: (t1 / t0).ln(),
            b: ((1.0 - t0) / (1.0 - t1)).ln(),
            h,
            cap: 2.0 * h,
            window,
            slow_window,
            hot: cfg.hot_secs as f64,
            idle: window.max(slow_window),
            live_half: cfg.live_memory_secs as f64 / 2.0,
            live_full: cfg.live_memory_secs as f64,
            ban,
            participant_ban: Duration::from_secs(cfg.participant_ban_secs).min(ban),
            ignore_extensions,
            ignore_paths,
        };
        Ok(Self {
            cfg,
            p,
            ua_ignore,
            whitelist,
            hasher: RandomState::new(),
            source_gate: FullSweepGate::default(),
            key_gate: FullSweepGate::default(),
            entry_gate: FullSweepGate::default(),
            inner: Mutex::new(Inner::default()),
        })
    }

    /// Use `whitelist` instead of the handle given at construction.
    pub fn with_whitelist(mut self, whitelist: SharedWhitelist) -> Self {
        self.whitelist = whitelist;
        self
    }

    pub fn config(&self) -> &DistributedScanConfig {
        &self.cfg
    }

    /// `(a, b, h)` of the sequential test.
    pub fn test_parameters(&self) -> (f64, f64, f64) {
        (self.p.a, self.p.b, self.p.h)
    }

    /// Snapshot of the counters.
    pub fn counters(&self) -> ScanCounters {
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let mut c = inner.em.counters;
        c.tracked_sources = inner.sources.len();
        c.tracked_keys = inner.keys.len();
        c.pending_retro = inner.em.pending.len();
        c
    }

    /// Never-counted paths (after [`normalize_path`]).
    fn is_ignored_path(&self, path: &str) -> bool {
        let norm = normalize_path(path);
        if !norm.starts_with('/') {
            // Not an origin-form target: `-`, `*`, `CONNECT host:443`,
            // TLS / SOCKS bytes sent to the HTTP port. Protocol noise from
            // unrelated sources (often with an empty User-Agent) would
            // otherwise stitch into a "scan" group.
            return true;
        }
        let low = norm.to_ascii_lowercase();
        let trimmed = low.trim_end_matches('/');
        if trimmed.is_empty() {
            return true;
        }
        if self
            .p
            .ignore_extensions
            .iter()
            .any(|e| trimmed.ends_with(e.as_str()))
            || self
                .p
                .ignore_paths
                .iter()
                .any(|x| low.starts_with(x.as_str()))
        {
            return true;
        }
        let last = trimmed.rsplit('/').next().unwrap_or("");
        last.contains("sitemap") || is_link_artifact(&low, last)
    }

    /// The template of the Referer when it is another page of the same site
    /// (a broken link was clicked or crawled), not the URL itself (a scanner
    /// following a redirect sends the URL as Referer).
    fn same_site_link(referer: &str, vhost: &str, template: &str) -> Option<String> {
        let (host, path) = split_referer(referer)?;
        let same = host == vhost
            || host.strip_prefix("www.") == Some(vhost)
            || vhost.strip_prefix("www.") == Some(host.as_str());
        let rt = path_template(path);
        (same && rt != template).then_some(rt)
    }

    fn rotate_live(&self, inner: &mut Inner, t: f64) {
        let started = *inner.live_started.get_or_insert(t);
        let elapsed = t - started;
        if elapsed >= self.p.live_full {
            inner.live_cur.clear();
            inner.live_prev.clear();
            inner.live_started = Some(t);
        } else if elapsed >= self.p.live_half || inner.live_cur.len() >= self.cfg.max_live_paths / 2
        {
            inner.live_prev = std::mem::take(&mut inner.live_cur);
            inner.live_started = Some(t);
        }
    }

    /// Apply every skip rule; update the live memory; return the observation.
    fn observe(&self, inner: &mut Inner, event: &NormalizedEvent) -> Option<Obs> {
        let path = event.metadata.get("path")?;
        let status: u16 = event.metadata.get("status_code")?.trim().parse().ok()?;
        let dead = if (200..=299).contains(&status) || status == 304 {
            false
        } else if self.cfg.dead_statuses.contains(&status) {
            true
        } else {
            return None;
        };
        let ua = event
            .metadata
            .get("user_agent")
            .map(String::as_str)
            .unwrap_or("");
        let declared_bot = self.cfg.ignore_declared_bots && is_declared_bot(ua);
        let template = path_template(path);
        let vhost = event
            .metadata
            .get("vhost")
            .map(|v| v.trim().to_ascii_lowercase())
            .unwrap_or_default();
        if template == "/" {
            // Never evidence, but a visitor who loaded the home page may
            // click a broken link on it: remember it for the Referer check.
            if !dead && self.cfg.trust_same_site_referer && self.cfg.source_min_paths > 0 {
                let key = source_key(event.source_ip, self.cfg.ipv6_prefix);
                let h = self.hasher.hash_one((vhost.as_str(), "/"));
                if let Some(s) = inner.sources.get_mut(&key) {
                    remember_live(s, h);
                    s.last = s.last.max(secs(event.timestamp));
                } else if inner.sources.len() < self.cfg.max_sources {
                    let mut s = new_source(secs(event.timestamp));
                    remember_live(&mut s, h);
                    inner.sources.insert(key, s);
                }
            }
            return None;
        }
        if self.is_ignored_path(path) {
            return None;
        }
        if self.ua_ignore.exempt(ua, event) || self.whitelist.contains(&event.source_ip) {
            return None;
        }
        let t = secs(event.timestamp);
        self.rotate_live(inner, t);
        let live_hash = self.hasher.hash_one((vhost.as_str(), template.as_str()));
        let mut referer_ok = false;
        if dead {
            if inner.live_cur.contains(&live_hash) || inner.live_prev.contains(&live_hash) {
                return None;
            }
            if self.cfg.trust_same_site_referer && !vhost.is_empty() {
                if let Some(rt) = event
                    .metadata
                    .get("referer")
                    .and_then(|r| Self::same_site_link(r, &vhost, &template))
                {
                    // Verified only when this source loaded the referring
                    // page: a Referer is attacker-controlled, and a rotating
                    // exit that never fetched the page cannot have clicked a
                    // link on it. Without the source level nothing is known
                    // about the source: trust it. A verified link is still
                    // evidence (a scanner may fetch the page first): see
                    // `source_level` and `key_level`.
                    let verified = self.cfg.source_min_paths == 0 || {
                        let rh = self.hasher.hash_one((vhost.as_str(), rt.as_str()));
                        inner
                            .sources
                            .get(&source_key(event.source_ip, self.cfg.ipv6_prefix))
                            .is_some_and(|s| s.recent_live.contains(&rh))
                    };
                    if verified {
                        referer_ok = true;
                    } else {
                        inner.em.counters.referers_unverified += 1;
                    }
                }
            }
        } else {
            inner.live_cur.insert(live_hash);
        }
        Some(Obs {
            t,
            ts: event.timestamp,
            ip: event.source_ip,
            source: source_key(event.source_ip, self.cfg.ipv6_prefix),
            th: self.hasher.hash_one(template.as_str()),
            live_hash,
            declared_bot,
            referer_ok,
            vhost,
            ua: ua.to_string(),
            template,
            dead,
        })
    }

    fn signal(
        &self,
        source: IpNet,
        level: ScanLevel,
        reason: &str,
        ban: Duration,
        ts: DateTime<Utc>,
    ) -> DetectionSignal {
        let evidence = format!("{source}:{DETECTOR_NAME}:{reason}");
        DetectionSignal {
            source_ip: source,
            severity: SEVERITY,
            confidence: if level == ScanLevel::Source {
                SOURCE_CONFIDENCE
            } else {
                GROUP_CONFIDENCE
            },
            reason: reason.to_string(),
            evidence_hash: *blake3::hash(evidence.as_bytes()).as_bytes(),
            suggested_action: Action::Ban(ban),
            detector_name: DETECTOR_NAME.into(),
            timestamp: ts,
        }
    }

    /// Push a signal unless its budget (source level: `bucket` = `None`;
    /// group key: `Some(key id)`) or the total budget is exhausted.
    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        em: &mut Emitter,
        bucket: Option<u64>,
        source: IpNet,
        level: ScanLevel,
        reason: &str,
        ban: Duration,
        ts: DateTime<Utc>,
        out: &mut Vec<DetectionSignal>,
    ) {
        let t = secs(ts);
        let prune = |q: &mut VecDeque<f64>| {
            while q.front().is_some_and(|&x| x < t - BUDGET_WINDOW_SECS) {
                q.pop_front();
            }
        };
        prune(&mut em.total);
        let own = match bucket {
            None => &mut em.budget,
            Some(k) => em.key_budgets.entry(k).or_default(),
        };
        prune(own);
        if own.len() >= self.cfg.max_signals_per_hour
            || em.total.len() >= self.cfg.max_total_signals_per_hour
        {
            em.counters.signals_suppressed += 1;
            return;
        }
        own.push_back(t);
        em.total.push_back(t);
        em.counters.signals_emitted += 1;
        match level {
            ScanLevel::Source => em.counters.source_signals += 1,
            _ => em.counters.group_signals += 1,
        }
        out.push(self.signal(source, level, reason, ban, ts));
    }

    fn sweep_sources(&self, inner: &mut Inner, t: f64, aggressive: bool) {
        let p = &self.p;
        inner.sources.retain(|_, s| {
            if s.quiet_until > t {
                return true;
            }
            if t - s.last >= p.idle {
                return false;
            }
            // Under memory pressure drop sources that hold less than one
            // unit of evidence (e.g. browsing users).
            !(aggressive && s.scores.peek_max(t, p) < p.a)
        });
        // Still full: evict by `evict_rank` (least recently used, score
        // more sources / paths buy time) instead of refusing new sources — refusing would let a flood of
        // fresh addresses blind the detector to the scan that follows.
        let limit = (self.cfg.max_sources as f64 * EVICT_TO) as usize;
        if aggressive && inner.sources.len() > limit {
            let mut v: Vec<(f64, IpNet)> = inner
                .sources
                .iter()
                .map(|(k, s)| (evict_rank(s.last, s.dead.len()), *k))
                .collect();
            let n = v.len() - limit;
            v.select_nth_unstable_by(n - 1, |a, b| a.0.total_cmp(&b.0));
            for (_, k) in &v[..n] {
                inner.sources.remove(k);
            }
            inner.em.counters.evicted += n as u64;
        }
    }

    /// `keep`: a key that must survive (the one the current event updates).
    fn sweep_keys(&self, inner: &mut Inner, t: f64, aggressive: bool, keep: Option<u64>) {
        let p = &self.p;
        inner.keys.retain(|id, k| {
            if !k.is_hot(t) && Some(*id) != keep {
                if t - k.last >= p.idle {
                    return false;
                }
                if aggressive && k.scores.peek_max(t, p) < p.a {
                    return false;
                }
            }
            k.entries.retain(|_, e| t - e.last < p.idle);
            true
        });
        inner.total_entries = inner.keys.values().map(|k| k.entries.len()).sum();
        // Still full (keys or entries): evict cold keys by `evict_rank`. Hot keys are kept; a flood of random User-Agents or Host
        // headers must not lock a real campaign's key out (fail open).
        let key_limit = (self.cfg.max_keys as f64 * EVICT_TO) as usize;
        let entry_limit = (self.cfg.max_sources.saturating_mul(2) as f64 * EVICT_TO) as usize;
        if aggressive && (inner.keys.len() > key_limit || inner.total_entries > entry_limit) {
            let mut v: Vec<(f64, u64, usize)> = inner
                .keys
                .iter()
                .filter(|(id, k)| !k.is_hot(t) && Some(**id) != keep)
                .map(|(id, k)| (evict_rank(k.last, k.entries.len()), *id, k.entries.len()))
                .collect();
            v.sort_unstable_by(|a, b| a.0.total_cmp(&b.0));
            for (_, id, n) in v {
                if inner.keys.len() <= key_limit && inner.total_entries <= entry_limit {
                    break;
                }
                inner.keys.remove(&id);
                inner.total_entries = inner.total_entries.saturating_sub(n);
                inner.em.counters.evicted += 1;
            }
        }
        let Inner { keys, em, .. } = inner;
        em.key_budgets.retain(|id, q| {
            keys.contains_key(id) && q.back().is_some_and(|&x| x >= t - BUDGET_WINDOW_SECS)
        });
    }

    /// Random start of an eviction sample in a map of `len` entries. The
    /// map's own iteration order is no sample: hashbrown reuses freed slots,
    /// so the first entries are the newest ones.
    fn sample_start(&self, inner: &mut Inner, len: usize) -> usize {
        inner.evict_seq = inner.evict_seq.wrapping_add(1);
        let r = self.hasher.hash_one(inner.evict_seq) as usize;
        r % len.saturating_sub(EVICT_SAMPLE).clamp(1, EVICT_SAMPLE_SPAN)
    }

    /// Evict the first source by [`evict_rank`] among [`EVICT_SAMPLE`].
    /// `false` when the map is empty.
    fn evict_sampled_source(&self, inner: &mut Inner) -> bool {
        let skip = self.sample_start(inner, inner.sources.len());
        let victim = inner
            .sources
            .iter()
            .skip(skip)
            .take(EVICT_SAMPLE)
            .map(|(k, s)| (evict_rank(s.last, s.dead.len()), *k))
            .min_by(|a, b| a.0.total_cmp(&b.0))
            .map(|v| v.1);
        let Some(v) = victim else { return false };
        inner.sources.remove(&v);
        inner.em.counters.evicted += 1;
        true
    }

    /// Evict the first cold key by [`evict_rank`] among [`EVICT_SAMPLE`]. `false` when
    /// all sampled keys are hot. The iteration order of the map is random
    /// per instance and changes as keys come and go.
    fn evict_sampled_key(&self, inner: &mut Inner, t: f64, keep: Option<u64>) -> bool {
        let skip = self.sample_start(inner, inner.keys.len());
        let victim = inner
            .keys
            .iter()
            .skip(skip)
            .take(EVICT_SAMPLE)
            .filter(|(id, k)| !k.is_hot(t) && Some(**id) != keep)
            .map(|(id, k)| (evict_rank(k.last, k.entries.len()), *id))
            .min_by(|a, b| a.0.total_cmp(&b.0))
            .map(|v| v.1);
        let Some(v) = victim else { return false };
        if let Some(k) = inner.keys.remove(&v) {
            inner.total_entries = inner.total_entries.saturating_sub(k.entries.len());
        }
        inner.em.counters.evicted += 1;
        true
    }

    /// Level `source`. Returns whether the source was signalled.
    fn source_level(&self, inner: &mut Inner, obs: &Obs, out: &mut Vec<DetectionSignal>) -> bool {
        let p = &self.p;
        if !inner.sources.contains_key(&obs.source) {
            if inner.sources.len() >= self.cfg.max_sources {
                if self.source_gate.ready() {
                    self.sweep_sources(inner, obs.t, true);
                }
                if inner.sources.len() >= self.cfg.max_sources && !self.evict_sampled_source(inner)
                {
                    return false; // fail open: do not track the new source
                }
            }
            inner.sources.insert(obs.source, new_source(obs.t));
        }
        let Inner { sources, em, .. } = inner;
        let Some(s) = sources.get_mut(&obs.source) else {
            return false;
        };
        s.scores.decay(obs.t, p);
        s.last = s.last.max(obs.t);
        if !obs.dead {
            if !s.live.contains(&obs.th) && s.live.len() < SOURCE_PATH_CAP {
                s.live.push(obs.th);
                s.scores.counter_evidence(p);
            }
            remember_live(s, obs.live_hash);
            return false;
        }
        if obs.referer_ok && s.referer_exempt < REFERER_EXEMPT_PER_SOURCE {
            // A visitor clicking a broken link on a page it loaded; only the
            // first few such clicks are free.
            s.referer_exempt += 1;
            return false;
        }
        if let Some(d) = s.dead.iter_mut().find(|(h, _)| *h == obs.th) {
            d.1 = d.1.max(obs.t);
        } else if s.dead.len() < SOURCE_PATH_CAP {
            s.dead.push((obs.th, obs.t));
            s.scores.evidence(p);
            if s.samples.len() >= SOURCE_SAMPLES {
                s.samples.pop_front();
            }
            s.samples
                .push_back(sanitize(&obs.template).into_boxed_str());
        }
        if s.quiet_until > obs.t {
            return false;
        }
        let min = self.cfg.source_min_paths;
        let in_horizon = |w: f64| s.dead.iter().filter(|(_, ts)| *ts >= obs.t - w).count();
        let fire = if s.scores.fast >= p.h && in_horizon(p.window) >= min {
            Some(("fast", s.scores.fast, p.window))
        } else if p.slow_window > 0.0 && s.scores.slow >= p.h && in_horizon(p.slow_window) >= min {
            Some(("slow", s.scores.slow, p.slow_window))
        } else {
            None
        };
        let Some((tag, score, w)) = fire else {
            return false;
        };
        s.quiet_until = obs.t + p.window;
        let samples: Vec<&str> = s
            .samples
            .iter()
            .rev()
            .take(REASON_SAMPLES)
            .map(|b| &**b)
            .collect();
        let reason = format!(
            "Scan: {} distinct never-live paths in {}s (sequential test {tag} {score:.1} >= {:.1}), e.g. {}",
            in_horizon(w),
            w as u64,
            p.h,
            samples.join(", ")
        );
        self.emit(
            em,
            None,
            obs.source,
            ScanLevel::Source,
            &reason,
            p.ban,
            obs.ts,
            out,
        );
        true
    }

    /// Sources, networks and distinct paths of `k` with a dead request at or
    /// after `cutoff`.
    fn key_stats(k: &KeyState, cutoff: f64) -> (usize, usize, usize) {
        let mut nets = HashSet::new();
        let mut paths = HashSet::new();
        let mut sources = 0;
        for e in k.entries.values() {
            let mut any = false;
            for (h, ts) in &e.dead {
                if *ts >= cutoff {
                    any = true;
                    paths.insert(*h);
                }
            }
            if any {
                sources += 1;
                if let Some(n) = subnet_of(e.addr, 24, 48) {
                    nets.insert(n);
                }
            }
        }
        (sources, nets.len(), paths.len())
    }

    fn participant_reason(&self, k: &KeyState, e: &Entry) -> (String, Duration) {
        let st = k.fired.unwrap_or(FireStats {
            sources: 0,
            networks: 0,
            paths: 0,
            horizon_secs: self.cfg.window_secs,
        });
        let vhost = if k.vhost.is_empty() {
            "(no vhost)"
        } else {
            &k.vhost
        };
        let n = e.dead.len();
        let mut reason = format!(
            "Distributed scan stitched across {} sources / {} networks on {vhost} (UA \"{}\"): {} distinct never-live paths in {}s; this source requested {n}",
            st.sources, st.networks, k.ua, st.paths, st.horizon_secs
        );
        if let Some(s) = &e.sample {
            reason.push_str(", e.g. ");
            reason.push_str(s);
        }
        let ban = if n >= self.cfg.participant_min_paths {
            self.p.ban
        } else {
            self.p.participant_ban
        };
        (reason, ban)
    }

    /// A group entry that may be signalled now: never live, not signalled
    /// yet, and — with `participant_ban_secs: 0` (conservative mode) — at
    /// least `participant_min_paths` dead templates in the key.
    fn qualifies(&self, e: &Entry) -> bool {
        !e.live
            && !e.signalled
            && (self.cfg.participant_ban_secs > 0 || e.dead.len() >= self.cfg.participant_min_paths)
    }

    /// Levels `group` and `vhost`.
    fn key_level(
        &self,
        inner: &mut Inner,
        level: ScanLevel,
        obs: &Obs,
        fired_source: bool,
        out: &mut Vec<DetectionSignal>,
    ) {
        let p = &self.p;
        if obs.declared_bot && level == ScanLevel::Vhost {
            return; // self-declared crawlers never raise the vhost level
        }
        let (min_sources, min_networks, min_paths) = match level {
            ScanLevel::Group if obs.declared_bot => (
                self.cfg.group_min_sources,
                self.cfg
                    .group_min_networks
                    .max(self.cfg.declared_bot_min_networks),
                self.cfg.group_min_paths,
            ),
            ScanLevel::Group => (
                self.cfg.group_min_sources,
                self.cfg.group_min_networks,
                self.cfg.group_min_paths,
            ),
            _ => (
                self.cfg.vhost_min_sources,
                self.cfg.vhost_min_networks,
                self.cfg.vhost_min_paths,
            ),
        };
        let id = match level {
            ScanLevel::Group => self
                .hasher
                .hash_one((1u8, obs.vhost.as_str(), obs.ua.as_str())),
            _ => self.hasher.hash_one((2u8, obs.vhost.as_str())),
        };
        if !inner.keys.contains_key(&id) {
            if inner.keys.len() >= self.cfg.max_keys {
                if self.key_gate.ready() {
                    self.sweep_keys(inner, obs.t, true, None);
                }
                if inner.keys.len() >= self.cfg.max_keys
                    && !self.evict_sampled_key(inner, obs.t, None)
                {
                    return; // fail open (every sampled key is hot)
                }
            }
            inner.keys.insert(
                id,
                KeyState {
                    level,
                    vhost: sanitize(&obs.vhost).into_boxed_str(),
                    ua: if level == ScanLevel::Group {
                        sanitize(&obs.ua).into_boxed_str()
                    } else {
                        Box::from("")
                    },
                    scores: Scores::default(),
                    hot_until: None,
                    alarm_until: None,
                    entries: HashMap::new(),
                    last: obs.t,
                    samples: VecDeque::new(),
                    fired: None,
                    episode_floor: f64::NEG_INFINITY,
                    last_stats: f64::NEG_INFINITY,
                },
            );
        }
        let entry_cap = self.cfg.max_sources.saturating_mul(2);
        let new_entry = !inner.keys[&id].entries.contains_key(&obs.source);
        if new_entry && inner.total_entries >= entry_cap {
            if self.entry_gate.ready() {
                self.sweep_keys(inner, obs.t, true, Some(id));
            }
            if inner.total_entries >= entry_cap && !self.evict_sampled_key(inner, obs.t, Some(id)) {
                return; // fail open
            }
            if !inner.keys.contains_key(&id) {
                return;
            }
        }
        let Inner {
            keys,
            em,
            total_entries,
            ..
        } = inner;
        let Some(k) = keys.get_mut(&id) else {
            return;
        };
        k.scores.decay(obs.t, p);
        k.last = k.last.max(obs.t);
        if new_entry {
            if k.entries.len() >= self.cfg.max_sources_per_key {
                // Drop the oldest entry that has not been signalled, else
                // the oldest entry overall (a large one-shot campaign must
                // keep updating the key; a returning evicted source may be
                // signalled again, which is harmless).
                let oldest = |signalled_ok: bool| {
                    k.entries
                        .iter()
                        .filter(|(_, e)| signalled_ok || !e.signalled)
                        .min_by(|a, b| a.1.last.total_cmp(&b.1.last))
                        .map(|(s, _)| *s)
                };
                if let Some(v) = oldest(false).or_else(|| oldest(true)) {
                    k.entries.remove(&v);
                    *total_entries = total_entries.saturating_sub(1);
                }
            }
            k.entries.insert(
                obs.source,
                Entry {
                    addr: obs.ip,
                    live: false,
                    dead: Vec::new(),
                    last: obs.t,
                    signalled: false,
                    sample: None,
                },
            );
            *total_entries += 1;
        }
        let Some(e) = k.entries.get_mut(&obs.source) else {
            return;
        };
        e.last = e.last.max(obs.t);
        if fired_source {
            // Signalled at level `source` in this event (full ban already).
            e.signalled = true;
        }
        if !obs.dead {
            if !e.live {
                e.live = true;
                k.scores.counter_evidence(p);
            }
            return;
        }
        if obs.referer_ok {
            // Followed a link on a page it loaded: not a participant (like a
            // live first contact), but the dead request is evidence of the
            // key — a scanner that fetches a page first is still stitched.
            e.live = true;
        }
        if let Some(d) = e.dead.iter_mut().find(|(h, _)| *h == obs.th) {
            d.1 = d.1.max(obs.t);
        } else if e.dead.len() < ENTRY_DEAD_CAP {
            e.dead.push((obs.th, obs.t));
            k.scores.evidence(p);
            if e.sample.is_none() {
                e.sample = Some(sanitize(&obs.template).into_boxed_str());
            }
        }
        let sample = sanitize(&obs.template);
        if !k.samples.iter().any(|s| **s == *sample) {
            if k.samples.len() >= KEY_SAMPLES {
                k.samples.pop_front();
            }
            k.samples.push_back(sample.into_boxed_str());
        }

        let t = obs.t;
        k.close_expired(t);
        let was_hot = k.is_hot(t);
        let floor = k.episode_floor;
        // Firing condition (also re-evaluated while hot: only a dead
        // observation that satisfies it again extends the hot period, so
        // background 404s on a popular User-Agent cannot keep a key hot).
        let mut fired = None;
        // Large hot keys re-evaluate at most once per STATS_MIN_INTERVAL_SECS
        // (re-fire = hot period extension + retro pass; new participants of
        // a hot key are signalled on their own request anyway). A first fire
        // is always evaluated exactly.
        let throttled = was_hot
            && k.entries.len() > STATS_EXACT_ENTRIES
            && t - k.last_stats < STATS_MIN_INTERVAL_SECS
            && t >= k.last_stats;
        for (score, w, enabled) in [
            (k.scores.fast, p.window, true),
            (
                k.scores.slow,
                p.slow_window,
                level == ScanLevel::Group && p.slow_window > 0.0,
            ),
        ] {
            if throttled || !enabled || score < p.h {
                continue;
            }
            k.last_stats = t;
            let (s, n, pa) = Self::key_stats(k, (t - w).max(floor));
            // A self-declared crawler's group must also look like a rotating
            // egress: no more than 4 sources per 3 networks.
            let dispersed = !obs.declared_bot || n * 4 >= s * 3;
            if s >= min_sources && n >= min_networks && pa >= min_paths && dispersed {
                fired = Some((
                    w,
                    FireStats {
                        sources: s,
                        networks: n,
                        paths: pa,
                        horizon_secs: w as u64,
                    },
                ));
                break;
            }
        }
        if let Some((w, stats)) = fired {
            k.hot_until = Some(t + p.hot);
            k.fired = Some(stats);
            if w == p.window {
                k.alarm_until = Some(t + p.hot);
            }
        }
        if was_hot {
            // First-time participants while hot: signalled on this request.
            let e = &k.entries[&obs.source];
            if level == ScanLevel::Group && self.qualifies(e) {
                if let Some(e) = k.entries.get_mut(&obs.source) {
                    e.signalled = true;
                }
                let (reason, ban) = self.participant_reason(k, &k.entries[&obs.source]);
                self.emit(em, Some(id), obs.source, level, &reason, ban, obs.ts, out);
            }
            if fired.is_none() || level != ScanLevel::Group {
                return;
            }
        } else {
            let Some((w, _)) = fired else {
                return;
            };
            em.counters.keys_turned_hot += 1;
            if w != p.window && !self.cfg.state_on_slow {
                em.counters.quiet_keys_turned_hot += 1;
            }
            if level != ScanLevel::Group {
                return; // vhost level: state only
            }
        }
        let Some((w, _)) = fired else {
            return;
        };
        // Retro pass (at every fire and re-fire): only RECENT participants —
        // a dead request inside the fast window — or multi-path probers
        // (`participant_min_paths` distinct paths inside the firing horizon).
        // A rotating exit seen hours ago is likely somebody else's address
        // by now. With `participant_ban_secs: 0` only multi-path probers.
        let horizon_cutoff = (t - w).max(floor);
        let recent_cutoff = (t - p.window).max(floor);
        let short_bans = self.cfg.participant_ban_secs > 0;
        let min_paths = self.cfg.participant_min_paths;
        let mut targets: Vec<IpNet> = k
            .entries
            .iter()
            .filter(|(_, e)| {
                self.qualifies(e)
                    && ((short_bans && e.dead.iter().any(|(_, ts)| *ts >= recent_cutoff))
                        || e.dead
                            .iter()
                            .filter(|(_, ts)| *ts >= horizon_cutoff)
                            .count()
                            >= min_paths)
            })
            .map(|(s, _)| *s)
            .collect();
        // The current source first (signalled now), then the oldest.
        targets.sort_by(|a, b| {
            let (ea, eb) = (&k.entries[a], &k.entries[b]);
            (*a != obs.source)
                .cmp(&(*b != obs.source))
                .then(ea.last.total_cmp(&eb.last))
        });
        let mut queued = 0usize;
        for src in targets {
            let is_current = src == obs.source;
            if !is_current && (queued >= self.cfg.max_retro_bans || em.pending.len() >= MAX_PENDING)
            {
                break;
            }
            let Some(e) = k.entries.get_mut(&src) else {
                continue;
            };
            // Never queued twice: `qualifies` requires `!signalled`.
            e.signalled = true;
            let e = &k.entries[&src];
            let (reason, ban) = self.participant_reason(k, e);
            if is_current {
                self.emit(em, Some(id), src, level, &reason, ban, obs.ts, out);
            } else {
                queued += 1;
                em.pending.push_back(Pending {
                    key: id,
                    source: src,
                    reason,
                    ban,
                });
            }
        }
    }

    fn process_http(
        &self,
        inner: &mut Inner,
        event: &NormalizedEvent,
        out: &mut Vec<DetectionSignal>,
    ) {
        inner.em.counters.events += 1;
        let Some(obs) = self.observe(inner, event) else {
            return;
        };
        inner.em.counters.observations += 1;
        if inner.em.counters.observations.is_multiple_of(SWEEP_EVERY) {
            self.sweep_sources(inner, obs.t, false);
            self.sweep_keys(inner, obs.t, false, None);
        }
        let fired_source = self.cfg.source_min_paths > 0 && self.source_level(inner, &obs, out);
        if self.cfg.group_min_sources > 0 {
            self.key_level(inner, ScanLevel::Group, &obs, fired_source, out);
        }
        if self.cfg.vhost_min_sources > 0 {
            self.key_level(inner, ScanLevel::Vhost, &obs, fired_source, out);
        }
    }

    fn describe(k: &KeyState, participants: usize) -> HotKey {
        let st = k.fired.unwrap_or(FireStats {
            sources: 0,
            networks: 0,
            paths: 0,
            horizon_secs: 0,
        });
        HotKey {
            level: k.level,
            vhost: k.vhost.to_string(),
            user_agent: k.ua.to_string(),
            sources: st.sources,
            networks: st.networks,
            paths: st.paths,
            participants,
            horizon_secs: st.horizon_secs,
            samples: k.samples.iter().map(|s| s.to_string()).collect(),
        }
    }

    /// The hot key with the most participants that does not raise the
    /// state (fired on the slow horizon only, `state_on_slow: false`), for
    /// the plugin's INFO line. `None` when there is none.
    pub fn hottest_quiet_key(&self, now: DateTime<Utc>) -> Option<HotKey> {
        if self.cfg.state_on_slow {
            return None;
        }
        let t = secs(now);
        let inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner
            .keys
            .values()
            .filter(|k| k.is_hot(t) && !k.alarm_until.is_some_and(|a| a >= t))
            .map(|k| (k.entries.values().filter(|e| !e.dead.is_empty()).count(), k))
            .max_by_key(|(n, _)| *n)
            .map(|(n, k)| Self::describe(k, n))
    }

    /// Expire hot keys, sweep idle state (at most once a minute) and report
    /// the under-attack state. `now` is the wall clock of the caller.
    pub fn evaluate(&self, now: DateTime<Utc>) -> ScanStatus {
        let t = secs(now);
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if inner
            .last_eval_sweep
            .is_none_or(|last| t - last >= EVAL_SWEEP_SECS || t < last)
        {
            self.sweep_sources(&mut inner, t, false);
            self.sweep_keys(&mut inner, t, false, None);
            inner.last_eval_sweep = Some(t);
        }
        let state_on_slow = self.cfg.state_on_slow;
        let (mut hot_groups, mut hot_vhosts, mut participants, mut alarm_keys) = (0, 0, 0, 0);
        let mut best: Option<(usize, bool, u64)> = None;
        for (id, k) in inner.keys.iter_mut() {
            if k.alarm_until.is_some_and(|a| a < t) {
                k.alarm_until = None;
            }
            k.close_expired(t);
            if k.hot_until.is_none() {
                continue;
            }
            if k.level == ScanLevel::Group {
                hot_groups += 1;
            } else {
                hot_vhosts += 1;
            }
            let n = k.entries.values().filter(|e| !e.dead.is_empty()).count();
            participants += n;
            if state_on_slow || k.alarm_until.is_some() {
                alarm_keys += 1;
                let rank = (n, k.level == ScanLevel::Group, *id);
                if best.is_none_or(|b| (rank.0, rank.1) > (b.0, b.1)) {
                    best = Some(rank);
                }
            }
        }
        inner.em.counters.hot_keys = hot_groups + hot_vhosts;
        let on = alarm_keys > 0;
        let mut transition = None;
        if on && !inner.on {
            inner.on = true;
            inner.on_since = t;
            if let Some((n, _, id)) = best {
                transition = Some(ScanTransition::On {
                    hottest: Self::describe(&inner.keys[&id], n),
                });
            }
        } else if !on && inner.on {
            inner.on = false;
            transition = Some(ScanTransition::Off {
                duration_secs: (t - inner.on_since).max(0.0) as u64,
            });
        }
        ScanStatus {
            under_attack: on,
            hot_groups,
            hot_vhosts,
            alarm_keys,
            participants,
            transition,
        }
    }
}

impl Detector for DistributedScanDetector {
    fn name(&self) -> &str {
        DETECTOR_NAME
    }

    /// Single-signal view; the pipeline uses [`Detector::process_multi`].
    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        self.process_multi(event).into_iter().next()
    }

    fn process_multi(&self, event: &NormalizedEvent) -> Vec<DetectionSignal> {
        let mut out = Vec::new();
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let now = event.timestamp;
        // Drain queued retro signals on every event (any type), bounded.
        for _ in 0..self.cfg.retro_batch {
            let Some(pend) = inner.em.pending.pop_front() else {
                break;
            };
            self.emit(
                &mut inner.em,
                Some(pend.key),
                pend.source,
                ScanLevel::Group,
                &pend.reason,
                pend.ban,
                now,
                &mut out,
            );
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap as Map;

    const UA: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:133.0) Gecko/20100101 Firefox/133.0";
    const SHOP: &str = "shop.example.org";

    fn base() -> DateTime<Utc> {
        "2026-12-13T00:00:00Z".parse().unwrap()
    }

    fn at(secs: f64) -> DateTime<Utc> {
        base() + chrono::Duration::milliseconds((secs * 1000.0) as i64)
    }

    fn req(ip: &str, path: &str, status: u16, ua: &str, t: DateTime<Utc>) -> NormalizedEvent {
        let mut metadata = Map::new();
        metadata.insert("method".to_string(), "GET".to_string());
        metadata.insert("path".to_string(), path.to_string());
        metadata.insert("status_code".to_string(), status.to_string());
        metadata.insert("user_agent".to_string(), ua.to_string());
        metadata.insert("vhost".to_string(), SHOP.to_string());
        let event_type = match status {
            400..=499 => EventType::Http4xx,
            500..=599 => EventType::Http5xx,
            _ => EventType::HttpRequest,
        };
        NormalizedEvent {
            timestamp: t,
            source_ip: ip.parse().unwrap(),
            event_type,
            source_name: "nginx".into(),
            raw_line: String::new(),
            metadata,
        }
    }

    fn with_ref(mut ev: NormalizedEvent, referer: &str) -> NormalizedEvent {
        ev.metadata.insert("referer".into(), referer.into());
        ev
    }

    fn mk(cfg: DistributedScanConfig) -> DistributedScanDetector {
        DistributedScanDetector::with_config_and_whitelist(cfg, SharedWhitelist::new()).unwrap()
    }

    fn ban_secs(s: &DetectionSignal) -> u64 {
        match s.suggested_action {
            Action::Ban(d) => d.as_secs(),
            _ => panic!("always a ban"),
        }
    }

    /// Address `i` in its own /24 of the shared address space.
    fn exit(i: u32) -> String {
        format!("100.{}.{}.7", 64 + i / 256 % 64, i % 256)
    }

    #[test]
    fn exit_addresses_are_in_distinct_networks() {
        let nets: HashSet<_> = (0..3000u32)
            .map(|i| subnet_of(exit(i).parse().unwrap(), 24, 48).unwrap())
            .collect();
        assert_eq!(nets.len(), 3000, "one /24 per exit");
    }

    #[test]
    fn default_parameters_match_the_spec() {
        let d = mk(DistributedScanConfig::default());
        let (a, b, h) = d.test_parameters();
        assert!((a - 1.609).abs() < 1e-3, "a = {a}");
        assert!((b - 1.224).abs() < 1e-3, "b = {b}");
        assert!((h - 9.159).abs() < 1e-3, "h = {h}");
    }

    // 1.
    #[test]
    fn single_source_six_distinct_dead_paths_fire_once_at_the_sixth() {
        let d = mk(DistributedScanConfig::default());
        let paths = ["/signup", "/register", "/join", "/admin", "/backup", "/old"];
        let mut fired_at = Vec::new();
        for (i, p) in paths.iter().enumerate() {
            let out = d.process_multi(&req("100.64.1.1", p, 404, UA, at(i as f64)));
            if !out.is_empty() {
                fired_at.push((i, out));
            }
        }
        assert_eq!(fired_at.len(), 1, "exactly one signal");
        let (i, out) = &fired_at[0];
        assert_eq!(*i, 5, "at the 6th path, not the 5th");
        assert_eq!(out.len(), 1);
        let s = &out[0];
        assert_eq!(s.detector_name, DETECTOR_NAME);
        assert_eq!(s.source_ip.to_string(), "100.64.1.1/32");
        assert_eq!(ban_secs(s), 86_400);
        assert_eq!(s.severity, 130);
        assert!((s.confidence - 0.9).abs() < 1e-6);
        assert!(
            s.reason
                .starts_with("Scan: 6 distinct never-live paths in 600s (sequential test fast"),
            "{}",
            s.reason
        );
        assert!(s.reason.contains("/old"), "{}", s.reason);

        // The same path 50 times: one unit of evidence only.
        let d = mk(DistributedScanConfig::default());
        for i in 0..50 {
            assert!(d
                .process_multi(&req(
                    "100.64.1.2",
                    "/wp-admin/setup.php",
                    404,
                    UA,
                    at(i as f64)
                ))
                .is_empty());
        }
    }

    // 2.
    #[test]
    fn browsing_user_with_broken_links_is_not_signalled() {
        let d = mk(DistributedScanConfig::default());
        let mut t = 0.0;
        for i in 0..20 {
            t += 3.0;
            assert!(d
                .process_multi(&req(
                    "100.64.2.1",
                    &format!("/product/item-{i}"),
                    200,
                    UA,
                    at(t)
                ))
                .is_empty());
            if i == 7 || i == 13 {
                assert!(d
                    .process_multi(&req(
                        "100.64.2.1",
                        &format!("/old-promo-{i}"),
                        404,
                        UA,
                        at(t)
                    ))
                    .is_empty());
            }
        }
        assert_eq!(d.counters().signals_emitted, 0);
    }

    // 3.
    #[test]
    fn slow_single_source_scan_fires_through_the_slow_horizon() {
        let d = mk(DistributedScanConfig::default());
        let mut first = None;
        for i in 0..20 {
            let out = d.process_multi(&req(
                "100.64.3.1",
                &format!("/probe-{i}.bak"),
                404,
                UA,
                at(600.0 * i as f64),
            ));
            if let Some(s) = out.into_iter().next() {
                first = Some((i, s));
                break;
            }
        }
        let (i, s) = first.expect("slow scan must fire");
        // a = 1.609, leak per step 9.159 * 600 / 21600 = 0.254: score
        // 1.609 + n * 1.355 >= 9.159 at the 7th probe.
        assert_eq!(i, 6, "{}", s.reason);
        assert!(s.reason.contains("in 21600s"), "{}", s.reason);
        assert!(s.reason.contains("sequential test slow"), "{}", s.reason);

        let d = mk(DistributedScanConfig {
            slow_window_secs: 0,
            ..Default::default()
        });
        for i in 0..60 {
            assert!(d
                .process_multi(&req(
                    "100.64.3.1",
                    &format!("/probe-{i}.bak"),
                    404,
                    UA,
                    at(600.0 * i as f64),
                ))
                .is_empty());
        }
    }

    // 4.
    #[test]
    fn templates_collapse_ids_and_ignored_paths_never_count() {
        assert_eq!(path_template("/p/123"), "/p/#");
        assert_eq!(path_template("/p/456?x=1"), "/p/#");
        assert_eq!(path_template("/order/a1b2c3d4e5f6/"), "/order/#");
        assert_eq!(path_template("/Blog/My-Post"), "/Blog/My-Post");
        assert_eq!(path_template("//a//b/"), "/a/b");
        assert_eq!(path_template(""), "/");
        assert_eq!(path_template("/2024-12-13-x"), "/#");
        // File-like segments: the stem decides, the extension is kept.
        assert_eq!(path_template("/12345678.html"), "/#.html");
        assert_eq!(path_template("/item-20240101.html"), "/#.html");
        assert_eq!(path_template("/2024.zip"), "/#.zip");
        assert_eq!(path_template("/bak2017.tgz"), "/bak2017.tgz");
        assert_eq!(path_template("/c-100.tgz"), "/c-100.tgz");
        assert_eq!(path_template("/db-1234.sql"), "/db-1234.sql");
        assert_eq!(path_template("/app3.tar.gz2"), "/app3.tar.gz2");
        assert_ne!(path_template("/2024.zip"), path_template("/2024"));
        // Not an extension: no letter, too long, or an empty stem.
        assert_eq!(path_template("/v/1.2.3"), "/v/1.2.3");
        assert_eq!(path_template("/price/1234567.50"), "/price/#");
        assert_eq!(path_template("/.htaccess"), "/.htaccess");

        let d = mk(DistributedScanConfig::default());
        for i in 0..30 {
            assert!(d
                .process_multi(&req(
                    "100.64.4.1",
                    &format!("/p/{i}"),
                    404,
                    UA,
                    at(i as f64)
                ))
                .is_empty());
        }
        let ignored = [
            "/",
            "/robots.txt",
            "/favicon.ico",
            "/.well-known/security.txt",
            "/assets/app.JS",
            "/img/logo.png?v=3",
            "/sitemap_index.xml",
            "/blog/post-sitemap.xml",
            "/kontakt/info@shop.example.org",
            "/page/mailto:office",
            "/page/javascript:void(0)",
            "/page/www.example.org",
            "/page/https:/example.org/x",
            "/partner/shop.example.org",
            "/apple-touch-icon-120x120.png",
            "/llms.txt",
        ];
        let before = d.counters().observations;
        for (i, p) in ignored.iter().enumerate() {
            assert!(d
                .process_multi(&req("100.64.4.2", p, 404, UA, at(100.0 + i as f64)))
                .is_empty());
        }
        assert_eq!(
            d.counters().observations,
            before,
            "ignored paths are no observations"
        );
        // A path ending in a host-like suffix without another dot is a page.
        d.process_multi(&req(
            "100.64.4.2",
            "/cgi-bin/opac-search.pl",
            404,
            UA,
            at(200.0),
        ));
        assert_eq!(d.counters().observations, before + 1);
        assert_eq!(d.counters().signals_emitted, 0);
    }

    // 5.
    #[test]
    fn templates_seen_live_are_not_novel_for_two_generations() {
        let d = mk(DistributedScanConfig {
            live_memory_secs: 600,
            ..Default::default()
        });
        let obs = |d: &DistributedScanDetector| d.counters().observations;
        d.process_multi(&req("100.64.5.1", "/page", 200, UA, at(0.0)));
        assert_eq!(obs(&d), 1);
        d.process_multi(&req("100.64.5.2", "/page", 404, UA, at(10.0)));
        assert_eq!(obs(&d), 1, "dead response for a live template is skipped");
        // One rotation (300 s): still remembered in the previous generation.
        d.process_multi(&req("100.64.5.3", "/other", 200, UA, at(301.0)));
        d.process_multi(&req("100.64.5.2", "/page", 404, UA, at(302.0)));
        assert_eq!(obs(&d), 2);
        // Second rotation: forgotten, novel again.
        d.process_multi(&req("100.64.5.3", "/other", 200, UA, at(602.0)));
        d.process_multi(&req("100.64.5.2", "/page", 404, UA, at(603.0)));
        assert_eq!(obs(&d), 4);
        // Live memory is per vhost.
        let mut other = req("100.64.5.2", "/other", 404, UA, at(604.0));
        other
            .metadata
            .insert("vhost".into(), "other.example.org".into());
        d.process_multi(&other);
        assert_eq!(obs(&d), 5);
    }

    // 6.
    #[test]
    fn same_site_referer_is_exempt_but_self_referer_is_not() {
        let run = |trust: bool| {
            let d = mk(DistributedScanConfig {
                trust_same_site_referer: trust,
                ..Default::default()
            });
            d.process_multi(&with_ref(
                req("100.64.6.1", "/missing-1", 404, UA, at(0.0)),
                "https://www.shop.example.org/blog/article",
            ));
            d.process_multi(&with_ref(
                req("100.64.6.1", "/missing-3", 404, UA, at(1.0)),
                "http://SHOP.example.org:8080/",
            ));
            d.process_multi(&with_ref(
                req("100.64.6.1", "/missing-2?a=1", 404, UA, at(2.0)),
                "https://shop.example.org/missing-2",
            ));
            d.process_multi(&with_ref(
                req("100.64.6.1", "/missing-4", 404, UA, at(3.0)),
                "https://elsewhere.example.org/page",
            ));
            d.counters().observations
        };
        // The source never loaded the referring pages: a Referer alone is
        // attacker-controlled and proves nothing, all four count.
        assert_eq!(run(true), 4, "unverified same-site referers count");
        assert_eq!(run(false), 4);

        // The same source loaded the referring pages first (a visitor
        // clicking broken links): the first three such clicks are free at
        // the source level, later ones count (6 counted → fires at the 9th).
        let d = mk(DistributedScanConfig::default());
        d.process_multi(&req("100.64.6.1", "/blog/article", 200, UA, at(0.0)));
        d.process_multi(&req("100.64.6.1", "/", 200, UA, at(0.5)));
        let mut fired = None;
        for i in 0..12 {
            let r = if i % 2 == 0 {
                "https://www.shop.example.org/blog/article"
            } else {
                "http://SHOP.example.org:8080/"
            };
            let out = d.process_multi(&with_ref(
                req(
                    "100.64.6.1",
                    &format!("/missing-{i}"),
                    404,
                    UA,
                    at(1.0 + i as f64),
                ),
                r,
            ));
            if fired.is_none() && out.iter().any(|s| s.reason.starts_with("Scan:")) {
                fired = Some(i);
            }
        }
        assert_eq!(fired, Some(8), "3 exempt clicks, then 6 counted");
        assert_eq!(d.counters().referers_unverified, 0);
        // Another address presenting the same Referer did not load the page.
        d.process_multi(&with_ref(
            req("100.64.6.2", "/missing-1", 404, UA, at(30.0)),
            "https://shop.example.org/blog/article",
        ));
        assert_eq!(d.counters().referers_unverified, 1);
    }

    // Visitors who follow a broken link from a page they loaded are never
    // group participants, but a scan through rotating exits that fetch the
    // home page first and then present it as Referer is still stitched.
    #[test]
    fn page_fetch_plus_forged_referer_is_still_stitched() {
        let d = mk(DistributedScanConfig::default());
        let mut participant_bans = 0;
        for i in 0..20u32 {
            let ip = exit(i);
            d.process_multi(&req(&ip, "/", 200, UA, at(i as f64 * 2.0)));
            participant_bans += d
                .process_multi(&with_ref(
                    req(
                        &ip,
                        &format!("/backup-{i}.zip"),
                        404,
                        UA,
                        at(i as f64 * 2.0 + 0.5),
                    ),
                    "https://shop.example.org/",
                ))
                .len();
        }
        assert!(d.counters().keys_turned_hot > 0, "{:?}", d.counters());
        assert!(d.evaluate(at(41.0)).under_attack);
        assert_eq!(
            participant_bans, 0,
            "verified link followers are not banned as participants"
        );
    }

    // A scanner that sends `Referer: https://<site>/` with every probe is
    // not hidden: neither a single address nor a rotating egress.
    #[test]
    fn forged_same_site_referer_does_not_hide_a_scan() {
        let d = mk(DistributedScanConfig::default());
        let mut out = Vec::new();
        for i in 0..6 {
            out.extend(d.process_multi(&with_ref(
                req("100.64.6.9", &format!("/db-{i}.sql"), 404, UA, at(i as f64)),
                "https://shop.example.org/",
            )));
        }
        assert_eq!(out.len(), 1, "single source fires at the 6th probe");

        let d = mk(DistributedScanConfig::default());
        let mut n = 0;
        for i in 0..12u32 {
            n += d
                .process_multi(&with_ref(
                    req(&exit(i), &format!("/backup-{i}.zip"), 404, UA, at(i as f64)),
                    "https://shop.example.org/",
                ))
                .len();
        }
        assert!(d.counters().keys_turned_hot > 0);
        assert!(n >= 6, "participants signalled ({n})");
    }

    // 7.
    #[test]
    fn rotating_exits_fire_the_group_and_participants_are_signalled() {
        let d = mk(DistributedScanConfig {
            retro_batch: 2,
            ..Default::default()
        });
        let mut signals: Vec<(usize, DetectionSignal)> = Vec::new();
        for i in 0..12u32 {
            let out = d.process_multi(&req(
                &exit(i),
                &format!("/backup-{i}.zip"),
                404,
                UA,
                at(i as f64),
            ));
            signals.extend(out.into_iter().map(|s| (i as usize, s)));
        }
        // Score 6 × 1.609 − leak ≥ 9.159 at the 6th probe (index 5): the
        // trigger source is signalled at once …
        let first = signals.iter().map(|(i, _)| *i).min().unwrap();
        assert_eq!(first, 5);
        let at5: Vec<_> = signals.iter().filter(|(i, _)| *i == 5).collect();
        assert_eq!(at5.len(), 1);
        assert_eq!(at5[0].1.source_ip.to_string(), format!("{}/32", exit(5)));
        assert!(
            at5[0].1.reason.starts_with(
                "Distributed scan stitched across 6 sources / 6 networks on shop.example.org (UA \"Mozilla/5.0"
            ),
            "{}",
            at5[0].1.reason
        );
        assert!(at5[0]
            .1
            .reason
            .ends_with("this source requested 1, e.g. /backup-5.zip"));
        // … the five earlier ones are drained 2 per event afterwards, and
        // later sources are signalled on their first hit while hot.
        for i in 6..=7 {
            let n = signals.iter().filter(|(j, _)| *j == i).count();
            assert_eq!(n, 3, "2 retro + the new source at event {i}");
        }
        assert_eq!(signals.iter().filter(|(j, _)| *j == 8).count(), 2);
        let banned: HashSet<String> = signals
            .iter()
            .map(|(_, s)| s.source_ip.to_string())
            .collect();
        assert_eq!(banned.len(), 12, "every participant exactly once");
        assert_eq!(signals.len(), 12);
        for (_, s) in &signals {
            assert_eq!(ban_secs(s), 3600, "one path → participant_ban_secs");
            assert!((s.confidence - 0.85).abs() < 1e-6);
        }
        assert_eq!(d.counters().pending_retro, 0);

        // Sources with two paths in the key get the full ban.
        let d = mk(DistributedScanConfig::default());
        let mut t = 0.0;
        for i in 0..3u32 {
            for k in 0..2 {
                t += 1.0;
                assert!(d
                    .process_multi(&req(&exit(i), &format!("/b{i}-{k}.tar"), 404, UA, at(t)))
                    .is_empty());
            }
        }
        let out = d.process_multi(&req(&exit(3), "/b3.tar", 404, UA, at(t + 1.0)));
        assert_eq!(out.len(), 1, "4th source completes the minima");
        assert_eq!(ban_secs(&out[0]), 3600);
        let retro = d.process_multi(&req("100.64.200.1", "/", 200, UA, at(t + 2.0)));
        assert_eq!(retro.len(), 3);
        assert!(retro.iter().all(|s| ban_secs(s) == 86_400));
        assert!(retro[0].reason.contains("this source requested 2"));
    }

    // 8.
    #[test]
    fn rotation_inside_one_network_does_not_fire_the_group() {
        let d = mk(DistributedScanConfig::default());
        for i in 0..10u32 {
            assert!(d
                .process_multi(&req(
                    &format!("100.64.8.{}", i + 1),
                    &format!("/dump-{i}.sql"),
                    404,
                    UA,
                    at(i as f64),
                ))
                .is_empty());
        }
        assert_eq!(d.counters().keys_turned_hot, 0);
    }

    // 9.
    #[test]
    fn popular_user_agent_with_live_first_contacts_does_not_fire() {
        let d = mk(DistributedScanConfig::default());
        let mut t = 0.0;
        let mut dead = 0u32;
        for i in 0..40u32 {
            t += 1.0;
            d.process_multi(&req(
                &exit(i),
                &format!("/category/c{}", i % 7),
                200,
                UA,
                at(t),
            ));
            if i % 7 == 6 && dead < 6 {
                t += 1.0;
                assert!(d
                    .process_multi(&req(
                        &exit(100 + dead),
                        &format!("/gone-{dead}"),
                        404,
                        UA,
                        at(t)
                    ))
                    .is_empty());
                dead += 1;
            }
        }
        assert_eq!(dead, 5);
        // The 6th one-shot dead source at the end.
        assert!(d
            .process_multi(&req(&exit(150), "/gone-5", 404, UA, at(t + 1.0)))
            .is_empty());
        assert_eq!(d.counters().keys_turned_hot, 0);
        assert_eq!(d.counters().signals_emitted, 0);
    }

    // 10.
    #[test]
    fn source_with_a_live_first_contact_is_never_a_participant() {
        let d = mk(DistributedScanConfig {
            retro_batch: 100,
            ..Default::default()
        });
        // A real visitor browses with the scanner's UA, then hits a dead link.
        d.process_multi(&req("100.64.10.1", "/shop/item", 200, UA, at(0.0)));
        d.process_multi(&req("100.64.10.1", "/missing-a", 404, UA, at(0.5)));
        let mut banned = HashSet::new();
        for i in 0..10u32 {
            for s in d.process_multi(&req(
                &exit(i),
                &format!("/x-{i}"),
                404,
                UA,
                at(1.0 + i as f64),
            )) {
                banned.insert(s.source_ip.addr());
            }
        }
        // While hot the visitor's next dead request is still not signalled.
        for s in d.process_multi(&req("100.64.10.1", "/missing-b", 404, UA, at(20.0))) {
            banned.insert(s.source_ip.addr());
        }
        for s in d.process_multi(&req("100.64.200.1", "/", 200, UA, at(21.0))) {
            banned.insert(s.source_ip.addr());
        }
        assert!(d.counters().keys_turned_hot >= 1);
        assert!(!banned.contains(&"100.64.10.1".parse::<IpAddr>().unwrap()));
        assert_eq!(banned.len(), 10);
    }

    // 11.
    #[test]
    fn vhost_level_only_raises_the_state() {
        let d = mk(DistributedScanConfig {
            hot_secs: 600,
            ..Default::default()
        });
        for i in 0..14u32 {
            let ua =
                format!("Mozilla/5.0 (Windows NT 10.0; rv:{i}.0) Gecko/20100101 Firefox/{i}.0");
            assert!(d
                .process_multi(&req(
                    &exit(i),
                    &format!("/conf-{i}.old"),
                    404,
                    &ua,
                    at(i as f64)
                ))
                .is_empty());
        }
        let st = d.evaluate(at(14.0));
        assert!(st.under_attack);
        assert_eq!(st.hot_vhosts, 1);
        assert_eq!(st.hot_groups, 0);
        match &st.transition {
            Some(ScanTransition::On { hottest }) => {
                assert_eq!(hottest.level, ScanLevel::Vhost);
                assert_eq!(hottest.vhost, SHOP);
                assert!(hottest.sources >= 8 && hottest.networks >= 6 && hottest.paths >= 10);
                assert!(!hottest.samples.is_empty() && hottest.samples.len() <= 5);
                assert!(hottest.to_string().starts_with("vhost shop.example.org:"));
            }
            other => panic!("expected On, got {other:?}"),
        }
        assert_eq!(d.evaluate(at(15.0)).transition, None);
        assert_eq!(d.counters().signals_emitted, 0, "vhost level never signals");
        // Last dead request at 13 s → hot until 613 s.
        assert!(d.evaluate(at(600.0)).under_attack);
        let st = d.evaluate(at(614.0));
        assert!(!st.under_attack);
        assert!(matches!(st.transition, Some(ScanTransition::Off { .. })));
    }

    // 12.
    #[test]
    fn whitelisted_declared_bots_and_ignored_uas_are_no_observations() {
        let wl = SharedWhitelist::new();
        let mut mgr = crate::whitelist::WhitelistManager::new();
        mgr.add("100.64.50.0/24".parse().unwrap());
        wl.publish(&mgr);
        let d = DistributedScanDetector::with_config_and_whitelist(
            DistributedScanConfig::default(),
            wl,
        )
        .unwrap();
        for i in 0..20 {
            d.process_multi(&req(
                "100.64.50.9",
                &format!("/a-{i}"),
                404,
                UA,
                at(i as f64),
            ));
            d.process_multi(&req(
                "100.64.51.9",
                &format!("/b-{i}"),
                404,
                "Mozilla/5.0 (compatible; ExampleBot/7.0; +https://bot.example.org/)",
                at(i as f64),
            ));
            d.process_multi(&req(
                "100.64.52.9",
                &format!("/c-{i}"),
                404,
                "Mozilla/5.0 (compatible; Googlebot/2.1)",
                at(i as f64),
            ));
        }
        let c = d.counters();
        assert_eq!(c.events, 60);
        // Whitelisted and ASN-exempt crawlers are skipped; a self-declared
        // crawler (info URL in the User-Agent) is observed at the source
        // level: the URL is spoofable and must not hide a scan.
        assert_eq!(c.observations, 20);
        assert_eq!(c.source_signals, 1);
        assert_eq!(c.group_signals, 0);
        assert_eq!(c.keys_turned_hot, 0);

        // ignore_declared_bots: false counts the crawler.
        let d = mk(DistributedScanConfig {
            ignore_declared_bots: false,
            ..Default::default()
        });
        d.process_multi(&req(
            "100.64.51.9",
            "/b",
            404,
            "Bot/1 (+http://bot.example.org)",
            at(0.0),
        ));
        assert_eq!(d.counters().observations, 1);
    }

    // A self-declared crawler fetching stale links from its own few
    // networks does not fire the group; the same User-Agent spread over a
    // rotating egress (one address per network) does.
    #[test]
    fn declared_bot_group_needs_a_rotating_egress() {
        const BOT: &str = "Mozilla/5.0 (compatible; ExampleBot/7.0; +https://bot.example.org/)";
        let d = mk(DistributedScanConfig::default());
        // 40 crawler addresses in 4 /24 networks, one stale path each.
        for i in 0..40u32 {
            d.process_multi(&req(
                &format!("100.64.{}.{}", 60 + i % 4, 10 + i),
                &format!("/old-article-{i}"),
                404,
                BOT,
                at(i as f64),
            ));
        }
        let c = d.counters();
        assert_eq!(c.keys_turned_hot, 0, "{c:?}");
        assert_eq!(c.signals_emitted, 0);

        let d = mk(DistributedScanConfig::default());
        let mut first = None;
        for i in 0..20u32 {
            let out = d.process_multi(&req(
                &exit(i),
                &format!("/backup-{i}.zip"),
                404,
                BOT,
                at(i as f64),
            ));
            if first.is_none() && !out.is_empty() {
                first = Some(i);
            }
        }
        assert_eq!(first, Some(9), "fires with the 10th network");
        assert_eq!(
            d.counters().keys_turned_hot,
            1,
            "group only, never the vhost"
        );
        assert!(!d.evaluate(at(20.0)).under_attack || d.counters().hot_keys == 1);
    }

    // A decoy scan that spends its group's budget leaves the budget of
    // another group and of the source level untouched.
    #[test]
    fn decoy_scan_cannot_spend_another_scans_budget() {
        let d = mk(DistributedScanConfig {
            max_signals_per_hour: 5,
            ..Default::default()
        });
        let mut decoy = 0;
        for i in 0..40u32 {
            decoy += d
                .process_multi(&req(
                    &exit(i),
                    &format!("/d-{i}"),
                    404,
                    "decoy/1",
                    at(i as f64),
                ))
                .len();
        }
        assert_eq!(decoy, 5);
        let mut real = 0;
        for i in 0..20u32 {
            real += d
                .process_multi(&req(
                    &exit(100 + i),
                    &format!("/r-{i}.tar"),
                    404,
                    UA,
                    at(50.0 + i as f64),
                ))
                .len();
        }
        assert_eq!(real, 5, "the real scan has its own budget");
        let mut single = Vec::new();
        for k in 0..6 {
            single.extend(d.process_multi(&req(
                "100.64.13.1",
                &format!("/h-{k}"),
                404,
                "x",
                at(80.0 + k as f64),
            )));
        }
        assert_eq!(single.len(), 1, "source level has its own budget");

        // The total budget bounds everything together.
        let d = mk(DistributedScanConfig {
            max_signals_per_hour: 5,
            max_total_signals_per_hour: 7,
            ..Default::default()
        });
        let mut n = 0;
        for g in 0..3u32 {
            for i in 0..20u32 {
                n += d
                    .process_multi(&req(
                        &exit(g * 100 + i),
                        &format!("/t{g}-{i}"),
                        404,
                        &format!("agent-{g}"),
                        at((g * 30 + i) as f64),
                    ))
                    .len();
            }
        }
        assert_eq!(n, 7);
    }

    // A flood of random User-Agents filling the key map must not lock a
    // real campaign's key out: cold low-score keys are evicted.
    #[test]
    fn key_flood_does_not_lock_out_a_real_scan() {
        let d = mk(DistributedScanConfig {
            max_keys: 50,
            max_sources: 2000,
            ..Default::default()
        });
        let mut real = 0;
        let mut j = 0u32;
        for i in 0..3000u32 {
            let t = i as f64 * 0.05;
            let ua = format!("junk-{i}");
            for k in 0..2 {
                d.process_multi(&req(&exit(i), &format!("/j{i}-{k}"), 404, &ua, at(t)));
            }
            if i % 10 == 0 && i >= 1000 {
                real += d
                    .process_multi(&req(
                        &exit(5000 + j),
                        &format!("/real-{j}.zip"),
                        404,
                        "real-scanner/1",
                        at(t + 0.01),
                    ))
                    .iter()
                    .filter(|s| s.reason.contains("real-scanner"))
                    .count();
                j += 1;
            }
        }
        let c = d.counters();
        assert!(c.evicted > 0, "{c:?}");
        assert!(c.tracked_keys <= 50, "{c:?}");
        assert!(
            real >= 100,
            "real scan participants signalled: {real}, {c:?}"
        );
    }

    // 13.
    #[test]
    fn signal_budget_drops_and_counts_and_full_source_map_fails_open() {
        let d = mk(DistributedScanConfig {
            max_signals_per_hour: 3,
            ..Default::default()
        });
        let mut n = 0;
        for i in 0..20u32 {
            n += d
                .process_multi(&req(&exit(i), &format!("/f-{i}"), 404, UA, at(i as f64)))
                .len();
        }
        let c = d.counters();
        assert_eq!(n, 3);
        assert_eq!(c.signals_emitted, 3);
        // 20 participants (trigger at #6 + 5 retro + 14 later ones) − 3.
        assert_eq!(c.signals_suppressed, 17);
        // An hour later the budget is free again: a single-source scan is
        // signalled.
        let mut out = Vec::new();
        for k in 0..6 {
            out.extend(d.process_multi(&req(
                "100.64.13.1",
                &format!("/h-{k}"),
                404,
                "x",
                at(3700.0 + k as f64),
            )));
        }
        assert_eq!(out.len(), 1);
        assert_eq!(d.counters().signals_emitted, 4);

        let d = mk(DistributedScanConfig {
            max_sources: 10,
            group_min_sources: 0,
            vhost_min_sources: 0,
            ..Default::default()
        });
        for i in 0..1000u32 {
            for k in 0..6 {
                d.process_multi(&req(&exit(i), &format!("/s{k}"), 404, UA, at(i as f64)));
            }
        }
        let c = d.counters();
        assert!(c.tracked_sources <= 10, "{c:?}");
        assert!(c.source_signals >= 10);
    }

    // 14.
    #[test]
    fn ipv6_addresses_of_one_prefix_are_one_source() {
        let d = mk(DistributedScanConfig::default());
        let mut out = Vec::new();
        for i in 1..=6u32 {
            out.extend(d.process_multi(&req(
                &format!("fd00:64:1:2::{i:x}"),
                &format!("/v6-{i}"),
                404,
                UA,
                at(i as f64),
            )));
        }
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].source_ip.to_string(), "fd00:64:1:2::/64");
        assert!(out[0].reason.starts_with("Scan: 6 distinct"));
    }

    // 15.
    #[test]
    fn artex_like_rotating_scan_is_mostly_blocked() {
        let d = mk(DistributedScanConfig::default());
        let pool = 120u32;
        let mut signalled: HashSet<IpNet> = HashSet::new();
        let mut hot_at = None;
        let mut blocked = 0usize;
        let mut t = 0.0;
        for i in 0..300u32 {
            if i > 0 {
                t += if i % 10 == 0 { 28.0 } else { 1.0 };
            }
            let ip = exit(i % pool);
            let src: IpNet = source_key(ip.parse().unwrap(), 64);
            if signalled.contains(&src) {
                blocked += 1;
            }
            for s in d.process_multi(&req(&ip, &format!("/archive-{i}.rar"), 404, UA, at(t))) {
                signalled.insert(s.source_ip);
            }
            if hot_at.is_none() && d.counters().keys_turned_hot > 0 {
                hot_at = Some(i);
            }
        }
        let hot_at = hot_at.expect("group must turn hot");
        eprintln!(
            "ARTEX-like trace: hot at probe {}, {} of 300 probes from already signalled sources, {} sources signalled",
            hot_at + 1,
            blocked,
            signalled.len()
        );
        assert!(
            hot_at < 10,
            "hot within the first 10 probes (at {})",
            hot_at + 1
        );
        assert!(blocked * 100 >= 55 * 300, "blocked {blocked} of 300");
        assert_eq!(signalled.len(), pool as usize);
        let c = d.counters();
        assert_eq!(c.signals_suppressed, 0);
        assert!(d.evaluate(at(t)).under_attack);
    }

    #[test]
    fn non_http_and_incomplete_events_are_ignored() {
        let d = mk(DistributedScanConfig::default());
        let mut ev = req("100.64.9.1", "/x", 404, UA, at(0.0));
        ev.event_type = EventType::AuthFailure;
        assert!(d.process_multi(&ev).is_empty());
        let mut ev = req("100.64.9.1", "/x", 404, UA, at(0.0));
        ev.metadata.insert("status_code".into(), "abc".into());
        d.process_multi(&ev);
        let mut ev = req("100.64.9.1", "/x", 404, UA, at(0.0));
        ev.metadata.remove("path");
        d.process_multi(&ev);
        // 301 / 500 are neither live nor dead.
        d.process_multi(&req("100.64.9.1", "/y", 301, UA, at(0.0)));
        d.process_multi(&req("100.64.9.1", "/z", 500, UA, at(0.0)));
        assert_eq!(d.counters().observations, 0);
    }

    #[test]
    fn config_validation_rejects_bad_values() {
        let ok = DistributedScanConfig::default();
        assert!(ok.validate().is_ok());
        for bad in [
            DistributedScanConfig {
                p_dead_benign: 0.8,
                ..ok.clone()
            },
            DistributedScanConfig {
                p_dead_scan: 1.0,
                ..ok.clone()
            },
            DistributedScanConfig {
                false_positive_rate: 0.0,
                ..ok.clone()
            },
            DistributedScanConfig {
                miss_rate: 1.5,
                ..ok.clone()
            },
            DistributedScanConfig {
                false_positive_rate: 0.6,
                miss_rate: 0.5,
                ..ok.clone()
            },
            DistributedScanConfig {
                slow_window_secs: 600,
                ..ok.clone()
            },
            DistributedScanConfig {
                window_secs: 0,
                ..ok.clone()
            },
            DistributedScanConfig {
                dead_statuses: vec![404, 302],
                ..ok.clone()
            },
            DistributedScanConfig {
                dead_statuses: vec![],
                ..ok.clone()
            },
            DistributedScanConfig {
                ipv6_prefix: 32,
                ..ok.clone()
            },
            DistributedScanConfig {
                participant_min_paths: 0,
                ..ok.clone()
            },
            DistributedScanConfig {
                source_min_paths: 65,
                ..ok.clone()
            },
            DistributedScanConfig {
                max_keys: 0,
                ..ok.clone()
            },
        ] {
            assert!(bad.validate().is_err(), "{bad:?}");
            assert!(DistributedScanDetector::with_config_and_whitelist(
                bad,
                SharedWhitelist::new()
            )
            .is_err());
        }
        let c: DistributedScanConfig =
            serde_json::from_value(serde_json::json!({"window_secs": 300})).unwrap();
        assert_eq!(c.window_secs, 300);
        assert_eq!(c.slow_window_secs, 21_600);
        assert!(
            serde_json::from_value::<DistributedScanConfig>(serde_json::json!({"nope": 1}))
                .is_err()
        );
    }

    #[test]
    fn reasons_sanitise_attacker_controlled_text() {
        let d = mk(DistributedScanConfig::default());
        let long = format!("/{}\u{1b}[31m", "a".repeat(200));
        let mut out = Vec::new();
        for i in 0..6 {
            out.extend(d.process_multi(&req(
                "100.64.11.1",
                &format!("{long}{i}"),
                404,
                UA,
                at(i as f64),
            )));
        }
        assert_eq!(out.len(), 1);
        assert!(!out[0].reason.chars().any(|c| c.is_control()));
        assert!(!out[0].reason.contains(&"a".repeat(81)));
    }

    #[test]
    fn group_level_can_be_disabled_and_memory_stays_bounded() {
        let d = mk(DistributedScanConfig {
            group_min_sources: 0,
            vhost_min_sources: 0,
            ..Default::default()
        });
        for i in 0..20u32 {
            assert!(d
                .process_multi(&req(&exit(i), &format!("/g-{i}"), 404, UA, at(i as f64)))
                .is_empty());
        }
        assert_eq!(d.counters().tracked_keys, 0);

        let d = mk(DistributedScanConfig {
            max_keys: 50,
            max_sources: 100,
            max_sources_per_key: 16,
            ..Default::default()
        });
        for i in 0..3000u32 {
            let ua = format!("random-agent-{i}");
            d.process_multi(&req(
                &exit(i),
                &format!("/r-{i}"),
                404,
                &ua,
                at(i as f64 * 0.01),
            ));
        }
        let c = d.counters();
        assert!(c.tracked_keys <= 50, "{c:?}");
        assert!(c.tracked_sources <= 100, "{c:?}");
        let inner = d.inner.lock().unwrap();
        assert!(inner.keys.values().all(|k| k.entries.len() <= 16));
        assert!(inner.total_entries <= 200);
    }

    // A finished episode does not lend its evidence to the next one: hours
    // after a scan, a burst of unrelated dead first contacts on the same
    // User-Agent (one broken link, many visitors) must not re-ignite the
    // group through the scan's old entries in the slow horizon.
    #[test]
    fn finished_episode_does_not_lend_its_evidence() {
        let d = mk(DistributedScanConfig::default());
        for i in 0..20u32 {
            d.process_multi(&req(
                &exit(i),
                &format!("/s-{i}.zip"),
                404,
                UA,
                at(i as f64),
            ));
        }
        assert!(hot_until_of(&d, ScanLevel::Group).is_some());

        // 2 h later (hot period over at 3619 s, scan still inside the 6 h
        // slow horizon): 8 new visitors follow the same dead link.
        let mut late = Vec::new();
        for k in 0..8u32 {
            late.extend(d.process_multi(&req(
                &exit(300 + k),
                "/promo-old",
                404,
                UA,
                at(7200.0 + k as f64),
            )));
        }
        assert!(late.is_empty(), "one dead link is not a scan: {late:?}");
        assert_eq!(hot_until_of(&d, ScanLevel::Group), None);
        assert!(!d.evaluate(at(7210.0)).under_attack);

        // A new scan (fresh sources, networks and paths) fires again, and
        // signals its own participants only: neither the visitors of the
        // dead link an hour ago nor the first scan's exits.
        let fresh: HashSet<IpNet> = (0..6u32)
            .map(|k| format!("{}/32", exit(400 + k)).parse().unwrap())
            .collect();
        let mut signalled = HashSet::new();
        for k in 0..6u32 {
            for s in d.process_multi(&req(
                &exit(400 + k),
                &format!("/n-{k}.sql"),
                404,
                UA,
                at(10_800.0 + k as f64),
            )) {
                signalled.insert(s.source_ip);
            }
        }
        for _ in 0..10 {
            for s in d.process_multi(&req("100.127.0.9", "/", 200, "curl/8", at(10_806.0))) {
                signalled.insert(s.source_ip);
            }
        }
        assert_eq!(signalled, fresh);
        assert!(hot_until_of(&d, ScanLevel::Group).is_some());
    }

    fn hot_until_of(d: &DistributedScanDetector, level: ScanLevel) -> Option<f64> {
        let inner = d.inner.lock().unwrap();
        inner
            .keys
            .values()
            .find(|k| k.level == level)
            .and_then(|k| k.hot_until)
    }

    // (a) Only a dead observation that satisfies the firing condition again
    // extends the hot period.
    #[test]
    fn sparse_dead_requests_do_not_keep_a_key_hot() {
        // Fast horizon only: the sparse requests (one per 15 min) can never
        // reach h again, so the state ends hot_secs after the scan.
        let d = mk(DistributedScanConfig {
            slow_window_secs: 0,
            ..Default::default()
        });
        for i in 0..20u32 {
            d.process_multi(&req(
                &exit(i),
                &format!("/s-{i}.zip"),
                404,
                UA,
                at(i as f64),
            ));
        }
        // Last scan probe at 19 s re-fired (score >= h, minima held).
        assert_eq!(
            hot_until_of(&d, ScanLevel::Group),
            Some(secs(at(19.0 + 3600.0)))
        );
        // Sparse unrelated dead links every 15 min (919, 1819, 2719, 3619,
        // 4519 … s): the state stays on until 3619 s and never longer.
        let mut signalled_late = Vec::new();
        let mut offs = 0;
        let mut t = 19.0;
        for k in 0..8u32 {
            t += 900.0;
            let out = d.process_multi(&req(
                &exit(500 + k),
                &format!("/old-link-{k}"),
                404,
                UA,
                at(t),
            ));
            assert!(hot_until_of(&d, ScanLevel::Group).unwrap_or(0.0) <= secs(at(3619.0)));
            let st = d.evaluate(at(t));
            assert_eq!(st.under_attack, t <= 3619.0, "at {t}");
            if matches!(st.transition, Some(ScanTransition::Off { .. })) {
                offs += 1;
            }
            if t > 3619.0 {
                signalled_late.extend(out);
            }
        }
        assert_eq!(offs, 1);
        assert!(
            signalled_late.is_empty(),
            "no first-time source signalled after the state ended"
        );

        // With the slow horizon the result is the same: once the hot period
        // has ended, the scan's sources no longer count towards the minima
        // (episode boundary), so the sparse requests cannot re-fire the key.
        let d = mk(DistributedScanConfig::default());
        for i in 0..20u32 {
            d.process_multi(&req(
                &exit(i),
                &format!("/s-{i}.zip"),
                404,
                UA,
                at(i as f64),
            ));
        }
        let mut t = 19.0;
        let mut went_off = None;
        let mut after_off = Vec::new();
        for k in 0..12u32 {
            t += 3.0 * 3600.0;
            let out = d.process_multi(&req(
                &exit(600 + k),
                &format!("/old-link-{k}"),
                404,
                UA,
                at(t),
            ));
            if went_off.is_some() {
                after_off.extend(out);
            }
            let st = d.evaluate(at(t + 3601.0));
            assert!(!st.under_attack, "slow re-fires never raise the state");
            if went_off.is_none() && st.hot_groups == 0 {
                went_off = Some(t);
            }
        }
        let off = went_off.expect("state must end");
        assert!(off <= 19.0 + 21_600.0 + 3.0 * 3600.0, "off after {off}");
        assert!(after_off.is_empty(), "{after_off:?}");
    }

    // (b) CUSUM cap.
    #[test]
    fn scores_are_capped_and_cool_down_within_one_horizon() {
        let d = mk(DistributedScanConfig::default());
        let (_, _, h) = d.test_parameters();
        let mut t = 0.0;
        for i in 0..300u32 {
            if i > 0 {
                t += if i % 10 == 0 { 28.0 } else { 1.0 };
            }
            d.process_multi(&req(
                &exit(i % 120),
                &format!("/archive-{i}.rar"),
                404,
                UA,
                at(t),
            ));
            // A single-source scan alongside.
            d.process_multi(&req(
                "100.64.99.1",
                &format!("/old-site-{i}.rar"),
                404,
                "solo/1.0",
                at(t),
            ));
            let inner = d.inner.lock().unwrap();
            for k in inner.keys.values() {
                assert!(k.scores.fast <= 2.0 * h + 1e-9 && k.scores.slow <= 2.0 * h + 1e-9);
            }
            for s in inner.sources.values() {
                assert!(s.scores.fast <= 2.0 * h + 1e-9 && s.scores.slow <= 2.0 * h + 1e-9);
            }
        }
        let p = &d.p;
        let inner = d.inner.lock().unwrap();
        let group = inner
            .keys
            .values()
            .find(|k| k.level == ScanLevel::Group && &*k.ua == UA)
            .unwrap();
        let solo = &inner.sources[&"100.64.99.1/32".parse::<IpNet>().unwrap()];
        for sc in [group.scores, solo.scores] {
            let mut fast = sc;
            fast.decay(secs(at(t + 601.0)), p);
            assert!(fast.fast < h, "fast below h one window after the scan");
            let mut slow = sc;
            slow.decay(secs(at(t + 21_601.0)), p);
            assert!(slow.slow < h, "slow below h one slow window after the scan");
        }
        drop(inner);
        // No re-fire without new evidence: cold hot_secs after the last probe.
        assert!(!d.evaluate(at(t + 3601.0)).under_attack);
    }

    // (c) More participants than max_sources_per_key.
    #[test]
    fn large_one_shot_campaign_keeps_the_key_hot() {
        let d = mk(DistributedScanConfig {
            max_sources_per_key: 16,
            hot_secs: 120,
            ..Default::default()
        });
        let mut banned = HashSet::new();
        let mut t = 0.0;
        for i in 0..400u32 {
            t = i as f64 * 2.0;
            for s in d.process_multi(&req(&exit(i), &format!("/backup-{i}.tgz"), 404, UA, at(t))) {
                banned.insert(s.source_ip);
            }
            if i > 10 {
                assert!(d.evaluate(at(t)).under_attack, "hot at probe {i}");
            }
        }
        assert_eq!(
            hot_until_of(&d, ScanLevel::Group),
            Some(secs(at(t + 120.0)))
        );
        assert_eq!(banned.len(), 400);
        let inner = d.inner.lock().unwrap();
        assert!(inner.keys.values().all(|k| k.entries.len() <= 16));
    }

    // (d) Conservative mode.
    #[test]
    fn participant_ban_zero_signals_only_repeat_participants() {
        let cfg = DistributedScanConfig {
            participant_ban_secs: 0,
            ..Default::default()
        };
        assert!(cfg.validate().is_ok());
        let d = mk(cfg);
        // exit(0) probes twice before the trigger: queued as retro (full ban).
        d.process_multi(&req(&exit(0), "/d-0a", 404, UA, at(0.0)));
        let mut all = Vec::new();
        for i in 0..12u32 {
            all.extend(d.process_multi(&req(
                &exit(i),
                &format!("/d-{i}"),
                404,
                UA,
                at(1.0 + i as f64),
            )));
        }
        assert!(d.counters().keys_turned_hot >= 1);
        assert_eq!(all.len(), 1, "only the two-path participant: {all:?}");
        assert_eq!(all[0].source_ip.to_string(), format!("{}/32", exit(0)));
        assert_eq!(ban_secs(&all[0]), 86_400);
        // A one-path participant's second distinct path while hot.
        let out = d.process_multi(&req(&exit(5), "/d-5b", 404, UA, at(20.0)));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].source_ip.to_string(), format!("{}/32", exit(5)));
        assert_eq!(ban_secs(&out[0]), 86_400);
        assert!(out[0].reason.contains("this source requested 2"));
        // Never twice; repeated path is no new evidence for anyone else.
        assert!(d
            .process_multi(&req(&exit(5), "/d-5c", 404, UA, at(21.0)))
            .is_empty());
        assert!(d
            .process_multi(&req(&exit(6), "/d-6", 404, UA, at(22.0)))
            .is_empty());
    }

    // Correction 5: protocol noise is never an observation.
    #[test]
    fn non_origin_form_targets_are_never_observations() {
        let d = mk(DistributedScanConfig::default());
        let junk = [
            "-",
            "*",
            "example.org:443",
            "\x16\x03\x01\x02\x00\x01\x00\x01\u{fc}\x03\x03",
            "\\x16\\x03\\x01",
        ];
        for i in 0..10u32 {
            for (k, p) in junk.iter().enumerate() {
                d.process_multi(&req(&exit(i), p, 400, "", at(i as f64 * 5.0 + k as f64)));
            }
        }
        let c = d.counters();
        assert_eq!(c.events, 50);
        assert_eq!(c.observations, 0);
        assert_eq!(c.tracked_keys, 0);
        assert_eq!(c.keys_turned_hot, 0);
        assert!(!d.evaluate(at(60.0)).under_attack);
        // Absolute-form targets are reduced to their path and do count.
        d.process_multi(&req(
            &exit(0),
            "http://shop.example.org/x.bak",
            404,
            "",
            at(61.0),
        ));
        assert_eq!(d.counters().observations, 1);
    }

    /// One new source with a new path every 20 minutes.
    fn slow_rotation(d: &DistributedScanDetector, n: u32) -> (Vec<DetectionSignal>, f64) {
        let mut out = Vec::new();
        let mut t = 0.0;
        for i in 0..n {
            t = 1200.0 * i as f64;
            out.extend(d.process_multi(&req(
                &exit(i),
                &format!("/slow-{i}.sql.gz"),
                404,
                UA,
                at(t),
            )));
        }
        // Drain the retro queue.
        out.extend(d.process_multi(&req("100.64.200.1", "/", 200, UA, at(t + 1.0))));
        (out, t)
    }

    // Correction 6 (a): a slow-horizon group signals but does not raise the state.
    #[test]
    fn slow_group_turns_hot_and_signals_without_raising_the_state() {
        let d = mk(DistributedScanConfig::default());
        // Slow score 1.609 + n * (1.609 − 0.509) >= 9.159 at the 8th probe.
        let (out, t) = slow_rotation(&d, 8);
        // Probes 20 min apart: only the trigger source is recent (inside
        // the fast window); older single-path exits are not banned.
        assert_eq!(out.len(), 1, "{out:?}");
        assert_eq!(out[0].source_ip.to_string(), format!("{}/32", exit(7)));
        assert!(out[0].reason.contains("in 21600s"), "{out:?}");
        let st = d.evaluate(at(t + 2.0));
        assert!(!st.under_attack);
        assert_eq!(st.hot_groups, 1);
        assert_eq!(st.hot_vhosts, 0);
        assert_eq!(st.alarm_keys, 0);
        assert_eq!(st.transition, None);
        let c = d.counters();
        assert_eq!((c.keys_turned_hot, c.quiet_keys_turned_hot), (1, 1));
        let quiet = d.hottest_quiet_key(at(t + 2.0)).expect("quiet hot key");
        assert_eq!(quiet.level, ScanLevel::Group);
        assert_eq!(quiet.horizon_secs, 21_600);
        assert_eq!(quiet.participants, 8);

        let d = mk(DistributedScanConfig {
            state_on_slow: true,
            ..Default::default()
        });
        let (out, t) = slow_rotation(&d, 8);
        assert_eq!(out.len(), 1);
        let st = d.evaluate(at(t + 2.0));
        assert!(st.under_attack);
        assert_eq!((st.hot_groups, st.alarm_keys), (1, 1));
        assert!(matches!(st.transition, Some(ScanTransition::On { .. })));
        assert_eq!(d.counters().quiet_keys_turned_hot, 0);
        assert!(d.hottest_quiet_key(at(t + 2.0)).is_none());
    }

    // Correction 6 (b): the state follows fast (re-)fires only.
    #[test]
    fn state_ends_hot_secs_after_the_last_fast_refire() {
        let d = mk(DistributedScanConfig::default());
        for i in 0..20u32 {
            d.process_multi(&req(
                &exit(i),
                &format!("/burst-{i}.zip"),
                404,
                UA,
                at(i as f64),
            ));
        }
        let st = d.evaluate(at(19.0));
        assert!(st.under_attack);
        match &st.transition {
            Some(ScanTransition::On { hottest }) => assert_eq!(hottest.horizon_secs, 600),
            other => panic!("expected On, got {other:?}"),
        }
        // Then one new probe every 20 minutes: slow re-fires keep the group
        // hot, the fast horizon never fires again (last fast re-fire: 19 s).
        let mut offs = 0;
        let mut t = 19.0;
        for k in 0..8u32 {
            t += 1200.0;
            d.process_multi(&req(
                &exit(100 + k),
                &format!("/tail-{k}.zip"),
                404,
                UA,
                at(t),
            ));
            let st = d.evaluate(at(t));
            assert_eq!(st.under_attack, t <= 19.0 + 3600.0, "at {t}");
            assert_eq!(st.hot_groups, 1, "slow re-fires keep the group hot at {t}");
            if matches!(st.transition, Some(ScanTransition::Off { .. })) {
                offs += 1;
            }
        }
        assert_eq!(offs, 1);
        assert!(d.hottest_quiet_key(at(t)).is_some());
    }

    // Correction 7: retro signals only for recent participants and
    // multi-path probers.
    #[test]
    fn slow_fire_retro_bans_only_recent_or_multi_path_participants() {
        let d = mk(DistributedScanConfig::default());
        let mut fire = None;
        let mut out = Vec::new();
        for i in 0..20u32 {
            let t = 600.0 * i as f64;
            out.extend(d.process_multi(&req(
                &exit(i),
                &format!("/slow-{i}.tar.gz"),
                404,
                UA,
                at(t),
            )));
            if i == 1 {
                // exit(1) probes a second path right away: a multi-path prober.
                out.extend(d.process_multi(&req(
                    &exit(1),
                    "/slow-1b.tar.gz",
                    404,
                    UA,
                    at(t + 1.0),
                )));
            }
            if !out.is_empty() {
                fire = Some((i, t));
                break;
            }
        }
        let (i, t) = fire.expect("slow fire");
        assert!(i >= 4, "fired at probe {i}");
        // Drain the retro queue.
        out.extend(d.process_multi(&req("100.64.200.1", "/", 200, UA, at(t + 1.0))));
        let by_ip: Map<String, u64> = out
            .iter()
            .map(|s| (s.source_ip.addr().to_string(), ban_secs(s)))
            .collect();
        assert!(
            out.iter().all(|s| s.reason.contains("in 21600s")),
            "{out:?}"
        );
        let mut want = Map::new();
        want.insert(exit(i), 3600); // the trigger
        want.insert(exit(i - 1), 3600); // 600 s ago: inside the fast window
        want.insert(exit(1), 86_400); // two distinct paths
        assert_eq!(by_ip, want, "fired at probe {i}");
        // Older single-path exits stay unsignalled; a re-fire does not queue
        // anyone twice.
        let more = d.process_multi(&req(&exit(50), "/slow-50.tar.gz", 404, UA, at(t + 600.0)));
        let drained = d.process_multi(&req("100.64.200.1", "/", 200, UA, at(t + 601.0)));
        let again: Vec<_> = more
            .iter()
            .chain(&drained)
            .map(|s| s.source_ip.addr().to_string())
            .collect();
        assert_eq!(again, vec![exit(50)]);
    }
}
