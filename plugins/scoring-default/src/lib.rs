//! Default scoring engine: weighted sliding-window accumulator, plus two
//! ban-policy layers applied to the decisions it produces:
//!
//! * **Repeat offenders** (`recidive_*`): a subject that is banned again
//!   within `recidive_window_secs` after its previous ban ended gets
//!   `max(base, previous) × recidive_multiplier`, capped at
//!   `recidive_max_ban_secs` (24 h → 4 d → 16 d → 30 d with the defaults).
//! * **Subnet escalation** (`subnet_escalation_*`): when
//!   `subnet_escalation_min_hosts` distinct hosts of one IPv4 /24 (IPv6 /48,
//!   hosts counted per /64) are banned within `subnet_escalation_window_secs`,
//!   a follow-up decision bans the whole subnet for
//!   `subnet_escalation_ban_secs` (source `subnet_escalation`). The pipeline
//!   drains it via `take_followup_decisions`, checks it against the whitelist
//!   and issues it next to the host ban.
//!
//! Subnets overlapping `subnet_escalation_exclude` (default: the published
//! Cloudflare ranges, plus `extra_subnet_escalation_exclude`) are never
//! escalated: one /24 of an anycast / proxy network carries traffic of many
//! unrelated clients. Host bans inside them are unaffected. The same list
//! drops detector signals that ask for a subnet ban inside such a network
//! (`http_auth_failure` / `http_login_bruteforce` subnet tiers, `http_flood`).
//!
//! `subnet_escalation_overrides` adds per-detector rules (own window, ban,
//! min hosts) next to the default one, e.g. a 24 h window for
//! `http_auth_failure` only.
//!
//! The payload and anomaly detectors only report how complete a hit is; what
//! it is worth is decided here ([`DEFAULT_DETECTOR_SEVERITIES`], tuned with
//! `detector_severities`). `severity_multipliers` scales any detector.
//!
//! Both only count decisions with at least one signal from a detector in
//! `escalation_detectors` (attack detectors by default; volume/heuristic
//! detectors such as `http_4xx_flood`, `http_flood` and `bot_policy` are
//! left out because they hit crawlers and CGNAT pools).
//!
//! The history behind both layers lives in process memory only: it is not
//! part of the ban store, WAL or snapshot (their postcard layout is
//! unchanged) and it is lost on restart — the first offence after a restart
//! is treated as a first offence. Entries are swept once their window has
//! passed and the maps are capped.

use std::collections::{BTreeMap, BTreeSet, HashSet, VecDeque};
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use dashmap::mapref::entry::Entry;
use dashmap::DashMap;
use ipnet::IpNet;
use serde::{Deserialize, Serialize};

use hiveguard_core::detectors::{FULL_STRENGTH, PARTIAL_STRENGTH};
use hiveguard_core::detectors::netkey::{
    subnet_of, validate_ipv6_prefix, validate_v4_subnet_prefix,
};
use hiveguard_core::models::{Action, BanSource, DetectionSignal};
use hiveguard_plugin_api::prelude::*;

pub const PLUGIN_ID: &str = "scoring.default";
pub const PLUGIN_VERSION: &str = "0.1.0";

/// `BanSource::LocalDetector` name of subnet-escalation bans.
pub const SUBNET_ESCALATION_DETECTOR: &str = "subnet_escalation";

/// Detectors whose bans count as offences (recidivism) and towards subnet
/// escalation unless `escalation_detectors` is set.
pub const DEFAULT_ESCALATION_DETECTORS: &[&str] = &[
    "path_probe",
    "scanner_fingerprint",
    "webshell_probe",
    "campaign",
    "http_login_bruteforce",
    "http_auth_failure",
    "ssh_bruteforce",
    "smtp_bruteforce",
    "honeypot",
    "sqli",
    "traversal_lfi",
    "xss",
];

/// Ceiling of a ban that rests only on unverified-source evidence
/// (`unverified_source_max_ban_secs`).
pub const DEFAULT_UNVERIFIED_SOURCE_MAX_BAN_SECS: u64 = 86_400;

/// Networks never escalated to a subnet ban by default: the published
/// Cloudflare IPv4 / IPv6 ranges (<https://www.cloudflare.com/ips/>).
/// Requests from them are proxied (a site behind Cloudflare without
/// `real_ip`), Workers or WARP egress: one /24 is shared by many unrelated
/// clients, so a few host bans say nothing about the rest of it.
pub const DEFAULT_SUBNET_ESCALATION_EXCLUDE: &[&str] = &[
    "173.245.48.0/20",
    "103.21.244.0/22",
    "103.22.200.0/22",
    "103.31.4.0/22",
    "141.101.64.0/18",
    "108.162.192.0/18",
    "190.93.240.0/20",
    "188.114.96.0/20",
    "197.234.240.0/22",
    "198.41.128.0/17",
    "162.158.0.0/15",
    "104.16.0.0/13",
    "104.24.0.0/14",
    "172.64.0.0/13",
    "131.0.72.0/22",
    "2400:cb00::/32",
    "2606:4700::/32",
    "2803:f800::/32",
    "2405:b500::/32",
    "2405:8100::/32",
    "2a06:98c0::/29",
    "2c0f:f248::/32",
];

/// Upper bounds of the in-memory offence / subnet maps.
const HISTORY_MAX: usize = 200_000;
const SUBNETS_MAX: usize = 100_000;
/// Housekeeping cadence, in decisions.
const SWEEP_EVERY: u64 = 1024;
/// Sweep of stale signal buckets, in evaluations (every recorded signal is
/// evaluated). Bans prune only their own bucket, so sub-threshold signals of
/// rotating sources would otherwise stay in memory for good.
const SIGNAL_SWEEP_EVERY: u64 = 1024;
/// Hard cap of signal buckets; above it the lowest-scoring buckets go.
const SIGNALS_MAX: usize = 200_000;
/// IPv6 hosts are counted per /64 for subnet escalation (one subscriber).
const V6_HOST_PREFIX: u8 = 64;

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Config {
    #[serde(default = "default_window")]
    accumulation_window_secs: u64,
    #[serde(default = "default_threshold")]
    ban_severity_threshold: u32,
    #[serde(default = "default_ban_duration")]
    default_ban_duration_secs: u64,
    /// Repeat offence: banned again within this long after the previous ban
    /// ended (0 = off).
    #[serde(default = "default_recidive_window")]
    recidive_window_secs: u64,
    /// Duration multiplier per repeat offence (<= 1 = off).
    #[serde(default = "default_recidive_multiplier")]
    recidive_multiplier: u32,
    /// Ceiling of an escalated ban (never shortens a detector's own ban).
    #[serde(default = "default_recidive_max_ban")]
    recidive_max_ban_secs: u64,
    /// Subnet escalation prefixes (0 = off for that family).
    #[serde(default = "default_esc_v4_prefix")]
    subnet_escalation_v4_prefix: u8,
    #[serde(default = "default_esc_v6_prefix")]
    subnet_escalation_v6_prefix: u8,
    /// Distinct banned hosts in one subnet that trigger the subnet ban
    /// (0 = off).
    #[serde(default = "default_esc_min_hosts")]
    subnet_escalation_min_hosts: u32,
    #[serde(default = "default_esc_window")]
    subnet_escalation_window_secs: u64,
    #[serde(default = "default_esc_ban")]
    subnet_escalation_ban_secs: u64,
    /// Detectors whose bans count for recidivism and subnet escalation.
    #[serde(default = "default_escalation_detectors")]
    escalation_detectors: Vec<String>,
    /// Networks (CIDR or address) whose subnets are never escalated;
    /// replaces the default Cloudflare list.
    #[serde(default = "default_esc_exclude")]
    subnet_escalation_exclude: Vec<String>,
    /// Appended to `subnet_escalation_exclude` (or to the defaults).
    #[serde(default)]
    extra_subnet_escalation_exclude: Vec<String>,
    /// Per-detector escalation rules (window / ban / min hosts) evaluated
    /// next to the default rule, e.g. a 24 h window for `http_auth_failure`
    /// only (a 24 h window for every detector would escalate CGNAT pools).
    #[serde(default)]
    subnet_escalation_overrides: BTreeMap<String, EscalationOverride>,
    /// Detectors whose source address is not verified (spoofable). A ban
    /// that needs their signals to reach the threshold is capped, never
    /// escalated and named after them (so the cluster keeps it local).
    #[serde(default = "default_unverified_detectors")]
    unverified_source_detectors: Vec<String>,
    /// Ceiling of such a ban (0 = no ceiling).
    #[serde(default = "default_unverified_max_ban")]
    unverified_source_max_ban_secs: u64,
    /// Weights of the detectors that report a strength; merged entry by
    /// entry into [`DEFAULT_DETECTOR_SEVERITIES`].
    #[serde(default)]
    detector_severities: BTreeMap<String, DetectorSeverity>,
    /// Scales the severity of any detector, keyed by
    /// `DetectionSignal::detector_name`; 0 = never contributes to a ban.
    #[serde(default)]
    severity_multipliers: BTreeMap<String, f32>,
}

/// Severities of the detectors that say how complete a hit is
/// ([`FULL_STRENGTH`] / [`PARTIAL_STRENGTH`]) and leave its weight to this
/// engine: (detector name, full hit, partial hit). All six use confidence
/// 0.9, so 112 is the smallest severity that bans alone at the default
/// threshold.
pub const DEFAULT_DETECTOR_SEVERITIES: &[(&str, u8, u8)] = &[
    ("sqli", 180, 40),
    ("traversal_lfi", 150, 40),
    ("xss", 120, 40),
    // unknown method / known but unusual one
    ("http_method_anomaly", 120, 60),
    // first series; grows with further errors
    ("error_spike", 100, 40),
    // cumulative: the second series bans
    ("rest_enumeration", 60, 30),
];

/// One entry of `detector_severities`; unset fields keep the default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DetectorSeverity {
    /// Severity of a full hit.
    #[serde(default)]
    severity: Option<u8>,
    /// Severity of a partial hit.
    #[serde(default)]
    partial_severity: Option<u8>,
}

impl Config {
    /// Severity a signal is booked with.
    fn severity_of(&self, signal: &DetectionSignal) -> u8 {
        let name = signal.detector_name.as_str();
        let mut severity = signal.severity as f32;
        if let Some((_, full, partial)) = DEFAULT_DETECTOR_SEVERITIES.iter().find(|d| d.0 == name) {
            let own = self.detector_severities.get(name).copied().unwrap_or_default();
            // Scaled, not looked up: the strength of a series grows, and the
            // pipeline raises signals from data centres.
            severity = if signal.severity >= FULL_STRENGTH {
                severity * own.severity.unwrap_or(*full) as f32 / FULL_STRENGTH as f32
            } else {
                severity * own.partial_severity.unwrap_or(*partial) as f32 / PARTIAL_STRENGTH as f32
            };
        }
        let multiplier = self.severity_multipliers.get(name).copied().unwrap_or(1.0);
        (severity * multiplier).round().clamp(0.0, 255.0) as u8
    }
}

/// One entry of `subnet_escalation_overrides`; unset fields inherit the
/// global `subnet_escalation_*` value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct EscalationOverride {
    #[serde(default)]
    window_secs: Option<u64>,
    #[serde(default)]
    ban_secs: Option<u64>,
    #[serde(default)]
    min_hosts: Option<u32>,
}

/// A subnet escalation rule in effect for one detector (or the default).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct EscalationRule {
    window_secs: u64,
    ban_secs: u64,
    min_hosts: usize,
}

fn default_window() -> u64 { 1800 }
fn default_threshold() -> u32 { 100 }
fn default_ban_duration() -> u64 { 86_400 }
fn default_recidive_window() -> u64 { 604_800 }
fn default_recidive_multiplier() -> u32 { 4 }
fn default_recidive_max_ban() -> u64 { 2_592_000 }
fn default_esc_v4_prefix() -> u8 { 24 }
fn default_esc_v6_prefix() -> u8 { 48 }
fn default_esc_min_hosts() -> u32 { 4 }
fn default_esc_window() -> u64 { 3600 }
fn default_esc_ban() -> u64 { 21_600 }
fn default_escalation_detectors() -> Vec<String> {
    DEFAULT_ESCALATION_DETECTORS
        .iter()
        .map(|s| s.to_string())
        .collect()
}

fn default_unverified_detectors() -> Vec<String> {
    hiveguard_core::models::UNVERIFIED_SOURCE_DETECTORS
        .iter()
        .map(|s| s.to_string())
        .collect()
}
fn default_unverified_max_ban() -> u64 { DEFAULT_UNVERIFIED_SOURCE_MAX_BAN_SECS }

fn default_esc_exclude() -> Vec<String> {
    DEFAULT_SUBNET_ESCALATION_EXCLUDE
        .iter()
        .map(|s| s.to_string())
        .collect()
}

/// Parse `subnet_escalation_exclude` + `extra_subnet_escalation_exclude`
/// (CIDR or bare address, host bits cleared).
fn parse_exclude(config: &Config) -> Result<Vec<IpNet>, String> {
    let mut out: Vec<IpNet> = Vec::new();
    for raw in config
        .subnet_escalation_exclude
        .iter()
        .chain(&config.extra_subnet_escalation_exclude)
    {
        let s = raw.trim();
        let net = s
            .parse::<IpNet>()
            .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
            .map_err(|_| format!("subnet_escalation_exclude: invalid network '{raw}'"))?
            .trunc();
        if !out.contains(&net) {
            out.push(net);
        }
    }
    Ok(out)
}

impl Default for Config {
    fn default() -> Self {
        serde_json::from_value(serde_json::json!({})).expect("all fields have defaults")
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotSignal {
    signal: DetectionSignal,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct SnapshotState {
    config: Config,
    by_ip: Vec<(IpAddr, Vec<SnapshotSignal>)>,
}

/// Last ban of a subject, for repeat-offence escalation.
#[derive(Debug, Clone, Copy)]
struct Offence {
    /// When the last ban of this subject ends (as decided here).
    until: DateTime<Utc>,
    last_duration: Duration,
    /// Repeat offences so far (0 = first ban).
    level: u32,
}

/// A banned host inside a subnet window.
struct SubnetHit {
    at: DateTime<Utc>,
    host: IpNet,
    detector: String,
}

pub struct DefaultScoringPlugin {
    manifest: PluginManifest,
    config: Config,
    signals: DashMap<IpAddr, Vec<DetectionSignal>>,
    /// Evaluations so far (cadence of `maybe_sweep_signals`).
    evaluations: AtomicU64,
    offences: DashMap<IpNet, Offence>,
    subnets: DashMap<IpNet, VecDeque<SubnetHit>>,
    /// Parsed `subnet_escalation_exclude` + `extra_…`.
    escalation_exclude: Vec<IpNet>,
    followups: Mutex<Vec<BanDecision>>,
    decisions: AtomicU64,
    /// Detector subnet signals dropped because the subnet overlaps
    /// `escalation_exclude` (tests / introspection).
    excluded_subnet_signals: AtomicU64,
}

fn chrono_dur(d: Duration) -> chrono::Duration {
    chrono::Duration::from_std(d).unwrap_or(chrono::Duration::days(3650))
}

/// Contributing signals of a decision, deduplicated on (detector, reason)
/// and capped at [`EVIDENCE_MAX`] (highest severity first).
fn evidence_of(basis: &[&DetectionSignal]) -> Vec<SignalSummary> {
    let mut out: Vec<SignalSummary> = Vec::new();
    let mut sorted: Vec<&&DetectionSignal> = basis.iter().collect();
    sorted.sort_by(|a, b| b.severity.cmp(&a.severity));
    for s in sorted {
        if out.len() >= EVIDENCE_MAX {
            break;
        }
        let summary = SignalSummary::from_signal(s);
        if !out.iter().any(|o| o.detector == summary.detector && o.reason == summary.reason) {
            out.push(summary);
        }
    }
    out
}

/// Most signals copied into [`BanDecision::evidence`].
const EVIDENCE_MAX: usize = 16;

fn fmt_secs(secs: u64) -> String {
    if secs >= 86_400 && secs.is_multiple_of(86_400) {
        format!("{}d", secs / 86_400)
    } else if secs >= 3600 && secs.is_multiple_of(3600) {
        format!("{}h", secs / 3600)
    } else {
        format!("{secs}s")
    }
}

impl DefaultScoringPlugin {
    pub fn manifest_fn() -> PluginManifest {
        PluginManifest {
            id: PLUGIN_ID,
            version: PLUGIN_VERSION,
            description: "Default weighted sliding-window scoring engine.",
            kind: PluginKind::ScoringEngine,
            author: "HiveGuard",
            docs_url: Some("https://github.com/anthropics/hiveguard/blob/main/plugins/scoring-default/README.md"),
        }
    }

    pub fn create(
        ctx: PluginContext,
        cfg: serde_json::Value,
    ) -> BoxFuture<'static, PluginResult<Box<dyn ScoringEnginePlugin>>> {
        Box::pin(async move {
            let mut plugin = DefaultScoringPlugin::with_config(Config::default());
            <DefaultScoringPlugin as Plugin>::init(&mut plugin, cfg).await?;
            let _ = ctx;
            Ok(Box::new(plugin) as Box<dyn ScoringEnginePlugin>)
        })
    }

    fn with_config(config: Config) -> Self {
        DefaultScoringPlugin {
            manifest: Self::manifest_fn(),
            escalation_exclude: parse_exclude(&config).unwrap_or_default(),
            config,
            signals: DashMap::new(),
            evaluations: AtomicU64::new(0),
            offences: DashMap::new(),
            subnets: DashMap::new(),
            followups: Mutex::new(Vec::new()),
            decisions: AtomicU64::new(0),
            excluded_subnet_signals: AtomicU64::new(0),
        }
    }

    fn parse_config(cfg: serde_json::Value) -> PluginResult<Config> {
        let config: Config = serde_json::from_value(cfg)
            .map_err(|e| PluginError::ConfigValidation(e.to_string()))?;
        let v4 = config.subnet_escalation_v4_prefix;
        validate_v4_subnet_prefix("subnet_escalation_v4_prefix", v4)
            .map_err(PluginError::ConfigValidation)?;
        if v4 == 32 {
            return Err(PluginError::ConfigValidation(
                "subnet_escalation_v4_prefix must be 0 (off) or 16..=31".into(),
            ));
        }
        let v6 = config.subnet_escalation_v6_prefix;
        validate_ipv6_prefix("subnet_escalation_v6_prefix", v6)
            .map_err(PluginError::ConfigValidation)?;
        if v6 >= V6_HOST_PREFIX {
            return Err(PluginError::ConfigValidation(format!(
                "subnet_escalation_v6_prefix must be 0 (off) or 48..={}",
                V6_HOST_PREFIX - 1
            )));
        }
        parse_exclude(&config).map_err(PluginError::ConfigValidation)?;
        for (detector, own) in &config.detector_severities {
            let bad = |msg: String| {
                Err(PluginError::ConfigValidation(format!("detector_severities.{detector}: {msg}")))
            };
            if !DEFAULT_DETECTOR_SEVERITIES.iter().any(|d| d.0 == detector) {
                let known: Vec<&str> = DEFAULT_DETECTOR_SEVERITIES.iter().map(|d| d.0).collect();
                return bad(format!(
                    "sets its own severity, use severity_multipliers (listed here: {})",
                    known.join(", ")
                ));
            }
            if own.severity == Some(0) || own.partial_severity == Some(0) {
                return bad("must be >= 1 (severity_multipliers: 0 silences a detector)".into());
            }
        }
        if let Some((d, m)) =
            config.severity_multipliers.iter().find(|(_, m)| !(0.0..=10.0).contains(*m))
        {
            return Err(PluginError::ConfigValidation(format!(
                "severity_multipliers.{d}: must be in 0..=10, got {m}"
            )));
        }
        for (detector, ov) in &config.subnet_escalation_overrides {
            let err = |msg: String| {
                PluginError::ConfigValidation(format!(
                    "subnet_escalation_overrides.{detector}: {msg}"
                ))
            };
            if !config.escalation_detectors.contains(detector) {
                return Err(err(
                    "detector is not in escalation_detectors, its bans never count".into(),
                ));
            }
            if let Some(w) = ov.window_secs {
                if !(60..=604_800).contains(&w) {
                    return Err(err(format!("window_secs must be 60..=604800, got {w}")));
                }
            }
            if let Some(b) = ov.ban_secs {
                if !(60..=31_536_000).contains(&b) {
                    return Err(err(format!("ban_secs must be 60..=31536000, got {b}")));
                }
            }
            if ov.min_hosts == Some(0) {
                return Err(err(
                    "min_hosts must be >= 1 (remove the detector from escalation_detectors to exclude it)".into(),
                ));
            }
        }
        Ok(config)
    }

    /// The subnet overlaps an excluded network (anycast / proxy ranges).
    fn escalation_excluded(&self, subnet: &IpNet) -> bool {
        self.escalation_exclude
            .iter()
            .any(|ex| ex.contains(subnet) || subnet.contains(ex))
    }

    /// A detector signal scoped wider than one host (IPv4 below /32, IPv6
    /// below the /64 subscriber prefix) inside an excluded network: such a
    /// subnet ban would hit unrelated clients of an anycast / proxy range,
    /// exactly like an escalation (the member hosts are still banned through
    /// their own host signals).
    fn excluded_subnet_signal(&self, net: &IpNet) -> bool {
        let wider_than_host = match net {
            IpNet::V4(n) => n.prefix_len() < 32,
            IpNet::V6(n) => n.prefix_len() < V6_HOST_PREFIX,
        };
        wider_than_host && self.escalation_excluded(&net.trunc())
    }

    /// The default escalation rule (`subnet_escalation_*`).
    fn default_rule(&self) -> EscalationRule {
        EscalationRule {
            window_secs: self.config.subnet_escalation_window_secs,
            ban_secs: self.config.subnet_escalation_ban_secs,
            min_hosts: self.config.subnet_escalation_min_hosts as usize,
        }
    }

    /// The override rule of `detector`, if it has one.
    fn override_rule(&self, detector: &str) -> Option<EscalationRule> {
        let ov = self.config.subnet_escalation_overrides.get(detector)?;
        let d = self.default_rule();
        Some(EscalationRule {
            window_secs: ov.window_secs.unwrap_or(d.window_secs),
            ban_secs: ov.ban_secs.unwrap_or(d.ban_secs),
            min_hosts: ov.min_hosts.map_or(d.min_hosts, |m| m as usize),
        })
    }

    /// How long a subnet hit of `detector` is kept: it counts for the
    /// default rule for `subnet_escalation_window_secs` and for its own
    /// override rule for that rule's window.
    fn hit_retention_secs(&self, detector: &str) -> u64 {
        let d = self.config.subnet_escalation_window_secs;
        self.override_rule(detector)
            .map_or(d, |r| r.window_secs.max(d))
    }

    /// Longest retention of any hit (sweeping).
    fn max_retention_secs(&self) -> u64 {
        self.config
            .subnet_escalation_overrides
            .values()
            .filter_map(|o| o.window_secs)
            .chain(std::iter::once(self.config.subnet_escalation_window_secs))
            .max()
            .unwrap_or(self.config.subnet_escalation_window_secs)
    }

    fn prune_signals(&self, ip: IpAddr, now: DateTime<Utc>) {
        if let Some(mut bucket) = self.signals.get_mut(&ip) {
            let cutoff = now
                - chrono::Duration::from_std(Duration::from_secs(self.config.accumulation_window_secs))
                    .unwrap_or(chrono::Duration::zero());
            bucket.retain(|s| s.timestamp >= cutoff);
            if bucket.is_empty() {
                drop(bucket);
                self.signals.remove(&ip);
            }
        }
    }

    /// `evaluate` with an explicit clock (tests replay multi-day sequences).
    fn evaluate_at(&self, ip: IpAddr, now: DateTime<Utc>) -> Option<BanDecision> {
        self.prune_signals(ip, now);

        let mut bucket = self.signals.get_mut(&ip)?;
        if bucket.is_empty() {
            return None;
        }

        let total_severity: u32 = bucket.iter().map(weighted_severity).sum();

        if total_severity < self.config.ban_severity_threshold {
            return None;
        }

        // Unverified-source evidence (spoofable, e.g. firewall-logged SYNs)
        // counts towards the threshold, but when verified evidence suffices
        // on its own the decision is built from it alone; otherwise the ban
        // is "unverified": capped, never escalated, named after the
        // unverified detector (see `unverified_source_detectors`).
        let is_unverified =
            |s: &DetectionSignal| self.config.unverified_source_detectors.contains(&s.detector_name);
        let verified_severity: u32 = bucket
            .iter()
            .filter(|s| !is_unverified(s))
            .map(weighted_severity)
            .sum();
        let unverified = verified_severity < self.config.ban_severity_threshold;
        let basis: Vec<&DetectionSignal> = bucket
            .iter()
            .filter(|s| unverified || !is_unverified(s))
            .collect();

        let mut ban_duration = basis
            .iter()
            .filter_map(|s| match s.suggested_action {
                Action::Ban(d) => Some(d),
                Action::Observe => None,
                Action::Escalate => None,
            })
            .max()
            .unwrap_or_else(|| Duration::from_secs(self.config.default_ban_duration_secs));

        let best_signal = basis
            .iter()
            .filter(|s| !unverified || is_unverified(s))
            .max_by_key(|s| s.severity)
            .copied()
            .cloned()?;

        // Preserve the broadest subnet scope requested by any accumulated
        // signal. Detectors such as `distributed_slow` emit a subnet (e.g. a
        // /24) as their `source_ip`; collapsing to the host `/32` here would
        // ban only the network address and let the rest of the subnet through.
        // Pick the smallest prefix length (widest network) so a subnet ban
        // wins over per-host bans that share the same bucket key.
        let subject = basis
            .iter()
            .map(|s| s.source_ip)
            .min_by_key(|net| net.prefix_len())
            .unwrap_or_else(|| ip_to_net(ip));

        // Only attack detectors count as offences (see module docs); a ban
        // on spoofable evidence alone never does.
        let escalating_detector = if unverified {
            None
        } else {
            basis
                .iter()
                .filter(|s| self.config.escalation_detectors.contains(&s.detector_name))
                .max_by_key(|s| s.severity)
                .map(|s| s.detector_name.clone())
        };
        let evidence = evidence_of(&basis);
        drop(basis);

        let mut reason = format!(
            "Accumulated severity {} (threshold {}) for {}",
            total_severity, self.config.ban_severity_threshold, subject
        );
        if unverified {
            let cap = self.config.unverified_source_max_ban_secs;
            if cap > 0 && ban_duration.as_secs() > cap {
                ban_duration = Duration::from_secs(cap);
            }
            reason.push_str(&format!(
                "; unverified source ({}: address may be spoofed), ban {}, no escalation",
                best_signal.detector_name,
                fmt_secs(ban_duration.as_secs()),
            ));
        }

        let source = BanSource::LocalDetector(best_signal.detector_name.clone());
        bucket.clear();
        drop(bucket);

        let mut decision = BanDecision {
            subject,
            duration: ban_duration,
            reason,
            severity: total_severity.min(255) as u8,
            evidence_hash: best_signal.evidence_hash,
            source,
            timestamp: now,
            evidence,
        };

        if let Some(detector) = escalating_detector {
            self.apply_recidive(&mut decision, now);
            if let Some(subnet_decision) = self.escalate_subnet(&decision, detector, now) {
                self.followups
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .push(subnet_decision);
            }
        }
        self.maybe_sweep(now);

        Some(decision)
    }

    fn recidive_enabled(&self) -> bool {
        self.config.recidive_window_secs > 0 && self.config.recidive_multiplier > 1
    }

    /// Lengthen `decision` when its subject was banned before and came back
    /// within the recidive window after that ban ended; record the ban.
    fn apply_recidive(&self, decision: &mut BanDecision, now: DateTime<Utc>) {
        if !self.recidive_enabled() {
            return;
        }
        let base = decision.duration;
        let window = chrono::Duration::seconds(self.config.recidive_window_secs as i64);
        let mut entry = match self.offences.entry(decision.subject) {
            Entry::Vacant(v) => {
                v.insert(Offence {
                    until: now + chrono_dur(base),
                    last_duration: base,
                    level: 0,
                });
                return;
            }
            Entry::Occupied(o) => o,
        };
        let prev = *entry.get();
        if prev.until > now {
            // Still within the previous ban (late log lines, a re-signal
            // that only extends it): not a new offence.
            let until = now + chrono_dur(base);
            if until > prev.until {
                entry.get_mut().until = until;
            }
            return;
        }
        let level = if now - prev.until <= window {
            let level = prev.level + 1;
            let factor = self.config.recidive_multiplier as u64;
            let escalated = base
                .as_secs()
                .max(prev.last_duration.as_secs())
                .saturating_mul(factor)
                .min(self.config.recidive_max_ban_secs)
                .max(base.as_secs());
            decision.duration = Duration::from_secs(escalated);
            decision.reason.push_str(&format!(
                "; repeat offence #{} within {} of the previous ban: {} -> {}",
                level + 1,
                fmt_secs(self.config.recidive_window_secs),
                fmt_secs(base.as_secs()),
                fmt_secs(escalated),
            ));
            level
        } else {
            0
        };
        *entry.get_mut() = Offence {
            until: now + chrono_dur(decision.duration),
            last_duration: decision.duration,
            level,
        };
    }

    /// Record a host ban in its subnet window; returns the subnet decision
    /// when enough distinct hosts of the subnet were banned.
    fn escalate_subnet(
        &self,
        decision: &BanDecision,
        detector: String,
        now: DateTime<Utc>,
    ) -> Option<BanDecision> {
        let min_hosts = self.config.subnet_escalation_min_hosts as usize;
        if min_hosts == 0 {
            return None;
        }
        let host = decision.subject;
        let subnet = subnet_of(
            host.addr(),
            self.config.subnet_escalation_v4_prefix,
            self.config.subnet_escalation_v6_prefix,
        )?;
        if host.prefix_len() <= subnet.prefix_len() {
            return None; // already a subnet (or wider) ban
        }
        if self.escalation_excluded(&subnet) {
            return None; // anycast / proxy network: host bans only
        }
        // Rotation inside one IPv6 /64 is one subscriber, not many hosts.
        let host = match host {
            IpNet::V6(_) if host.prefix_len() > V6_HOST_PREFIX => {
                subnet_of(host.addr(), 0, V6_HOST_PREFIX)?
            }
            _ => host,
        };
        let max_min_hosts = self
            .config
            .subnet_escalation_overrides
            .keys()
            .filter_map(|d| self.override_rule(d))
            .map(|r| r.min_hosts)
            .chain(std::iter::once(min_hosts))
            .max()
            .unwrap_or(min_hosts);
        let cap = max_min_hosts * 4 + 16;
        let mut window = self.subnets.entry(subnet).or_default();
        window.push_back(SubnetHit {
            at: now,
            host,
            detector,
        });
        window.retain(|h| {
            now - h.at <= chrono::Duration::seconds(self.hit_retention_secs(&h.detector) as i64)
        });
        while window.len() > cap {
            window.pop_front();
        }

        // The default rule counts every hit inside the default window (the
        // behaviour without overrides); each override rule counts only its
        // detector's hits inside its own window. The longest ban wins.
        let in_rule = |h: &SubnetHit, rule: &EscalationRule, only: Option<&str>| {
            only.is_none_or(|d| h.detector == d)
                && now - h.at <= chrono::Duration::seconds(rule.window_secs as i64)
        };
        let default_rule = self.default_rule();
        let rules = std::iter::once((None, default_rule)).chain(
            self.config
                .subnet_escalation_overrides
                .keys()
                .filter_map(|d| Some((Some(d.as_str()), self.override_rule(d)?))),
        );
        let mut fired: Option<(EscalationRule, usize, BTreeSet<&str>)> = None;
        for (only, rule) in rules {
            let hits = window.iter().filter(|h| in_rule(h, &rule, only));
            let hosts: HashSet<IpNet> = hits.clone().map(|h| h.host).collect();
            if hosts.len() < rule.min_hosts {
                continue;
            }
            if fired
                .as_ref()
                .is_some_and(|(r, _, _)| r.ban_secs >= rule.ban_secs)
            {
                continue;
            }
            let detectors: BTreeSet<&str> = hits.map(|h| h.detector.as_str()).collect();
            fired = Some((rule, hosts.len(), detectors));
        }
        let (rule, host_count, detectors) = fired?;
        let reason = format!(
            "Subnet escalation: {} hosts of {} banned within {} ({})",
            host_count,
            subnet,
            fmt_secs(rule.window_secs),
            detectors.into_iter().collect::<Vec<_>>().join(", "),
        );
        drop(window);
        self.subnets.remove(&subnet);

        let mut evidence_hash = decision.evidence_hash;
        let net_bytes: Vec<u8> = match subnet.addr() {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        };
        for (i, b) in net_bytes
            .iter()
            .chain(std::iter::once(&subnet.prefix_len()))
            .enumerate()
        {
            evidence_hash[i % 32] ^= b.rotate_left(i as u32 % 8);
        }
        let mut subnet_decision = BanDecision {
            subject: subnet,
            duration: Duration::from_secs(rule.ban_secs),
            reason,
            severity: decision.severity,
            evidence_hash,
            source: BanSource::LocalDetector(SUBNET_ESCALATION_DETECTOR.to_string()),
            timestamp: now,
            // A subnet follow-up summarises several host bans; their own
            // decisions carried the evidence.
            evidence: Vec::new(),
        };
        self.apply_recidive(&mut subnet_decision, now);
        Some(subnet_decision)
    }

    /// Bound the in-memory maps: drop offences whose recidive window has
    /// passed, subnet windows that went quiet and stale signal buckets.
    fn maybe_sweep(&self, now: DateTime<Utc>) {
        let n = self.decisions.fetch_add(1, Ordering::Relaxed);
        let over = self.offences.len() > HISTORY_MAX || self.subnets.len() > SUBNETS_MAX;
        if !over && n % SWEEP_EVERY != SWEEP_EVERY - 1 {
            return;
        }
        let recidive_window = chrono::Duration::seconds(self.config.recidive_window_secs as i64);
        self.offences
            .retain(|_, o| o.until + recidive_window >= now);
        if self.offences.len() > HISTORY_MAX {
            // Still too many: keep only subjects whose ban is active.
            self.offences.retain(|_, o| o.until >= now);
        }
        let esc_cutoff = now - chrono::Duration::seconds(self.max_retention_secs() as i64);
        self.subnets
            .retain(|_, w| w.back().is_some_and(|h| h.at >= esc_cutoff));
        if self.subnets.len() > SUBNETS_MAX {
            self.subnets.clear();
        }
        let signal_cutoff =
            now - chrono::Duration::seconds(self.config.accumulation_window_secs as i64);
        self.signals
            .retain(|_, b| b.iter().any(|s| s.timestamp >= signal_cutoff));
    }

    /// Every [`SIGNAL_SWEEP_EVERY`] evaluations: [`Self::sweep_signals`].
    fn maybe_sweep_signals(&self, now: DateTime<Utc>) {
        let n = self.evaluations.fetch_add(1, Ordering::Relaxed);
        if n % SIGNAL_SWEEP_EVERY == SIGNAL_SWEEP_EVERY - 1 {
            self.sweep_signals(now);
        }
    }

    /// Drop signals older than the accumulation window and empty buckets;
    /// if more than [`SIGNALS_MAX`] buckets remain, keep the 3/4 of the cap
    /// with the highest accumulated score (closest to a ban).
    fn sweep_signals(&self, now: DateTime<Utc>) {
        let cutoff = now
            - chrono::Duration::from_std(Duration::from_secs(self.config.accumulation_window_secs))
                .unwrap_or(chrono::Duration::zero());
        self.signals.retain(|_, b| {
            b.retain(|s| s.timestamp >= cutoff);
            !b.is_empty()
        });
        if self.signals.len() <= SIGNALS_MAX {
            return;
        }
        let keep = SIGNALS_MAX * 3 / 4;
        let mut scores: Vec<u32> = self
            .signals
            .iter()
            .map(|e| e.value().iter().map(weighted_severity).sum())
            .collect();
        let idx = scores.len() - keep;
        let (_, min_kept, above) = scores.select_nth_unstable(idx);
        let min_kept = *min_kept;
        // Ties at `min_kept` (typically many one-signal buckets) are kept
        // only up to `keep` in total.
        let mut ties_left = keep - above.iter().filter(|s| **s > min_kept).count();
        self.signals.retain(|_, b| {
            let score: u32 = b.iter().map(weighted_severity).sum();
            if score > min_kept {
                return true;
            }
            if score == min_kept && ties_left > 0 {
                ties_left -= 1;
                return true;
            }
            false
        });
    }
}

#[async_trait]
impl Plugin for DefaultScoringPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    async fn init(&mut self, cfg: serde_json::Value) -> PluginResult<()> {
        self.config = Self::parse_config(cfg)?;
        self.escalation_exclude =
            parse_exclude(&self.config).map_err(PluginError::ConfigValidation)?;
        self.signals.clear();
        self.offences.clear();
        self.subnets.clear();
        Ok(())
    }
}

#[async_trait]
impl ScoringEnginePlugin for DefaultScoringPlugin {
    fn record(&self, mut signal: DetectionSignal) {
        signal.severity = self.config.severity_of(&signal);
        // Report-only or silenced: no score, and no say in the duration and
        // scope of a ban other signals add up to.
        if signal.severity == 0 {
            return;
        }
        // A detector asking for a subnet ban inside an excluded network
        // (default: Cloudflare) is ignored, like a subnet escalation there.
        if self.excluded_subnet_signal(&signal.source_ip) {
            self.excluded_subnet_signals.fetch_add(1, Ordering::Relaxed);
            return;
        }
        let ip = signal.source_ip.addr();
        self.signals.entry(ip).or_default().push(signal);
    }

    fn evaluate(&self, ip: IpAddr) -> Option<BanDecision> {
        let now = Utc::now();
        self.maybe_sweep_signals(now);
        self.evaluate_at(ip, now)
    }

    fn take_followup_decisions(&self) -> Vec<BanDecision> {
        std::mem::take(&mut *self.followups.lock().unwrap_or_else(|e| e.into_inner()))
    }

    fn decay(&self) {
        let now = Utc::now();
        let keys: Vec<IpAddr> = self.signals.iter().map(|entry| *entry.key()).collect();
        for ip in keys {
            self.prune_signals(ip, now);
        }
    }

    fn snapshot(&self) -> serde_json::Value {
        let by_ip = self
            .signals
            .iter()
            .map(|entry| {
                let ip = *entry.key();
                let signals = entry
                    .value()
                    .iter()
                    .cloned()
                    .map(|signal| SnapshotSignal { signal })
                    .collect::<Vec<_>>();
                (ip, signals)
            })
            .collect::<Vec<_>>();

        serde_json::to_value(SnapshotState {
            config: self.config.clone(),
            by_ip,
        })
        .unwrap_or_else(|_| serde_json::json!({}))
    }

    fn restore(&self, state: serde_json::Value) -> PluginResult<()> {
        let parsed: SnapshotState = serde_json::from_value(state)
            .map_err(|e| PluginError::ConfigValidation(e.to_string()))?;

        self.signals.clear();
        for (ip, signals) in parsed.by_ip {
            self.signals.insert(
                ip,
                signals
                    .into_iter()
                    .map(|s| s.signal)
                    .collect::<Vec<_>>(),
            );
        }

        Ok(())
    }
}

/// `severity × confidence`, truncated — with a small epsilon so that f32
/// representation error (e.g. `125 × 0.8 = 99.99999`) cannot push a signal
/// that is meant to sit exactly on the threshold below it.
fn weighted_severity(s: &DetectionSignal) -> u32 {
    (s.severity as f32 * s.confidence.clamp(0.0, 1.0) + 1e-3) as u32
}

fn ip_to_net(ip: IpAddr) -> IpNet {
    match ip {
        IpAddr::V4(v4) => IpNet::V4(ipnet::Ipv4Net::new(v4, 32).expect("valid /32")),
        IpAddr::V6(v6) => IpNet::V6(ipnet::Ipv6Net::new(v6, 128).expect("valid /128")),
    }
}

inventory::submit! {
    PluginDescriptor {
        id: PLUGIN_ID,
        kind: PluginKind::ScoringEngine,
        api_version: API_VERSION,
        manifest: DefaultScoringPlugin::manifest_fn,
        config_schema: include_str!("../schema.json"),
        factory: PluginFactory::ScoringEngine(DefaultScoringPlugin::create),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use hiveguard_plugin_api::context::parking_lot_compat::RegistryHandle;
    use hiveguard_plugin_api::secrets::SecretResolver;

    fn test_ctx() -> PluginContext {
        PluginContext::new(
            PLUGIN_ID.to_string(),
            std::env::temp_dir(),
            Arc::new(SecretResolver::new()),
            PluginMetrics {
                registry: Arc::new(RegistryHandle::default()),
                plugin_id: PLUGIN_ID.to_string(),
            },
            CancellationToken::new(),
        )
    }

    fn make_signal(ip: &str, severity: u8) -> DetectionSignal {
        let ip_addr: IpAddr = ip.parse().expect("valid ip");
        let source_ip = ip_to_net(ip_addr);
        make_signal_net(source_ip, severity)
    }

    fn make_signal_net(source_ip: IpNet, severity: u8) -> DetectionSignal {
        DetectionSignal {
            source_ip,
            severity,
            confidence: 1.0,
            reason: "test".into(),
            evidence_hash: [7u8; 32],
            suggested_action: Action::Ban(Duration::from_secs(60)),
            detector_name: "unit".into(),
            timestamp: Utc::now(),
        }
    }

    #[tokio::test]
    async fn factory_accepts_defaults() {
        let plugin = DefaultScoringPlugin::create(test_ctx(), serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(plugin.manifest().id, PLUGIN_ID);
    }

    #[tokio::test]
    async fn evaluate_returns_ban_when_threshold_crossed() {
        let plugin = DefaultScoringPlugin::create(test_ctx(), serde_json::json!({
            "ban_severity_threshold": 100
        }))
        .await
        .unwrap();

        plugin.record(make_signal("1.2.3.4", 60));
        plugin.record(make_signal("1.2.3.4", 60));
        let decision = plugin.evaluate("1.2.3.4".parse().unwrap());
        assert!(decision.is_some());
    }

    #[tokio::test]
    async fn decision_carries_deduplicated_evidence_strongest_first() {
        let plugin = DefaultScoringPlugin::create(test_ctx(), serde_json::json!({
            "ban_severity_threshold": 100
        }))
        .await
        .unwrap();
        let mut probe = make_signal("1.2.3.4", 40);
        probe.detector_name = "path_probe".into();
        probe.reason = "Path probe: reconnaissance '/wp-json/wp/v2/users'".into();
        let mut honeypot = make_signal("1.2.3.4", 90);
        honeypot.detector_name = "honeypot".into();
        honeypot.reason = "Honeypot path accessed: /backup.sql".into();
        plugin.record(probe.clone());
        plugin.record(probe);
        plugin.record(honeypot);
        let d = plugin.evaluate("1.2.3.4".parse().unwrap()).expect("ban");
        let got: Vec<(&str, u8)> = d.evidence.iter().map(|e| (e.detector.as_str(), e.severity)).collect();
        assert_eq!(got, vec![("honeypot", 90), ("path_probe", 40)], "deduplicated, highest severity first");
    }

    #[tokio::test]
    async fn subnet_signal_produces_subnet_ban() {
        // A distributed_slow-style signal carries a /24 as its source_ip.
        // The resulting ban must target the /24, not the network host /32.
        let plugin = DefaultScoringPlugin::create(
            test_ctx(),
            serde_json::json!({ "ban_severity_threshold": 100 }),
        )
        .await
        .unwrap();

        let subnet: IpNet = "202.46.62.0/24".parse().unwrap();
        plugin.record(make_signal_net(subnet, 180));

        // Pipeline evaluates by the signal's host addr (network address of /24).
        let decision = plugin
            .evaluate("202.46.62.0".parse().unwrap())
            .expect("threshold crossed");
        assert_eq!(decision.subject.to_string(), "202.46.62.0/24");
        assert!(decision.reason.contains("202.46.62.0/24"));
    }

    #[tokio::test]
    async fn broadest_scope_wins_over_host_ban() {
        // When a bucket mixes a /32 host signal and a /24 subnet signal,
        // the broader /24 must win so the whole subnet is banned.
        let plugin = DefaultScoringPlugin::create(
            test_ctx(),
            serde_json::json!({ "ban_severity_threshold": 100 }),
        )
        .await
        .unwrap();

        let host: IpNet = "10.0.5.0/32".parse().unwrap();
        let subnet: IpNet = "10.0.5.0/24".parse().unwrap();
        plugin.record(make_signal_net(host, 60));
        plugin.record(make_signal_net(subnet, 60));

        let decision = plugin
            .evaluate("10.0.5.0".parse().unwrap())
            .expect("threshold crossed");
        assert_eq!(decision.subject.to_string(), "10.0.5.0/24");
    }

    #[tokio::test]
    async fn snapshot_restore_roundtrip() {
        let first = DefaultScoringPlugin::create(
            test_ctx(),
            serde_json::json!({ "ban_severity_threshold": 100 }),
        )
        .await
        .unwrap();

        first.record(make_signal("1.2.3.5", 60));
        first.record(make_signal("1.2.3.5", 60));

        let snapshot = first.snapshot();

        let second = DefaultScoringPlugin::create(
            test_ctx(),
            serde_json::json!({ "ban_severity_threshold": 100 }),
        )
        .await
        .unwrap();
        second.restore(snapshot).unwrap();

        let first_decision = first.evaluate("1.2.3.5".parse().unwrap());
        let restored_decision = second.evaluate("1.2.3.5".parse().unwrap());
        assert!(first_decision.is_some());
        assert!(restored_decision.is_some());
        assert_eq!(
            first_decision.unwrap().severity,
            restored_decision.unwrap().severity
        );
    }

    fn of_detector(name: &str, severity: u8) -> DetectionSignal {
        DetectionSignal { detector_name: name.into(), ..signal_with("203.0.113.50", severity, 0.9) }
    }

    /// Points the engine books for one signal under `cfg`.
    fn booked(mut cfg: serde_json::Value, signal: DetectionSignal) -> u32 {
        cfg["ban_severity_threshold"] = 1.into();
        let p = DefaultScoringPlugin::with_config(DefaultScoringPlugin::parse_config(cfg).unwrap());
        let ip = signal.source_ip.addr();
        p.record(signal);
        p.evaluate(ip).map_or(0, |d| d.severity as u32)
    }

    #[test]
    fn default_weights_of_the_strength_detectors() {
        for (name, full, partial) in [
            ("sqli", 162, 36),
            ("traversal_lfi", 135, 36),
            ("xss", 108, 36),
            ("http_method_anomaly", 108, 54),
            ("error_spike", 90, 36),
            ("rest_enumeration", 54, 27),
        ] {
            let points = |strength| booked(serde_json::json!({}), of_detector(name, strength));
            assert_eq!((points(FULL_STRENGTH), points(PARTIAL_STRENGTH)), (full, partial), "{name}");
        }
        assert_eq!(booked(serde_json::json!({}), of_detector("error_spike", 140)), 126, "a series grows");
        assert_eq!(booked(serde_json::json!({}), of_detector("path_probe", 200)), 180, "not in the table");
    }

    #[test]
    fn severities_are_tuned_per_detector() {
        let cfg = serde_json::json!({
            "detector_severities": {
                "sqli": { "severity": 100 },
                "xss": { "partial_severity": 10 }
            },
            "severity_multipliers": { "path_probe": 0.5, "xss": 2, "honeypot": 0 }
        });
        let points = |name, severity| booked(cfg.clone(), of_detector(name, severity));
        assert_eq!((points("sqli", FULL_STRENGTH), points("sqli", PARTIAL_STRENGTH)), (90, 36));
        assert_eq!((points("xss", FULL_STRENGTH), points("xss", PARTIAL_STRENGTH)), (216, 18));
        assert_eq!(points("path_probe", 200), 90);
        assert_eq!(points("honeypot", 250), 0, "silenced");
        assert_eq!(points("traversal_lfi", FULL_STRENGTH), 135, "others untouched");
        // A partial hit from a data centre (x1.5, up to x4.9) stays partial.
        assert_eq!(points("sqli", PARTIAL_STRENGTH * 3 / 2), 54);
    }

    #[test]
    fn report_only_signals_never_score() {
        assert_eq!(booked(serde_json::json!({}), of_detector("http_method_anomaly", 0)), 0);
        // … and they do not stretch the ban other signals add up to.
        let p = DefaultScoringPlugin::with_config(Config::default());
        let mut long = of_detector("unit", 0);
        long.suggested_action = Action::Ban(Duration::from_secs(999_999));
        p.record(long);
        let mut hit = of_detector("unit", 200);
        hit.suggested_action = Action::Ban(Duration::from_secs(60));
        p.record(hit);
        let d = p.evaluate("203.0.113.50".parse().unwrap()).unwrap();
        assert_eq!(d.duration, Duration::from_secs(60));
    }

    #[test]
    fn severity_tables_are_validated() {
        let schema = include_str!("../schema.json");
        let mut cases = vec![
            (serde_json::json!({ "detector_severities": { "sqli": {} } }), true),
            (serde_json::json!({ "detector_severities": { "sqli": { "severity": 0 } } }), false),
            (serde_json::json!({ "detector_severities": { "sqli": { "weight": 1 } } }), false),
            (serde_json::json!({ "detector_severities": { "path_probe": { "severity": 9 } } }), false),
            (serde_json::json!({ "severity_multipliers": { "path_probe": 0 } }), true),
            (serde_json::json!({ "severity_multipliers": { "path_probe": -1 } }), false),
            (serde_json::json!({ "severity_multipliers": { "path_probe": 11 } }), false),
        ];
        for (name, full, partial) in DEFAULT_DETECTOR_SEVERITIES {
            let own = serde_json::json!({ "severity": full, "partial_severity": partial });
            cases.push((serde_json::json!({ "detector_severities": { *name: own } }), true));
        }
        for (cfg, ok) in cases {
            assert_eq!(DefaultScoringPlugin::parse_config(cfg.clone()).is_ok(), ok, "{cfg}");
            assert_eq!(
                hiveguard_plugin_api::validate_against_schema(schema, &cfg).is_ok(),
                ok,
                "schema: {cfg}"
            );
        }
    }

    fn signal_with(ip: &str, severity: u8, confidence: f32) -> DetectionSignal {
        let mut s = make_signal(ip, severity);
        s.confidence = confidence;
        s
    }

    /// Every detector that is meant to ban on a single signal must reach the
    /// default threshold (100) on its own. Values mirror the detectors in
    /// hiveguard-core (keep in sync when a detector changes).
    #[tokio::test]
    async fn single_signal_detectors_reach_default_threshold() {
        let cases: &[(&str, u8, f32)] = &[
            ("http_4xx_flood", 120, 0.85),
            ("http_flood", 200, 0.85),
            ("http_login_bruteforce", 180, 0.90),
            ("path_probe", 200, 0.95),
            ("scanner_fingerprint", 200, 0.85),
            ("webshell_probe", 200, 0.9),
            ("campaign", 200, 0.9),
            ("port_scan", 200, 0.9),
            ("ssh_bruteforce", 150, 0.9),
            ("ssh_enum", 180, 0.9),
            ("smtp_bruteforce", 150, 0.9),
            ("honeypot", 250, 1.0),
            ("bot_policy", 150, 1.0),
            ("sigma_critical", 120, 0.85),
            ("edge_125x0.8", 125, 0.8),
        ];
        let plugin = DefaultScoringPlugin::create(test_ctx(), serde_json::json!({})).await.unwrap();
        for (i, (name, sev, conf)) in cases.iter().enumerate() {
            let ip = format!("100.64.99.{}", i + 1);
            plugin.record(signal_with(&ip, *sev, *conf));
            assert!(
                plugin.evaluate(ip.parse().unwrap()).is_some(),
                "{name}: {sev} x {conf} must ban alone"
            );
        }
        // The old http_4xx_flood weighting (120 x 0.8 = 96) does not.
        plugin.record(signal_with("100.64.99.200", 120, 0.8));
        assert!(plugin.evaluate("100.64.99.200".parse().unwrap()).is_none());
    }

    // --- Repeat offenders and subnet escalation ---

    fn engine(cfg: serde_json::Value) -> DefaultScoringPlugin {
        DefaultScoringPlugin::with_config(
            DefaultScoringPlugin::parse_config(cfg).expect("valid config"),
        )
    }

    fn attack(subject: &str, detector: &str, ban_secs: u64, at: DateTime<Utc>) -> DetectionSignal {
        let source_ip: IpNet = if subject.contains('/') {
            subject.parse().unwrap()
        } else {
            ip_to_net(subject.parse().unwrap())
        };
        DetectionSignal {
            source_ip,
            severity: 200,
            confidence: 0.9,
            reason: "test".into(),
            evidence_hash: [3u8; 32],
            suggested_action: Action::Ban(Duration::from_secs(ban_secs)),
            detector_name: detector.into(),
            timestamp: at,
        }
    }

    /// Record one signal and evaluate it at `at`; returns the decision.
    fn ban(
        e: &DefaultScoringPlugin,
        subject: &str,
        detector: &str,
        ban_secs: u64,
        at: DateTime<Utc>,
    ) -> BanDecision {
        let sig = attack(subject, detector, ban_secs, at);
        let ip = sig.source_ip.addr();
        e.record(sig);
        e.evaluate_at(ip, at).expect("single attack signal bans")
    }

    const DAY: i64 = 86_400;

    /// Production 2026-10: wp-login bots came back right after their 24 h
    /// ban ended. Each return multiplies the ban by 4 up to the 30 d ceiling.
    #[test]
    fn repeat_offender_after_24h_ban_is_escalated_x4_up_to_ceiling() {
        let e = engine(serde_json::json!({}));
        let t0 = Utc::now();
        let ip = "100.64.40.7";
        let d1 = ban(&e, ip, "http_login_bruteforce", 86_400, t0);
        assert_eq!(
            d1.duration,
            Duration::from_secs(86_400),
            "first offence: detector duration"
        );

        // Back 1 h after the ban ended (production: 25 h, 49 h, 79 h later).
        let t1 = t0 + chrono::Duration::seconds(DAY + 3600);
        let d2 = ban(&e, ip, "http_login_bruteforce", 86_400, t1);
        assert_eq!(d2.duration, Duration::from_secs(4 * 86_400));
        assert!(
            d2.reason.contains("repeat offence #2") && d2.reason.contains("1d -> 4d"),
            "{}",
            d2.reason
        );

        let t2 = t1 + chrono::Duration::seconds(4 * DAY + 600);
        let d3 = ban(&e, ip, "http_login_bruteforce", 86_400, t2);
        assert_eq!(d3.duration, Duration::from_secs(16 * 86_400));

        let t3 = t2 + chrono::Duration::seconds(16 * DAY + 600);
        let d4 = ban(&e, ip, "path_probe", 259_200, t3);
        assert_eq!(
            d4.duration,
            Duration::from_secs(2_592_000),
            "capped at 30 d"
        );
        // The detector, source and subject are unchanged.
        assert_eq!(d4.subject.to_string(), "100.64.40.7/32");
        assert_eq!(d4.source, BanSource::LocalDetector("path_probe".into()));
    }

    #[test]
    fn signals_during_an_active_ban_are_not_an_offence() {
        let e = engine(serde_json::json!({}));
        let t0 = Utc::now();
        ban(&e, "100.64.40.8", "ssh_bruteforce", 86_400, t0);
        // Late log lines 10 min later: same duration (the store extends it).
        let late = ban(
            &e,
            "100.64.40.8",
            "ssh_bruteforce",
            86_400,
            t0 + chrono::Duration::seconds(600),
        );
        assert_eq!(late.duration, Duration::from_secs(86_400));
        // After the (extended) ban ends it is the 2nd offence, not the 3rd.
        let back = ban(
            &e,
            "100.64.40.8",
            "ssh_bruteforce",
            86_400,
            t0 + chrono::Duration::seconds(DAY + 1200),
        );
        assert_eq!(back.duration, Duration::from_secs(4 * 86_400));
    }

    #[test]
    fn offence_outside_window_soft_detectors_and_disabled_config_are_not_escalated() {
        let t0 = Utc::now();
        let e = engine(serde_json::json!({}));
        ban(&e, "100.64.41.1", "path_probe", 86_400, t0);
        let later = t0 + chrono::Duration::seconds(DAY + 8 * DAY);
        assert_eq!(
            ban(&e, "100.64.41.1", "path_probe", 86_400, later).duration,
            Duration::from_secs(86_400)
        );

        // http_4xx_flood (crawlers, CGNAT) never escalates by default.
        ban(&e, "100.64.41.2", "http_4xx_flood", 3600, t0);
        let back = ban(
            &e,
            "100.64.41.2",
            "http_4xx_flood",
            3600,
            t0 + chrono::Duration::seconds(7200),
        );
        assert_eq!(back.duration, Duration::from_secs(3600));

        let off = engine(serde_json::json!({ "recidive_window_secs": 0 }));
        ban(&off, "100.64.41.3", "path_probe", 86_400, t0);
        let back = ban(
            &off,
            "100.64.41.3",
            "path_probe",
            86_400,
            t0 + chrono::Duration::seconds(DAY + 60),
        );
        assert_eq!(back.duration, Duration::from_secs(86_400));
    }

    /// Production 2026-10: a scanner campaign rotated through one /24 and
    /// collected 54 host bans in 25 min (1305 requests). The 4th host ban in
    /// an hour escalates to the /24 for 6 h; host bans are still issued.
    #[test]
    fn rotating_scanner_in_one_slash24_escalates_on_fourth_host() {
        let e = engine(serde_json::json!({}));
        let t0 = Utc::now();
        for i in 1..=3u8 {
            let d = ban(
                &e,
                &format!("100.64.42.{i}"),
                "path_probe",
                259_200,
                t0 + chrono::Duration::seconds(i as i64 * 30),
            );
            assert_eq!(d.subject.prefix_len(), 32);
            assert!(e.take_followup_decisions().is_empty(), "host {i}");
        }
        let d4 = ban(
            &e,
            "100.64.42.77",
            "webshell_probe",
            259_200,
            t0 + chrono::Duration::seconds(150),
        );
        assert_eq!(
            d4.subject.to_string(),
            "100.64.42.77/32",
            "host ban unchanged"
        );
        let follow = e.take_followup_decisions();
        assert_eq!(follow.len(), 1);
        let s = &follow[0];
        assert_eq!(s.subject.to_string(), "100.64.42.0/24");
        assert_eq!(s.duration, Duration::from_secs(21_600));
        assert_eq!(
            s.source,
            BanSource::LocalDetector(SUBNET_ESCALATION_DETECTOR.into())
        );
        assert!(
            s.reason.contains("4 hosts") && s.reason.contains("path_probe, webshell_probe"),
            "{}",
            s.reason
        );
        assert_ne!(s.evidence_hash, d4.evidence_hash);
        assert!(e.take_followup_decisions().is_empty(), "drained");
    }

    #[test]
    fn subnet_escalation_needs_distinct_hosts_in_window_and_attack_detectors() {
        let e = engine(serde_json::json!({}));
        let t0 = Utc::now();
        // Three hosts, the same host banned twice: 3 distinct < 4.
        for (i, h) in [1u8, 2, 3, 3].iter().enumerate() {
            ban(
                &e,
                &format!("100.64.43.{h}"),
                "scanner_fingerprint",
                3600,
                t0 + chrono::Duration::seconds(i as i64 * 7200),
            );
        }
        assert!(e.take_followup_decisions().is_empty());
        // Four hosts spread over 4 h: never 4 inside one hour.
        for i in 0..4i64 {
            ban(
                &e,
                &format!("100.64.44.{}", i + 1),
                "path_probe",
                3600,
                t0 + chrono::Duration::seconds(i * 4000),
            );
        }
        assert!(e.take_followup_decisions().is_empty());
        // CGNAT: ten customers of one mobile /24 banned by soft detectors.
        for i in 1..=10u8 {
            ban(
                &e,
                &format!("100.64.45.{i}"),
                "http_4xx_flood",
                3600,
                t0 + chrono::Duration::seconds(i as i64),
            );
            ban(
                &e,
                &format!("100.64.46.{i}"),
                "bot_policy",
                1800,
                t0 + chrono::Duration::seconds(i as i64),
            );
        }
        assert!(
            e.take_followup_decisions().is_empty(),
            "soft bans never escalate"
        );
    }

    #[test]
    fn subnet_escalation_is_configurable_and_repeats_escalate_the_subnet() {
        let e = engine(serde_json::json!({
            "subnet_escalation_min_hosts": 3,
            "subnet_escalation_window_secs": 600,
            "subnet_escalation_ban_secs": 3600,
            "escalation_detectors": ["http_auth_failure"]
        }));
        let t0 = Utc::now();
        for i in 1..=3u8 {
            ban(
                &e,
                &format!("100.64.47.{i}"),
                "http_auth_failure",
                86_400,
                t0,
            );
        }
        let first = e.take_followup_decisions();
        assert_eq!(first[0].duration, Duration::from_secs(3600));
        // path_probe is not in the custom list.
        for i in 1..=5u8 {
            ban(&e, &format!("100.64.48.{i}"), "path_probe", 86_400, t0);
        }
        assert!(e.take_followup_decisions().is_empty());
        // The subnet comes back after its 1 h ban: 4 h.
        let t1 = t0 + chrono::Duration::seconds(3600 + 300);
        for i in 11..=13u8 {
            ban(
                &e,
                &format!("100.64.47.{i}"),
                "http_auth_failure",
                86_400,
                t1,
            );
        }
        let again = e.take_followup_decisions();
        assert_eq!(again[0].subject.to_string(), "100.64.47.0/24");
        assert_eq!(again[0].duration, Duration::from_secs(4 * 3600));

        let off = engine(serde_json::json!({ "subnet_escalation_min_hosts": 0 }));
        for i in 1..=8u8 {
            ban(&off, &format!("100.64.49.{i}"), "path_probe", 3600, t0);
        }
        assert!(off.take_followup_decisions().is_empty());
    }

    #[test]
    fn ipv6_escalates_per_slash48_counting_slash64s() {
        let e = engine(serde_json::json!({}));
        let t0 = Utc::now();
        // Four addresses of one /64: one subscriber, no escalation.
        for i in 1..=4u8 {
            ban(&e, &format!("2001:db8:5:1::{i:x}"), "path_probe", 3600, t0);
        }
        assert!(e.take_followup_decisions().is_empty());
        // Three more /64s of the same /48 (four in total).
        for n in 2..=4u8 {
            ban(&e, &format!("2001:db8:5:{n:x}::/64"), "scanner_fingerprint", 3600, t0);
        }
        let f = e.take_followup_decisions();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].subject.to_string(), "2001:db8:5::/48");
    }

    /// Replay 2026-10-22: six Cloudflare /24s were escalated (proxied and
    /// Workers traffic shares the anycast ranges). Host bans stay, the
    /// subnet ban does not happen.
    #[test]
    fn cloudflare_ranges_are_not_escalated_by_default() {
        let e = engine(serde_json::json!({}));
        let t0 = Utc::now();
        for i in 1..=6u8 {
            let d = ban(&e, &format!("172.70.1.{i}"), "path_probe", 3600, t0);
            assert_eq!(d.subject.prefix_len(), 32, "host bans still issued");
            ban(
                &e,
                &format!("2606:4700:10:{i:x}::1"),
                "path_probe",
                3600,
                t0,
            );
            ban(&e, &format!("2a06:98c3:1:{i:x}::1"), "path_probe", 3600, t0);
        }
        assert!(e.take_followup_decisions().is_empty());
        // Outside the ranges the same campaign still escalates.
        for i in 1..=4u8 {
            ban(&e, &format!("100.64.51.{i}"), "path_probe", 3600, t0);
        }
        let f = e.take_followup_decisions();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].subject.to_string(), "100.64.51.0/24");
    }

    #[test]
    fn escalation_exclude_lists_replace_and_extend() {
        let t0 = Utc::now();
        let campaign = |e: &DefaultScoringPlugin, net: &str| {
            for i in 1..=4u8 {
                ban(e, &format!("{net}.{i}"), "path_probe", 3600, t0);
            }
            e.take_followup_decisions().len()
        };
        // extra_* extends the defaults: Cloudflare and the extra net are off.
        let e = engine(serde_json::json!({
            "extra_subnet_escalation_exclude": ["100.64.52.0/23", "100.64.60.7"]
        }));
        assert_eq!(
            e.escalation_exclude.len(),
            DEFAULT_SUBNET_ESCALATION_EXCLUDE.len() + 2
        );
        assert_eq!(campaign(&e, "104.16.9"), 0);
        assert_eq!(campaign(&e, "100.64.53"), 0);
        // A single excluded address keeps its /24 from being escalated.
        assert_eq!(campaign(&e, "100.64.60"), 0);
        assert_eq!(campaign(&e, "100.64.61"), 1);
        // An explicit list replaces the defaults.
        let e = engine(serde_json::json!({ "subnet_escalation_exclude": ["100.64.52.0/24"] }));
        assert_eq!(campaign(&e, "100.64.52"), 0);
        assert_eq!(campaign(&e, "104.16.9"), 1);
        let e = engine(serde_json::json!({ "subnet_escalation_exclude": [] }));
        assert_eq!(campaign(&e, "104.16.9"), 1);
        // Invalid entries are rejected.
        for bad in ["104.16.0.0/33", "cloudflare", "2606:4700::/129"] {
            assert!(
                DefaultScoringPlugin::parse_config(
                    serde_json::json!({ "extra_subnet_escalation_exclude": [bad] })
                )
                .is_err(),
                "{bad}"
            );
        }
    }

    /// A short detector ban (path_probe query pattern, 6 h) escalates from
    /// its own length: 6 h -> 24 h -> 4 d, not straight to weeks. Only when
    /// the previous ban of the subject was longer does that one set the
    /// base (72 h -> 12 d).
    #[test]
    fn short_bans_escalate_from_their_own_length() {
        let e = engine(serde_json::json!({}));
        let t0 = Utc::now();
        let ip = "100.64.54.1";
        let six_h = 21_600u64;
        assert_eq!(
            ban(&e, ip, "path_probe", six_h, t0).duration.as_secs(),
            six_h
        );
        let t1 = t0 + chrono::Duration::seconds(six_h as i64 + 600);
        assert_eq!(
            ban(&e, ip, "path_probe", six_h, t1).duration.as_secs(),
            4 * six_h
        );
        let t2 = t1 + chrono::Duration::seconds(4 * six_h as i64 + 600);
        assert_eq!(
            ban(&e, ip, "path_probe", six_h, t2).duration.as_secs(),
            16 * six_h
        );
        // Back after the recidive window (7 d after the ban ended): fresh 6 h.
        let t3 = t2 + chrono::Duration::seconds(16 * six_h as i64 + 8 * DAY);
        assert_eq!(
            ban(&e, ip, "path_probe", six_h, t3).duration.as_secs(),
            six_h
        );

        let ip = "100.64.54.2";
        ban(&e, ip, "path_probe", 259_200, t0);
        let back = t0 + chrono::Duration::seconds(259_200 + 600);
        assert_eq!(
            ban(&e, ip, "path_probe", six_h, back).duration.as_secs(),
            4 * 259_200
        );
    }

    #[test]
    fn subnet_ban_decisions_do_not_count_as_hosts() {
        let e = engine(serde_json::json!({ "escalation_detectors": ["http_login_bruteforce"] }));
        let t0 = Utc::now();
        for i in 0..6i64 {
            // A /24 login subnet signal is already the subnet.
            ban(
                &e,
                "100.64.50.0/24",
                "http_login_bruteforce",
                3600,
                t0 + chrono::Duration::seconds(i),
            );
        }
        assert!(e.take_followup_decisions().is_empty());
    }

    #[test]
    fn escalation_config_validation() {
        assert!(DefaultScoringPlugin::parse_config(serde_json::json!({})).is_ok());
        for bad in [
            serde_json::json!({ "subnet_escalation_v4_prefix": 8 }),
            serde_json::json!({ "subnet_escalation_v4_prefix": 32 }),
            serde_json::json!({ "subnet_escalation_v6_prefix": 64 }),
            serde_json::json!({ "subnet_escalation_v6_prefix": 32 }),
        ] {
            assert!(
                DefaultScoringPlugin::parse_config(bad.clone()).is_err(),
                "{bad}"
            );
        }
        let schema = include_str!("../schema.json");
        let full = serde_json::json!({
            "accumulation_window_secs": 1800, "ban_severity_threshold": 100, "default_ban_duration_secs": 86400,
            "recidive_window_secs": 604800, "recidive_multiplier": 4, "recidive_max_ban_secs": 2592000,
            "subnet_escalation_v4_prefix": 24, "subnet_escalation_v6_prefix": 48,
            "subnet_escalation_min_hosts": 4, "subnet_escalation_window_secs": 3600,
            "subnet_escalation_ban_secs": 21600, "escalation_detectors": ["path_probe"]
        });
        assert!(hiveguard_plugin_api::validate_against_schema(schema, &full).is_ok());
        // The three keys of existing production configs still validate.
        let legacy = serde_json::json!({
            "accumulation_window_secs": 1800, "ban_severity_threshold": 100, "default_ban_duration_secs": 86400
        });
        assert!(hiveguard_plugin_api::validate_against_schema(schema, &legacy).is_ok());
        let excl = serde_json::json!({
            "subnet_escalation_exclude": ["173.245.48.0/20", "2606:4700::/32", "100.64.0.1"],
            "extra_subnet_escalation_exclude": ["100.64.0.0/10"]
        });
        assert!(hiveguard_plugin_api::validate_against_schema(schema, &excl).is_ok());
        assert!(DefaultScoringPlugin::parse_config(excl).is_ok());
        assert!(hiveguard_plugin_api::validate_against_schema(
            schema,
            &serde_json::json!({ "subnet_escalation_exclude_extra": [] })
        )
        .is_err());
        assert!(hiveguard_plugin_api::validate_against_schema(
            schema,
            &serde_json::json!({ "subnet_escalation_window_secs": 5 })
        )
        .is_err());
    }

    /// Production 2026-11: Basic-Auth stuffing sent the next address of a
    /// /24 about every 2 h; the 1 h escalation window never saw 4 hosts. An
    /// override gives http_auth_failure a 24 h window without touching the
    /// other detectors (CGNAT pools collect unrelated path_probe bans over a
    /// day).
    #[test]
    fn override_window_and_ban_apply_only_to_their_detector() {
        let e = engine(serde_json::json!({
            "subnet_escalation_overrides": {
                "http_auth_failure": { "window_secs": 86400, "ban_secs": 86400 }
            }
        }));
        let t0 = Utc::now();
        let every_2h = |i: u8| t0 + chrono::Duration::hours(2 * i as i64);
        for i in 1..=3u8 {
            ban(
                &e,
                &format!("100.64.91.{i}"),
                "http_auth_failure",
                86_400,
                every_2h(i),
            );
            ban(
                &e,
                &format!("100.64.92.{i}"),
                "path_probe",
                86_400,
                every_2h(i),
            );
            assert!(e.take_followup_decisions().is_empty(), "host {i}");
        }
        ban(&e, "100.64.92.4", "path_probe", 86_400, every_2h(4));
        assert!(
            e.take_followup_decisions().is_empty(),
            "path_probe keeps the 1 h window"
        );
        ban(&e, "100.64.91.4", "http_auth_failure", 86_400, every_2h(4));
        let f = e.take_followup_decisions();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].subject.to_string(), "100.64.91.0/24");
        assert_eq!(f[0].duration, Duration::from_secs(86_400));
        assert!(
            f[0].reason.contains("4 hosts")
                && f[0].reason.contains("within 1d (http_auth_failure)"),
            "{}",
            f[0].reason
        );
    }

    #[test]
    fn override_min_hosts_and_the_default_rule_coexist() {
        let e = engine(serde_json::json!({
            "subnet_escalation_overrides": {
                "http_auth_failure": { "min_hosts": 2, "window_secs": 86400 }
            }
        }));
        let t0 = Utc::now();
        ban(&e, "100.64.93.1", "http_auth_failure", 86_400, t0);
        assert!(e.take_followup_decisions().is_empty());
        // Another detector's ban in the same /24 does not satisfy the
        // override rule (it counts only http_auth_failure hosts) …
        ban(
            &e,
            "100.64.93.2",
            "path_probe",
            86_400,
            t0 + chrono::Duration::hours(5),
        );
        assert!(e.take_followup_decisions().is_empty());
        // … a second http_auth_failure host 10 h later does; the ban
        // inherits the default 6 h.
        ban(
            &e,
            "100.64.93.3",
            "http_auth_failure",
            86_400,
            t0 + chrono::Duration::hours(10),
        );
        let f = e.take_followup_decisions();
        assert_eq!(f.len(), 1);
        assert_eq!(f[0].duration, Duration::from_secs(21_600));
        // The default rule still mixes detectors inside 1 h, 4 hosts.
        for (i, d) in [
            "http_auth_failure",
            "path_probe",
            "webshell_probe",
            "ssh_bruteforce",
        ]
        .iter()
        .enumerate()
        {
            ban(
                &e,
                &format!("100.64.94.{}", i + 1),
                d,
                3600,
                t0 + chrono::Duration::minutes(i as i64),
            );
        }
        let f = e.take_followup_decisions();
        assert_eq!(f.len(), 1);
        assert!(f[0].reason.contains("within 1h"), "{}", f[0].reason);
    }

    #[test]
    fn longest_ban_wins_when_several_rules_fire() {
        let e = engine(serde_json::json!({
            "subnet_escalation_overrides": {
                "http_login_bruteforce": { "ban_secs": 172800 }
            }
        }));
        let t0 = Utc::now();
        for i in 1..=4u8 {
            ban(
                &e,
                &format!("100.64.95.{i}"),
                "http_login_bruteforce",
                86_400,
                t0,
            );
        }
        let f = e.take_followup_decisions();
        assert_eq!(f[0].duration, Duration::from_secs(172_800));
    }

    #[test]
    fn override_config_validation() {
        let ok = serde_json::json!({
            "subnet_escalation_overrides": {
                "http_auth_failure": { "window_secs": 86400, "ban_secs": 86400, "min_hosts": 3 },
                "http_login_bruteforce": {}
            }
        });
        assert!(DefaultScoringPlugin::parse_config(ok.clone()).is_ok());
        let schema = include_str!("../schema.json");
        assert!(hiveguard_plugin_api::validate_against_schema(schema, &ok).is_ok());
        for bad in [
            // Not an escalation detector (http_4xx_flood) / not in a custom list.
            serde_json::json!({ "subnet_escalation_overrides": { "http_4xx_flood": {} } }),
            serde_json::json!({
                "escalation_detectors": ["path_probe"],
                "subnet_escalation_overrides": { "http_auth_failure": {} }
            }),
            serde_json::json!({ "subnet_escalation_overrides": { "http_auth_failure": { "window_secs": 5 } } }),
            serde_json::json!({ "subnet_escalation_overrides": { "http_auth_failure": { "ban_secs": 1 } } }),
            serde_json::json!({ "subnet_escalation_overrides": { "http_auth_failure": { "min_hosts": 0 } } }),
            serde_json::json!({ "subnet_escalation_overrides": { "http_auth_failure": { "window": 60 } } }),
        ] {
            assert!(
                DefaultScoringPlugin::parse_config(bad.clone()).is_err(),
                "{bad}"
            );
        }
        for bad in [
            serde_json::json!({ "subnet_escalation_overrides": { "http_auth_failure": { "window_secs": 5 } } }),
            serde_json::json!({ "subnet_escalation_overrides": { "http_auth_failure": { "window": 60 } } }),
            serde_json::json!({ "subnet_escalation_overrides": { "http_auth_failure": 3 } }),
        ] {
            assert!(
                hiveguard_plugin_api::validate_against_schema(schema, &bad).is_err(),
                "{bad}"
            );
        }
    }

    /// A detector subnet signal (http_auth_failure / http_login_bruteforce
    /// subnet tier, http_flood) inside a Cloudflare range must not ban the
    /// anycast /24 — the same rule as for escalation. Host-scoped signals
    /// (/32, IPv6 /64) are unaffected.
    #[test]
    fn detector_subnet_signals_in_excluded_ranges_are_dropped() {
        let e = engine(serde_json::json!({}));
        let t0 = Utc::now();
        for net in ["104.16.9.0/24", "172.70.0.0/16", "2606:4700:10::/48"] {
            let sig = attack(net, "http_auth_failure", 86_400, t0);
            let ip = sig.source_ip.addr();
            e.record(sig);
            assert!(e.evaluate_at(ip, t0).is_none(), "{net}");
        }
        assert_eq!(e.excluded_subnet_signals.load(Ordering::Relaxed), 3);
        // Hosts inside the ranges are still banned.
        for (host, prefix) in [("104.16.9.7", 32u8), ("2606:4700:10:1::/64", 64)] {
            let d = ban(&e, host, "http_auth_failure", 86_400, t0);
            assert_eq!(d.subject.prefix_len(), prefix, "{host}");
        }
        // Outside the ranges the subnet ban goes through.
        assert_eq!(
            ban(&e, "100.64.96.0/24", "http_auth_failure", 86_400, t0)
                .subject
                .to_string(),
            "100.64.96.0/24"
        );
        // `subnet_escalation_exclude: []` turns the protection off.
        let open = engine(serde_json::json!({ "subnet_escalation_exclude": [] }));
        assert_eq!(
            ban(&open, "104.16.9.0/24", "http_flood", 3600, t0)
                .subject
                .to_string(),
            "104.16.9.0/24"
        );
    }

    #[test]
    fn history_is_swept() {
        // 250 hosts per /24 also escalate each /24 (5 subnet offences).
        let e = engine(serde_json::json!({ "recidive_window_secs": 3600 }));
        let t0 = Utc::now();
        for i in 0..(SWEEP_EVERY as u32 - 1) {
            let ip = format!("100.65.{}.{}", i / 250, i % 250 + 1);
            ban(&e, &ip, "path_probe", 60, t0);
        }
        assert_eq!(e.offences.len(), SWEEP_EVERY as usize - 1 + 5);
        // The 1024th decision, two hours later, sweeps the expired offences.
        ban(
            &e,
            "100.66.0.1",
            "path_probe",
            60,
            t0 + chrono::Duration::seconds(7200),
        );
        // Expired host offences are gone; the 5 subnet bans (6 h) are active.
        assert_eq!(e.offences.len(), 1 + 5);
        assert_eq!(e.subnets.len(), 1, "quiet subnet windows dropped");
    }

    // --- Unverified-source evidence (audit A-02: spoofed SYN -> port_scan) ---

    /// `[UFW BLOCK]` line as `source.firewall` turns it into an event.
    fn firewall_event(ip: &str, port: u16, at: DateTime<Utc>) -> hiveguard_core::NormalizedEvent {
        hiveguard_core::NormalizedEvent {
            timestamp: at,
            source_ip: ip.parse().unwrap(),
            event_type: hiveguard_core::models::EventType::PortAccess,
            source_name: "firewall".into(),
            raw_line: format!("[UFW BLOCK] SRC={ip} PROTO=TCP DPT={port} SYN"),
            metadata: [("port".to_string(), port.to_string())].into_iter().collect(),
        }
    }

    /// Production `detector.port_scan` defaults: 6 ports in 600 s, ban 48 h.
    fn port_scan_detector() -> hiveguard_core::detectors::PortScanDetector {
        hiveguard_core::detectors::PortScanDetector::with_config(
            Duration::from_secs(600),
            6,
            Duration::from_secs(172_800),
        )
    }

    /// Six spoofable firewall events -> detector -> scoring, as the pipeline
    /// does it; returns the decision for `ip`.
    fn spoofed_scan(
        e: &DefaultScoringPlugin,
        det: &hiveguard_core::detectors::PortScanDetector,
        ip: &str,
        at: DateTime<Utc>,
    ) -> Option<BanDecision> {
        use hiveguard_core::Detector;
        let mut decision = None;
        for (i, port) in [22u16, 23, 25, 445, 3389, 8080].into_iter().enumerate() {
            let t = at + chrono::Duration::seconds(i as i64 * 60);
            if let Some(sig) = det.process(&firewall_event(ip, port, t)) {
                let key = sig.source_ip.addr();
                e.record(sig);
                decision = e.evaluate_at(key, t);
            }
        }
        decision
    }

    #[test]
    fn six_firewall_events_give_a_short_local_only_ban() {
        let e = engine(serde_json::json!({}));
        let det = port_scan_detector();
        let d = spoofed_scan(&e, &det, "100.64.70.9", Utc::now()).expect("6 ports ban");
        assert_eq!(d.subject.to_string(), "100.64.70.9/32");
        assert_eq!(d.duration, Duration::from_secs(86_400), "48 h capped at 24 h");
        assert_eq!(d.source, BanSource::LocalDetector("port_scan".into()));
        assert!(
            d.reason.contains("unverified source (port_scan"),
            "{}",
            d.reason
        );
        // The source name is what the cluster keys its local-only list on.
        assert!(hiveguard_core::config::TrustConfig::default()
            .local_only_detectors
            .iter()
            .any(|n| n == "port_scan"));
        assert!(e.offences.is_empty(), "not an offence");
    }

    #[test]
    fn four_spoofed_hosts_of_one_slash24_do_not_escalate() {
        let t0 = Utc::now();
        // Defaults, and an operator who put port_scan back on the list.
        for cfg in [
            serde_json::json!({}),
            serde_json::json!({ "escalation_detectors": ["port_scan", "port_scan_slow"] }),
        ] {
            let e = engine(cfg);
            let det = port_scan_detector();
            for h in 1..=8u8 {
                let d = spoofed_scan(&e, &det, &format!("100.64.71.{h}"), t0)
                    .expect("host ban");
                assert_eq!(d.subject.prefix_len(), 32);
            }
            assert!(e.take_followup_decisions().is_empty(), "no /24 ban");
            assert!(e.subnets.is_empty() && e.offences.is_empty());
        }
    }

    #[test]
    fn verified_evidence_keeps_full_ban_and_escalation() {
        let e = engine(serde_json::json!({}));
        let t0 = Utc::now();
        // Port-scan signal plus SSH brute force that bans on its own.
        e.record(attack("100.64.72.1", "port_scan", 172_800, t0));
        e.record(attack("100.64.72.1", "ssh_bruteforce", 86_400, t0));
        let d = e.evaluate_at("100.64.72.1".parse().unwrap(), t0).unwrap();
        assert_eq!(d.source, BanSource::LocalDetector("ssh_bruteforce".into()));
        assert_eq!(d.duration, Duration::from_secs(86_400), "from verified evidence");
        assert!(!d.reason.contains("unverified"), "{}", d.reason);
        assert_eq!(e.offences.len(), 1, "counts as an offence");

        // Verified evidence below the threshold: the ban is unverified.
        let mut weak = attack("100.64.72.2", "ssh_bruteforce", 86_400, t0);
        weak.severity = 50;
        e.record(weak);
        e.record(attack("100.64.72.2", "port_scan", 172_800, t0));
        let d = e.evaluate_at("100.64.72.2".parse().unwrap(), t0).unwrap();
        assert_eq!(d.source, BanSource::LocalDetector("port_scan".into()));
        assert_eq!(d.duration, Duration::from_secs(86_400));
    }

    #[test]
    fn unverified_handling_is_configurable() {
        let t0 = Utc::now();
        let off = engine(serde_json::json!({ "unverified_source_detectors": [] }));
        let d = spoofed_scan(&off, &port_scan_detector(), "100.64.73.1", t0).unwrap();
        assert_eq!(d.duration, Duration::from_secs(172_800), "older behaviour");
        assert!(!d.reason.contains("unverified"));

        let uncapped = engine(serde_json::json!({ "unverified_source_max_ban_secs": 0 }));
        let d = spoofed_scan(&uncapped, &port_scan_detector(), "100.64.73.2", t0).unwrap();
        assert_eq!(d.duration, Duration::from_secs(172_800));
        assert!(d.reason.contains("unverified"), "still never escalated");

        let schema = include_str!("../schema.json");
        for ok in [
            serde_json::json!({ "unverified_source_detectors": ["port_scan"] }),
            serde_json::json!({ "unverified_source_max_ban_secs": 0 }),
        ] {
            assert!(hiveguard_plugin_api::validate_against_schema(schema, &ok).is_ok(), "{ok}");
        }
        for bad in [
            serde_json::json!({ "unverified_source_detectors": "port_scan" }),
            serde_json::json!({ "unverified_source_max_ban_secs": -1 }),
        ] {
            assert!(hiveguard_plugin_api::validate_against_schema(schema, &bad).is_err(), "{bad}");
        }
        assert!(!DEFAULT_ESCALATION_DETECTORS.contains(&"port_scan"));
        assert!(!DEFAULT_ESCALATION_DETECTORS.contains(&"port_scan_slow"));
    }

    #[test]
    fn sub_threshold_signals_of_rotating_sources_are_swept() {
        let e = engine(serde_json::json!({}));
        let t0 = Utc::now() - chrono::Duration::seconds(7200);
        // 100k sources with one sub-threshold signal each (window 1800 s).
        for i in 0..100_000u32 {
            let ip = std::net::Ipv4Addr::from(u32::from(std::net::Ipv4Addr::new(100, 64, 0, 0)) + i);
            let mut sig = make_signal(&ip.to_string(), 20);
            sig.timestamp = t0;
            e.record(sig);
        }
        assert_eq!(e.signals.len(), 100_000);
        // The periodic sweep in `evaluate` removes the stale buckets.
        for _ in 0..SIGNAL_SWEEP_EVERY {
            assert!(e.evaluate("100.66.0.1".parse().unwrap()).is_none());
        }
        assert_eq!(e.signals.len(), 0);

        // Live signals stay.
        e.record(make_signal("100.66.0.2", 20));
        e.sweep_signals(Utc::now());
        assert_eq!(e.signals.len(), 1);
    }

    #[test]
    fn signal_buckets_are_capped_keeping_the_highest_scores() {
        let e = engine(serde_json::json!({}));
        let now = Utc::now();
        for i in 0..(SIGNALS_MAX as u32 + 10) {
            let ip = std::net::Ipv4Addr::from(u32::from(std::net::Ipv4Addr::new(100, 64, 0, 0)) + i);
            // One bucket near the threshold, the rest low.
            let sev = if i == 7 { 90 } else { 10 };
            e.record(make_signal(&ip.to_string(), sev));
        }
        e.sweep_signals(now);
        assert!(e.signals.len() <= SIGNALS_MAX);
        assert!(e.signals.contains_key(&"100.64.0.7".parse::<IpAddr>().unwrap()));
    }
}
