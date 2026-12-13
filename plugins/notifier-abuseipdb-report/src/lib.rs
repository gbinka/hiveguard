//! # hiveguard-plugin-notifier-abuseipdb-report
//!
//! Reports **high-confidence local bans** to AbuseIPDB so other operators can
//! block the same sources. Built for the data-protection constraints of
//! sharing IP addresses (personal data under the GDPR):
//!
//! - **Dry run by default** — nothing leaves the host until `dry_run: false`;
//!   every would-be report is appended to `<data_dir>/reports.jsonl`.
//! - **Only allow-listed evidence** — a ban is reported only when one of the
//!   signals it was built from ([`AlertEvent::IpBanned::evidence`]) matches a
//!   rule (detector + reason fragment). Rate/volume detectors, soft
//!   reconnaissance, CTI-triggered bans (someone else's verdict), subnet bans
//!   and non-global addresses are never reported.
//! - **Delayed and re-checked** — a report waits `delay_secs` (default 1 h)
//!   and is sent only if the ban is still active and the address is not
//!   whitelisted at that moment (asked through the daemon's control socket),
//!   so a false positive the operator unbanned in time is never published.
//!   If the ban state cannot be read, nothing is sent (fail closed).
//! - **Minimal content** — the comment names only the rule's category label;
//!   request paths, user names, user agents and detector reasons are never
//!   sent.
//! - **Bounded** — per-address cooldown (default 7 days), daily cap, retries
//!   for 429/5xx only.
//!
//! State (pending queue, last report per address, daily counter) survives a
//! restart in `<data_dir>/state.json`.

use std::collections::{BTreeSet, HashMap};
use std::io::Write as _;
use std::net::{IpAddr, Ipv4Addr};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use tracing::{info, warn};

use hiveguard_core::api::{ApiRequest, ApiResponse};
use hiveguard_plugin_api::prelude::*;
use hiveguard_plugin_utils::http;

pub const PLUGIN_ID: &str = "notifier.abuseipdb_report";
pub const PLUGIN_VERSION: &str = "0.1.0";

const DEFAULT_API_URL: &str = "https://api.abuseipdb.com/api/v2/report";
/// AbuseIPDB truncates longer comments.
const MAX_COMMENT_CHARS: usize = 1024;
/// Upper bound of the pending queue (a ban storm must not grow it forever).
const MAX_PENDING: usize = 5000;
/// Attempts for retryable failures (429, 5xx, network, ban state unreadable).
const MAX_ATTEMPTS: u8 = 4;
/// `reports.jsonl` is rotated to `reports.jsonl.1` past this size.
const MAX_LOG_BYTES: u64 = 10 * 1024 * 1024;
/// AbuseIPDB category "SQL Injection", added by rules with `sqli_category`.
const CATEGORY_SQLI: u8 = 16;
/// Fragments of a path_probe reason that indicate an SQL injection pattern.
const SQLI_TOKENS: &[&str] = &[
    "union", "select", "sleep(", "benchmark(", "extractvalue", "updatexml",
    "information_schema", "order by", "pg_sleep", "elt(", "waitfor delay",
];

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default = "default_true")]
    dry_run: bool,
    #[serde(default)]
    api_key: Option<String>,
    #[serde(default = "default_api_url")]
    api_url: String,
    #[serde(default = "default_delay")]
    delay_secs: u64,
    #[serde(default = "default_interval")]
    check_interval_secs: u64,
    #[serde(default = "default_cooldown")]
    report_cooldown_secs: u64,
    #[serde(default = "default_max_per_day")]
    max_reports_per_day: u32,
    #[serde(default = "default_socket")]
    control_socket: String,
    #[serde(default = "default_timeout")]
    timeout_secs: u64,
    #[serde(default = "default_prefix")]
    comment_prefix: String,
    /// Replaces the built-in rules when present.
    #[serde(default)]
    rules: Option<Vec<Rule>>,
}

fn default_true() -> bool { true }
fn default_api_url() -> String { DEFAULT_API_URL.into() }
fn default_delay() -> u64 { 3600 }
fn default_interval() -> u64 { 60 }
fn default_cooldown() -> u64 { 7 * 86_400 }
fn default_max_per_day() -> u32 { 200 }
fn default_socket() -> String { "/run/hiveguard/hiveguard.sock".into() }
fn default_timeout() -> u64 { 15 }
fn default_prefix() -> String { "HiveGuard".into() }

/// Which evidence makes a ban reportable, and how it is categorised.
#[derive(Debug, Clone, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    /// Core detector name as in `DetectionSignal::detector_name`.
    pub detector: String,
    /// Case-insensitive fragments; the rule matches when the signal reason
    /// contains any of them. Empty = every signal of the detector.
    #[serde(default)]
    pub reason_contains: Vec<String>,
    /// AbuseIPDB category ids (1–23).
    pub categories: Vec<u8>,
    /// Text sent in the comment (keep it generic — no paths, no user names).
    pub label: String,
    /// Also add category 16 (SQL Injection) when the reason quotes an SQL
    /// pattern.
    #[serde(default)]
    pub sqli_category: bool,
}

/// Built-in rules: evidence that is very unlikely to come from a legitimate
/// visitor. Deliberately absent: rate detectors (http_flood, 4xx_flood,
/// distributed_crawl), soft reconnaissance, plain path probes (e.g.
/// `/xmlrpc.php`, hit by WordPress.com's Jetpack), user-agent fingerprints
/// (research scanners), spoofable port scans and single-source SSH failures
/// (a user mistyping a password).
pub fn default_rules() -> Vec<Rule> {
    let rule = |detector: &str, reason: &[&str], categories: &[u8], label: &str, sqli: bool| Rule {
        detector: detector.into(),
        reason_contains: reason.iter().map(|s| s.to_string()).collect(),
        categories: categories.to_vec(),
        label: label.into(),
        sqli_category: sqli,
    };
    vec![
        rule("honeypot", &[], &[21], "request to a decoy URL that is never linked", false),
        rule(
            "path_probe",
            &["query pattern", "base64 payload", "referer payload", "path traversal", "script in upload directory"],
            &[21],
            "web application exploit payload",
            true,
        ),
        rule("webshell_probe", &[], &[21], "webshell probing", false),
        rule("ssh_bruteforce", &["SSH user spray"], &[18, 22], "SSH password spraying", false),
        rule("ssh_bruteforce", &["SSH user enumeration"], &[18, 22], "SSH user enumeration", false),
    ]
}

fn validate(cfg: &Config, rules: &[Rule]) -> PluginResult<()> {
    let bad = |m: String| Err(PluginError::ConfigValidation(m));
    if !cfg.dry_run && cfg.api_key.as_deref().is_none_or(|k| k.trim().is_empty()) {
        return bad("api_key is required when dry_run is false".into());
    }
    if !(cfg.api_url.starts_with("https://") || cfg.api_url.starts_with("http://")) {
        return bad(format!("api_url must be an http(s) URL, got {:?}", cfg.api_url));
    }
    if cfg.check_interval_secs == 0 || cfg.timeout_secs == 0 {
        return bad("check_interval_secs and timeout_secs must be > 0".into());
    }
    if rules.is_empty() {
        return bad("rules must not be empty (remove the plugin to disable reporting)".into());
    }
    for r in rules {
        if r.detector.trim().is_empty() || r.label.trim().is_empty() {
            return bad("every rule needs a detector and a label".into());
        }
        if r.categories.is_empty() || r.categories.iter().any(|c| !(1..=23).contains(c)) {
            return bad(format!("rule {:?}: categories must be AbuseIPDB ids 1–23", r.detector));
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Classification
// ---------------------------------------------------------------------------

/// Outcome of matching a ban's evidence against the rules.
#[derive(Debug, Clone, PartialEq)]
pub struct Classification {
    pub categories: Vec<u8>,
    pub labels: Vec<String>,
}

/// `None` = not reportable.
pub fn classify(rules: &[Rule], evidence: &[SignalSummary]) -> Option<Classification> {
    let mut categories: BTreeSet<u8> = BTreeSet::new();
    let mut labels: Vec<String> = Vec::new();
    for item in evidence {
        let reason = item.reason.to_lowercase();
        for rule in rules {
            if rule.detector != item.detector {
                continue;
            }
            let hit = rule.reason_contains.is_empty()
                || rule.reason_contains.iter().any(|f| reason.contains(&f.to_lowercase()));
            if !hit {
                continue;
            }
            categories.extend(rule.categories.iter().copied());
            if rule.sqli_category && SQLI_TOKENS.iter().any(|t| reason.contains(t)) {
                categories.insert(CATEGORY_SQLI);
            }
            if !labels.contains(&rule.label) {
                labels.push(rule.label.clone());
            }
        }
    }
    if categories.is_empty() {
        None
    } else {
        Some(Classification { categories: categories.into_iter().collect(), labels })
    }
}

/// Publicly routable unicast address (not private, loopback, link-local,
/// CGN, documentation, benchmarking, reserved, multicast, ULA).
pub fn is_reportable_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => is_global_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_global_v4(v4);
            }
            let s = v6.segments();
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (s[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
                || (s[0] == 0x2001 && s[1] == 0x0db8)) // documentation
                && (s[0] & 0xe000) == 0x2000 // global unicast 2000::/3
        }
    }
}

fn is_global_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    !(ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_broadcast()
        || ip.is_documentation()
        || ip.is_unspecified()
        || ip.is_multicast()
        || o[0] == 0
        || (o[0] == 100 && (o[1] & 0xc0) == 64) // CGN 100.64.0.0/10
        || (o[0] == 198 && (o[1] & 0xfe) == 18) // benchmarking 198.18.0.0/15
        || o[0] >= 240) // reserved
}

fn host_addr(net: &IpNet) -> Option<IpAddr> {
    let host = match net {
        IpNet::V4(n) => n.prefix_len() == 32,
        IpNet::V6(n) => n.prefix_len() == 128,
    };
    host.then(|| net.addr())
}

fn build_comment(prefix: &str, labels: &[String]) -> String {
    let body = labels.join("; ");
    let c = if prefix.trim().is_empty() { body } else { format!("{prefix}: {body}") };
    c.chars().take(MAX_COMMENT_CHARS).collect()
}

// ---------------------------------------------------------------------------
// Ban state (control socket) — abstracted for tests
// ---------------------------------------------------------------------------

/// Active bans and whitelist at one moment.
#[derive(Debug, Clone, Default)]
pub struct BanSnapshot {
    pub bans: Vec<IpNet>,
    pub whitelist: Vec<IpNet>,
}

impl BanSnapshot {
    /// The host ban itself must still exist. A covering subnet ban (e.g. a
    /// /24 escalation) does not count: an operator who unbanned the address
    /// decided about this host, whatever its neighbours did.
    fn banned(&self, ip: IpAddr) -> bool {
        self.bans.iter().any(|n| host_addr(n) == Some(ip))
    }
    fn whitelisted(&self, ip: IpAddr) -> bool {
        self.whitelist.iter().any(|n| n.contains(&ip))
    }
}

#[async_trait]
pub trait BanView: Send + Sync {
    async fn snapshot(&self) -> Result<BanSnapshot, String>;
}

/// Reads the ban store through the daemon's own Unix control socket (the
/// plugin runs inside the daemon, as its user, so it can open the socket).
pub struct SocketBanView {
    path: PathBuf,
    timeout: Duration,
}

impl SocketBanView {
    async fn request(&self, req: &ApiRequest) -> Result<ApiResponse, String> {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
        let fut = async {
            let stream = tokio::net::UnixStream::connect(&self.path)
                .await
                .map_err(|e| format!("connect {}: {e}", self.path.display()))?;
            let (reader, mut writer) = stream.into_split();
            let mut line = serde_json::to_string(req).map_err(|e| e.to_string())?;
            line.push('\n');
            writer.write_all(line.as_bytes()).await.map_err(|e| e.to_string())?;
            writer.flush().await.map_err(|e| e.to_string())?;
            drop(writer);
            let mut resp = String::new();
            BufReader::new(reader).read_line(&mut resp).await.map_err(|e| e.to_string())?;
            serde_json::from_str::<ApiResponse>(resp.trim()).map_err(|e| format!("bad response: {e}"))
        };
        tokio::time::timeout(self.timeout, fut)
            .await
            .map_err(|_| "control socket timeout".to_string())?
    }
}

fn parse_nets<'a>(items: impl Iterator<Item = &'a str>) -> Vec<IpNet> {
    items
        .filter_map(|s| s.parse::<IpNet>().ok().or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from)))
        .collect()
}

#[async_trait]
impl BanView for SocketBanView {
    async fn snapshot(&self) -> Result<BanSnapshot, String> {
        let bans = match self.request(&ApiRequest::ListBans { limit: None }).await? {
            ApiResponse::BanList { bans } => parse_nets(bans.iter().map(|b| b.subject.as_str())),
            ApiResponse::Error { message } => return Err(message),
            other => return Err(format!("unexpected response {other:?}")),
        };
        let whitelist = match self.request(&ApiRequest::ListWhitelist).await? {
            ApiResponse::WhitelistEntries { entries } => parse_nets(entries.iter().map(|s| s.as_str())),
            ApiResponse::Error { message } => return Err(message),
            other => return Err(format!("unexpected response {other:?}")),
        };
        Ok(BanSnapshot { bans, whitelist })
    }
}

// ---------------------------------------------------------------------------
// Persistent state
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
struct Pending {
    ip: IpAddr,
    banned_at: DateTime<Utc>,
    due: DateTime<Utc>,
    categories: Vec<u8>,
    comment: String,
    #[serde(default)]
    attempts: u8,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
struct State {
    #[serde(default)]
    pending: Vec<Pending>,
    /// Address → time of the last report (or dry-run entry).
    #[serde(default)]
    last_reported: HashMap<IpAddr, DateTime<Utc>>,
    /// UTC day (`YYYY-MM-DD`) the counter belongs to.
    #[serde(default)]
    day: String,
    #[serde(default)]
    day_count: u32,
}

/// One line of `reports.jsonl`.
#[derive(Debug, Serialize)]
struct LogLine<'a> {
    ts: DateTime<Utc>,
    ip: IpAddr,
    banned_at: DateTime<Utc>,
    categories: &'a [u8],
    comment: &'a str,
    dry_run: bool,
    outcome: &'a str,
}

enum SendError {
    /// 429 / 5xx / network — try again later.
    Retry(String),
    /// 4xx other than 429 — the report itself is wrong.
    Fatal(String),
}

// ---------------------------------------------------------------------------
// Reporter core (no plugin plumbing — unit-testable)
// ---------------------------------------------------------------------------

pub struct Reporter {
    cfg: Config,
    rules: Vec<Rule>,
    state: Mutex<State>,
    state_path: PathBuf,
    log_path: PathBuf,
    client: reqwest::Client,
    bans: Arc<dyn BanView>,
}

impl Reporter {
    fn new(cfg: Config, data_dir: &Path, bans: Arc<dyn BanView>) -> PluginResult<Self> {
        let rules = cfg.rules.clone().unwrap_or_else(default_rules);
        validate(&cfg, &rules)?;
        std::fs::create_dir_all(data_dir)
            .map_err(|e| PluginError::Runtime(format!("data_dir {}: {e}", data_dir.display())))?;
        let state_path = data_dir.join("state.json");
        let state = match std::fs::read(&state_path) {
            Ok(b) => serde_json::from_slice::<State>(&b).unwrap_or_else(|e| {
                warn!(plugin = PLUGIN_ID, error = %e, "state.json unreadable — starting empty");
                State::default()
            }),
            Err(_) => State::default(),
        };
        let client = http::build_client(Duration::from_secs(cfg.timeout_secs))?;
        Ok(Reporter {
            log_path: data_dir.join("reports.jsonl"),
            state: Mutex::new(state),
            state_path,
            client,
            bans,
            rules,
            cfg,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Queue a ban for a delayed report. Returns whether it was queued.
    fn enqueue(&self, subject: &IpNet, evidence: &[SignalSummary], now: DateTime<Utc>) -> bool {
        let Some(ip) = host_addr(subject) else { return false };
        if !is_reportable_addr(ip) {
            return false;
        }
        let Some(class) = classify(&self.rules, evidence) else { return false };
        let cooldown = chrono::Duration::seconds(self.cfg.report_cooldown_secs as i64);
        {
            let mut st = self.lock();
            if st.pending.iter().any(|p| p.ip == ip) {
                return false;
            }
            if st.last_reported.get(&ip).is_some_and(|t| now - *t < cooldown) {
                return false;
            }
            if st.pending.len() >= MAX_PENDING {
                warn!(plugin = PLUGIN_ID, "pending queue full — ban not queued for reporting");
                return false;
            }
            st.pending.push(Pending {
                ip,
                banned_at: now,
                due: now + chrono::Duration::seconds(self.cfg.delay_secs as i64),
                categories: class.categories,
                comment: build_comment(&self.cfg.comment_prefix, &class.labels),
                attempts: 0,
            });
        }
        self.persist();
        true
    }

    /// Handle every queued report whose delay has passed.
    async fn process_due(&self, now: DateTime<Utc>) {
        let due: Vec<Pending> = {
            let mut st = self.lock();
            let (due, rest): (Vec<_>, Vec<_>) = st.pending.drain(..).partition(|p| p.due <= now);
            st.pending = rest;
            due
        };
        if due.is_empty() {
            return;
        }
        let snapshot = match self.bans.snapshot().await {
            Ok(s) => s,
            Err(e) => {
                warn!(plugin = PLUGIN_ID, error = %e, "ban state unavailable — reports postponed (nothing sent)");
                for p in due {
                    self.retry_or_drop(p, now, "ban state unavailable");
                }
                self.persist();
                return;
            }
        };
        for mut p in due {
            if !snapshot.banned(p.ip) {
                self.log(&p, now, "skipped: ban no longer active");
                continue;
            }
            if snapshot.whitelisted(p.ip) {
                self.log(&p, now, "skipped: whitelisted");
                continue;
            }
            let cooldown = chrono::Duration::seconds(self.cfg.report_cooldown_secs as i64);
            let over_limit = {
                let mut st = self.lock();
                let today = now.format("%Y-%m-%d").to_string();
                if st.day != today {
                    st.day = today;
                    st.day_count = 0;
                }
                if st.last_reported.get(&p.ip).is_some_and(|t| now - *t < cooldown) {
                    drop(st);
                    self.log(&p, now, "skipped: reported recently");
                    continue;
                }
                st.day_count >= self.cfg.max_reports_per_day
            };
            if over_limit {
                self.log(&p, now, "skipped: daily limit reached");
                continue;
            }
            let outcome = if self.cfg.dry_run {
                Ok(())
            } else {
                self.send(&p).await
            };
            match outcome {
                Ok(()) => {
                    {
                        let mut st = self.lock();
                        st.day_count += 1;
                        st.last_reported.insert(p.ip, now);
                    }
                    if self.cfg.dry_run {
                        info!(plugin = PLUGIN_ID, ip = %p.ip, categories = ?p.categories, "dry run: would report to AbuseIPDB");
                        self.log(&p, now, "dry_run");
                    } else {
                        info!(plugin = PLUGIN_ID, ip = %p.ip, categories = ?p.categories, "reported to AbuseIPDB");
                        self.log(&p, now, "reported");
                    }
                }
                Err(SendError::Retry(e)) => {
                    warn!(plugin = PLUGIN_ID, ip = %p.ip, error = %e, "report failed — will retry");
                    p.due = now; // retry_or_drop sets the next due time
                    self.retry_or_drop(p, now, &format!("error: {e}"));
                }
                Err(SendError::Fatal(e)) => {
                    warn!(plugin = PLUGIN_ID, ip = %p.ip, error = %e, "report rejected — dropped");
                    self.log(&p, now, &format!("rejected: {e}"));
                }
            }
        }
        self.persist();
    }

    fn retry_or_drop(&self, mut p: Pending, now: DateTime<Utc>, why: &str) {
        p.attempts = p.attempts.saturating_add(1);
        if p.attempts >= MAX_ATTEMPTS {
            self.log(&p, now, &format!("dropped after {} attempts: {why}", p.attempts));
            return;
        }
        // 15 min, 30 min, 60 min …
        let backoff = 900i64 << (p.attempts - 1).min(4);
        p.due = now + chrono::Duration::seconds(backoff);
        self.lock().pending.push(p);
    }

    async fn send(&self, p: &Pending) -> Result<(), SendError> {
        let key = self.cfg.api_key.as_deref().unwrap_or_default();
        let categories = p.categories.iter().map(|c| c.to_string()).collect::<Vec<_>>().join(",");
        let form = [
            ("ip", p.ip.to_string()),
            ("categories", categories),
            ("comment", p.comment.clone()),
            ("timestamp", p.banned_at.to_rfc3339()),
        ];
        let resp = self
            .client
            .post(&self.cfg.api_url)
            .header("Key", key)
            .header("Accept", "application/json")
            .form(&form)
            .send()
            .await
            .map_err(|e| SendError::Retry(format!("HTTP: {}", e.without_url())))?;
        let status = resp.status();
        if status.is_success() {
            return Ok(());
        }
        let body: String = resp.text().await.unwrap_or_default().chars().take(200).collect();
        let msg = format!("HTTP {status}: {body}");
        if status.as_u16() == 429 || status.is_server_error() {
            Err(SendError::Retry(msg))
        } else {
            Err(SendError::Fatal(msg))
        }
    }

    fn log(&self, p: &Pending, now: DateTime<Utc>, outcome: &str) {
        let line = LogLine {
            ts: now,
            ip: p.ip,
            banned_at: p.banned_at,
            categories: &p.categories,
            comment: &p.comment,
            dry_run: self.cfg.dry_run,
            outcome,
        };
        let Ok(mut json) = serde_json::to_string(&line) else { return };
        json.push('\n');
        if std::fs::metadata(&self.log_path).is_ok_and(|m| m.len() > MAX_LOG_BYTES) {
            let _ = std::fs::rename(&self.log_path, self.log_path.with_extension("jsonl.1"));
        }
        let res = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)
            .and_then(|mut f| f.write_all(json.as_bytes()));
        if let Err(e) = res {
            warn!(plugin = PLUGIN_ID, error = %e, "cannot write reports.jsonl");
        }
    }

    /// Write `state.json` atomically; old `last_reported` entries are pruned.
    fn persist(&self) {
        let json = {
            let mut st = self.lock();
            let horizon = Utc::now() - chrono::Duration::seconds(self.cfg.report_cooldown_secs as i64);
            st.last_reported.retain(|_, t| *t >= horizon);
            serde_json::to_vec_pretty(&*st)
        };
        let Ok(json) = json else { return };
        let tmp = self.state_path.with_extension("json.tmp");
        let res = std::fs::write(&tmp, json).and_then(|_| std::fs::rename(&tmp, &self.state_path));
        if let Err(e) = res {
            warn!(plugin = PLUGIN_ID, error = %e, "cannot write state.json");
        }
    }

    #[cfg(test)]
    fn pending_len(&self) -> usize {
        self.lock().pending.len()
    }
}

// ---------------------------------------------------------------------------
// Plugin plumbing
// ---------------------------------------------------------------------------

pub struct AbuseIpdbReporter {
    manifest: PluginManifest,
    reporter: Arc<Reporter>,
    shutdown: CancellationToken,
}

impl AbuseIpdbReporter {
    pub fn manifest_fn() -> PluginManifest {
        PluginManifest {
            id: PLUGIN_ID,
            version: PLUGIN_VERSION,
            description: "Reports high-confidence local bans to AbuseIPDB (delayed, re-checked, dry run by default).",
            kind: PluginKind::Notifier,
            author: "HiveGuard",
            docs_url: None,
        }
    }

    pub fn create(
        ctx: PluginContext,
        cfg: serde_json::Value,
    ) -> BoxFuture<'static, PluginResult<Box<dyn NotifierPlugin>>> {
        Box::pin(async move {
            let parsed: Config = serde_json::from_value(cfg)
                .map_err(|e| PluginError::ConfigValidation(e.to_string()))?;
            let bans = Arc::new(SocketBanView {
                path: PathBuf::from(&parsed.control_socket),
                timeout: Duration::from_secs(parsed.timeout_secs),
            });
            let plugin = Self::build(parsed, &ctx.data_dir, bans, ctx.shutdown.clone())?;
            plugin.spawn_worker();
            Ok(Box::new(plugin) as Box<dyn NotifierPlugin>)
        })
    }

    fn build(
        cfg: Config,
        data_dir: &Path,
        bans: Arc<dyn BanView>,
        shutdown: CancellationToken,
    ) -> PluginResult<Self> {
        let dry_run = cfg.dry_run;
        let delay = cfg.delay_secs;
        let reporter = Reporter::new(cfg, data_dir, bans)?;
        info!(
            plugin = PLUGIN_ID,
            dry_run,
            delay_secs = delay,
            rules = reporter.rules.len(),
            pending = reporter.lock().pending.len(),
            "initialised{}",
            if dry_run { " — DRY RUN, nothing is sent (see reports.jsonl)" } else { "" }
        );
        Ok(AbuseIpdbReporter { manifest: Self::manifest_fn(), reporter: Arc::new(reporter), shutdown })
    }

    fn spawn_worker(&self) {
        let reporter = Arc::clone(&self.reporter);
        let shutdown = self.shutdown.clone();
        let every = Duration::from_secs(reporter.cfg.check_interval_secs);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => break,
                    _ = tokio::time::sleep(every) => reporter.process_due(Utc::now()).await,
                }
            }
        });
    }
}

#[async_trait]
impl Plugin for AbuseIpdbReporter {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    /// Configuration is applied in [`AbuseIpdbReporter::create`].
    async fn init(&mut self, _cfg: serde_json::Value) -> PluginResult<()> {
        Ok(())
    }

    async fn shutdown(&mut self) -> PluginResult<()> {
        self.shutdown.cancel();
        self.reporter.persist();
        Ok(())
    }
}

#[async_trait]
impl NotifierPlugin for AbuseIpdbReporter {
    async fn notify(&self, event: &AlertEvent) -> PluginResult<()> {
        if let AlertEvent::IpBanned { ip, evidence, .. } = event {
            self.reporter.enqueue(ip, evidence, Utc::now());
        }
        Ok(())
    }

    fn supports(&self, kind: AlertKind) -> bool {
        kind == AlertKind::IpBanned
    }
}

inventory::submit! {
    PluginDescriptor {
        id: PLUGIN_ID,
        kind: PluginKind::Notifier,
        api_version: API_VERSION,
        manifest: AbuseIpdbReporter::manifest_fn,
        config_schema: include_str!("../schema.json"),
        factory: PluginFactory::Notifier(AbuseIpdbReporter::create),
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use hiveguard_plugin_api::context::parking_lot_compat::RegistryHandle;
    use hiveguard_plugin_api::secrets::SecretResolver;
    use serde_json::json;
    use wiremock::matchers::{body_string_contains, header, method};
    use wiremock::{Mock, MockServer, ResponseTemplate};

    struct FakeBans(Mutex<Result<BanSnapshot, String>>);

    #[async_trait]
    impl BanView for FakeBans {
        async fn snapshot(&self) -> Result<BanSnapshot, String> {
            self.0.lock().unwrap().clone()
        }
    }

    fn fake(bans: &[&str], whitelist: &[&str]) -> Arc<FakeBans> {
        Arc::new(FakeBans(Mutex::new(Ok(BanSnapshot {
            bans: bans.iter().map(|s| s.parse().unwrap()).collect(),
            whitelist: whitelist.iter().map(|s| s.parse().unwrap()).collect(),
        }))))
    }

    fn cfg(v: serde_json::Value) -> Config {
        serde_json::from_value(v).unwrap()
    }

    fn reporter(dir: &Path, v: serde_json::Value, bans: Arc<dyn BanView>) -> Reporter {
        Reporter::new(cfg(v), dir, bans).unwrap()
    }

    fn ev(detector: &str, reason: &str) -> SignalSummary {
        SignalSummary { detector: detector.into(), reason: reason.into(), severity: 100 }
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn log_lines(dir: &Path) -> Vec<serde_json::Value> {
        std::fs::read_to_string(dir.join("reports.jsonl"))
            .unwrap_or_default()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    }

    /// Anchor of the test timelines: the current hour. It must not be a fixed
    /// date, because `persist()` prunes `last_reported` against the wall
    /// clock (a fixed anchor older than `report_cooldown_secs` makes the
    /// cooldown assertions fail once that much real time has passed).
    fn t0() -> DateTime<Utc> {
        static T0: std::sync::OnceLock<DateTime<Utc>> = std::sync::OnceLock::new();
        *T0.get_or_init(|| {
            let now = Utc::now().timestamp();
            DateTime::from_timestamp(now - now % 3600, 0).unwrap()
        })
    }

    fn test_ctx(dir: &Path) -> PluginContext {
        PluginContext::new(
            PLUGIN_ID.to_string(),
            dir.to_path_buf(),
            Arc::new(SecretResolver::new()),
            PluginMetrics { registry: Arc::new(RegistryHandle::default()), plugin_id: PLUGIN_ID.to_string() },
            CancellationToken::new(),
        )
    }

    #[test]
    fn manifest_is_a_notifier() {
        let m = AbuseIpdbReporter::manifest_fn();
        assert_eq!(m.id, "notifier.abuseipdb_report");
        assert_eq!(m.kind, PluginKind::Notifier);
    }

    #[tokio::test]
    async fn factory_accepts_empty_config_as_dry_run() {
        let dir = tempfile::tempdir().unwrap();
        let p = AbuseIpdbReporter::create(test_ctx(dir.path()), json!({})).await.unwrap();
        assert!(p.supports(AlertKind::IpBanned));
        assert!(!p.supports(AlertKind::SubnetBanned));
    }

    #[tokio::test]
    async fn factory_rejects_live_mode_without_key_unknown_keys_and_bad_rules() {
        let dir = tempfile::tempdir().unwrap();
        for bad in [
            json!({"dry_run": false}),
            json!({"dry_run": false, "api_key": "  "}),
            json!({"api_key": "k", "typo_key": 1}),
            json!({"rules": []}),
            json!({"rules": [{"detector": "honeypot", "categories": [99], "label": "x"}]}),
            json!({"rules": [{"detector": "honeypot", "categories": [21], "label": ""}]}),
            json!({"api_url": "ftp://x"}),
        ] {
            match AbuseIpdbReporter::create(test_ctx(dir.path()), bad.clone()).await {
                Err(PluginError::ConfigValidation(_)) => {}
                Err(e) => panic!("{bad}: expected ConfigValidation, got {e:?}"),
                Ok(_) => panic!("{bad}: expected rejection"),
            }
        }
    }

    #[test]
    fn classify_reports_only_high_confidence_evidence() {
        let r = default_rules();
        let c = classify(&r, &[ev("honeypot", "Honeypot path accessed: /backup.sql")]).unwrap();
        assert_eq!(c.categories, vec![21]);

        let c = classify(&r, &[ev("path_probe", "Path probe: query pattern 'union select' matched in request from 1.2.3.4")]).unwrap();
        assert_eq!(c.categories, vec![16, 21], "SQL pattern adds SQL Injection");
        let c = classify(&r, &[ev("path_probe", "Path probe: query pattern '${jndi:' matched in request from 1.2.3.4")]).unwrap();
        assert_eq!(c.categories, vec![21]);

        let c = classify(&r, &[ev("ssh_bruteforce", "SSH user spray: user 'root' failed from 5 sources in 1h (incl. 1.2.3.4/32)")]).unwrap();
        assert_eq!(c.categories, vec![18, 22]);

        for not in [
            ev("path_probe", "Path probe: reconnaissance '/wp-json/wp/v2/users' from 1.2.3.4 (3 distinct in 20 min)"),
            ev("path_probe", "Path probe: request to suspicious path '/xmlrpc.php' from 1.2.3.4"),
            ev("ssh_bruteforce", "SSH brute-force: 6 failed logins from 1.2.3.4/32 in window"),
            ev("http_flood", "HTTP flood"),
            ev("scanner_fingerprint", "Scanner fingerprint: user-agent matches 'censysinspect'"),
            ev("port_scan", "Port scan detected"),
        ] {
            assert_eq!(classify(&r, std::slice::from_ref(&not)), None, "{not:?}");
        }
        assert_eq!(classify(&r, &[]), None, "CTI bans carry no evidence");
    }

    #[test]
    fn comment_carries_labels_only() {
        let r = default_rules();
        let c = classify(&r, &[
            ev("honeypot", "Honeypot path accessed: /old-admin-backup/"),
            ev("path_probe", "Path probe: base64 payload 'union select' matched in request from 1.2.3.4"),
        ])
        .unwrap();
        let comment = build_comment("HiveGuard", &c.labels);
        assert_eq!(comment, "HiveGuard: request to a decoy URL that is never linked; web application exploit payload");
        assert!(!comment.contains("backup") && !comment.contains("union"));
    }

    #[test]
    fn only_public_unicast_addresses_are_reportable() {
        for ok in ["203.0.114.1", "8.8.8.8", "2a01:4f8::1"] {
            assert!(is_reportable_addr(ok.parse().unwrap()), "{ok}");
        }
        for no in [
            "10.1.2.3", "192.168.1.1", "172.16.0.1", "127.0.0.1", "169.254.1.1", "100.64.0.1", "192.0.2.1",
            "198.18.0.1", "240.0.0.1", "0.1.2.3", "::1", "fe80::1", "fd00::1", "2001:db8::1", "::ffff:10.0.0.1",
            "ff02::1",
        ] {
            assert!(!is_reportable_addr(no.parse().unwrap()), "{no}");
        }
    }

    #[tokio::test]
    async fn enqueue_skips_subnets_private_unclassified_and_duplicates() {
        let dir = tempfile::tempdir().unwrap();
        let r = reporter(dir.path(), json!({}), fake(&[], &[]));
        let hp = [ev("honeypot", "Honeypot path accessed: /backup.sql")];
        assert!(!r.enqueue(&net("203.0.114.0/24"), &hp, t0()), "subnet");
        assert!(!r.enqueue(&net("10.0.0.5/32"), &hp, t0()), "private");
        assert!(!r.enqueue(&net("203.0.114.5/32"), &[ev("http_flood", "x")], t0()), "unclassified");
        assert!(r.enqueue(&net("203.0.114.5/32"), &hp, t0()));
        assert!(!r.enqueue(&net("203.0.114.5/32"), &hp, t0()), "already pending");
        assert_eq!(r.pending_len(), 1);
    }

    #[tokio::test]
    async fn waits_for_the_delay_then_dry_runs_only_while_still_banned() {
        let dir = tempfile::tempdir().unwrap();
        let bans = fake(&["203.0.114.5/32", "203.0.114.6/32"], &["203.0.114.6/32"]);
        let r = reporter(dir.path(), json!({"delay_secs": 3600}), bans);
        let hp = [ev("honeypot", "Honeypot path accessed: /backup.sql")];
        for ip in ["203.0.114.5/32", "203.0.114.6/32", "203.0.114.7/32"] {
            assert!(r.enqueue(&net(ip), &hp, t0()));
        }

        r.process_due(t0() + chrono::Duration::seconds(3599)).await;
        assert!(log_lines(dir.path()).is_empty(), "nothing before the delay");
        assert_eq!(r.pending_len(), 3);

        r.process_due(t0() + chrono::Duration::seconds(3600)).await;
        let lines = log_lines(dir.path());
        let outcome = |ip: &str| {
            lines.iter().find(|l| l["ip"] == ip).map(|l| l["outcome"].as_str().unwrap().to_string()).unwrap()
        };
        assert_eq!(outcome("203.0.114.5"), "dry_run");
        assert_eq!(outcome("203.0.114.6"), "skipped: whitelisted");
        assert_eq!(outcome("203.0.114.7"), "skipped: ban no longer active");
        assert_eq!(r.pending_len(), 0);
        assert!(lines.iter().all(|l| l["dry_run"] == true));

        // Cooldown: a new ban of the same address within 7 days is not queued.
        assert!(!r.enqueue(&net("203.0.114.5/32"), &hp, t0() + chrono::Duration::hours(5)));
        assert!(r.enqueue(&net("203.0.114.5/32"), &hp, t0() + chrono::Duration::days(8)));
    }

    #[tokio::test]
    async fn unreadable_ban_state_sends_nothing_and_retries() {
        let dir = tempfile::tempdir().unwrap();
        let bans = Arc::new(FakeBans(Mutex::new(Err("socket down".into()))));
        let r = reporter(dir.path(), json!({"delay_secs": 0}), bans.clone());
        r.enqueue(&net("203.0.114.5/32"), &[ev("webshell_probe", "x")], t0());
        r.process_due(t0()).await;
        assert!(log_lines(dir.path()).is_empty());
        assert_eq!(r.pending_len(), 1, "postponed, not dropped");

        *bans.0.lock().unwrap() = Ok(BanSnapshot { bans: vec![net("203.0.114.5/32")], whitelist: vec![] });
        r.process_due(t0() + chrono::Duration::minutes(10)).await;
        assert!(log_lines(dir.path()).is_empty(), "backoff is 15 min");
        r.process_due(t0() + chrono::Duration::minutes(15)).await;
        assert_eq!(log_lines(dir.path())[0]["outcome"], "dry_run");
    }

    #[tokio::test]
    async fn unbanned_host_is_not_reported_even_inside_a_banned_subnet() {
        let dir = tempfile::tempdir().unwrap();
        // The operator unbanned 203.0.114.5; a /24 escalation still covers it.
        let r = reporter(dir.path(), json!({"delay_secs": 0}), fake(&["203.0.114.0/24"], &[]));
        r.enqueue(&net("203.0.114.5/32"), &[ev("honeypot", "x")], t0());
        r.process_due(t0()).await;
        assert_eq!(log_lines(dir.path())[0]["outcome"], "skipped: ban no longer active");
    }

    #[tokio::test]
    async fn daily_limit_is_enforced() {
        let dir = tempfile::tempdir().unwrap();
        let bans = fake(&["203.0.114.1/32", "203.0.114.2/32", "203.0.114.3/32"], &[]);
        let r = reporter(dir.path(), json!({"delay_secs": 0, "max_reports_per_day": 2}), bans);
        for i in 1..=3 {
            r.enqueue(&net(&format!("203.0.114.{i}/32")), &[ev("honeypot", "x")], t0());
        }
        r.process_due(t0()).await;
        let outcomes: Vec<String> =
            log_lines(dir.path()).iter().map(|l| l["outcome"].as_str().unwrap().to_string()).collect();
        assert_eq!(outcomes.iter().filter(|o| *o == "dry_run").count(), 2);
        assert_eq!(outcomes.iter().filter(|o| *o == "skipped: daily limit reached").count(), 1);
    }

    #[tokio::test]
    async fn pending_reports_survive_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        {
            let r = reporter(dir.path(), json!({}), fake(&[], &[]));
            assert!(r.enqueue(&net("203.0.114.5/32"), &[ev("honeypot", "x")], t0()));
        }
        let r = reporter(dir.path(), json!({}), fake(&["203.0.114.5/32"], &[]));
        assert_eq!(r.pending_len(), 1);
        r.process_due(t0() + chrono::Duration::hours(2)).await;
        assert_eq!(log_lines(dir.path())[0]["outcome"], "dry_run");
    }

    #[tokio::test]
    async fn live_mode_posts_minimal_form_to_abuseipdb() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(header("Key", "test-key"))
            .and(header("Accept", "application/json"))
            .and(body_string_contains("ip=203.0.114.5"))
            .and(body_string_contains("categories=18%2C22"))
            .and(body_string_contains("comment=HiveGuard%3A+SSH+password+spraying"))
            .respond_with(ResponseTemplate::new(200).set_body_string(r#"{"data":{"abuseConfidenceScore":52}}"#))
            .expect(1)
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let r = reporter(
            dir.path(),
            json!({"dry_run": false, "api_key": "test-key", "api_url": server.uri(), "delay_secs": 0}),
            fake(&["203.0.114.5/32"], &[]),
        );
        r.enqueue(&net("203.0.114.5/32"), &[ev("ssh_bruteforce", "SSH user spray: user 'root' failed from 5 sources")], t0());
        r.process_due(t0()).await;
        let lines = log_lines(dir.path());
        assert_eq!(lines[0]["outcome"], "reported");
        assert_eq!(lines[0]["dry_run"], false);
        let body = &server.received_requests().await.unwrap()[0].body;
        let body = String::from_utf8_lossy(body);
        assert!(!body.contains("root"), "user names are never sent: {body}");
    }

    #[tokio::test]
    async fn rate_limited_reports_are_retried_and_client_errors_dropped() {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .and(body_string_contains("ip=203.0.114.5"))
            .respond_with(ResponseTemplate::new(429))
            .mount(&server)
            .await;
        Mock::given(method("POST"))
            .and(body_string_contains("ip=203.0.114.6"))
            .respond_with(ResponseTemplate::new(422).set_body_string("bad ip"))
            .mount(&server)
            .await;
        let dir = tempfile::tempdir().unwrap();
        let r = reporter(
            dir.path(),
            json!({"dry_run": false, "api_key": "k", "api_url": server.uri(), "delay_secs": 0}),
            fake(&["203.0.114.5/32", "203.0.114.6/32"], &[]),
        );
        r.enqueue(&net("203.0.114.5/32"), &[ev("honeypot", "x")], t0());
        r.enqueue(&net("203.0.114.6/32"), &[ev("honeypot", "x")], t0());
        r.process_due(t0()).await;
        assert_eq!(r.pending_len(), 1, "429 is retried later");
        let lines = log_lines(dir.path());
        assert_eq!(lines.len(), 1);
        assert!(lines[0]["outcome"].as_str().unwrap().starts_with("rejected: HTTP 422"));
    }
}
