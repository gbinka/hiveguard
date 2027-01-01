//! Daemon-side logic behind the `/api/agent/*` analysis surface
//! (`docs/AGENT_API.md`). Pure functions over snapshots so they are easy to
//! unit-test; `DaemonUiApi` only gathers the inputs (ban store, threat ring
//! buffer, metrics text, plugin entries) and delegates here. Log scanning
//! lives in `agent_logs.rs`.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;

use chrono::{DateTime, Duration, Utc};
use ipnet::IpNet;
use serde_json::{json, Map, Value};
use tokio::sync::broadcast;

use hiveguard_core::config::{HiveGuardConfig, PluginConfigEntry};
use hiveguard_core::models::{BanRecord, BanSource};
use hiveguard_plugin_api::registry::{find_descriptor, iter_descriptors};
use hiveguard_plugin_api::secrets::Placeholder;
use hiveguard_plugin_api::{plugin_kind_name, AgentEvent, BanInfo, PluginError, ThreatInfo};

use crate::agent_logs::{parse_time_spec, AgentError, LogEngine};

/// Broadcast capacity for incremental agent events. A busy node emits a few
/// signals per second; a slow SSE consumer lags (and is told so) rather than
/// stalling the pipeline.
pub const AGENT_EVENT_CHANNEL_CAP: usize = 1024;

/// Everything `DaemonUiApi` needs to serve the agent surface.
pub struct AgentSupport {
    /// `plugins:` entries from the loaded config (effective detector config).
    pub plugin_entries: Vec<PluginConfigEntry>,
    /// Log scanning engine; `None` when the daemon was built without one.
    pub log_engine: Option<Arc<LogEngine>>,
    /// Incremental event fan-out (`/api/agent/stream`).
    pub events: broadcast::Sender<AgentEvent>,
    /// Subjects seen in the previous ban snapshot, for add/remove diffing.
    pub last_subjects: std::sync::Mutex<Option<HashSet<String>>>,
}

impl AgentSupport {
    pub fn new(plugin_entries: Vec<PluginConfigEntry>, log_engine: Option<LogEngine>) -> Self {
        let (events, _) = broadcast::channel(AGENT_EVENT_CHANNEL_CAP);
        Self {
            plugin_entries,
            log_engine: log_engine.map(Arc::new),
            events,
            last_subjects: std::sync::Mutex::new(None),
        }
    }

    /// Build a support object with no config knowledge (tests, minimal hosts).
    pub fn empty() -> Self {
        Self::new(Vec::new(), None)
    }

    /// Emit a detection signal to agent subscribers.
    pub fn emit_signal(&self, info: &ThreatInfo) {
        let _ = self.events.send(AgentEvent::Signal(info.clone()));
    }

    /// Diff the current ban snapshot against the previous one and emit
    /// `ban_added` / `ban_removed` events. The first call only primes the
    /// baseline (no burst of 1500 "added" events on startup).
    pub fn emit_ban_diff(&self, current: &[BanInfo]) {
        let now: HashSet<String> = current.iter().map(|b| b.subject.clone()).collect();
        let mut guard = self.last_subjects.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(prev) = guard.as_ref() {
            if self.events.receiver_count() > 0 {
                for b in current.iter().filter(|b| !prev.contains(&b.subject)) {
                    let _ = self.events.send(AgentEvent::BanAdded(b.clone()));
                }
                for subject in prev.difference(&now) {
                    let _ = self.events.send(AgentEvent::BanRemoved { subject: subject.clone() });
                }
            }
        }
        *guard = Some(now);
    }
}

/// Map an engine error onto the plugin error the REST layer understands
/// (`ConfigValidation` → 400, `NotFound` → 404, `Runtime` → 503).
pub fn to_plugin_error(e: AgentError) -> PluginError {
    match e {
        AgentError::BadRequest(m) => PluginError::ConfigValidation(m),
        AgentError::NotFound(m) => PluginError::NotFound(m),
        AgentError::Unavailable(m) | AgentError::Internal(m) => PluginError::Runtime(m),
        AgentError::Busy(m) => PluginError::Busy(m),
    }
}

/// Sanitise an agent response built from log/event data and mark it as
/// untrusted (`data_trust`, per-element `instruction_like`). See
/// `hiveguard_plugin_api::sanitize`.
pub fn finalize_untrusted(v: Value) -> Value {
    hiveguard_plugin_api::sanitize::finalize_untrusted_response(v)
}

/// [`finalize_untrusted`] for journal entries: the daemon's own messages use
/// "unban"/"whitelist", so only the strong prompt-injection patterns flag
/// `instruction_like` there (the MCP server does the same for `hg_journal`).
pub fn finalize_untrusted_journal(v: Value) -> Value {
    hiveguard_plugin_api::sanitize::finalize_untrusted_journal_response(v)
}

// ---------------------------------------------------------------------------
// Parameter helpers (query params arrive as a JSON object of strings; bodies
// may carry real JSON types — accept both).
// ---------------------------------------------------------------------------

fn p_str(params: &Value, key: &str) -> Option<String> {
    match params.get(key)? {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(b.to_string()),
        _ => None,
    }
}

fn p_bool(params: &Value, key: &str) -> Result<bool, AgentError> {
    match params.get(key) {
        None | Some(Value::Null) => Ok(false),
        Some(Value::Bool(b)) => Ok(*b),
        Some(Value::String(s)) => match s.to_ascii_lowercase().as_str() {
            "1" | "true" | "yes" | "on" => Ok(true),
            "0" | "false" | "no" | "off" | "" => Ok(false),
            other => Err(AgentError::BadRequest(format!("`{key}`: expected boolean, got `{other}`"))),
        },
        Some(other) => Err(AgentError::BadRequest(format!("`{key}`: expected boolean, got {other}"))),
    }
}

fn p_usize(params: &Value, key: &str, default: usize, max: usize) -> Result<usize, AgentError> {
    let v = match params.get(key) {
        None | Some(Value::Null) => return Ok(default),
        Some(Value::Number(n)) => n
            .as_u64()
            .ok_or_else(|| AgentError::BadRequest(format!("`{key}` must be a non-negative integer")))?,
        Some(Value::String(s)) => s
            .trim()
            .parse::<u64>()
            .map_err(|_| AgentError::BadRequest(format!("`{key}` must be a non-negative integer")))?,
        Some(other) => return Err(AgentError::BadRequest(format!("`{key}`: unexpected value {other}"))),
    };
    Ok((v as usize).min(max))
}

fn p_time(params: &Value, key: &str, now: DateTime<Utc>) -> Result<Option<DateTime<Utc>>, AgentError> {
    match p_str(params, key) {
        None => Ok(None),
        Some(s) => parse_time_spec(&s, now)
            .map(Some)
            .map_err(|e| AgentError::BadRequest(format!("`{key}`: {e}"))),
    }
}

fn rfc3339(t: &DateTime<Utc>) -> String {
    t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
}

fn parse_rfc3339(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s).ok().map(|t| t.with_timezone(&Utc))
}

fn source_kind(src: &BanSource) -> &'static str {
    match src {
        BanSource::LocalDetector(_) => "detector",
        BanSource::ClusterPeer(_) => "peer",
        BanSource::ManualAdmin => "admin",
    }
}

fn is_subnet(net: &IpNet) -> bool {
    net.prefix_len() < net.max_prefix_len()
}

fn sorted_counts(map: HashMap<String, u64>) -> Value {
    let mut v: Vec<(String, u64)> = map.into_iter().collect();
    v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    Value::Object(v.into_iter().map(|(k, n)| (k, json!(n))).collect())
}

// ---------------------------------------------------------------------------
// Bans
// ---------------------------------------------------------------------------

/// `bans` block of the overview.
pub fn bans_overview(records: &[BanRecord], now: DateTime<Utc>) -> Value {
    let h1 = now - Duration::hours(1);
    let h24 = now - Duration::hours(24);
    let mut by_source: HashMap<String, u64> = HashMap::new();
    let mut by_detector: HashMap<String, u64> = HashMap::new();
    let (mut permanent, mut subnets, mut expiring_1h, mut created_1h, mut created_24h) = (0, 0, 0, 0, 0);
    for r in records {
        *by_source.entry(source_kind(&r.source).to_string()).or_default() += 1;
        if let BanSource::LocalDetector(d) = &r.source {
            *by_detector.entry(d.clone()).or_default() += 1;
        }
        match r.expires_at {
            None => permanent += 1,
            Some(e) if e <= now + Duration::hours(1) => expiring_1h += 1,
            _ => {}
        }
        if is_subnet(&r.subject) {
            subnets += 1;
        }
        if r.created_at >= h1 {
            created_1h += 1;
        }
        if r.created_at >= h24 {
            created_24h += 1;
        }
    }
    json!({
        "total": records.len(),
        "permanent": permanent,
        "subnets": subnets,
        "expiring_1h": expiring_1h,
        "created_1h": created_1h,
        "created_24h": created_24h,
        "by_source": sorted_counts(by_source),
        "by_detector": sorted_counts(by_detector),
    })
}

/// `GET /api/agent/bans` (§3.2).
pub fn filter_bans(
    records: Vec<BanRecord>,
    params: &Value,
    now: DateTime<Utc>,
    max_results: usize,
    to_info: impl Fn(BanRecord) -> BanInfo,
) -> Result<Value, AgentError> {
    let total = records.len();
    let source = p_str(params, "source").map(|s| s.to_ascii_lowercase());
    if let Some(s) = &source {
        if !matches!(s.as_str(), "detector" | "peer" | "admin") {
            return Err(AgentError::BadRequest(format!(
                "`source` must be one of detector|peer|admin, got `{s}`"
            )));
        }
    }
    let detector = p_str(params, "detector");
    let since = p_time(params, "since", now)?;
    let until = p_time(params, "until", now)?;
    let subnet_only = p_bool(params, "subnet_only")?;
    let permanent_only = p_bool(params, "permanent_only")?;
    let q = p_str(params, "q").map(|s| s.to_ascii_lowercase());
    let sort = p_str(params, "sort").unwrap_or_else(|| "created_at".into());
    if !matches!(sort.as_str(), "created_at" | "expires_at" | "severity" | "subject") {
        return Err(AgentError::BadRequest(format!(
            "`sort` must be one of created_at|expires_at|severity|subject, got `{sort}`"
        )));
    }
    let order = p_str(params, "order").unwrap_or_else(|| "desc".into()).to_ascii_lowercase();
    if !matches!(order.as_str(), "asc" | "desc") {
        return Err(AgentError::BadRequest("`order` must be asc|desc".into()));
    }
    let limit = p_usize(params, "limit", 100, max_results)?;
    let offset = p_usize(params, "offset", 0, usize::MAX)?;

    let mut matched: Vec<BanRecord> = records
        .into_iter()
        .filter(|r| source.as_deref().is_none_or(|s| source_kind(&r.source) == s))
        .filter(|r| {
            detector.as_deref().is_none_or(|d| matches!(&r.source, BanSource::LocalDetector(n) if n == d))
        })
        .filter(|r| since.is_none_or(|t| r.created_at >= t))
        .filter(|r| until.is_none_or(|t| r.created_at <= t))
        .filter(|r| !subnet_only || is_subnet(&r.subject))
        .filter(|r| !permanent_only || r.expires_at.is_none())
        .filter(|r| {
            q.as_deref().is_none_or(|q| {
                r.subject.to_string().contains(q) || r.reason.to_ascii_lowercase().contains(q)
            })
        })
        .collect();

    let mut by_source: HashMap<String, u64> = HashMap::new();
    let mut by_detector: HashMap<String, u64> = HashMap::new();
    for r in &matched {
        *by_source.entry(source_kind(&r.source).to_string()).or_default() += 1;
        if let BanSource::LocalDetector(d) = &r.source {
            *by_detector.entry(d.clone()).or_default() += 1;
        }
    }

    matched.sort_by(|a, b| {
        let ord = match sort.as_str() {
            "expires_at" => a.expires_at.cmp(&b.expires_at),
            "severity" => a.severity.cmp(&b.severity),
            "subject" => a.subject.cmp(&b.subject),
            _ => a.created_at.cmp(&b.created_at),
        };
        if order == "desc" { ord.reverse() } else { ord }
    });

    let matched_n = matched.len();
    let items: Vec<BanInfo> = matched.into_iter().skip(offset).take(limit).map(to_info).collect();
    Ok(json!({
        "total": total,
        "matched": matched_n,
        "limit": limit,
        "offset": offset,
        "by_source": sorted_counts(by_source),
        "by_detector": sorted_counts(by_detector),
        "items": items,
    }))
}

// ---------------------------------------------------------------------------
// Threats (recent detection signals)
// ---------------------------------------------------------------------------

struct IpAgg {
    count: u64,
    max_severity: u8,
    detectors: BTreeMap<String, u64>,
    first: Option<DateTime<Utc>>,
    last: Option<DateTime<Utc>>,
}

fn top_ips(threats: &[&ThreatInfo], top: usize) -> Value {
    let mut by_ip: HashMap<String, IpAgg> = HashMap::new();
    for t in threats {
        let ts = parse_rfc3339(&t.timestamp);
        let e = by_ip.entry(t.ip.clone()).or_insert(IpAgg {
            count: 0,
            max_severity: 0,
            detectors: BTreeMap::new(),
            first: None,
            last: None,
        });
        e.count += 1;
        e.max_severity = e.max_severity.max(t.severity);
        *e.detectors.entry(t.detector.clone()).or_default() += 1;
        if let Some(ts) = ts {
            e.first = Some(e.first.map_or(ts, |f| f.min(ts)));
            e.last = Some(e.last.map_or(ts, |l| l.max(ts)));
        }
    }
    let mut v: Vec<(String, IpAgg)> = by_ip.into_iter().collect();
    v.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| b.1.max_severity.cmp(&a.1.max_severity)));
    Value::Array(
        v.into_iter()
            .take(top)
            .map(|(ip, a)| {
                json!({
                    "ip": ip,
                    "count": a.count,
                    "max_severity": a.max_severity,
                    "detectors": a.detectors.keys().cloned().collect::<Vec<_>>(),
                    "first_seen": a.first.as_ref().map(rfc3339),
                    "last_seen": a.last.as_ref().map(rfc3339),
                })
            })
            .collect(),
    )
}

fn by_detector(threats: &[&ThreatInfo]) -> Value {
    let mut m: HashMap<String, u64> = HashMap::new();
    for t in threats {
        *m.entry(t.detector.clone()).or_default() += 1;
    }
    sorted_counts(m)
}

/// `threats` block of the overview. `threats` is newest-first.
pub fn threats_overview(threats: &[ThreatInfo], now: DateTime<Utc>) -> Value {
    let h1 = now - Duration::hours(1);
    let h24 = now - Duration::hours(24);
    let all: Vec<&ThreatInfo> = threats.iter().collect();
    let last_1h = all.iter().filter(|t| parse_rfc3339(&t.timestamp).is_some_and(|ts| ts >= h1)).count();
    let last_24h = all.iter().filter(|t| parse_rfc3339(&t.timestamp).is_some_and(|ts| ts >= h24)).count();
    json!({
        "buffered": threats.len(),
        "last_1h": last_1h,
        "last_24h": last_24h,
        "by_detector": by_detector(&all),
        "top_ips": top_ips(&all, 10),
    })
}

/// `GET /api/agent/threats` (§3.3). `threats` is newest-first; the default
/// window is the last hour.
pub fn filter_threats(
    threats: &[ThreatInfo],
    params: &Value,
    now: DateTime<Utc>,
    max_results: usize,
) -> Result<Value, AgentError> {
    let since = p_time(params, "since", now)?.unwrap_or(now - Duration::hours(1));
    let until = p_time(params, "until", now)?;
    let detector = p_str(params, "detector");
    let ip_filter: Option<IpNet> = match p_str(params, "ip") {
        None => None,
        Some(s) => Some(
            s.parse::<IpNet>()
                .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| AgentError::BadRequest(format!("`ip`: not an IP or CIDR: `{s}`")))?,
        ),
    };
    let min_severity = p_usize(params, "min_severity", 0, 255)? as u8;
    let limit = p_usize(params, "limit", 200, max_results)?;
    let offset = p_usize(params, "offset", 0, usize::MAX)?;

    let matched: Vec<&ThreatInfo> = threats
        .iter()
        .filter(|t| {
            let ts = parse_rfc3339(&t.timestamp);
            ts.is_none_or(|ts| ts >= since) && until.is_none_or(|u| ts.is_none_or(|ts| ts <= u))
        })
        .filter(|t| detector.as_deref().is_none_or(|d| t.detector == d))
        .filter(|t| {
            ip_filter.is_none_or(|net| t.ip.parse::<IpAddr>().is_ok_and(|ip| net.contains(&ip)))
        })
        .filter(|t| t.severity >= min_severity)
        .collect();

    let items: Vec<&ThreatInfo> = matched.iter().copied().skip(offset).take(limit).collect();
    Ok(json!({
        "buffered": threats.len(),
        "matched": matched.len(),
        "limit": limit,
        "offset": offset,
        "window": { "since": rfc3339(&since), "until": until.as_ref().map(rfc3339) },
        "by_detector": by_detector(&matched),
        "top_ips": top_ips(&matched, 25),
        "items": items,
    }))
}

// ---------------------------------------------------------------------------
// Metrics text → counters block
// ---------------------------------------------------------------------------

/// One sample from the OpenMetrics exposition.
#[derive(Debug, Clone, PartialEq)]
pub struct MetricSample {
    pub name: String,
    pub labels: BTreeMap<String, String>,
    pub value: f64,
}

/// Minimal OpenMetrics/Prometheus text parser (enough for our own registry
/// output: `name{a="b",c="d"} 12` / `name 12`, `# …` comments, `# EOF`).
pub fn parse_metrics_text(text: &str) -> Vec<MetricSample> {
    let mut out = Vec::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (head, rest) = match line.find('{') {
            Some(i) => {
                let close = match line[i..].find('}') {
                    Some(c) => i + c,
                    None => continue,
                };
                (&line[..i], Some((&line[i + 1..close], line[close + 1..].trim())))
            }
            None => (line, None),
        };
        let (name, labels, value_str) = match rest {
            Some((labels_raw, value_part)) => (head, parse_labels(labels_raw), value_part),
            None => {
                let mut it = head.split_whitespace();
                let n = match it.next() {
                    Some(n) => n,
                    None => continue,
                };
                (n, BTreeMap::new(), it.next().unwrap_or(""))
            }
        };
        let value_str = value_str.split_whitespace().next().unwrap_or("");
        let Ok(value) = value_str.parse::<f64>() else { continue };
        out.push(MetricSample { name: name.to_string(), labels, value });
    }
    out
}

fn parse_labels(raw: &str) -> BTreeMap<String, String> {
    let mut m = BTreeMap::new();
    let mut rest = raw;
    while let Some(eq) = rest.find('=') {
        let key = rest[..eq].trim().trim_start_matches(',').trim().to_string();
        let after = &rest[eq + 1..];
        let Some(after) = after.strip_prefix('"') else { break };
        // find closing unescaped quote
        let mut end = None;
        let mut escaped = false;
        for (i, ch) in after.char_indices() {
            match ch {
                '\\' if !escaped => escaped = true,
                '"' if !escaped => {
                    end = Some(i);
                    break;
                }
                _ => escaped = false,
            }
        }
        let Some(end) = end else { break };
        let val = after[..end].replace("\\\"", "\"").replace("\\\\", "\\");
        m.insert(key, val);
        rest = &after[end + 1..];
    }
    m
}

/// `counters` block of the overview from the rendered metrics text.
pub fn counters_from_metrics(text: &str) -> Value {
    let samples = parse_metrics_text(text);
    let mut events: BTreeMap<String, f64> = BTreeMap::new();
    let mut signals: BTreeMap<String, f64> = BTreeMap::new();
    let mut bans_created: BTreeMap<String, f64> = BTreeMap::new();
    let (mut bans_expired, mut peer_count, mut memory, mut whitelisted, mut active) = (0.0, 0.0, 0.0, 0.0, 0.0);
    for s in samples {
        match s.name.as_str() {
            "hiveguard_events_processed_total" => {
                if let Some(l) = s.labels.get("source") {
                    *events.entry(l.clone()).or_default() += s.value;
                }
            }
            "hiveguard_detection_signals_total" => {
                if let Some(l) = s.labels.get("detector") {
                    *signals.entry(l.clone()).or_default() += s.value;
                }
            }
            "hiveguard_bans_created_total" => {
                if let Some(l) = s.labels.get("detector") {
                    *bans_created.entry(l.clone()).or_default() += s.value;
                }
            }
            "hiveguard_bans_expired_total" => bans_expired = s.value,
            "hiveguard_peer_count" => peer_count = s.value,
            "hiveguard_memory_usage_bytes" => memory = s.value,
            "hiveguard_whitelisted_count" => whitelisted = s.value,
            "hiveguard_active_bans" => active = s.value,
            _ => {}
        }
    }
    let to_obj = |m: BTreeMap<String, f64>| -> Value {
        Value::Object(m.into_iter().map(|(k, v)| (k, json!(v as u64))).collect())
    };
    json!({
        "events_processed": to_obj(events),
        "detection_signals": to_obj(signals),
        "bans_created": to_obj(bans_created),
        "bans_expired": bans_expired as u64,
        "active_bans": active as u64,
        "peer_count": peer_count as i64,
        "memory_bytes": memory as u64,
        "whitelisted": whitelisted as u64,
    })
}

// ---------------------------------------------------------------------------
// Detectors + catalogue
// ---------------------------------------------------------------------------

/// Summarise a plugin's draft-07 `schema.json` into `{key: {type, default, description, enum}}`.
pub fn schema_summary(schema_json: &str) -> Map<String, Value> {
    let mut out = Map::new();
    let Ok(schema) = serde_json::from_str::<Value>(schema_json) else { return out };
    let Some(props) = schema.get("properties").and_then(Value::as_object) else { return out };
    let required: HashSet<String> = schema
        .get("required")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect())
        .unwrap_or_default();
    for (k, v) in props {
        let mut entry = Map::new();
        if let Some(t) = v.get("type") {
            entry.insert("type".into(), t.clone());
        }
        if let Some(d) = v.get("default") {
            entry.insert("default".into(), d.clone());
        }
        if let Some(d) = v.get("description") {
            entry.insert("description".into(), d.clone());
        }
        if let Some(e) = v.get("enum") {
            entry.insert("enum".into(), e.clone());
        }
        for bound in ["minimum", "maximum"] {
            if let Some(b) = v.get(bound) {
                entry.insert(bound.into(), b.clone());
            }
        }
        if required.contains(k) {
            entry.insert("required".into(), json!(true));
        }
        out.insert(k.clone(), Value::Object(entry));
    }
    out
}

/// Core detector name for a detector plugin id (`detector.ssh_bruteforce` →
/// `ssh_bruteforce`). Matches every built-in detector; `bans_created_total`
/// and `BanSource::LocalDetector` use this name.
pub fn core_detector_name(plugin_id: &str) -> &str {
    plugin_id.strip_prefix("detector.").unwrap_or(plugin_id)
}

/// `GET /api/agent/detectors` (§3.9).
pub fn detectors_view(entries: &[PluginConfigEntry], metrics_text: Option<&str>) -> Value {
    let counters = metrics_text.map(counters_from_metrics).unwrap_or(json!({}));
    let signals = counters.get("detection_signals").cloned().unwrap_or(json!({}));
    let bans = counters.get("bans_created").cloned().unwrap_or(json!({}));

    let mut detectors = Vec::new();
    let mut scoring = Value::Null;
    for e in entries {
        let desc = find_descriptor(&e.id);
        let manifest = desc.map(|d| (d.manifest)());
        if e.id.starts_with("detector.") {
            let core = core_detector_name(&e.id);
            detectors.push(json!({
                "id": e.id,
                "name": e.name,
                "detector_name": core,
                "description": manifest.as_ref().map(|m| m.description),
                "version": manifest.as_ref().map(|m| m.version),
                "linked": desc.is_some(),
                "optional": e.optional,
                "config": redacted_json(&e.config),
                "schema": desc.map(|d| Value::Object(schema_summary(d.config_schema))).unwrap_or(json!({})),
                "signals_total": signals.get(&e.id).cloned().unwrap_or(json!(0)),
                "bans_total": bans.get(core).cloned().unwrap_or(json!(0)),
            }));
        } else if e.id.starts_with("scoring.") {
            // The daemon uses the LAST scoring entry.
            scoring = json!({
                "id": e.id,
                "config": redacted_json(&e.config),
                "schema": desc.map(|d| Value::Object(schema_summary(d.config_schema))).unwrap_or(json!({})),
            });
        }
    }
    json!({ "detectors": detectors, "scoring": scoring })
}

/// `GET /api/agent/catalog` (§3.10): every descriptor linked into the binary.
pub fn catalog_view(entries: &[PluginConfigEntry], kind: Option<&str>) -> Result<Value, AgentError> {
    let kind_filter = kind.map(|k| k.trim().to_ascii_lowercase()).filter(|k| !k.is_empty());
    if let Some(k) = &kind_filter {
        let known = ["source", "detector", "enforcer", "notifier", "siemsink", "cti", "scoringengine", "uiserver"];
        if !known.contains(&k.as_str()) {
            return Err(AgentError::BadRequest(format!(
                "`kind` must be one of Source|Detector|Enforcer|Notifier|SiemSink|Cti|ScoringEngine|UiServer, got `{k}`"
            )));
        }
    }
    let mut instances: HashMap<&str, usize> = HashMap::new();
    for e in entries {
        *instances.entry(e.id.as_str()).or_default() += 1;
    }
    let mut plugins: Vec<Value> = iter_descriptors()
        .filter(|d| {
            kind_filter
                .as_deref()
                .is_none_or(|k| plugin_kind_name(d.kind).to_ascii_lowercase() == k)
        })
        .map(|d| {
            let m = (d.manifest)();
            let n = instances.get(d.id).copied().unwrap_or(0);
            let keys: Vec<Value> = schema_summary(d.config_schema)
                .into_iter()
                .map(|(name, mut v)| {
                    if let Value::Object(ref mut o) = v {
                        o.insert("name".into(), json!(name));
                    }
                    v
                })
                .collect();
            json!({
                "id": d.id,
                "kind": plugin_kind_name(d.kind),
                "version": m.version,
                "description": m.description,
                "docs_url": m.docs_url,
                "enabled": n > 0,
                "instances": n,
                "config_keys": keys,
            })
        })
        .collect();
    plugins.sort_by(|a, b| {
        a["kind"].as_str().cmp(&b["kind"].as_str()).then_with(|| a["id"].as_str().cmp(&b["id"].as_str()))
    });
    Ok(json!({ "plugins": plugins }))
}

// ---------------------------------------------------------------------------
// Config validation (dry run) + secret handling for GET/PUT /api/config
// ---------------------------------------------------------------------------

const KNOWN_TOP_LEVEL: &[&str] = &[
    "node", "whitelist", "sources", "detectors", "scoring", "trust", "enforcement", "gate", "persistence",
    "bots", "cti", "alerting", "siem", "sigma", "plugins", "agent",
];
const LEGACY_SECTIONS: &[&str] = &["sources", "detectors", "enforcement", "scoring"];
const PLUGIN_ENTRY_KEYS: &[&str] = &["id", "name", "config", "optional"];
const AGENT_KEYS: &[&str] = &[
    "log_sources", "journal_units", "max_scan_bytes", "max_results", "journal_timeout_secs",
    "include_rotated", "read_token_file", "max_concurrent_scans", "max_streams", "threat_buffer_size",
];

/// Marker that replaces secret values in `GET /api/config`. A `PUT` carrying
/// it is refused (it would overwrite the real secret with the marker).
pub const REDACTED: &str = "<redacted>";

/// Directories `${file:…}` placeholders may point into when a config is
/// written through `PUT /api/config`.
pub const ALLOWED_SECRET_FILE_DIRS: &[&str] = &["/etc/hiveguard", "/run/credentials"];

/// Config keys (case-insensitive, `-` counts as `_`) whose values are secrets.
const SECRET_KEYS: &[&str] = &[
    "auth_token", "token", "password", "passwd", "secret", "api_key", "apikey", "access_token",
    "refresh_token", "client_secret", "private_key", "secret_key", "bearer_token", "bot_token",
    "webhook_secret", "routing_key", "integration_key", "license_key", "hmac_key", "shared_secret",
    "sasl_password",
    // Whole value is, or carries, a credential: an `Authorization` header
    // (`Bearer …`), a webhook URL with the token in its path, a broker URL
    // with `user:password@`, a DSN.
    "auth_header", "authorization", "proxy_authorization", "webhook_url", "amqp_url", "dsn",
    "connection_string", "credentials", "cookie", "passphrase",
    // A list of secrets: the canary strings of `detector.honeytoken` (who
    // knows them can avoid them or present them from somebody else's lure).
    "tokens",
];
/// Key suffixes that mark a secret (`*_token`, `*_key`, `*_secret`, `*_password` …).
const SECRET_SUFFIXES: &[&str] = &[
    "_token", "_key", "_secret", "_password", "_passwd", "_passphrase", "_dsn", "_webhook_url",
    "_auth_header",
];
/// Keys that are never secrets even when they end like one: limits
/// (`max_hits_per_key`) and keys naming a file, path or directory.
const NON_SECRET_PREFIXES: &[&str] = &["max_", "min_"];
const NON_SECRET_SUFFIXES: &[&str] = &["_file", "_path", "_dir"];
/// Auth schemes a credential value may start with (`Bearer xyz`).
const AUTH_SCHEMES: &[&str] = &["bearer", "basic", "token"];
/// Query parameters that carry a credential besides [`is_secret_key`] ones
/// (`?key=` Google style, `&sig=` signed Azure/Teams workflow URLs).
const SECRET_QUERY_PARAMS: &[&str] = &["key", "sig", "signature", "auth", "apikey"];

/// `true` for config keys whose values must not be shown (`auth_token`,
/// `token`, `password`, `auth_header`, `webhook_url`, `amqp_url`, `*_key` …).
/// Keys naming a *file* that holds the secret (`read_token_file`,
/// `credentials_file`) and limits (`max_hits_per_key`) are not secrets.
pub fn is_secret_key(key: &str) -> bool {
    let k = key.trim().to_ascii_lowercase().replace('-', "_");
    if NON_SECRET_PREFIXES.iter().any(|p| k.starts_with(p))
        || NON_SECRET_SUFFIXES.iter().any(|s| k.ends_with(s))
    {
        return false;
    }
    SECRET_KEYS.contains(&k.as_str()) || SECRET_SUFFIXES.iter().any(|s| k.ends_with(s))
}

/// `v` without its `${env:…}` / `${file:…}` placeholders, or `None` when it
/// has none. Other `${…}` forms are literal text for the resolver, so they
/// stay (and count as secret material).
fn strip_placeholders(v: &str) -> Option<String> {
    let mut out = String::with_capacity(v.len());
    let mut rest = v;
    let mut found = false;
    while let Some(start) = rest.find("${") {
        let after = &rest[start + 2..];
        let Some(end) = after.find('}') else { break };
        out.push_str(&rest[..start]);
        let inner = &after[..end];
        if inner.starts_with("env:") || inner.starts_with("file:") {
            found = true;
        } else {
            out.push_str(&rest[start..start + 2 + end + 1]);
        }
        rest = &after[end + 1..];
    }
    out.push_str(rest);
    found.then_some(out)
}

/// A value whose only secret material is `${env:…}` / `${file:…}`
/// placeholders, optionally behind an auth scheme (`Bearer ${file:…}`), is
/// a reference, not a secret.
fn is_reference_only(v: &str) -> bool {
    let Some(rest) = strip_placeholders(v) else { return false };
    let r = rest.trim().to_ascii_lowercase();
    let r = r.strip_prefix("authorization:").map(str::trim).unwrap_or(&r);
    r.is_empty() || AUTH_SCHEMES.contains(&r)
}

fn auth_value_regex() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r"(?i)^\s*(?:(?:proxy-)?authorization\s*:\s*)?(?:bearer|basic|token)\s+\S+\s*$")
            .expect("static regex")
    })
}

/// Must the scalar `value` (already unquoted) be hidden as a whole? Yes when
/// it sits under a secret key or is itself a credential (`Bearer xyz`,
/// `Basic …`, `Token …`, also as `Authorization: Bearer xyz`). Empty
/// values, the marker itself and placeholder references are kept.
fn scalar_is_secret(secret_key: bool, value: &str) -> bool {
    let v = value.trim();
    if v.is_empty() || v == REDACTED || is_reference_only(v) {
        return false;
    }
    secret_key || auth_value_regex().is_match(v)
}

/// Secrets embedded in any text: URL userinfo (`amqp://user:pw@host` →
/// `amqp://<redacted>@host`), credential query parameters (`?token=…`,
/// `&sig=…`) and the token path of well-known webhook URLs (Slack, Discord,
/// Teams, Telegram). Placeholders and an empty password are kept.
fn redact_inline(s: &str) -> std::borrow::Cow<'_, str> {
    use std::borrow::Cow;
    static USERINFO: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static QUERY: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    static WEBHOOK: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    if !s.contains("://") && !s.contains('=') {
        return Cow::Borrowed(s);
    }
    let userinfo = USERINFO.get_or_init(|| {
        regex::Regex::new(r#"(?i)\b(?P<scheme>[a-z][a-z0-9+.\-]*://)(?P<ui>[^\s/"'<>@?#]+)@"#).expect("static regex")
    });
    let query = QUERY.get_or_init(|| {
        regex::Regex::new(r#"(?P<sep>[?&;])(?P<name>[A-Za-z0-9_.\-]+)=(?P<val>[^&#\s"'<>]+)"#).expect("static regex")
    });
    let webhook = WEBHOOK.get_or_init(|| {
        regex::Regex::new(
            r#"(?i)(?P<base>https?://(?:hooks\.slack\.com|(?:[a-z0-9-]+\.)*discord(?:app)?\.com/api/webhooks|[a-z0-9-]+\.webhook\.office\.com|outlook\.office\.com/webhook|api\.telegram\.org))/(?P<path>[^\s"'<>#?]+)"#,
        )
        .expect("static regex")
    });
    let mut out: Cow<'_, str> = Cow::Borrowed(s);
    let r = userinfo.replace_all(&out, |c: &regex::Captures| {
        let ui = &c["ui"];
        let bare = strip_placeholders(ui).unwrap_or_else(|| ui.to_string());
        let keep = ui == REDACTED
            || match bare.split_once(':') {
                Some((_, pass)) => pass.is_empty(),
                None => bare.is_empty(),
            };
        if keep { c[0].to_string() } else { format!("{}{REDACTED}@", &c["scheme"]) }
    });
    if let Cow::Owned(o) = r {
        out = Cow::Owned(o);
    }
    let r = query.replace_all(&out, |c: &regex::Captures| {
        let name = c["name"].to_ascii_lowercase();
        let val = &c["val"];
        let secret = is_secret_key(&name) || SECRET_QUERY_PARAMS.contains(&name.as_str());
        if secret && val != REDACTED && !is_reference_only(val) {
            format!("{}{}={REDACTED}", &c["sep"], &c["name"])
        } else {
            c[0].to_string()
        }
    });
    if let Cow::Owned(o) = r {
        out = Cow::Owned(o);
    }
    let r = webhook.replace_all(&out, |c: &regex::Captures| {
        let path = &c["path"];
        if path == REDACTED || is_reference_only(path) {
            c[0].to_string()
        } else {
            format!("{}/{REDACTED}", &c["base"])
        }
    });
    if let Cow::Owned(o) = r {
        out = Cow::Owned(o);
    }
    out
}

/// Replace secret values in a JSON config fragment (plugin `config:` blocks).
pub fn redacted_json(v: &Value) -> Value {
    redact_json_value(v, false)
}

fn redact_json_value(v: &Value, secret_key: bool) -> Value {
    match v {
        Value::Object(m) => Value::Object(
            m.iter()
                .map(|(k, val)| (k.clone(), redact_json_value(val, is_secret_key(k))))
                .collect(),
        ),
        Value::Array(a) => Value::Array(a.iter().map(|x| redact_json_value(x, secret_key)).collect()),
        Value::String(s) if scalar_is_secret(secret_key, s) => Value::String(REDACTED.into()),
        Value::String(s) => Value::String(redact_inline(s).into_owned()),
        Value::Number(_) if secret_key => Value::String(REDACTED.into()),
        other => other.clone(),
    }
}

/// Split `key: value  # comment` after the key. Returns (value,
/// rest-after-value, closed) — `closed` is `false` for a quoted scalar whose
/// closing quote is not on this line (it continues below).
fn split_scalar(after_colon: &str) -> (&str, &str, bool) {
    let t = after_colon;
    match t.as_bytes().first() {
        Some(&q @ (b'"' | b'\'')) => match closing_quote(&t[1..], q) {
            Some(i) => (&t[..i + 2], &t[i + 2..], true),
            None => (t, "", false),
        },
        _ => {
            // Plain scalar: ends at ` #` (comment) or end of line.
            let end = t.find(" #").or_else(|| t.find("\t#")).unwrap_or(t.len());
            let v = t[..end].trim_end();
            (v, &t[v.len()..], true)
        }
    }
}

/// Byte offset of the quote closing a `q`-quoted scalar in `s` (which starts
/// right after the opening quote, or is a continuation line). Handles `\"`
/// escapes in double quotes and `''` in single quotes.
fn closing_quote(s: &str, q: u8) -> Option<usize> {
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' if q == b'"' => i += 2,
            c if c == q => {
                if q == b'\'' && b.get(i + 1) == Some(&b'\'') {
                    i += 2;
                    continue;
                }
                return Some(i);
            }
            _ => i += 1,
        }
    }
    None
}

/// Parse a block-style `[- ]key: rest` line. Returns (indent, key, rest).
fn yaml_key_line(line: &str) -> Option<(usize, &str, &str)> {
    let indent = line.len() - line.trim_start_matches(' ').len();
    let mut t = &line[indent..];
    let mut item_indent = indent;
    while let Some(after) = t.strip_prefix("- ") {
        let trimmed = after.trim_start_matches(' ');
        item_indent += t.len() - trimmed.len();
        t = trimmed;
    }
    if t.starts_with('#') {
        return None;
    }
    let (key, after_key) = if let Some(q) = t.strip_prefix('"') {
        let end = q.find('"')?;
        (&q[..end], &q[end + 1..])
    } else if let Some(q) = t.strip_prefix('\'') {
        let end = q.find('\'')?;
        (&q[..end], &q[end + 1..])
    } else {
        let end = t.find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.'))?;
        (&t[..end], &t[end..])
    };
    if key.is_empty() {
        return None;
    }
    let rest = after_key.trim_start_matches([' ', '\t']).strip_prefix(':')?;
    if !(rest.is_empty() || rest.starts_with([' ', '\t'])) {
        return None;
    }
    Some((item_indent, key, rest))
}

/// A key-less sequence item `- value`. Returns (dash indent, value).
fn yaml_seq_scalar(line: &str) -> Option<(usize, &str)> {
    let indent = line.len() - line.trim_start_matches(' ').len();
    let mut t = line[indent..].strip_prefix("- ")?;
    while let Some(after) = t.trim_start_matches(' ').strip_prefix("- ") {
        t = after;
    }
    let t = t.trim_start_matches(' ');
    (!t.is_empty() && !t.starts_with('#')).then_some((indent, t))
}

fn flow_secret_regex() -> &'static regex::Regex {
    static RE: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
    RE.get_or_init(|| {
        regex::Regex::new(r#"(?P<pre>[{,]\s*["']?)(?P<key>[A-Za-z0-9_.-]+)(?P<mid>["']?\s*:\s*)(?P<val>"(?:[^"\\]|\\.)*"|'[^']*'|[^,}\s][^,}]*)"#)
            .expect("static regex")
    })
}

/// How the lines after a value are read.
#[derive(Clone, Copy, Debug)]
enum Continuation {
    /// Block scalar (`|` / `>`): blank lines and lines deeper than `base`
    /// are content.
    Block { base: usize, hide: bool },
    /// Multi-line plain scalar (hidden): deeper lines are content, comment
    /// lines stay.
    Plain(usize),
    /// Quoted scalar left open: content up to the closing quote.
    Quoted { quote: u8, hide: bool },
}

/// What to do with one scalar value.
enum ScalarAction {
    /// Write this text instead of the value; read the following lines as `Continuation`.
    Redact(String, Continuation),
    /// Keep the value; `Some` when it continues on the following lines.
    Keep(Option<Continuation>),
}

/// Decide for a scalar written as `after` (the text following `key:` and its
/// spaces, or a `- ` item). `base` is the indentation its continuation lines
/// must exceed.
fn redact_scalar(secret_key: bool, after: &str, base: usize) -> ScalarAction {
    if after.starts_with('|') || after.starts_with('>') {
        if !secret_key {
            return ScalarAction::Keep(Some(Continuation::Block { base, hide: false }));
        }
        let (_, tail, _) = split_scalar(after);
        return ScalarAction::Redact(format!("\"{REDACTED}\"{tail}"), Continuation::Block { base, hide: true });
    }
    if after.starts_with('{') || after.starts_with('[') {
        // Flow collections: per-key regex below, then the tree check.
        return ScalarAction::Keep(None);
    }
    let (value, tail, closed) = split_scalar(after);
    if matches!(value, "~" | "null" | "Null" | "NULL") {
        return ScalarAction::Keep(None);
    }
    let unquoted = value.trim_matches(['"', '\'']);
    if !closed {
        let quote = value.as_bytes()[0];
        // Hide a quoted value spanning lines when its key or its first line
        // says it is a secret; the rest of it is not looked at.
        let hide = secret_key || scalar_is_secret(false, unquoted);
        if hide {
            return ScalarAction::Redact(format!("\"{REDACTED}\""), Continuation::Quoted { quote, hide: true });
        }
        return ScalarAction::Keep(Some(Continuation::Quoted { quote, hide: false }));
    }
    if scalar_is_secret(secret_key, unquoted) {
        return ScalarAction::Redact(format!("\"{REDACTED}\"{tail}"), Continuation::Plain(base));
    }
    ScalarAction::Keep(None)
}

/// Stand-in for a line of hidden content: keeps the line count.
fn filler_line(line: &str) -> String {
    if line.trim().is_empty() {
        return line.to_string();
    }
    let indent = line.len() - line.trim_start_matches(' ').len();
    format!("{}# {REDACTED}", &line[..indent])
}

/// Redact secret values in a YAML document, keeping everything else
/// byte-for-byte (comments, indentation, `plugins:` at column 0, key order)
/// and the **number of lines** (hidden continuation lines become
/// `# <redacted>` comments).
///
/// Hidden: values of secret keys ([`is_secret_key`]), values that are a
/// credential (`Bearer …`, `Basic …`, `Token …`), and inside any text URL
/// userinfo, credential query parameters and webhook token paths. Handles
/// `key: value`, quoted values (also spanning lines), trailing comments,
/// list items (`- token: x`, `- Bearer x`), block scalars (`key: |` +
/// indented lines), plain scalars on following lines and flow mappings
/// (`{token: x}`). Values that are only `${env:…}`/`${file:…}`
/// placeholders (also `Bearer ${file:…}`), empty strings and `null` are kept.
///
/// The line pass is then checked on the parsed YAML tree. If a secret is
/// still visible (YAML anchors/aliases, a layout the line pass does not
/// understand), the result is a re-serialised, tree-redacted copy instead:
/// comments and layout are lost in that case, never a secret.
pub fn redact_config_text(content: &str) -> String {
    let lines = redact_config_lines(content);
    match redaction_fallback(content, &lines) {
        Some(tree_copy) => tree_copy,
        None => lines,
    }
}

fn redact_config_lines(content: &str) -> String {
    let mut out = String::with_capacity(content.len());
    let mut cont: Option<Continuation> = None;
    // Some(indent): secret key with an empty value; the value may follow.
    let mut pending: Option<usize> = None;
    for raw in content.split_inclusive('\n') {
        let (line, eol) = match raw.strip_suffix('\n') {
            Some(l) => match l.strip_suffix('\r') {
                Some(l2) => (l2, "\r\n"),
                None => (l, "\n"),
            },
            None => (raw, ""),
        };
        let indent = line.len() - line.trim_start_matches(' ').len();
        let trimmed = line.trim_start();
        let blank = trimmed.is_empty();

        if let Some(c) = cont {
            let inside = match c {
                Continuation::Block { base, hide } => (blank || indent > base).then(|| {
                    if hide { filler_line(line) } else { redact_inline(line).into_owned() }
                }),
                Continuation::Plain(base) => (blank || indent > base).then(|| {
                    if trimmed.starts_with('#') { redact_inline(line).into_owned() } else { filler_line(line) }
                }),
                Continuation::Quoted { quote, hide } => {
                    if closing_quote(line, quote).is_some() {
                        cont = None;
                    }
                    Some(if hide { filler_line(line) } else { redact_inline(line).into_owned() })
                }
            };
            match inside {
                Some(l) => {
                    out.push_str(&l);
                    out.push_str(eol);
                    continue;
                }
                None => cont = None,
            }
        }

        if let Some(base) = pending {
            if blank || trimmed.starts_with('#') {
                out.push_str(&redact_inline(line));
                out.push_str(eol);
                continue;
            }
            pending = None;
            if indent > base && yaml_key_line(line).is_none() && yaml_seq_scalar(line).is_none() && trimmed != "-" {
                // The secret's value on the next line.
                match redact_scalar(true, trimmed, base) {
                    ScalarAction::Redact(rep, c) => {
                        out.push_str(&line[..indent]);
                        out.push_str(&rep);
                        out.push_str(eol);
                        cont = Some(c);
                        continue;
                    }
                    ScalarAction::Keep(c) => cont = c,
                }
            }
        }

        let mut line_out: Option<String> = None;
        if cont.is_none() {
            if let Some((key_indent, key, rest)) = yaml_key_line(line) {
                let after = rest.trim_start_matches([' ', '\t']);
                let head = &line[..line.len() - after.len()];
                let secret = is_secret_key(key);
                if after.is_empty() || after.starts_with('#') {
                    if secret {
                        pending = Some(key_indent);
                    }
                } else {
                    match redact_scalar(secret, after, key_indent) {
                        ScalarAction::Redact(rep, c) => {
                            line_out = Some(format!("{head}{rep}"));
                            cont = Some(c);
                        }
                        ScalarAction::Keep(c) => cont = c,
                    }
                }
            } else if let Some((dash_indent, after)) = yaml_seq_scalar(line) {
                let head = &line[..line.len() - after.len()];
                match redact_scalar(false, after, dash_indent) {
                    ScalarAction::Redact(rep, c) => {
                        line_out = Some(format!("{head}{rep}"));
                        cont = Some(c);
                    }
                    ScalarAction::Keep(c) => cont = c,
                }
            }
        }
        let line_out = line_out.unwrap_or_else(|| line.to_string());
        // Flow mappings on the same line: `{enabled: true, token: abc}`.
        let line_out = if line_out.contains('{') {
            flow_secret_regex()
                .replace_all(&line_out, |c: &regex::Captures| {
                    let unq = c["val"].trim().trim_matches(['"', '\'']);
                    if scalar_is_secret(is_secret_key(&c["key"]), unq) {
                        format!("{}{}{}\"{REDACTED}\"", &c["pre"], &c["key"], &c["mid"])
                    } else {
                        c[0].to_string()
                    }
                })
                .into_owned()
        } else {
            line_out
        };
        out.push_str(&redact_inline(&line_out));
        out.push_str(eol);
    }
    out
}

/// Shortest secret value looked for elsewhere in the tree (anchors/aliases);
/// shorter ones would match unrelated values.
const MIN_CROSS_CHECK_LEN: usize = 4;

fn yaml_key_str(k: &serde_yaml::Value) -> &str {
    k.as_str().unwrap_or("")
}

/// Values that must be hidden, collected from the original tree.
fn collect_tree_secrets(v: &serde_yaml::Value, secret_key: bool, out: &mut HashSet<String>) {
    use serde_yaml::Value as Y;
    match v {
        Y::String(s) if scalar_is_secret(secret_key, s) => {
            if s.trim().len() >= MIN_CROSS_CHECK_LEN {
                out.insert(s.trim().to_string());
            }
        }
        Y::Mapping(m) => {
            for (k, val) in m {
                collect_tree_secrets(val, is_secret_key(yaml_key_str(k)), out);
            }
        }
        Y::Sequence(a) => a.iter().for_each(|x| collect_tree_secrets(x, secret_key, out)),
        Y::Tagged(t) => collect_tree_secrets(&t.value, secret_key, out),
        _ => {}
    }
}

/// `true` when the (parsed) redacted tree still shows a secret.
fn tree_shows_secret(v: &serde_yaml::Value, secret_key: bool, secrets: &HashSet<String>) -> bool {
    use serde_yaml::Value as Y;
    match v {
        Y::String(s) => {
            scalar_is_secret(secret_key, s) || redact_inline(s) != s.as_str() || secrets.contains(s.trim())
        }
        Y::Number(_) => secret_key,
        Y::Mapping(m) => m.iter().any(|(k, val)| tree_shows_secret(val, is_secret_key(yaml_key_str(k)), secrets)),
        Y::Sequence(a) => a.iter().any(|x| tree_shows_secret(x, secret_key, secrets)),
        Y::Tagged(t) => tree_shows_secret(&t.value, secret_key, secrets),
        _ => false,
    }
}

fn redact_tree(v: &mut serde_yaml::Value, secret_key: bool, secrets: &HashSet<String>) {
    use serde_yaml::Value as Y;
    match v {
        Y::String(s) => {
            if scalar_is_secret(secret_key, s) || secrets.contains(s.trim()) {
                *s = REDACTED.to_string();
            } else if let std::borrow::Cow::Owned(r) = redact_inline(s) {
                *s = r;
            }
        }
        Y::Number(_) if secret_key => *v = Y::String(REDACTED.to_string()),
        Y::Mapping(m) => {
            for (k, val) in m.iter_mut() {
                let sk = is_secret_key(yaml_key_str(k));
                redact_tree(val, sk, secrets);
            }
        }
        Y::Sequence(a) => a.iter_mut().for_each(|x| redact_tree(x, secret_key, secrets)),
        Y::Tagged(t) => redact_tree(&mut t.value, secret_key, secrets),
        _ => {}
    }
}

/// Check the line-redacted text on the parsed tree. `None` when it holds no
/// visible secret (or the original is not parseable YAML, so there is no
/// tree to check); otherwise a tree-redacted re-serialisation to use instead.
fn redaction_fallback(original: &str, line_redacted: &str) -> Option<String> {
    let Ok(mut tree) = serde_yaml::from_str::<serde_yaml::Value>(original) else {
        return None;
    };
    let mut secrets = HashSet::new();
    collect_tree_secrets(&tree, false, &mut secrets);
    if let Ok(shown) = serde_yaml::from_str::<serde_yaml::Value>(line_redacted) {
        if !tree_shows_secret(&shown, false, &secrets) {
            return None;
        }
    }
    redact_tree(&mut tree, false, &secrets);
    let body = serde_yaml::to_string(&tree).unwrap_or_default();
    Some(format!(
        "# HiveGuard: secrets could not be hidden in place (YAML anchors/aliases or an unusual\n\
         # layout), so this is a re-serialised copy of the config: comments and layout are lost.\n{body}"
    ))
}

#[cfg(test)]
mod redaction_tests {
    use super::*;

    fn lines(s: &str) -> usize {
        s.split_inclusive('\n').count()
    }

    /// Redact, then check what every redaction must keep: line count,
    /// valid YAML, idempotence, no fallback.
    fn redact_checked(cfg: &str) -> String {
        let out = redact_config_text(cfg);
        assert!(!out.starts_with("# HiveGuard: secrets could not"), "unexpected tree fallback:\n{out}");
        assert_eq!(lines(&out), lines(cfg), "line count changed:\n{out}");
        serde_yaml::from_str::<serde_yaml::Value>(&out).unwrap_or_else(|e| panic!("invalid YAML ({e}):\n{out}"));
        assert_eq!(redact_config_text(&out), out, "not idempotent");
        out
    }

    #[test]
    fn audit_a05_secret_values() {
        let cfg = "\
plugins:
- id: notifier.webhook
  config:
    url: https://u:p4ss-W0rd@node-b.example.org/x
    auth_header: \"Bearer x\"
- id: source.rabbitmq
  config:
    amqp_url: amqp://u:p@h
    queue: logs
- id: notifier.slack
  config:
    webhook_url: https://hooks.example.org/services/T0/B0/slack-S3CRET
    username: hiveguard
alerting:
  destinations:
  - destination_type: webhook
    url: https://node-b.example.org/api/bans
    headers: {Authorization: Bearer flow-T0KEN, X-Api-Key: xk-123456}
    extra: Bearer hdr-T0KEN-2
";
        let out = redact_checked(cfg);
        for leaked in ["p4ss-W0rd", "\"Bearer x\"", "amqp://u:p@h", "slack-S3CRET", "flow-T0KEN", "xk-123456", "hdr-T0KEN-2"] {
            assert!(!out.contains(leaked), "{leaked} leaked:\n{out}");
        }
        assert!(out.contains("    url: https://<redacted>@node-b.example.org/x\n"), "{out}");
        assert!(out.contains("    auth_header: \"<redacted>\"\n"), "{out}");
        assert!(out.contains("    amqp_url: \"<redacted>\"\n    queue: logs\n"), "{out}");
        assert!(out.contains("    username: hiveguard\n"), "{out}");
        assert!(out.contains("    url: https://node-b.example.org/api/bans\n"), "{out}");
        assert!(out.contains("headers: {Authorization: \"<redacted>\", X-Api-Key: \"<redacted>\"}"), "{out}");
        assert!(out.contains("    extra: \"<redacted>\"\n"), "{out}");
    }

    #[test]
    fn placeholders_stay_visible() {
        let cfg = "\
plugins:
- id: notifier.webhook
  config:
    auth_header: \"Bearer ${file:/etc/hiveguard/peer-token}\"
    url: https://hg:${file:/etc/hiveguard/hook-pw}@node-b.example.org/hook?token=${env:HOOK_TOKEN}
- id: sink.splunk
  config:
    token: ${file:/etc/hiveguard/splunk-token}
    password: ${env:HG_PW}
    api_key: \"${env:A}${env:B}\"
    secret: ${not-a-placeholder}
    amqp_url: amqp://hg:${file:/etc/hiveguard/amqp-pw}@mq.example.org/
";
        let out = redact_checked(cfg);
        assert!(out.contains("auth_header: \"Bearer ${file:/etc/hiveguard/peer-token}\"\n"), "{out}");
        assert!(out.contains(
            "url: https://hg:${file:/etc/hiveguard/hook-pw}@node-b.example.org/hook?token=${env:HOOK_TOKEN}\n"
        ), "{out}");
        assert!(out.contains("token: ${file:/etc/hiveguard/splunk-token}\n"), "{out}");
        assert!(out.contains("password: ${env:HG_PW}\n"), "{out}");
        assert!(out.contains("api_key: \"${env:A}${env:B}\"\n"), "{out}");
        // Unknown `${…}` forms are literal text for the resolver.
        assert!(out.contains("secret: \"<redacted>\"\n"), "{out}");
        // A secret key whose value mixes literal text and a placeholder is hidden as a whole.
        assert!(out.contains("amqp_url: \"<redacted>\"\n"), "{out}");
    }

    #[test]
    fn multiline_values_keep_line_count() {
        let cfg = "\
plugins:
- id: sink.elastic
  config:
    password: \"first-part
      second-part\"   # quoted, two lines
    token: plain-one
      plain-two
    api_key: >-
      folded-one

      folded-two
    # a comment between
    routing_key:
      # the key is on the next line
      next-line-secret
    description: \"not a secret
      token: still-description\"
    notes: |
      token: inside-a-block-scalar
      see https://ops:blk-PW@node-c.example.org/
    after: kept
";
        let out = redact_checked(cfg);
        for leaked in ["first-part", "second-part", "plain-one", "plain-two", "folded-one", "folded-two", "next-line-secret", "blk-PW"] {
            assert!(!out.contains(leaked), "{leaked} leaked:\n{out}");
        }
        assert!(out.contains("    password: \"<redacted>\"\n      # <redacted>\n    token:"), "{out}");
        assert!(out.contains("    token: \"<redacted>\"\n      # <redacted>\n"), "{out}");
        assert!(out.contains("    api_key: \"<redacted>\"\n      # <redacted>\n\n      # <redacted>\n"), "{out}");
        assert!(out.contains("    # a comment between\n"), "{out}");
        assert!(out.contains("      # the key is on the next line\n      \"<redacted>\"\n"), "{out}");
        // Non-secret quoted / block values are not parsed as keys.
        assert!(out.contains("      token: still-description\"\n"), "{out}");
        assert!(out.contains("      token: inside-a-block-scalar\n"), "{out}");
        assert!(out.contains("      see https://<redacted>@node-c.example.org/\n"), "{out}");
        assert!(out.ends_with("    after: kept\n"), "{out}");
    }

    #[test]
    fn inline_secrets_in_urls_and_comments() {
        let cfg = "\
# old broker: amqps://admin:c0mment-PW@mq.example.org:5671/
node:
  name: node-a
seeds:
- https://node-b.example.org:7946
- Bearer seq-T0KEN
- https://sentry-K3Y@sentry.example.org/1
plugins:
- id: notifier.webhook
  config:
    url: https://hooks.slack.com/services/T000/B000/slack-path-T0K
    url2: https://discord.com/api/webhooks/123/discord-T0K
    url3: https://api.telegram.org/bot123:tg-T0K/sendMessage
    url4: https://flow.example.org/invoke?api-version=1&sig=sig-T0K&x=1
    url5: https://example.org/hook?token=q-T0K
    url6: amqp://guest:@mq.example.org/
    url7: https://example.org/a/b?page=2
    reason: token bucket limits
";
        let out = redact_checked(cfg);
        for leaked in ["c0mment-PW", "seq-T0KEN", "sentry-K3Y", "slack-path-T0K", "discord-T0K", "tg-T0K", "sig-T0K", "q-T0K"] {
            assert!(!out.contains(leaked), "{leaked} leaked:\n{out}");
        }
        assert!(out.starts_with("# old broker: amqps://<redacted>@mq.example.org:5671/\n"), "{out}");
        assert!(out.contains("- https://node-b.example.org:7946\n- \"<redacted>\"\n- https://<redacted>@sentry.example.org/1\n"), "{out}");
        assert!(out.contains("url: https://hooks.slack.com/<redacted>\n"), "{out}");
        assert!(out.contains("url2: https://discord.com/api/webhooks/<redacted>\n"), "{out}");
        assert!(out.contains("url3: https://api.telegram.org/<redacted>\n"), "{out}");
        assert!(out.contains("url4: https://flow.example.org/invoke?api-version=1&sig=<redacted>&x=1\n"), "{out}");
        assert!(out.contains("url5: https://example.org/hook?token=<redacted>\n"), "{out}");
        assert!(out.contains("url6: amqp://guest:@mq.example.org/\n"), "{out}");
        assert!(out.contains("url7: https://example.org/a/b?page=2\n"), "{out}");
        assert!(out.contains("reason: token bucket limits\n"), "{out}");
    }

    #[test]
    fn anchors_and_aliases_fall_back_to_tree() {
        // An alias carries the secret to a non-secret key, and the anchor sits on the secret.
        for cfg in [
            "defaults:\n  shared: &tok alias-S3CRET  # comment\nplugins:\n- id: ui.rest\n  config:\n    auth_token: *tok\n",
            "plugins:\n- id: ui.rest\n  config:\n    auth_token: &tok alias-S3CRET\n    name: *tok\n",
        ] {
            let out = redact_config_text(cfg);
            assert!(!out.contains("alias-S3CRET"), "leaked:\n{out}");
            assert!(out.starts_with("# HiveGuard: secrets could not be hidden in place"), "{out}");
            let v: serde_yaml::Value = serde_yaml::from_str(&out).unwrap();
            assert_eq!(v["plugins"][0]["config"]["auth_token"].as_str(), Some(REDACTED), "{out}");
            assert!(out.contains(REDACTED), "PUT of the copy must stay refused");
        }
        // Unparseable YAML: no tree to check, line pass result is kept.
        let broken = "token: abc\n  : [\n";
        assert!(!redact_config_text(broken).contains("abc"));
    }

    #[test]
    fn shipped_example_configs_redact_in_place() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        for f in ["config.example.yaml", "hiveguard-migrate-config/tests/fixtures/legacy_minimal.yaml"] {
            let cfg = std::fs::read_to_string(root.join(f)).unwrap();
            redact_checked(&cfg);
        }
    }

    #[test]
    fn key_classification_after_a05() {
        for k in ["auth_header", "Authorization", "webhook_url", "slack_webhook_url", "amqp_url", "dsn", "sentry_dsn",
                  "X-Api-Key", "x-auth-token", "Proxy-Authorization", "passphrase", "cookie", "connection_string"] {
            assert!(is_secret_key(k), "{k}");
        }
        for k in ["max_hits_per_key", "max_keys", "url", "username", "token_file", "private_key_path", "key_dir",
                  "ignore_user_agents", "ban_scope"] {
            assert!(!is_secret_key(k), "{k}");
        }
    }

    #[test]
    fn json_view_uses_the_same_rules() {
        let j = redacted_json(&json!({
            "auth_header": "Bearer j-T0K",
            "url": "https://u:j-PW@node-b.example.org/x",
            "headers": {"X-Custom": "Basic YWxhZGRpbjpvcGVu"},
            "tokens_list": ["Bearer list-T0K", "plain"],
            "api_key": ["k1-SECRET"],
            "max_hits_per_key": 5,
            "auth_token": "${file:/etc/hiveguard/t}",
        }));
        assert_eq!(j, json!({
            "auth_header": "<redacted>",
            "url": "https://<redacted>@node-b.example.org/x",
            "headers": {"X-Custom": "<redacted>"},
            "tokens_list": ["<redacted>", "plain"],
            "api_key": ["<redacted>"],
            "max_hits_per_key": 5,
            "auth_token": "${file:/etc/hiveguard/t}",
        }));
    }

    /// Every plugin schema property that looks like a credential (by name,
    /// description or a `x-secret` / `writeOnly` / `format: password`
    /// annotation) must be redacted by [`is_secret_key`], or be listed in
    /// `REVIEWED_NOT_SECRET` with the reason. A new secret key in a schema
    /// without redaction fails here.
    #[test]
    fn plugin_schema_secret_keys_are_redacted() {
        // (key, why it is not redacted as a whole)
        const REVIEWED_NOT_SECRET: &[(&str, &str)] = &[
            ("url", "endpoint URL; userinfo, credential query params and webhook token paths are redacted inline"),
            ("api_url", "notifier.abuseipdb_report endpoint; the key travels in `api_key`, inline URL redaction applies"),
            ("preauth_threshold", "ssh pre-auth tier: a count, `auth` is part of `preauth`"),
            ("preauth_window_secs", "ssh pre-auth tier: a duration"),
            ("preauth_ban_duration_secs", "ssh pre-auth tier: a duration"),
            ("ip_token_prefix", "detector.honeytoken: public by design, every lure the web server hands out shows it"),
            ("url_ban_duration_secs", "detector.honeytoken: a duration (`url` = where the token was seen)"),
        ];
        const NAME_HINTS: &[&str] = &[
            "token", "secret", "passw", "apikey", "api_key", "auth", "credential", "dsn", "webhook", "cookie",
            "private", "hmac", "signature", "sasl", "bearer", "session", "passphrase", "url", "uri",
        ];
        const DESC_HINTS: &[&str] = &[
            "password", "secret", "api key", "token", "credential", "authorization", "bearer", "webhook", "dsn",
        ];
        fn is_string(schema: &Value) -> bool {
            match schema.get("type") {
                Some(Value::String(t)) => t == "string",
                Some(Value::Array(a)) => a.iter().any(|t| t == "string"),
                _ => false,
            }
        }
        fn walk(v: &Value, plugin: &str, found: &mut Vec<(String, String, String)>) {
            match v {
                Value::Object(m) => {
                    if let Some(Value::Object(props)) = m.get("properties") {
                        for (k, p) in props {
                            let desc = p.get("description").and_then(Value::as_str).unwrap_or("").to_ascii_lowercase();
                            let annotated = p.get("x-secret") == Some(&json!(true))
                                || p.get("writeOnly") == Some(&json!(true))
                                || p.get("format") == Some(&json!("password"));
                            let lk = k.to_ascii_lowercase();
                            let by_name = NAME_HINTS.iter().any(|h| lk.contains(h));
                            let by_desc = is_string(p) && DESC_HINTS.iter().any(|h| desc.contains(h));
                            if annotated || by_name || by_desc {
                                found.push((plugin.to_string(), k.clone(), desc));
                            }
                        }
                    }
                    m.values().for_each(|x| walk(x, plugin, found));
                }
                Value::Array(a) => a.iter().for_each(|x| walk(x, plugin, found)),
                _ => {}
            }
        }
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("../plugins");
        let mut found = Vec::new();
        let mut schemas = 0;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path().join("schema.json");
            let Ok(text) = std::fs::read_to_string(&path) else { continue };
            let schema: Value = serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
            let plugin = path.parent().unwrap().file_name().unwrap().to_string_lossy().into_owned();
            walk(&schema, &plugin, &mut found);
            schemas += 1;
        }
        assert!(schemas >= 30, "only {schemas} schemas found under {}", dir.display());
        let mut problems = Vec::new();
        for (plugin, key, desc) in &found {
            if !is_secret_key(key) && !REVIEWED_NOT_SECRET.iter().any(|(k, _)| k == key) {
                problems.push(format!("{plugin}: `{key}` ({desc})"));
            }
        }
        assert!(problems.is_empty(), "schema keys that look secret but are not redacted:\n{}", problems.join("\n"));
        // The walker really sees the known credentials (A-05).
        for k in ["auth_header", "webhook_url", "amqp_url", "api_key", "api_token", "bot_token", "password", "token", "auth_token"] {
            assert!(found.iter().any(|(_, fk, _)| fk == k), "`{k}` not found in any schema");
            assert!(is_secret_key(k), "{k}");
        }
    }
}

/// `true` when `path` is absolute, has no `..` and lies under one of
/// [`ALLOWED_SECRET_FILE_DIRS`].
pub fn secret_file_allowed(path: &Path) -> bool {
    path.is_absolute()
        && !path.components().any(|c| matches!(c, std::path::Component::ParentDir))
        && ALLOWED_SECRET_FILE_DIRS.iter().any(|d| path.starts_with(d))
}

/// Outcome of the placeholder policy check for one config.
#[derive(Debug, Default)]
pub struct PlaceholderReport {
    /// Problems that make `PUT /api/config` refuse the document.
    pub put_errors: Vec<String>,
}

/// Policy for `${…}` placeholders found by `Loader::check_unresolved`:
/// `${file:}` only under [`ALLOWED_SECRET_FILE_DIRS`] and existing;
/// `${env:}` set in the daemon's environment. Never reads a file or an env
/// value — only existence is checked, and only inside the allowed dirs.
pub fn placeholder_policy(found: &[(String, String, Placeholder)]) -> PlaceholderReport {
    let mut r = PlaceholderReport::default();
    for (id, ptr, p) in found {
        let at = if ptr.is_empty() { "/".to_string() } else { ptr.clone() };
        match p {
            Placeholder::File(path) => {
                if !secret_file_allowed(path) {
                    r.put_errors.push(format!(
                        "plugin `{id}` config {at}: `${{file:{}}}` must point under {} (PUT /api/config refuses other paths)",
                        path.display(),
                        ALLOWED_SECRET_FILE_DIRS.join("/ or ")
                    ));
                } else if !path.is_file() {
                    r.put_errors.push(format!(
                        "plugin `{id}` config {at}: `${{file:{}}}` does not exist",
                        path.display()
                    ));
                }
            }
            Placeholder::Env(name) => {
                if std::env::var_os(name).is_none() {
                    r.put_errors.push(format!(
                        "plugin `{id}` config {at}: `${{env:{name}}}` is not set in the daemon environment"
                    ));
                }
            }
        }
    }
    r
}

/// Error for content carrying the redaction marker.
pub fn redacted_marker_error() -> String {
    format!(
        "content contains `{REDACTED}` — GET /api/config hides secrets; put the real value back, \
         or better reference it as `${{file:/etc/hiveguard/<name>}}` / `${{env:NAME}}`"
    )
}

/// Structural + plugin validation shared by `validate_config` and
/// `PUT /api/config`, **without resolving any secret**. Returns the parsed
/// config and the placeholders found, or the list of errors.
pub fn check_config_document(
    content: &str,
) -> Result<(HiveGuardConfig, Vec<(String, String, Placeholder)>), Vec<String>> {
    let cfg: HiveGuardConfig =
        serde_yaml::from_str(content).map_err(|e| vec![format!("config parse error: {e}")])?;
    let mut errors = Vec::new();
    if let Err(e) = cfg.validate() {
        errors.push(format!("validation: {e}"));
    }
    let loader = hiveguard_host::Loader::resolve_only(Arc::new(
        hiveguard_plugin_api::secrets::SecretResolver::new(),
    ));
    let found = match loader.check_unresolved(&crate::plugin_bridge::to_loader_config(&cfg)) {
        Ok(f) => f,
        Err(e) => {
            errors.push(format!("plugin resolution: {e}"));
            Vec::new()
        }
    };
    if errors.is_empty() {
        Ok((cfg, found))
    } else {
        Err(errors)
    }
}

/// `POST /api/agent/config/validate` (§3.11). Never writes anything and
/// never resolves `${file:…}` / `${env:…}` (placeholders are checked for
/// syntax; schema rules are not applied to placeholder-valued fields).
pub fn validate_config(content: &str) -> Value {
    let mut errors: Vec<String> = Vec::new();
    let mut warnings: Vec<String> = Vec::new();
    let mut plugin_ids: Vec<String> = Vec::new();

    if content.contains(REDACTED) {
        errors.push(redacted_marker_error());
    }

    // Structural warnings from the raw document (the typed parse ignores
    // unknown top-level keys silently — exactly what bites operators).
    let mut structural_ok = true;
    match serde_yaml::from_str::<serde_yaml::Value>(content) {
        Ok(serde_yaml::Value::Mapping(map)) => {
            for (k, v) in &map {
                let Some(key) = k.as_str() else { continue };
                if !KNOWN_TOP_LEVEL.contains(&key) {
                    warnings.push(format!("unknown top-level key `{key}` is silently ignored by the daemon"));
                } else if LEGACY_SECTIONS.contains(&key) {
                    warnings.push(format!(
                        "legacy section `{key}` is validated but NOT used at runtime (runtime behaviour comes from `plugins:`)"
                    ));
                }
                if key == "agent" {
                    if let serde_yaml::Value::Mapping(m) = v {
                        for (ak, _) in m {
                            if let Some(ak) = ak.as_str() {
                                if !AGENT_KEYS.contains(&ak) {
                                    warnings.push(format!("unknown key `agent.{ak}` is silently ignored by the daemon"));
                                }
                            }
                        }
                    }
                }
                if key == "plugins" {
                    if let serde_yaml::Value::Sequence(items) = v {
                        for (i, item) in items.iter().enumerate() {
                            if let serde_yaml::Value::Mapping(m) = item {
                                let id = m
                                    .get(serde_yaml::Value::String("id".into()))
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("?");
                                for (ek, _) in m {
                                    if let Some(ek) = ek.as_str() {
                                        if !PLUGIN_ENTRY_KEYS.contains(&ek) {
                                            warnings.push(format!(
                                                "plugins[{i}] (`{id}`): key `{ek}` is ignored (only id/name/config/optional are read; there is no `enabled:` — remove the entry to disable)"
                                            ));
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
        Ok(_) => {
            structural_ok = false;
            errors.push("document root must be a mapping".into());
        }
        Err(e) => {
            structural_ok = false;
            errors.push(format!("YAML parse error: {e}"));
        }
    }

    if structural_ok {
        match serde_yaml::from_str::<HiveGuardConfig>(content) {
            Err(e) => errors.push(format!("config parse error: {e}")),
            Ok(cfg) => {
                plugin_ids = cfg.plugins.iter().map(|p| p.id.clone()).collect();
                let has = |prefix: &str| cfg.plugins.iter().any(|p| p.id.starts_with(prefix));
                if cfg.plugins.is_empty() {
                    errors.push("no `plugins:` entries — the daemon exits without an enforcer and a scoring engine".into());
                } else {
                    if !has("enforcer.") {
                        errors.push("no `enforcer.*` plugin — the daemon refuses to start".into());
                    }
                    if !has("scoring.") {
                        errors.push("no `scoring.*` plugin — the daemon refuses to start".into());
                    }
                    if !has("source.") {
                        warnings.push("no `source.*` plugin — nothing will be detected".into());
                    }
                    if !has("detector.") {
                        warnings.push("no `detector.*` plugin — nothing will be detected".into());
                    }
                    if !has("ui.rest") {
                        warnings.push("no `ui.rest` plugin — this API will not be reachable after restart".into());
                    }
                }
                for p in &cfg.plugins {
                    if find_descriptor(&p.id).is_none() {
                        if p.optional {
                            warnings.push(format!("plugin `{}` is not linked into this binary (optional: skipped with a warning)", p.id));
                        } else {
                            errors.push(format!("plugin `{}` is not linked into this binary", p.id));
                        }
                    }
                }
                agent_warnings(&cfg, &mut warnings);
                default_list_warnings(&cfg, &mut warnings);
                match check_config_document(content) {
                    Ok((_, found)) => {
                        // Placeholder problems only matter for PUT (a config
                        // deployed by hand may use other paths) → warnings.
                        warnings.extend(placeholder_policy(&found).put_errors);
                    }
                    Err(list) => {
                        for e in list {
                            if !errors.contains(&e) && !e.contains("not linked into this binary") {
                                errors.push(e);
                            }
                        }
                    }
                }
            }
        }
    }

    json!({
        "valid": errors.is_empty(),
        "errors": errors,
        "warnings": warnings,
        "plugins": plugin_ids,
    })
}

/// Plugin list keys whose explicit value REPLACES a built-in default list,
/// with the `extra_*` key that extends the defaults instead:
/// `(plugin id, list key, extra key, defaults, case-insensitive)`.
type DefaultList = (
    &'static str,
    &'static str,
    &'static str,
    fn() -> Vec<String>,
    bool,
);

const DEFAULT_LISTS: &[DefaultList] = &[
    (
        "detector.scanner_fingerprint",
        "scanners",
        "extra_scanners",
        hiveguard_core::detectors::scanner_fingerprint::default_scanner_signatures,
        true,
    ),
    (
        "detector.path_probe",
        "paths",
        "extra_paths",
        hiveguard_core::detectors::path_probe::default_probe_paths,
        false,
    ),
    (
        "detector.path_probe",
        "segment_paths",
        "extra_segment_paths",
        hiveguard_core::detectors::path_probe::default_segment_paths,
        true,
    ),
    (
        "detector.path_probe",
        "query_patterns",
        "extra_query_patterns",
        hiveguard_core::detectors::path_probe::default_query_patterns,
        true,
    ),
    (
        "detector.webshell_probe",
        "legit_paths",
        "extra_legit_paths",
        hiveguard_core::detectors::webshell_probe::default_legit_php_paths,
        false,
    ),
    (
        "detector.webshell_probe",
        "ignore_user_agents",
        "extra_ignore_user_agents",
        hiveguard_core::detectors::webshell_probe::default_webshell_ignore_user_agents,
        true,
    ),
    (
        "detector.campaign",
        "ignore_user_agents",
        "extra_ignore_user_agents",
        hiveguard_core::detectors::campaign::default_campaign_ignore_user_agents,
        true,
    ),
];

/// How many missing defaults a warning names before summarising.
const MISSING_DEFAULTS_SHOWN: usize = 15;

/// Warn when a plugin sets an explicit list that replaces built-in defaults
/// and leaves some of them out: defaults added by later releases (e.g. a new
/// scanner signature) then never reach that host. An empty list is a
/// deliberate "off" and is not reported.
fn default_list_warnings(cfg: &HiveGuardConfig, warnings: &mut Vec<String>) {
    for (i, p) in cfg.plugins.iter().enumerate() {
        for (id, key, extra_key, defaults, ci) in DEFAULT_LISTS {
            if p.id != *id {
                continue;
            }
            let Some(Value::Array(items)) = p.config.get(*key) else {
                continue;
            };
            if items.is_empty() {
                continue;
            }
            let norm = |s: &str| if *ci { s.to_lowercase() } else { s.to_string() };
            let configured: HashSet<String> = items
                .iter()
                .chain(
                    p.config
                        .get(*extra_key)
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten(),
                )
                .filter_map(Value::as_str)
                .map(norm)
                .collect();
            let missing: Vec<String> = defaults()
                .into_iter()
                .filter(|d| !configured.contains(&norm(d)))
                .collect();
            if missing.is_empty() {
                continue;
            }
            let mut shown = missing
                .iter()
                .take(MISSING_DEFAULTS_SHOWN)
                .map(|m| format!("`{m}`"))
                .collect::<Vec<_>>()
                .join(", ");
            if missing.len() > MISSING_DEFAULTS_SHOWN {
                shown.push_str(&format!(
                    " … (+{} more)",
                    missing.len() - MISSING_DEFAULTS_SHOWN
                ));
            }
            warnings.push(format!(
                "plugins[{i}] (`{id}`): explicit `{key}` replaces the built-in default list, so {n} default(s) are not active \
                 and defaults added by future releases will not apply: {shown}. Recommended: drop `{key}` and put only \
                 your additions in `{extra_key}` (it extends the defaults)",
                n = missing.len(),
            ));
        }
    }
}

/// Warnings about the `agent:` section (read-only token, limits).
fn agent_warnings(cfg: &HiveGuardConfig, warnings: &mut Vec<String>) {
    let a = &cfg.agent;
    match &a.read_token_file {
        None => warnings.push(
            "agent.read_token_file is not set — AI agents can only use the admin token (full write access); \
             give them a read-only token file instead"
                .into(),
        ),
        Some(p) if !secret_file_allowed(p) => warnings.push(format!(
            "agent.read_token_file `{}` should live under /etc/hiveguard/ (mode 0640)",
            p.display()
        )),
        Some(p) => match std::fs::metadata(p) {
            Err(_) => warnings.push(format!(
                "agent.read_token_file `{}` does not exist or is not readable — the read-only token will be disabled",
                p.display()
            )),
            Ok(m) if m.len() == 0 => warnings.push(format!(
                "agent.read_token_file `{}` is empty — the read-only token will be disabled",
                p.display()
            )),
            Ok(_) => {}
        },
    }
    if a.max_concurrent_scans == 0 {
        warnings.push("agent.max_concurrent_scans: 0 is treated as 1".into());
    }
    if a.max_streams == 0 {
        warnings.push("agent.max_streams: 0 is treated as 1".into());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hiveguard_core::models::BanSource;

    fn rec(subject: &str, src: BanSource, age_h: i64, ttl_h: Option<i64>) -> BanRecord {
        let now = Utc::now();
        BanRecord {
            subject: subject.parse().unwrap(),
            created_at: now - Duration::hours(age_h),
            expires_at: ttl_h.map(|h| now + Duration::hours(h)),
            severity: 150,
            reason: format!("test {subject}"),
            evidence_hash: [0u8; 32],
            source: src,
            geo_info: None,
        }
    }

    fn info(r: BanRecord) -> BanInfo {
        BanInfo {
            subject: r.subject.to_string(),
            severity: r.severity,
            reason: r.reason,
            expires_at: r.expires_at.map(|t| t.to_rfc3339()),
            source: match &r.source {
                BanSource::LocalDetector(d) => format!("detector:{d}"),
                BanSource::ClusterPeer(p) => format!("peer:{p}"),
                BanSource::ManualAdmin => "admin".into(),
            },
            created_at: Some(r.created_at.to_rfc3339()),
        }
    }

    fn sample() -> Vec<BanRecord> {
        vec![
            rec("11.0.0.1/32", BanSource::LocalDetector("ssh_bruteforce".into()), 0, Some(24)),
            rec("11.0.1.0/24", BanSource::LocalDetector("http_flood".into()), 2, Some(1)),
            rec("45.1.1.1/32", BanSource::ClusterPeer("node-b".into()), 30, None),
            rec("45.1.1.2/32", BanSource::ManualAdmin, 1, Some(72)),
        ]
    }

    #[test]
    fn overview_counts_sources_and_windows() {
        let v = bans_overview(&sample(), Utc::now());
        assert_eq!(v["total"], 4);
        assert_eq!(v["permanent"], 1);
        assert_eq!(v["subnets"], 1);
        assert_eq!(v["created_1h"], 1);
        assert_eq!(v["created_24h"], 3);
        assert_eq!(v["expiring_1h"], 1);
        assert_eq!(v["by_source"]["detector"], 2);
        assert_eq!(v["by_detector"]["http_flood"], 1);
    }

    #[test]
    fn filter_bans_by_source_detector_and_since() {
        let now = Utc::now();
        let v = filter_bans(sample(), &json!({"source": "detector"}), now, 5000, info).unwrap();
        assert_eq!(v["matched"], 2);
        let v = filter_bans(sample(), &json!({"detector": "http_flood"}), now, 5000, info).unwrap();
        assert_eq!(v["matched"], 1);
        assert_eq!(v["items"][0]["subject"], "11.0.1.0/24");
        let v = filter_bans(sample(), &json!({"since": "90m"}), now, 5000, info).unwrap();
        assert_eq!(v["matched"], 2);
        let v = filter_bans(sample(), &json!({"subnet_only": "true"}), now, 5000, info).unwrap();
        assert_eq!(v["matched"], 1);
        let v = filter_bans(sample(), &json!({"permanent_only": true}), now, 5000, info).unwrap();
        assert_eq!(v["items"][0]["source"], "peer:node-b");
        let v = filter_bans(sample(), &json!({"q": "45.1.1"}), now, 5000, info).unwrap();
        assert_eq!(v["matched"], 2);
    }

    #[test]
    fn filter_bans_sorts_and_paginates() {
        let now = Utc::now();
        let v = filter_bans(sample(), &json!({"sort": "created_at", "order": "asc", "limit": "2"}), now, 5000, info).unwrap();
        assert_eq!(v["items"].as_array().unwrap().len(), 2);
        assert_eq!(v["items"][0]["source"], "peer:node-b"); // oldest
        let v = filter_bans(sample(), &json!({"limit": 1, "offset": 3}), now, 5000, info).unwrap();
        assert_eq!(v["items"].as_array().unwrap().len(), 1);
        // cap by max_results
        let v = filter_bans(sample(), &json!({"limit": 999}), now, 3, info).unwrap();
        assert_eq!(v["limit"], 3);
    }

    #[test]
    fn filter_bans_rejects_bad_params() {
        let now = Utc::now();
        assert!(matches!(filter_bans(sample(), &json!({"source": "x"}), now, 10, info), Err(AgentError::BadRequest(_))));
        assert!(matches!(filter_bans(sample(), &json!({"since": "yesterday"}), now, 10, info), Err(AgentError::BadRequest(_))));
        assert!(matches!(filter_bans(sample(), &json!({"sort": "foo"}), now, 10, info), Err(AgentError::BadRequest(_))));
        assert!(matches!(filter_bans(sample(), &json!({"subnet_only": "maybe"}), now, 10, info), Err(AgentError::BadRequest(_))));
    }

    fn threat(ip: &str, det: &str, sev: u8, age_min: i64) -> ThreatInfo {
        ThreatInfo {
            ip: ip.into(),
            severity: sev,
            confidence: 80,
            detector: det.into(),
            reason: "r".into(),
            timestamp: (Utc::now() - Duration::minutes(age_min)).to_rfc3339(),
        }
    }

    #[test]
    fn threats_filter_and_top_ips() {
        let now = Utc::now();
        let t = vec![
            threat("11.0.0.1", "path_probe", 50, 1),
            threat("11.0.0.1", "path_probe", 90, 2),
            threat("11.0.0.2", "ssh_bruteforce", 120, 3),
            threat("45.0.0.9", "path_probe", 10, 600), // outside 1h default
        ];
        let v = filter_threats(&t, &json!({}), now, 5000).unwrap();
        assert_eq!(v["matched"], 3);
        assert_eq!(v["top_ips"][0]["ip"], "11.0.0.1");
        assert_eq!(v["top_ips"][0]["count"], 2);
        assert_eq!(v["top_ips"][0]["max_severity"], 90);
        assert_eq!(v["by_detector"]["path_probe"], 2);
        let v = filter_threats(&t, &json!({"since": "24h", "ip": "11.0.0.0/24"}), now, 5000).unwrap();
        assert_eq!(v["matched"], 3);
        let v = filter_threats(&t, &json!({"min_severity": "100"}), now, 5000).unwrap();
        assert_eq!(v["matched"], 1);
        let v = filter_threats(&t, &json!({"detector": "ssh_bruteforce", "limit": 1}), now, 5000).unwrap();
        assert_eq!(v["items"][0]["ip"], "11.0.0.2");
        assert!(filter_threats(&t, &json!({"ip": "nope"}), now, 10).is_err());
        let o = threats_overview(&t, now);
        assert_eq!(o["buffered"], 4);
        assert_eq!(o["last_1h"], 3);
        assert_eq!(o["last_24h"], 4);
    }

    #[test]
    fn metrics_text_is_parsed_into_counters() {
        let text = "# HELP x\n# TYPE hiveguard_events_processed counter\nhiveguard_events_processed_total{source=\"nginx\"} 1234\nhiveguard_events_processed_total{source=\"ssh\"} 5\nhiveguard_detection_signals_total{detector=\"detector.path_probe\"} 77\nhiveguard_bans_created_total{detector=\"path_probe\"} 7\nhiveguard_bans_expired_total 3\nhiveguard_active_bans 42\nhiveguard_peer_count 1\nhiveguard_memory_usage_bytes 85000000\nhiveguard_whitelisted_count 9\nhiveguard_event_processing_duration_seconds_bucket{source=\"nginx\",le=\"0.001\"} 10\n# EOF\n";
        let c = counters_from_metrics(text);
        assert_eq!(c["events_processed"]["nginx"], 1234);
        assert_eq!(c["events_processed"]["ssh"], 5);
        assert_eq!(c["detection_signals"]["detector.path_probe"], 77);
        assert_eq!(c["bans_created"]["path_probe"], 7);
        assert_eq!(c["bans_expired"], 3);
        assert_eq!(c["active_bans"], 42);
        assert_eq!(c["peer_count"], 1);
        assert_eq!(c["memory_bytes"], 85000000u64);
        assert_eq!(c["whitelisted"], 9);
        let s = parse_metrics_text("m{a=\"x\\\"y\",b=\"z\"} 1.5");
        assert_eq!(s[0].labels["a"], "x\"y");
        assert_eq!(s[0].labels["b"], "z");
        assert_eq!(s[0].value, 1.5);
    }

    #[test]
    fn schema_summary_extracts_defaults_and_required() {
        let schema = r#"{"type":"object","required":["path"],"properties":{"path":{"type":"string","description":"file"},"threshold":{"type":"integer","default":5,"minimum":1},"mode":{"enum":["a","b"]}}}"#;
        let s = schema_summary(schema);
        assert_eq!(s["path"]["required"], true);
        assert_eq!(s["threshold"]["default"], 5);
        assert_eq!(s["threshold"]["minimum"], 1);
        assert_eq!(s["mode"]["enum"][1], "b");
        assert!(schema_summary("not json").is_empty());
    }

    #[test]
    fn detectors_view_uses_entries_and_counters() {
        let entries = vec![
            PluginConfigEntry { id: "detector.ssh_bruteforce".into(), name: Some("ssh-main".into()), config: json!({"threshold": 10}), optional: false },
            PluginConfigEntry { id: "scoring.default".into(), name: None, config: json!({"ban_severity_threshold": 100}), optional: false },
            PluginConfigEntry { id: "source.file.nginx".into(), name: None, config: json!({"path": "/x"}), optional: false },
        ];
        let text = "hiveguard_detection_signals_total{detector=\"detector.ssh_bruteforce\"} 50\nhiveguard_bans_created_total{detector=\"ssh_bruteforce\"} 4\n";
        let v = detectors_view(&entries, Some(text));
        let d = &v["detectors"][0];
        assert_eq!(d["id"], "detector.ssh_bruteforce");
        assert_eq!(d["detector_name"], "ssh_bruteforce");
        assert_eq!(d["config"]["threshold"], 10);
        assert_eq!(d["signals_total"], 50);
        assert_eq!(d["bans_total"], 4);
        assert_eq!(v["scoring"]["id"], "scoring.default");
        assert_eq!(v["detectors"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn catalog_rejects_unknown_kind_and_filters() {
        assert!(matches!(catalog_view(&[], Some("bogus")), Err(AgentError::BadRequest(_))));
        // The test binary links the daemon's plugins via plugin_links.rs, so the
        // catalogue is non-empty and every entry has the requested kind.
        let v = catalog_view(&[], Some("detector")).unwrap();
        for p in v["plugins"].as_array().unwrap() {
            assert_eq!(p["kind"], "Detector");
            assert_eq!(p["enabled"], false);
        }
        let entries = vec![PluginConfigEntry { id: "detector.ssh_bruteforce".into(), name: None, config: json!({}), optional: false }];
        let v = catalog_view(&entries, None).unwrap();
        let ssh = v["plugins"].as_array().unwrap().iter().find(|p| p["id"] == "detector.ssh_bruteforce");
        if let Some(ssh) = ssh {
            assert_eq!(ssh["enabled"], true);
            assert_eq!(ssh["instances"], 1);
        }
    }

    #[test]
    fn validate_config_reports_structure_problems() {
        let v = validate_config("not: [valid");
        assert_eq!(v["valid"], false);
        assert!(v["errors"][0].as_str().unwrap().contains("YAML parse error"));

        let yaml = "node:\n  name: t\n  data_dir: /tmp/hg-validate-test\nplugins:\n  - id: enforcer.observe\n    enabled: true\n  - id: scoring.default\ndetectorss: {}\n";
        let v = validate_config(yaml);
        let warnings: Vec<String> = v["warnings"].as_array().unwrap().iter().map(|w| w.as_str().unwrap().to_string()).collect();
        assert!(warnings.iter().any(|w| w.contains("unknown top-level key `detectorss`")), "{warnings:?}");
        assert!(warnings.iter().any(|w| w.contains("`enabled` is ignored")), "{warnings:?}");
        assert_eq!(v["plugins"][0], "enforcer.observe");
    }

    #[test]
    fn validate_warns_about_lists_that_drop_builtin_defaults() {
        use hiveguard_core::detectors::path_probe::default_query_patterns;
        use hiveguard_core::detectors::scanner_fingerprint::default_scanner_signatures;

        let defaults = default_scanner_signatures();
        assert!(
            defaults.iter().any(|s| s == "mozlila"),
            "test premise: mozlila is a default"
        );
        // An old copy of the defaults (without `mozlila`) plus one addition.
        let old: Vec<String> = defaults
            .iter()
            .filter(|s| *s != "mozlila")
            .cloned()
            .collect();
        let quote = |s: &str| serde_json::to_string(s).unwrap();
        let list = old.iter().map(|s| quote(s)).collect::<Vec<_>>().join(", ");
        let yaml = format!(
            "{BASE}  - id: detector.scanner_fingerprint\n    config:\n      scanners: [{list}, \"L9Scan\"]\n\
             \x20 - id: detector.path_probe\n    config:\n      paths: [\"/wp-login.php\"]\n      segment_paths: []\n\
             \x20     extra_paths: [\"/xmlrpc.php\"]\n      query_patterns: [{qp}]\n",
            BASE = "node:\n  name: t\n  data_dir: /tmp/hg-validate-test\nplugins:\n  - id: enforcer.observe\n  - id: scoring.default\n",
            qp = default_query_patterns().iter().map(|s| quote(&s.to_uppercase())).collect::<Vec<_>>().join(", "),
        );
        let v = validate_config(&yaml);
        let warnings: Vec<String> = v["warnings"]
            .as_array()
            .unwrap()
            .iter()
            .map(|w| w.as_str().unwrap().to_string())
            .collect();
        let scan: Vec<&String> = warnings
            .iter()
            .filter(|w| w.contains("`detector.scanner_fingerprint`"))
            .collect();
        assert_eq!(scan.len(), 1, "{v}");
        assert!(scan[0].contains("explicit `scanners`"), "{}", scan[0]);
        assert!(
            scan[0].contains("1 default(s)") && scan[0].contains("`mozlila`"),
            "{}",
            scan[0]
        );
        assert!(scan[0].contains("`extra_scanners`"), "{}", scan[0]);

        let probe: Vec<&String> = warnings
            .iter()
            .filter(|w| w.contains("`detector.path_probe`"))
            .collect();
        assert_eq!(probe.len(), 1, "only `paths`: {probe:?}");
        assert!(
            probe[0].contains("explicit `paths`") && probe[0].contains("`extra_paths`"),
            "{}",
            probe[0]
        );
        // Covered by extra_paths → not reported as missing.
        assert!(!probe[0].contains("`/xmlrpc.php`"), "{}", probe[0]);
        assert!(probe[0].contains("`/.env`"), "{}", probe[0]);
        // segment_paths: [] is a deliberate "off"; query_patterns hold every
        // default (case-insensitive key) → no warning for either.
        assert!(
            !warnings
                .iter()
                .any(|w| w.contains("segment_paths") || w.contains("query_patterns")),
            "{warnings:?}"
        );

        // Defaults untouched (no list, or only extra_*) → no warning.
        let yaml = "node:\n  name: t\n  data_dir: /tmp/hg-validate-test\nplugins:\n  - id: enforcer.observe\n  - id: scoring.default\n\
                    \x20 - id: detector.scanner_fingerprint\n    config:\n      extra_scanners: [\"L9Scan\"]\n\
                    \x20 - id: detector.path_probe\n";
        let v = validate_config(yaml);
        assert!(
            !v["warnings"].to_string().contains("built-in default list"),
            "{}",
            v["warnings"]
        );
    }

    #[test]
    fn missing_defaults_list_is_capped() {
        let cfg: HiveGuardConfig = serde_yaml::from_str(
            "node:\n  name: t\n  data_dir: /tmp/hg-validate-test\nplugins:\n  - id: detector.scanner_fingerprint\n    config:\n      scanners: [\"only-mine\"]\n",
        )
        .unwrap();
        let mut w = Vec::new();
        default_list_warnings(&cfg, &mut w);
        assert_eq!(w.len(), 1);
        let n = hiveguard_core::detectors::scanner_fingerprint::default_scanner_signatures().len();
        if n > MISSING_DEFAULTS_SHOWN {
            assert!(
                w[0].contains(&format!("(+{} more)", n - MISSING_DEFAULTS_SHOWN)),
                "{}",
                w[0]
            );
        }
        assert!(w[0].contains(&format!("{n} default(s)")), "{}", w[0]);
    }

    // Lib unit tests do not include `plugin_links.rs` (binary only): link the
    // plugins the validation tests need so their descriptors are registered.
    #[cfg(feature = "detector-ssh-bruteforce")]
    extern crate hiveguard_plugin_detector_ssh_bruteforce as _;
    #[cfg(feature = "enforcer-observe")]
    extern crate hiveguard_plugin_enforcer_observe as _;
    #[cfg(feature = "scoring-default")]
    extern crate hiveguard_plugin_scoring_default as _;

    const BASE_CFG: &str = "node:\n  name: t\n  data_dir: /tmp/hg-validate-test\nplugins:\n  - id: enforcer.observe\n  - id: scoring.default\n";

    #[test]
    #[cfg(all(feature = "detector-ssh-bruteforce", feature = "enforcer-observe", feature = "scoring-default"))]
    fn validate_never_expands_file_placeholders() {
        // Regression (security review 2026-10-11): `${file:…}` in an integer
        // field used to be resolved and the schema error quoted the content.
        let dir = tempfile::tempdir().unwrap();
        let secret_path = dir.path().join("secret.txt");
        std::fs::write(&secret_path, "node-a-TOP-SECRET-CONTENT\n").unwrap();
        let mut paths = vec![secret_path.display().to_string()];
        let hostname = std::fs::read_to_string("/etc/hostname").ok().map(|h| h.trim().to_string());
        if hostname.as_deref().is_some_and(|h| h.len() >= 4) {
            paths.push("/etc/hostname".into());
        }
        for path in paths {
            for field in ["window_secs: \"${file:PATH}\"", "threshold: \"x${file:PATH}\""] {
                let yaml = format!(
                    "{BASE_CFG}  - id: detector.ssh_bruteforce\n    config:\n      {}\n",
                    field.replace("PATH", &path)
                );
                let v = validate_config(&yaml);
                let text = v.to_string();
                assert!(!text.contains("TOP-SECRET"), "{text}");
                if path == "/etc/hostname" {
                    assert!(!text.contains(hostname.as_deref().unwrap()), "{text}");
                }
                assert_eq!(v["valid"], true, "{text}");
                // Outside /etc/hiveguard → PUT would refuse: reported as a warning.
                assert!(text.contains("must point under /etc/hiveguard"), "{text}");
            }
        }
        // Without a placeholder the type error is reported (field + rule only).
        let yaml = format!("{BASE_CFG}  - id: detector.ssh_bruteforce\n    config:\n      window_secs: \"abc\"\n");
        let v = validate_config(&yaml);
        assert_eq!(v["valid"], false);
        assert!(v["errors"].to_string().contains("/window_secs: expected integer"), "{v}");
        // Bad placeholder syntax is an error.
        let yaml = format!("{BASE_CFG}  - id: detector.ssh_bruteforce\n    config:\n      window_secs: \"${{vault:x}}\"\n");
        let v = validate_config(&yaml);
        assert_eq!(v["valid"], false, "{v}");
        assert!(v["errors"].to_string().contains("unknown placeholder"), "{v}");
    }

    #[test]
    fn validate_rejects_redacted_marker_and_warns_about_agent_keys() {
        let yaml = format!("{BASE_CFG}agent:\n  read_token_fil: /etc/hiveguard/agent-token\n  max_streams: 0\nauth: \"<redacted>\"\n");
        let v = validate_config(&yaml);
        assert_eq!(v["valid"], false);
        assert!(v["errors"][0].as_str().unwrap().contains("<redacted>"), "{v}");
        let w = v["warnings"].to_string();
        assert!(w.contains("unknown key `agent.read_token_fil`"), "{w}");
        assert!(w.contains("agent.read_token_file is not set"), "{w}");
        assert!(w.contains("agent.max_streams: 0"), "{w}");
    }

    #[test]
    fn honeytoken_canaries_are_redacted_in_both_list_forms() {
        let cfg = "\
plugins:
- id: detector.honeytoken
  config:
    tokens: [\"HGTEST_canary_flow_1\", \"${file:/etc/hiveguard/secrets/canary-1}\"]
    ip_token_prefix: hgc
    lure_paths: [\"/panel-backup/\"]
- id: detector.honeytoken
  name: second
  config:
    tokens:
      - HGTEST_canary_block_2
      - \"${file:/etc/hiveguard/secrets/canary-2}\"
    url_ban_duration_secs: 86400
";
        let out = redact_config_text(cfg);
        for canary in ["HGTEST_canary_flow_1", "HGTEST_canary_block_2"] {
            assert!(!out.contains(canary), "{canary} leaked:\n{out}");
        }
        // References, the public prefix and plain settings stay readable.
        assert!(out.contains("${file:/etc/hiveguard/secrets/canary-1}"), "{out}");
        assert!(out.contains("${file:/etc/hiveguard/secrets/canary-2}"), "{out}");
        assert!(out.contains("ip_token_prefix: hgc"), "{out}");
        assert!(out.contains("url_ban_duration_secs: 86400"), "{out}");
        assert!(out.contains("/panel-backup/"), "{out}");
        serde_yaml::from_str::<serde_yaml::Value>(&out).unwrap();
    }

    #[test]
    fn redaction_keeps_layout_and_placeholders() {
        let cfg = "\
# HiveGuard production config
node:
  name: node-a
plugins:
- id: ui.rest
  config:
    bind_addr: 127.0.0.1:8443
    auth_token: \"s3cr3t-admin\"   # admin token
    ingest: {enabled: true, token: inl1ne-T0K, parser: auto}
- id: notifier.webhook
  config:
    url: https://example.org/hook
    password: ${env:HG_PW}
    api_key: 'k''ey-123'
    webhook_secret: plainvalue
    empty_token: \"\"
    private_key: |
      -----BEGIN KEY-----
      AAAABBBB
    after: kept
    routing_key:
      deep-secret-on-next-line
    oauth:
      client_secret: cs-999
agent:
  read_token_file: /etc/hiveguard/agent-token
  max_streams: 4
";
        let out = redact_config_text(cfg);
        for secret in ["s3cr3t-admin", "inl1ne-T0K", "k''ey-123", "plainvalue", "AAAABBBB", "BEGIN KEY", "deep-secret-on-next-line", "cs-999"] {
            assert!(!out.contains(secret), "{secret} leaked:\n{out}");
        }
        assert!(out.contains("    auth_token: \"<redacted>\"   # admin token\n"), "{out}");
        assert!(out.contains("ingest: {enabled: true, token: \"<redacted>\", parser: auto}"), "{out}");
        assert!(out.contains("password: ${env:HG_PW}\n"), "{out}");
        assert!(out.contains("empty_token: \"\"\n"), "{out}");
        assert!(out.contains("    private_key: \"<redacted>\"\n      # <redacted>\n      # <redacted>\n    after: kept\n"), "{out}");
        assert!(out.contains("read_token_file: /etc/hiveguard/agent-token"), "{out}");
        assert!(out.starts_with("# HiveGuard production config\nnode:\n"), "{out}");
        assert!(out.contains("\nplugins:\n- id: ui.rest\n"), "{out}");
        assert!(out.contains("url: https://example.org/hook"), "{out}");
        // The redacted document is still valid YAML.
        serde_yaml::from_str::<serde_yaml::Value>(&out).unwrap();
        // Idempotent.
        assert_eq!(redact_config_text(&out), out);
        // JSON plugin configs (detectors view).
        let j = redacted_json(&json!({"token": "x", "api_key": "${file:/etc/hiveguard/k}", "nested": {"secret": "y"}, "window_secs": 5}));
        assert_eq!(j, json!({"token": "<redacted>", "api_key": "${file:/etc/hiveguard/k}", "nested": {"secret": "<redacted>"}, "window_secs": 5}));
    }

    #[test]
    fn secret_key_classification() {
        for k in ["auth_token", "TOKEN", "password", "api_key", "license_key", "client_secret", "sasl_password", "bot_token"] {
            assert!(is_secret_key(k), "{k}");
        }
        for k in ["read_token_file", "credentials_file", "token_file", "key", "path", "bind_addr", "max_streams", "keys"] {
            assert!(!is_secret_key(k), "{k}");
        }
    }

    #[test]
    #[cfg(all(feature = "detector-ssh-bruteforce", feature = "enforcer-observe", feature = "scoring-default"))]
    fn put_placeholder_policy() {
        assert!(secret_file_allowed(Path::new("/etc/hiveguard/agent-token")));
        assert!(secret_file_allowed(Path::new("/run/credentials/hiveguard.service/token")));
        assert!(!secret_file_allowed(Path::new("/etc/hiveguard/../shadow")));
        assert!(!secret_file_allowed(Path::new("/etc/hostname")));
        assert!(!secret_file_allowed(Path::new("/etc/hiveguardx/t")));
        let found = vec![
            ("p".to_string(), "/a".to_string(), Placeholder::File("/etc/passwd".into())),
            ("p".to_string(), "/b".to_string(), Placeholder::File("/etc/hiveguard/does-not-exist-xyz".into())),
            ("p".to_string(), "/c".to_string(), Placeholder::Env("HG_SURELY_UNSET_VAR_123".into())),
        ];
        let r = placeholder_policy(&found);
        assert_eq!(r.put_errors.len(), 3, "{:?}", r.put_errors);
        assert!(r.put_errors[0].contains("must point under"));
        assert!(r.put_errors[1].contains("does not exist"));
        assert!(r.put_errors[2].contains("not set"));
        let ok = check_config_document(BASE_CFG);
        assert!(ok.is_ok(), "{:?}", ok.err());
    }

    #[test]
    fn ban_diff_emits_added_and_removed_after_baseline() {
        let support = AgentSupport::empty();
        let mut rx = support.events.subscribe();
        let a = info(rec("11.0.0.1/32", BanSource::ManualAdmin, 0, Some(1)));
        let b = info(rec("11.0.0.2/32", BanSource::ManualAdmin, 0, Some(1)));
        support.emit_ban_diff(&[a.clone()]); // baseline only
        assert!(rx.try_recv().is_err());
        support.emit_ban_diff(&[b.clone()]);
        let mut kinds: Vec<String> = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            kinds.push(match ev {
                AgentEvent::BanAdded(x) => format!("added:{}", x.subject),
                AgentEvent::BanRemoved { subject } => format!("removed:{subject}"),
                AgentEvent::Signal(_) => "signal".into(),
            });
        }
        kinds.sort();
        assert_eq!(kinds, vec!["added:11.0.0.2/32", "removed:11.0.0.1/32"]);
    }
}
