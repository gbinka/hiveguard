//! Log analysis engine behind the agent API (`/api/agent/logs/*`,
//! `/api/agent/journal`, the `logs` part of `/api/agent/ip`).
//! Contract: `docs/AGENT_API.md` §2–§4.
//!
//! Design notes:
//! - Only an allow-list of sources derived from the config can be read:
//!   files of `source.file.*` / `source.firewall` plugin entries plus
//!   `agent.log_sources`, and journal units from `agent.journal_units` plus
//!   the units of `source.journald` entries.
//! - Files are scanned **backwards from EOF** in 1 MiB chunks, so "the last
//!   hour of a 2 GiB access log" only reads the tail. A scan stops when 200
//!   consecutive lines (with their own timestamp) are older than `since`, or
//!   when `agent.max_scan_bytes` has been read (`truncated: true`). When the
//!   live file is exhausted first, rotated copies are continued under the same
//!   byte budget (`agent.include_rotated`): `<path>.1`, `<path>.2.gz`,
//!   `<path>.3.gz` … (plain or gzip, detected by magic). Plain files are read
//!   backwards; a gzip file is decompressed forwards, skipping its oldest part
//!   when the rest of the budget is smaller than the file (gzip ISIZE). A
//!   rotated file whose mtime is before `since` ends the walk.
//! - Data newer than `until` (+ `UNTIL_SLACK_SECS`) is skipped without
//!   spending the budget: plain files by a binary search over line
//!   timestamps (`seek_newer`), gzip files by sampling the decompressed
//!   stream (`gz_newer_offset`), so windows in the past are reachable.
//! - Journal units (`journal:<unit>`) are scanned with a bounded
//!   `journalctl --reverse --until … -o json` (no shell, watchdog timeout,
//!   byte/entry caps); entries become syslog-style lines so the same
//!   parsers, filters and aggregations apply (`scan_journal`).
//! - Every response says how far back the data actually reaches
//!   (`coverage_start`, `coverage_complete`); time-series buckets before that
//!   point are `count: null, covered: false` instead of a misleading 0.
//! - At most `agent.max_concurrent_scans` scans (query, stats, ip profile,
//!   journal) run at once; more → `AgentError::Busy` (HTTP 429).
//! - Timestamps without a zone (traditional syslog `Oct  9 06:12:01`, ISO
//!   `2026-10-09 06:12:01`) are taken as UTC; traditional syslog gets the
//!   current year, or the previous one if that would land in the future.
//! - All file/journal work runs on the blocking thread pool; regexes are
//!   compiled per request with a 1 MiB compiled-size cap.

use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::{BuildHasher, RandomState};
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use chrono::{DateTime, Datelike, NaiveDateTime, SecondsFormat, TimeDelta, TimeZone, Utc};
use hiveguard_core::config::HiveGuardConfig;
use hiveguard_core::models::EventType;
use hiveguard_ingest::nginx_parser::{parse_nginx_line, NginxPattern};
use hiveguard_ingest::postfix_parser::{parse_postfix_line, PostfixPatterns};
use hiveguard_ingest::ssh_parser::{parse_ssh_line, SshPatterns};
use ipnet::IpNet;
use hiveguard_plugin_api::AgentAccess;
use regex::{Regex, RegexBuilder};
use serde_json::{json, Map, Value};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::{debug, info, warn};

type Dt = DateTime<Utc>;

/// Backward read chunk size.
const CHUNK: u64 = 1 << 20;
/// Stop the backward scan after this many consecutive lines older than `since`
/// (tolerates slightly out-of-order logs).
const OLDER_STREAK_STOP: u32 = 200;
/// A single "line" longer than this (no newline) is dropped.
const MAX_CARRY: usize = 8 << 20;
/// `raw` in returned items is cut to this many bytes.
const MAX_RAW_BYTES: usize = 8192;
/// Compiled-size cap for user supplied regexes.
const REGEX_SIZE_LIMIT: usize = 1 << 20;
/// Distinct values tracked per group (extras / profile counters).
const DISTINCT_CAP: usize = 10_000;
/// Distinct values tracked across all groups of one stats request.
const GLOBAL_DISTINCT_BUDGET: usize = 1_000_000;
/// Max groups in one stats request; further keys are counted as `other`.
const MAX_GROUPS: usize = 100_000;
/// Max time-series buckets in one stats request.
const MAX_SERIES_BUCKETS: i64 = 10_000;
/// Max journal entries fetched per request.
const JOURNAL_FETCH_CAP: usize = 20_000;
/// Highest rotation index probed (`<path>.N` / `<path>.N.gz`).
const MAX_ROTATED: usize = 30;
/// A gzip file is not touched when more than this many times the remaining
/// byte budget would have to be decompressed and thrown away to reach its tail.
const GZ_SKIP_FACTOR: u64 = 16;
/// Lines stamped up to this many seconds after `until` are still read (logs
/// are not strictly ordered: nginx stamps a request when it ends). Anything
/// newer is skipped without spending the scan budget.
const UNTIL_SLACK_SECS: i64 = 300;
/// A timestamp probe (binary search / gzip sampling) reads at most this much.
const PROBE_MAX: usize = 64 << 10;
/// A gzip file is sampled for its first line newer than `until` every this
/// many decompressed bytes.
const GZ_SAMPLE_EVERY: u64 = 32 << 10;
/// Journal: stop after this many consecutive entries older than `since`.
const JOURNAL_OLDER_STREAK_STOP: u32 = 10;
/// Journal: at most this many entries are read per scan (besides the byte budget).
const JOURNAL_SCAN_MAX_ENTRIES: u64 = 1_000_000;
/// Journal: a single JSON entry longer than this is skipped.
const JOURNAL_MAX_ENTRY: usize = 1 << 20;
/// Journal fields requested from `journalctl` (keeps the JSON small).
const JOURNAL_FIELDS: &str = "MESSAGE,_COMM,_UID,_PID,SYSLOG_IDENTIFIER,SYSLOG_PID,_HOSTNAME";
/// `Retry-After` hint for a refused scan (seconds), also used by ui.rest.
pub const BUSY_RETRY_AFTER_SECS: u64 = 5;

const DEFAULT_LIMIT: usize = 200;
const DEFAULT_TOP: usize = 25;
const MAX_TOP: usize = 500;

// ---------------------------------------------------------------------------
// Errors
// ---------------------------------------------------------------------------

#[derive(Debug)]
pub enum AgentError {
    BadRequest(String),
    NotFound(String),
    Unavailable(String),
    Internal(String),
    /// Concurrency limit reached (`agent.max_concurrent_scans`) → HTTP 429.
    Busy(String),
}

impl std::fmt::Display for AgentError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AgentError::BadRequest(m) => write!(f, "bad request: {m}"),
            AgentError::NotFound(m) => write!(f, "not found: {m}"),
            AgentError::Unavailable(m) => write!(f, "unavailable: {m}"),
            AgentError::Internal(m) => write!(f, "internal error: {m}"),
            AgentError::Busy(m) => write!(f, "busy: {m}"),
        }
    }
}

impl std::error::Error for AgentError {}

fn bad(msg: impl Into<String>) -> AgentError {
    AgentError::BadRequest(msg.into())
}

// ---------------------------------------------------------------------------
// Sources
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Format {
    Nginx,
    Ssh,
    Postfix,
    Ufw,
    Syslog,
    Raw,
}

impl Format {
    fn parse(s: &str) -> Option<Self> {
        Some(match s.trim().to_ascii_lowercase().as_str() {
            "nginx" => Format::Nginx,
            "ssh" => Format::Ssh,
            "postfix" => Format::Postfix,
            "ufw" | "firewall" => Format::Ufw,
            "syslog" => Format::Syslog,
            "raw" => Format::Raw,
            _ => return None,
        })
    }

    fn as_str(self) -> &'static str {
        match self {
            Format::Nginx => "nginx",
            Format::Ssh => "ssh",
            Format::Postfix => "postfix",
            Format::Ufw => "ufw",
            Format::Syslog => "syslog",
            Format::Raw => "raw",
        }
    }

    /// Field names usable in `fields` filters and `group_by` for this format.
    fn field_keys(self) -> &'static [&'static str] {
        match self {
            Format::Nginx => &[
                "method",
                "path",
                "protocol",
                "status",
                "bytes",
                "user_agent",
                "vhost",
                "remote_user",
            ],
            Format::Ssh => &["user", "invalid_user", "preauth_close", "src_port"],
            Format::Postfix => &["mechanism"],
            Format::Ufw => &["action", "in", "out", "dst", "proto", "spt", "port", "flags"],
            Format::Syslog => &["host", "program", "pid"],
            Format::Raw => &[],
        }
    }

    /// Fields whose distinct values are profiled per IP group (`extras`).
    fn profile_fields(self) -> &'static [&'static str] {
        match self {
            Format::Nginx => &["path", "user_agent", "vhost"],
            Format::Ssh => &["user"],
            Format::Ufw => &["port"],
            Format::Postfix => &["mechanism"],
            Format::Syslog => &["program"],
            Format::Raw => &[],
        }
    }
}

#[derive(Debug, Clone)]
struct FileSource {
    name: String,
    path: PathBuf,
    format: Format,
}

/// Where a queryable source's lines come from.
#[derive(Debug, Clone)]
enum Origin {
    /// A log file (plus its rotated copies).
    File(PathBuf),
    /// `journalctl -u <unit>`, entries rendered as syslog-style lines.
    Journal(String),
}

/// A source resolved for `logs/query`, `logs/stats` or the IP profile.
#[derive(Debug, Clone)]
struct LogSrc {
    name: String,
    origin: Origin,
    format: Format,
}

/// Line format used for the entries of a journal unit: sshd units are parsed
/// as `ssh`, postfix units as `postfix`, anything else as `syslog`
/// (host/program/pid only).
fn journal_format(unit: &str) -> Format {
    let stem = unit.strip_suffix(".service").unwrap_or(unit);
    let stem = stem.split('@').next().unwrap_or(stem);
    match stem {
        "ssh" | "sshd" => Format::Ssh,
        "postfix" => Format::Postfix,
        _ => Format::Syslog,
    }
}

struct Inner {
    files: Vec<FileSource>,
    journal_units: Vec<String>,
    /// Units of `source.journald` entries (the daemon ingests them): these
    /// are also scanned by the IP profile.
    ingested_units: Vec<String>,
    max_scan_bytes: u64,
    max_results: usize,
    journal_timeout_secs: u64,
    include_rotated: bool,
    /// Concurrency cap for scans (`agent.max_concurrent_scans`).
    scan_slots: Arc<Semaphore>,
    max_concurrent_scans: usize,
    /// Read-only token + stream cap handed to ui.rest.
    access: AgentAccess,
    /// Program (+ leading args) run for journal *scans*: always
    /// `["journalctl"]`; tests substitute a script.
    journal_cmd: Vec<String>,
}

impl Inner {
    /// Resolve a source name (`nginx`, `journal:ssh`, …) against the allow-list.
    fn source(&self, name: &str) -> Result<LogSrc, AgentError> {
        if let Some(f) = self.files.iter().find(|f| f.name == name) {
            return Ok(LogSrc {
                name: f.name.clone(),
                origin: Origin::File(f.path.clone()),
                format: f.format,
            });
        }
        if let Some(unit) = name.strip_prefix("journal:") {
            if self.journal_units.iter().any(|u| u == unit) {
                return Ok(LogSrc {
                    name: name.to_string(),
                    origin: Origin::Journal(unit.to_string()),
                    format: journal_format(unit),
                });
            }
        }
        Err(AgentError::NotFound(format!("unknown log source `{name}`")))
    }
}

/// Log query / aggregation engine for the agent API. Cheap to clone-share
/// (`Send + Sync`, state behind an `Arc`).
pub struct LogEngine {
    inner: Arc<Inner>,
}

impl LogEngine {
    /// Discover sources from `cfg.plugins` (table in AGENT_API.md §2) +
    /// `cfg.agent.log_sources` + journal units (`cfg.agent.journal_units` ∪
    /// units of every `source.journald` entry).
    pub fn from_config(cfg: &HiveGuardConfig) -> Self {
        let mut files: Vec<FileSource> = Vec::new();
        let mut units: Vec<String> = Vec::new();
        let mut ingested: Vec<String> = Vec::new();

        let push_file = |files: &mut Vec<FileSource>, name: String, path: PathBuf, format: Format| {
            if files.iter().any(|f| f.path == path) {
                debug!(path = %path.display(), "agent: log path already registered, skipping duplicate");
                return;
            }
            let mut unique = name.clone();
            let mut n = 2;
            while files.iter().any(|f| f.name == unique) {
                unique = format!("{name}_{n}");
                n += 1;
            }
            files.push(FileSource { name: unique, path, format });
        };

        for entry in &cfg.plugins {
            let path = entry
                .config
                .get("path")
                .and_then(|p| p.as_str())
                .filter(|p| !p.is_empty())
                .map(PathBuf::from);
            let named = |default: &str| entry.name.clone().unwrap_or_else(|| default.to_string());
            match entry.id.as_str() {
                "source.file.nginx" | "source.file.ssh" | "source.file.postfix" | "source.file.custom" => {
                    let Some(path) = path else {
                        warn!(plugin = %entry.id, "agent: file source without `path`, not exposed");
                        continue;
                    };
                    let (default, format) = match entry.id.as_str() {
                        "source.file.nginx" => ("nginx", Format::Nginx),
                        "source.file.ssh" => ("ssh", Format::Ssh),
                        "source.file.postfix" => ("postfix", Format::Postfix),
                        _ => ("custom", Format::Raw),
                    };
                    push_file(&mut files, named(default), path, format);
                }
                "source.firewall" => {
                    let path = path.unwrap_or_else(|| PathBuf::from("/var/log/ufw.log"));
                    push_file(&mut files, named("firewall"), path, Format::Ufw);
                }
                "source.journald" => {
                    if let Some(list) = entry.config.get("units").and_then(|u| u.as_array()) {
                        for u in list.iter().filter_map(|u| u.as_str()) {
                            if !u.is_empty() && !units.iter().any(|x| x == u) {
                                units.push(u.to_string());
                                ingested.push(u.to_string());
                            }
                        }
                    }
                }
                _ => {}
            }
        }

        for extra in &cfg.agent.log_sources {
            let format = Format::parse(&extra.format).unwrap_or_else(|| {
                warn!(source = %extra.name, format = %extra.format, "agent: unknown log format, using raw");
                Format::Raw
            });
            push_file(&mut files, extra.name.clone(), extra.path.clone(), format);
        }

        for u in &cfg.agent.journal_units {
            if !u.is_empty() && !units.iter().any(|x| x == u) {
                units.push(u.clone());
            }
        }

        debug!(files = files.len(), journal_units = units.len(), "agent log sources discovered");

        let max_concurrent_scans = cfg.agent.max_concurrent_scans.max(1);
        let read_token = cfg.agent.read_token_file.as_deref().and_then(load_read_token);
        LogEngine {
            inner: Arc::new(Inner {
                files,
                journal_units: units,
                ingested_units: ingested,
                max_scan_bytes: cfg.agent.max_scan_bytes.max(1),
                max_results: cfg.agent.max_results.max(1),
                journal_timeout_secs: cfg.agent.journal_timeout_secs.max(1),
                include_rotated: cfg.agent.include_rotated,
                scan_slots: Arc::new(Semaphore::new(max_concurrent_scans)),
                max_concurrent_scans,
                access: AgentAccess { read_token, max_streams: cfg.agent.max_streams.max(1) },
                journal_cmd: vec!["journalctl".to_string()],
            }),
        }
    }

    /// Read-only token + stream limit for the REST layer (`UiApiHandle::agent_access`).
    pub fn access(&self) -> AgentAccess {
        self.inner.access.clone()
    }

    /// Take one scan slot or fail fast with `Busy` (→ 429).
    fn scan_permit(&self) -> Result<OwnedSemaphorePermit, AgentError> {
        self.inner.scan_slots.clone().try_acquire_owned().map_err(|_| {
            AgentError::Busy(format!(
                "{} log scan(s) already running (agent.max_concurrent_scans); retry in {BUSY_RETRY_AFTER_SECS}s",
                self.inner.max_concurrent_scans
            ))
        })
    }

    /// Names of all sources (files as their name, journals as "journal:<unit>").
    pub fn source_names(&self) -> Vec<String> {
        let mut v: Vec<String> = self.inner.files.iter().map(|f| f.name.clone()).collect();
        v.extend(self.inner.journal_units.iter().map(|u| format!("journal:{u}")));
        v
    }

    /// §3.4 body: `{"sources":[...]}`.
    pub fn list_sources(&self) -> Value {
        let mut out = Vec::new();
        for f in &self.inner.files {
            let mut o = Map::new();
            o.insert("name".into(), json!(f.name));
            o.insert("kind".into(), json!("file"));
            o.insert("format".into(), json!(f.format.as_str()));
            o.insert("path".into(), json!(f.path.display().to_string()));
            match std::fs::metadata(&f.path) {
                Ok(m) => {
                    o.insert("exists".into(), json!(true));
                    o.insert("size_bytes".into(), json!(m.len()));
                    let modified = m.modified().ok().map(|t| fmt_ts(DateTime::<Utc>::from(t)));
                    o.insert("modified".into(), json!(modified));
                }
                Err(e) => {
                    o.insert("exists".into(), json!(false));
                    if e.kind() != std::io::ErrorKind::NotFound {
                        o.insert("error".into(), json!(e.to_string()));
                    }
                }
            }
            let rotated = rotated_files(&f.path);
            o.insert("rotated_available".into(), json!(!rotated.is_empty()));
            o.insert(
                "rotated_files".into(),
                json!(rotated.iter().map(|(p, gz)| json!({"path": p.display().to_string(), "gzip": gz})).collect::<Vec<_>>()),
            );
            out.push(Value::Object(o));
        }
        for u in &self.inner.journal_units {
            out.push(json!({
                "name": format!("journal:{u}"),
                "kind": "journal",
                "units": [u],
                "format": journal_format(u).as_str(),
                "ingested": self.inner.ingested_units.contains(u),
            }));
        }
        json!({ "sources": out })
    }

    /// §3.5 `POST /api/agent/logs/query`.
    pub async fn query(&self, params: Value) -> Result<Value, AgentError> {
        let inner = self.inner.clone();
        let now = Utc::now();
        let req = QueryRequest::from_params(&inner, &params, now)?;
        let permit = self.scan_permit()?;
        run_blocking(move || {
            let _permit = permit;
            run_query(&inner, req, now)
        })
        .await
    }

    /// §3.6 `POST /api/agent/logs/stats` (without the `banned`/`whitelisted`
    /// extras, which the caller adds from the ban store).
    pub async fn stats(&self, params: Value) -> Result<Value, AgentError> {
        let inner = self.inner.clone();
        let now = Utc::now();
        let req = StatsRequest::from_params(&inner, &params, now)?;
        let permit = self.scan_permit()?;
        run_blocking(move || {
            let _permit = permit;
            run_stats(&inner, req, now)
        })
        .await
    }

    /// §3.7 `"logs"` sub-object: per file source, what the lines of `ip` say.
    pub async fn ip_profile_logs(&self, ip: IpAddr, since: Option<&str>) -> Result<Value, AgentError> {
        let inner = self.inner.clone();
        let now = Utc::now();
        let since = parse_time_spec(since.unwrap_or("24h"), now).map_err(bad)?;
        let permit = self.scan_permit()?;
        run_blocking(move || {
            let _permit = permit;
            run_ip_profile(&inner, ip, since, now)
        })
        .await
    }

    /// §3.8 `GET /api/agent/journal`.
    pub async fn journal(&self, params: Value) -> Result<Value, AgentError> {
        let now = Utc::now();
        let req = JournalRequest::from_params(&self.inner, &params, now)?;
        // Held until the response is built (journalctl + JSON mapping).
        let _permit = self.scan_permit()?;
        let args = journal_args(&req);
        debug!(?args, "agent: running journalctl");
        let mut cmd = tokio::process::Command::new("journalctl");
        // Do not let the child inherit systemd's notify socket: journalctl would
        // otherwise send a READY/STATUS message that systemd logs as
        // "Got notification message from PID …, but reception only permitted
        // for main PID" (observed on node-a 2026-10-09).
        cmd.env_remove("NOTIFY_SOCKET");
        cmd.args(&args)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .kill_on_drop(true);
        let timeout = Duration::from_secs(self.inner.journal_timeout_secs);
        let output = match tokio::time::timeout(timeout, cmd.output()).await {
            Err(_) => {
                return Err(AgentError::Unavailable(format!(
                    "journalctl timed out after {}s",
                    timeout.as_secs()
                )))
            }
            Ok(Err(e)) => return Err(AgentError::Unavailable(format!("cannot run journalctl: {e}"))),
            Ok(Ok(o)) => o,
        };
        if !output.status.success() {
            let stderr = String::from_utf8_lossy(&output.stderr);
            return Err(AgentError::Unavailable(format!(
                "journalctl exited with {}: {}",
                output.status,
                stderr.trim()
            )));
        }
        let stdout = output.stdout;
        run_blocking(move || Ok(build_journal_response(&req, &stdout))).await
    }
}

/// Read the read-only agent token (`agent.read_token_file`): one line,
/// trimmed. Problems are logged and disable the token; the daemon still starts.
fn load_read_token(path: &Path) -> Option<String> {
    match std::fs::read_to_string(path) {
        Ok(raw) => {
            let token = raw.trim().to_string();
            if token.is_empty() {
                warn!(path = %path.display(), "agent.read_token_file is empty — read-only agent token disabled");
                return None;
            }
            if token.len() < 16 {
                warn!(path = %path.display(), "agent read-only token is shorter than 16 characters — use a long random value");
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Ok(meta) = std::fs::metadata(path) {
                    if meta.permissions().mode() & 0o004 != 0 {
                        warn!(path = %path.display(), "agent.read_token_file is world-readable — chmod 0640");
                    }
                }
            }
            info!(path = %path.display(), "read-only agent token loaded");
            Some(token)
        }
        Err(e) => {
            warn!(path = %path.display(), error = %e, "cannot read agent.read_token_file — read-only agent token disabled");
            None
        }
    }
}

async fn run_blocking<F>(f: F) -> Result<Value, AgentError>
where
    F: FnOnce() -> Result<Value, AgentError> + Send + 'static,
{
    tokio::task::spawn_blocking(move || {
        let res = f();
        // Everything the scan allocated is free again; hand it to the kernel.
        crate::mem::release_unused();
        res
    })
        .await
        .map_err(|e| AgentError::Internal(format!("log scan task failed: {e}")))?
}

// ---------------------------------------------------------------------------
// Time handling
// ---------------------------------------------------------------------------

fn fmt_ts(t: Dt) -> String {
    t.to_rfc3339_opts(SecondsFormat::Secs, true)
}

/// Parse a relative duration `90s|15m|6h|7d` into seconds.
fn parse_duration_secs(s: &str) -> Option<i64> {
    let s = s.trim();
    if s.len() < 2 || !s.is_ascii() {
        return None;
    }
    let (num, unit) = s.split_at(s.len() - 1);
    let n: i64 = num.parse().ok()?;
    if n < 0 {
        return None;
    }
    let mult = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        _ => return None,
    };
    n.checked_mul(mult).filter(|v| *v <= 100 * 365 * 86_400)
}

/// Parse "RFC3339" or relative "90s|15m|6h|7d" (= `now` minus that) into an
/// absolute time. `now` is also accepted.
pub fn parse_time_spec(s: &str, now: DateTime<Utc>) -> Result<DateTime<Utc>, String> {
    let t = s.trim();
    if t.is_empty() {
        return Err("empty time value".to_string());
    }
    if t.eq_ignore_ascii_case("now") {
        return Ok(now);
    }
    if let Ok(dt) = DateTime::parse_from_rfc3339(t) {
        return Ok(dt.with_timezone(&Utc));
    }
    if let Some(secs) = parse_duration_secs(t) {
        let delta = TimeDelta::try_seconds(secs).ok_or_else(|| format!("time value `{t}` out of range"))?;
        return now
            .checked_sub_signed(delta)
            .ok_or_else(|| format!("time value `{t}` out of range"));
    }
    Err(format!(
        "invalid time `{t}`: expected RFC 3339 (2026-10-09T05:00:00Z) or a relative age like 90s, 15m, 6h, 7d"
    ))
}

/// Traditional syslog `Oct  9 06:12:01` (no year, assumed UTC): current year,
/// or the previous one when that would be more than a day in the future.
fn parse_traditional_syslog(head: &str, now: Dt) -> Option<Dt> {
    let year = now.year();
    for y in [year, year - 1] {
        let candidate = format!("{y} {head}");
        if let Ok(naive) = NaiveDateTime::parse_from_str(&candidate, "%Y %b %e %H:%M:%S") {
            let t = naive.and_utc();
            if t <= now + TimeDelta::days(1) {
                return Some(t);
            }
        }
    }
    None
}

/// Detect the timestamp of a log line: RFC 3339 prefix, ISO `YYYY-MM-DD
/// HH:MM:SS` / `YYYY/MM/DD HH:MM:SS` prefix (UTC), traditional syslog prefix,
/// or an nginx `[dd/Mon/yyyy:HH:mm:ss +zzzz]` field.
fn detect_ts(line: &str, now: Dt) -> Option<Dt> {
    let b = line.as_bytes();
    if b.first().is_some_and(|c| c.is_ascii_digit()) {
        if let Some(first) = line.split_ascii_whitespace().next() {
            if first.len() >= 20 && first.as_bytes().get(10) == Some(&b'T') {
                if let Ok(dt) = DateTime::parse_from_rfc3339(first) {
                    return Some(dt.with_timezone(&Utc));
                }
            }
        }
        if let Some(head) = line.get(..19) {
            for f in ["%Y-%m-%d %H:%M:%S", "%Y/%m/%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"] {
                if let Ok(n) = NaiveDateTime::parse_from_str(head, f) {
                    return Some(n.and_utc());
                }
            }
        }
    } else if b.first().is_some_and(|c| c.is_ascii_uppercase()) && b.len() >= 15 {
        if let Some(head) = line.get(..15) {
            if let Some(t) = parse_traditional_syslog(head, now) {
                return Some(t);
            }
        }
    }
    // nginx access log: `... [09/Oct/2026:05:12:01 +0000] ...`
    let scope = line.get(..line.len().min(256)).unwrap_or(line);
    let mut rest = scope;
    while let Some(open) = rest.find('[') {
        let after = &rest[open + 1..];
        if let Some(inner) = after.get(..26) {
            if inner.as_bytes().get(2) == Some(&b'/') {
                if let Ok(dt) = DateTime::parse_from_str(inner, "%d/%b/%Y:%H:%M:%S %z") {
                    return Some(dt.with_timezone(&Utc));
                }
            }
        }
        rest = after;
    }
    None
}

// ---------------------------------------------------------------------------
// IP helpers
// ---------------------------------------------------------------------------

fn parse_ip_or_cidr(s: &str) -> Result<IpNet, AgentError> {
    let s = s.trim();
    if let Ok(net) = s.parse::<IpNet>() {
        return Ok(net.trunc());
    }
    s.parse::<IpAddr>()
        .map(IpNet::from)
        .map_err(|_| bad(format!("invalid ip/cidr `{s}`")))
}

fn is_ip_char(c: char) -> bool {
    c.is_ascii_hexdigit() || c == '.' || c == ':'
}

fn token_to_ip(tok: &str) -> Option<IpAddr> {
    let tok = tok.trim_matches(|c| c == '.');
    if tok.len() < 3 {
        return None;
    }
    if tok.contains('.') {
        // IPv4, possibly with `:port` suffix, or IPv4-mapped IPv6.
        if let Ok(ip) = tok.parse::<IpAddr>() {
            return Some(ip);
        }
        let host = tok.trim_end_matches(':');
        if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
            return Some(IpAddr::V4(ip));
        }
        if let Some((h, port)) = host.rsplit_once(':') {
            if port.bytes().all(|c| c.is_ascii_digit()) {
                if let Ok(ip) = h.parse::<std::net::Ipv4Addr>() {
                    return Some(IpAddr::V4(ip));
                }
            }
        }
        return None;
    }
    let tok = tok.trim_end_matches(':');
    if tok.matches(':').count() < 2 {
        return None;
    }
    // Reject short compressed forms like `d::` (e.g. from `std::io`).
    let groups = tok.split(':').filter(|g| !g.is_empty()).count();
    if groups < 2 {
        return None;
    }
    tok.parse::<std::net::Ipv6Addr>().ok().map(IpAddr::V6)
}

/// Best-effort IPv4/IPv6 tokens in free text.
fn extract_ips(line: &str) -> impl Iterator<Item = IpAddr> + '_ {
    line.split(|c: char| !is_ip_char(c)).filter_map(token_to_ip)
}

fn ip_prefix_key(ip: IpAddr, v4_len: u8, v6_len: u8) -> String {
    let net = match ip {
        IpAddr::V4(_) => IpNet::new(ip, v4_len),
        IpAddr::V6(_) => IpNet::new(ip, v6_len),
    };
    net.map(|n| n.trunc().to_string()).unwrap_or_else(|_| ip.to_string())
}

// ---------------------------------------------------------------------------
// Line parsing
// ---------------------------------------------------------------------------

#[derive(Debug, Default)]
struct Parsed {
    ip: Option<IpAddr>,
    /// `ip` came from a format parser (exact); otherwise best-effort token.
    structured: bool,
    event_type: Option<String>,
    fields: Vec<(&'static str, String)>,
}

impl Parsed {
    fn get(&self, key: &str) -> Option<&str> {
        match key {
            "event_type" => self.event_type.as_deref(),
            "ip" => None,
            _ => self.fields.iter().find(|(k, _)| *k == key).map(|(_, v)| v.as_str()),
        }
    }

    fn ip_matches(&self, net: &IpNet, raw: &str) -> bool {
        if self.structured {
            return self.ip.is_some_and(|ip| net.contains(&ip));
        }
        extract_ips(raw).any(|ip| net.contains(&ip))
    }
}

fn event_type_name(e: &EventType) -> String {
    match e {
        EventType::Custom(s) => s.clone(),
        other => format!("{other:?}"),
    }
}

enum Parsers {
    Nginx(NginxPattern),
    Ssh(SshPatterns),
    Postfix(PostfixPatterns),
    Plain(Format),
}

impl Parsers {
    fn new(format: Format) -> Self {
        match format {
            Format::Nginx => Parsers::Nginx(NginxPattern::new()),
            Format::Ssh => Parsers::Ssh(SshPatterns::new()),
            Format::Postfix => Parsers::Postfix(PostfixPatterns::new()),
            other => Parsers::Plain(other),
        }
    }

    fn parse(&self, line: &str) -> Parsed {
        let mut p = Parsed::default();
        match self {
            Parsers::Nginx(pat) => {
                if let Some(ev) = parse_nginx_line(line, pat) {
                    p.ip = Some(ev.source_ip);
                    p.structured = true;
                    p.event_type = Some(
                        match ev.status_code {
                            400..=499 => "Http4xx",
                            500..=599 => "Http5xx",
                            _ => "HttpRequest",
                        }
                        .to_string(),
                    );
                    p.fields = vec![
                        ("method", ev.method),
                        ("path", ev.path),
                        ("protocol", ev.protocol),
                        ("status", ev.status_code.to_string()),
                        ("bytes", ev.body_bytes_sent.to_string()),
                        ("user_agent", ev.user_agent),
                    ];
                    if let Some(vhost) = ev.vhost {
                        p.fields.push(("vhost", vhost));
                    }
                    if ev.remote_user != "-" && !ev.remote_user.is_empty() {
                        p.fields.push(("remote_user", ev.remote_user));
                    }
                    return p;
                }
            }
            Parsers::Ssh(pat) => {
                if let Some(ev) = parse_ssh_line(line, pat) {
                    p.ip = Some(ev.source_ip);
                    p.structured = true;
                    p.event_type = Some(event_type_name(&ev.event_type));
                    p.fields = vec![
                        ("user", ev.user),
                        ("invalid_user", ev.invalid_user.to_string()),
                        ("preauth_close", ev.preauth_close.to_string()),
                    ];
                    if let Some(port) = ssh_src_port(line) {
                        p.fields.push(("src_port", port));
                    }
                    return p;
                }
            }
            Parsers::Postfix(pat) => {
                if let Some(ev) = parse_postfix_line(line, pat) {
                    p.ip = Some(ev.source_ip);
                    p.structured = true;
                    p.event_type = Some("SmtpAuthFailure".to_string());
                    p.fields = vec![("mechanism", ev.mechanism)];
                    return p;
                }
            }
            Parsers::Plain(Format::Ufw) => {
                if let Some(parsed) = parse_ufw(line) {
                    return parsed;
                }
            }
            Parsers::Plain(Format::Syslog) => {
                if let Some((host, program, pid)) = syslog_header(line) {
                    p.fields.push(("host", host.to_string()));
                    p.fields.push(("program", program.to_string()));
                    if let Some(pid) = pid {
                        p.fields.push(("pid", pid.to_string()));
                    }
                }
            }
            Parsers::Plain(_) => {}
        }
        p.ip = extract_ips(line).next();
        p
    }
}

/// `... from 1.2.3.4 port 50022 ssh2` → `50022`.
fn ssh_src_port(line: &str) -> Option<String> {
    let idx = line.rfind(" port ")?;
    let digits: String = line[idx + 6..].chars().take_while(|c| c.is_ascii_digit()).collect();
    (!digits.is_empty()).then_some(digits)
}

/// Value of a `KEY=VALUE` token in a kernel firewall log line.
fn kv_field<'a>(line: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("{key}=");
    let start = if line.starts_with(&needle) {
        0
    } else {
        line.find(&format!(" {needle}"))? + 1
    };
    let rest = &line[start + needle.len()..];
    let end = rest.find(char::is_whitespace).unwrap_or(rest.len());
    Some(&rest[..end])
}

fn parse_ufw(line: &str) -> Option<Parsed> {
    let ip: IpAddr = kv_field(line, "SRC")?.parse().ok()?;
    let mut fields: Vec<(&'static str, String)> = Vec::new();
    if let Some(i) = line.find("[UFW ") {
        if let Some(end) = line[i + 5..].find(']') {
            fields.push(("action", line[i + 5..i + 5 + end].to_string()));
        }
    }
    for (key, name) in [("IN", "in"), ("OUT", "out"), ("DST", "dst")] {
        if let Some(v) = kv_field(line, key) {
            fields.push((name, v.to_string()));
        }
    }
    if let Some(v) = kv_field(line, "PROTO") {
        fields.push(("proto", v.to_ascii_uppercase()));
    }
    if let Some(v) = kv_field(line, "SPT") {
        fields.push(("spt", v.to_string()));
    }
    let dpt = kv_field(line, "DPT");
    if let Some(v) = dpt {
        fields.push(("port", v.to_string()));
    }
    let flags: Vec<&str> = line
        .split_ascii_whitespace()
        .filter(|t| matches!(*t, "SYN" | "ACK" | "FIN" | "RST" | "PSH" | "URG"))
        .collect();
    if !flags.is_empty() {
        fields.push(("flags", flags.join(" ")));
    }
    Some(Parsed {
        ip: Some(ip),
        structured: true,
        event_type: Some(if dpt.is_some() { "PortAccess" } else { "ConnectionEvent" }.to_string()),
        fields,
    })
}

/// `<ts> host program[pid]: message` → (host, program, pid).
fn syslog_header(line: &str) -> Option<(&str, &str, Option<&str>)> {
    let rest = if line.as_bytes().first()?.is_ascii_digit() {
        line.split_once(char::is_whitespace)?.1
    } else {
        line.get(15..)?
    };
    let mut it = rest.split_ascii_whitespace();
    let host = it.next()?;
    let tag = it.next()?;
    let tag = tag.strip_suffix(':')?;
    match tag.split_once('[') {
        Some((prog, pid)) => Some((host, prog, pid.strip_suffix(']'))),
        None => Some((host, tag, None)),
    }
}

// ---------------------------------------------------------------------------
// Filters
// ---------------------------------------------------------------------------

enum Matcher {
    Exact(String),
    Re(Regex),
    StatusClass(u8),
}

impl Matcher {
    fn matches(&self, v: &str) -> bool {
        match self {
            Matcher::Exact(e) => v.eq_ignore_ascii_case(e),
            Matcher::Re(r) => r.is_match(v),
            Matcher::StatusClass(c) => v.len() == 3 && v.as_bytes()[0] == *c,
        }
    }
}

fn build_regex(p: &str) -> Result<Regex, AgentError> {
    RegexBuilder::new(p)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| bad(format!("invalid regex `{p}`: {e}")))
}

#[derive(Default)]
struct Filter {
    grep: Option<Regex>,
    ip: Option<IpNet>,
    fields: Vec<(String, Matcher)>,
}

impl Filter {
    fn from_value(v: &Value, format: Format) -> Result<Self, AgentError> {
        let mut f = Filter::default();
        if let Some(g) = opt_str(v, "grep")? {
            if !g.is_empty() {
                f.grep = Some(build_regex(&g)?);
            }
        }
        if let Some(ip) = opt_str(v, "ip")? {
            if !ip.is_empty() {
                f.ip = Some(parse_ip_or_cidr(&ip)?);
            }
        }
        match v.get("fields") {
            None | Some(Value::Null) => {}
            Some(Value::Object(map)) => {
                for (k, val) in map {
                    let key = if k == "status_code" { "status" } else { k.as_str() };
                    if key != "event_type" && !format.field_keys().contains(&key) {
                        return Err(bad(format!(
                            "field `{k}` is not available for format `{}` (known: event_type, {})",
                            format.as_str(),
                            format.field_keys().join(", ")
                        )));
                    }
                    let s = match val {
                        Value::String(s) => s.clone(),
                        Value::Number(n) => n.to_string(),
                        Value::Bool(b) => b.to_string(),
                        Value::Null => continue,
                        _ => return Err(bad(format!("field `{k}`: expected string"))),
                    };
                    let m = if key == "status"
                        && s.len() == 3
                        && s.as_bytes()[0].is_ascii_digit()
                        && s[1..].eq_ignore_ascii_case("xx")
                    {
                        Matcher::StatusClass(s.as_bytes()[0])
                    } else if s.starts_with('^') || s.contains('|') || s.ends_with('$') {
                        Matcher::Re(build_regex(&s)?)
                    } else {
                        Matcher::Exact(s)
                    };
                    f.fields.push((key.to_string(), m));
                }
            }
            Some(_) => return Err(bad("`fields` must be an object")),
        }
        Ok(f)
    }

    fn needs_parse(&self) -> bool {
        self.ip.is_some() || !self.fields.is_empty()
    }

    fn grep_ok(&self, raw: &str) -> bool {
        self.grep.as_ref().is_none_or(|r| r.is_match(raw))
    }

    fn parsed_ok(&self, raw: &str, p: &Parsed) -> bool {
        if let Some(net) = &self.ip {
            if !p.ip_matches(net, raw) {
                return false;
            }
        }
        self.fields
            .iter()
            .all(|(k, m)| p.get(k).is_some_and(|v| m.matches(v)))
    }
}

// ---------------------------------------------------------------------------
// Parameter helpers
// ---------------------------------------------------------------------------

fn opt_str(v: &Value, key: &str) -> Result<Option<String>, AgentError> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => Ok(Some(s.clone())),
        Some(Value::Number(n)) => Ok(Some(n.to_string())),
        Some(Value::Bool(b)) => Ok(Some(b.to_string())),
        Some(_) => Err(bad(format!("`{key}` must be a string"))),
    }
}

fn opt_usize(v: &Value, key: &str) -> Result<Option<usize>, AgentError> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Number(n)) => n
            .as_u64()
            .map(|n| Some(n as usize))
            .ok_or_else(|| bad(format!("`{key}` must be a non-negative integer"))),
        Some(Value::String(s)) if s.is_empty() => Ok(None),
        Some(Value::String(s)) => s
            .trim()
            .parse::<usize>()
            .map(Some)
            .map_err(|_| bad(format!("`{key}` must be a non-negative integer"))),
        Some(_) => Err(bad(format!("`{key}` must be a non-negative integer"))),
    }
}

fn opt_bool(v: &Value, key: &str) -> Result<Option<bool>, AgentError> {
    match v.get(key) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::Bool(b)) => Ok(Some(*b)),
        Some(Value::String(s)) => match s.trim().to_ascii_lowercase().as_str() {
            "true" | "1" | "yes" => Ok(Some(true)),
            "false" | "0" | "no" => Ok(Some(false)),
            "" => Ok(None),
            _ => Err(bad(format!("`{key}` must be a boolean"))),
        },
        Some(_) => Err(bad(format!("`{key}` must be a boolean"))),
    }
}

fn window(params: &Value, default_since: &str, now: Dt) -> Result<(Dt, Dt), AgentError> {
    let since = parse_time_spec(opt_str(params, "since")?.as_deref().unwrap_or(default_since), now).map_err(bad)?;
    let until = match opt_str(params, "until")? {
        Some(u) if !u.is_empty() => parse_time_spec(&u, now).map_err(bad)?,
        _ => now,
    };
    if since > until {
        return Err(bad("`since` is after `until`"));
    }
    Ok((since, until))
}

// ---------------------------------------------------------------------------
// Backward scanner
// ---------------------------------------------------------------------------

struct ScanWindow {
    since: Dt,
    until: Dt,
    budget: u64,
    include_rotated: bool,
    now: Dt,
    /// Timeout of one `journalctl` run (journal sources only).
    journal_timeout: Duration,
    journal_cmd: Vec<String>,
}

impl ScanWindow {
    fn new(inner: &Inner, since: Dt, until: Dt, now: Dt) -> Self {
        ScanWindow {
            since,
            until,
            budget: inner.max_scan_bytes,
            include_rotated: inner.include_rotated,
            now,
            journal_timeout: Duration::from_secs(inner.journal_timeout_secs),
            journal_cmd: inner.journal_cmd.clone(),
        }
    }

    /// Data stamped after this instant is certainly outside the window, even
    /// allowing for slightly out-of-order lines (`UNTIL_SLACK_SECS`).
    fn newer_cut(&self) -> Dt {
        self.until + TimeDelta::seconds(UNTIL_SLACK_SECS)
    }
}

#[derive(Default)]
struct ScanOutcome {
    lines: u64,
    bytes: u64,
    budget_hit: bool,
    reached_since: bool,
    oldest: Option<Dt>,
    newest: Option<Dt>,
    files: Vec<String>,
    /// Bytes after `until` skipped without being read (timestamp seek /
    /// whole rotated files newer than the window). Not part of `bytes`.
    skipped_newer: u64,
    /// `journalctl` was stopped by `agent.journal_timeout_secs`.
    timed_out: bool,
    /// Non-fatal problems worth showing (journalctl stderr, timeout).
    warnings: Vec<String>,
}

#[derive(Default)]
struct WalkState {
    inherited: Option<Dt>,
    older_streak: u32,
}

/// What the scanner hands to a visitor.
enum Visit<'a> {
    /// One line inside the window with its own or inherited timestamp.
    /// Plain files are walked newest-first.
    Line(&'a str, Option<Dt>),
    /// The following lines come from a gzip file, **oldest-first** (gzip
    /// cannot be read backwards). All of them are older than every line
    /// visited before.
    ForwardStart,
    /// End of a forward (gzip) segment.
    ForwardEnd,
}

fn suffixed(path: &Path, suffix: &str) -> PathBuf {
    let mut s = path.as_os_str().to_os_string();
    s.push(suffix);
    PathBuf::from(s)
}

#[cfg(test)]
fn rotated_path(path: &Path) -> PathBuf {
    suffixed(path, ".1")
}

/// `Some(true)` = gzip, `Some(false)` = plain, `None` = not a readable file.
fn file_kind(path: &Path) -> Option<bool> {
    let meta = std::fs::metadata(path).ok()?;
    if !meta.is_file() {
        return None;
    }
    let mut magic = [0u8; 2];
    match File::open(path).and_then(|mut f| f.read(&mut magic)) {
        Ok(2) => Some(magic == [0x1f, 0x8b]),
        Ok(_) => Some(false),
        Err(_) => None,
    }
}

/// Rotated copies of `path`, newest first: for N = 1.. `<path>.N` or
/// `<path>.N.gz` (whichever exists; gzip detected by magic). Stops at the
/// first missing index.
fn rotated_files(path: &Path) -> Vec<(PathBuf, bool)> {
    let mut out = Vec::new();
    for n in 1..=MAX_ROTATED {
        let plain = suffixed(path, &format!(".{n}"));
        let gz = suffixed(path, &format!(".{n}.gz"));
        if let Some(kind) = file_kind(&plain) {
            out.push((plain, kind));
        } else if let Some(kind) = file_kind(&gz) {
            out.push((gz, kind));
        } else {
            break;
        }
    }
    out
}

/// Visit every line of `path` (then its rotated copies) whose (own or
/// inherited) timestamp lies within the window: plain files newest-first,
/// gzip files as forward segments (see [`Visit`]).
fn scan_source(
    path: &Path,
    w: &ScanWindow,
    mut visit: impl FnMut(Visit<'_>),
) -> Result<ScanOutcome, AgentError> {
    let mut out = ScanOutcome::default();
    let mut state = WalkState::default();
    let file = File::open(path).map_err(|e| {
        AgentError::Unavailable(format!("cannot open {}: {e}", path.display()))
    })?;
    out.files.push(path.display().to_string());
    scan_file(file, w, &mut out, &mut state, &mut visit)
        .map_err(|e| AgentError::Unavailable(format!("error reading {}: {e}", path.display())))?;
    if !w.include_rotated {
        return Ok(out);
    }
    for (rot, gz) in rotated_files(path) {
        if out.reached_since || out.budget_hit {
            break;
        }
        // A rotated file last written before the window starts holds nothing
        // in the window, and neither does anything older: the window start
        // is covered.
        if let Some(mtime) = std::fs::metadata(&rot).ok().and_then(|m| m.modified().ok()) {
            if DateTime::<Utc>::from(mtime) < w.since {
                out.reached_since = true;
                break;
            }
        }
        let res = if gz {
            scan_gz(&rot, w, &mut out, &mut visit)
        } else {
            File::open(&rot).and_then(|f| {
                out.files.push(rot.display().to_string());
                scan_file(f, w, &mut out, &mut state, &mut visit)
            })
        };
        if let Err(e) = res {
            warn!(path = %rot.display(), error = %e, "agent: error reading rotated log");
            break;
        }
        // Lines of an older file do not inherit timestamps from a newer one.
        state = WalkState::default();
    }
    Ok(out)
}

/// Uncompressed size modulo 2^32 from the gzip trailer (ISIZE). Exact for
/// the single-member files logrotate writes.
fn gz_isize(path: &Path) -> std::io::Result<u64> {
    let mut f = File::open(path)?;
    f.seek(SeekFrom::End(-4))?;
    let mut b = [0u8; 4];
    f.read_exact(&mut b)?;
    Ok(u32::from_le_bytes(b) as u64)
}

fn mtime_utc(path: &Path) -> Option<Dt> {
    std::fs::metadata(path)
        .ok()?
        .modified()
        .ok()
        .map(DateTime::<Utc>::from)
}

/// Decompressed offset of the first line stamped after `w.newer_cut()`,
/// found by checking one line every `GZ_SAMPLE_EVERY` bytes (and the first
/// line). `None` when there is none, or when it is not found within
/// `limit` decompressed bytes (the caller then reads the tail as before).
/// Assumes the file is (nearly) in time order, as logs are.
fn gz_newer_offset(path: &Path, w: &ScanWindow, limit: u64) -> std::io::Result<Option<u64>> {
    let cut = w.newer_cut();
    let mut dec = BufReader::with_capacity(
        CHUNK as usize,
        flate2::read::MultiGzDecoder::new(File::open(path)?),
    );
    let mut line: Vec<u8> = Vec::new();
    let mut pos: u64 = 0;
    let mut next_sample: u64 = 0;
    let mut tries = 0u32;
    loop {
        if pos > limit {
            return Ok(None);
        }
        line.clear();
        let start = pos;
        let n = (&mut dec)
            .take(MAX_CARRY as u64)
            .read_until(b'\n', &mut line)?;
        if n == 0 {
            return Ok(None);
        }
        pos += n as u64;
        if start < next_sample {
            continue;
        }
        let head = &line[..line.len().min(PROBE_MAX)];
        match detect_ts(&String::from_utf8_lossy(head), w.now) {
            Some(t) if t > cut => return Ok(Some(start)),
            Some(_) => {
                next_sample = pos + GZ_SAMPLE_EVERY;
                tries = 0;
            }
            None => {
                // A line without its own timestamp: try the next few.
                tries += 1;
                if tries >= 16 {
                    next_sample = pos + GZ_SAMPLE_EVERY;
                    tries = 0;
                }
            }
        }
    }
}

/// Decompress a rotated gzip file forwards and visit its in-window lines
/// (oldest-first, framed by `ForwardStart`/`ForwardEnd`). Only the newest
/// `remaining budget` bytes are processed; the older head is skipped.
fn scan_gz(
    path: &Path,
    w: &ScanWindow,
    out: &mut ScanOutcome,
    visit: &mut impl FnMut(Visit<'_>),
) -> std::io::Result<()> {
    let remaining = w.budget.saturating_sub(out.bytes);
    if remaining == 0 {
        out.budget_hit = true;
        return Ok(());
    }
    let isize = gz_isize(path)?;
    let mut total = isize;
    // A file last written after the window ends holds data newer than
    // `until`: find (by sampling, without spending the budget) where that
    // data starts and treat it as the end of the file.
    let mut end_off: Option<u64> = None;
    if mtime_utc(path).is_none_or(|m| m > w.newer_cut()) {
        let limit = remaining.saturating_mul(GZ_SKIP_FACTOR + 1);
        if let Some(off) = gz_newer_offset(path, w, limit)? {
            end_off = Some(off);
            total = off;
            out.skipped_newer += isize.saturating_sub(off);
            if off == 0 {
                // The whole file is newer than the window.
                return Ok(());
            }
        }
    }
    let skip = total.saturating_sub(remaining);
    if skip > remaining.saturating_mul(GZ_SKIP_FACTOR) {
        debug!(path = %path.display(), total, remaining, "agent: gzip too large for the remaining budget, not read");
        out.budget_hit = true;
        return Ok(());
    }
    let mut dec = BufReader::with_capacity(CHUNK as usize, flate2::read::MultiGzDecoder::new(File::open(path)?));
    out.files.push(path.display().to_string());
    // Offset in the decompressed stream.
    let mut pos: u64 = 0;
    if skip > 0 {
        pos += std::io::copy(&mut (&mut dec).take(skip), &mut std::io::sink())?;
        // Drop the partial line we landed in.
        let mut partial = Vec::new();
        pos += (&mut dec)
            .take(MAX_CARRY as u64)
            .read_until(b'\n', &mut partial)? as u64;
    }

    visit(Visit::ForwardStart);
    let mut line: Vec<u8> = Vec::new();
    let mut inherited: Option<Dt> = None;
    let mut newer_streak = 0u32;
    let mut saw_older = false;
    loop {
        if end_off.is_some_and(|end| pos >= end) {
            break;
        }
        line.clear();
        let n = (&mut dec).take(MAX_CARRY as u64).read_until(b'\n', &mut line)?;
        if n == 0 {
            break;
        }
        pos += n as u64;
        if out.bytes + n as u64 > w.budget {
            out.budget_hit = true;
            break;
        }
        out.bytes += n as u64;
        if !line.ends_with(b"\n") && n >= MAX_CARRY {
            // Overlong line: skip the rest of it.
            let mut rest = Vec::new();
            loop {
                rest.clear();
                let m = (&mut dec).take(MAX_CARRY as u64).read_until(b'\n', &mut rest)?;
                out.bytes += m as u64;
                pos += m as u64;
                if m == 0 || rest.ends_with(b"\n") {
                    break;
                }
            }
            continue;
        }
        let bytes = line.strip_suffix(b"\n").unwrap_or(&line);
        let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
        if bytes.is_empty() {
            continue;
        }
        let text = String::from_utf8_lossy(bytes);
        out.lines += 1;
        let own = detect_ts(&text, w.now);
        if let Some(t) = own {
            inherited = Some(t);
            if out.oldest.is_none_or(|o| t < o) {
                out.oldest = Some(t);
            }
            if out.newest.is_none_or(|nw| t > nw) {
                out.newest = Some(t);
            }
        }
        let Some(t) = own.or(inherited) else {
            visit(Visit::Line(&text, None));
            continue;
        };
        if t < w.since {
            saw_older = true;
            continue;
        }
        if t > w.until {
            if own.is_some() {
                newer_streak += 1;
                if newer_streak >= OLDER_STREAK_STOP {
                    break;
                }
            }
            continue;
        }
        newer_streak = 0;
        visit(Visit::Line(&text, Some(t)));
    }
    visit(Visit::ForwardEnd);
    if saw_older {
        out.reached_since = true;
    } else if skip > 0 {
        // The skipped head may have held in-window lines.
        out.budget_hit = true;
    }
    Ok(())
}

/// Returns `false` when the scan should stop (window start reached).
fn handle_line(
    bytes: &[u8],
    w: &ScanWindow,
    out: &mut ScanOutcome,
    state: &mut WalkState,
    visit: &mut impl FnMut(Visit<'_>),
) -> bool {
    let bytes = bytes.strip_suffix(b"\r").unwrap_or(bytes);
    if bytes.is_empty() {
        return true;
    }
    let line = String::from_utf8_lossy(bytes);
    out.lines += 1;
    let own = detect_ts(&line, w.now);
    if let Some(t) = own {
        state.inherited = Some(t);
        if out.oldest.is_none_or(|o| t < o) {
            out.oldest = Some(t);
        }
        if out.newest.is_none_or(|n| t > n) {
            out.newest = Some(t);
        }
    }
    let eff = own.or(state.inherited);
    if let Some(t) = eff {
        if t > w.until {
            return true;
        }
        if t < w.since {
            if own.is_some() {
                state.older_streak += 1;
                if state.older_streak >= OLDER_STREAK_STOP {
                    out.reached_since = true;
                    return false;
                }
            }
            return true;
        }
        if own.is_some() {
            state.older_streak = 0;
        }
    }
    visit(Visit::Line(&line, eff));
    true
}

/// First line that starts in `[from, limit)` and has its own timestamp
/// (newer than `after`, when given): `(offset, ts)`. Reads at most
/// `PROBE_MAX` bytes; when `from > 0` the partial line at `from` is skipped.
fn probe_ts(
    file: &mut File,
    from: u64,
    limit: u64,
    len: u64,
    now: Dt,
    after: Option<Dt>,
) -> std::io::Result<Option<(u64, Dt)>> {
    let want = (PROBE_MAX as u64).min(len.saturating_sub(from)) as usize;
    if want == 0 {
        return Ok(None);
    }
    let mut buf = vec![0u8; want];
    file.seek(SeekFrom::Start(from))?;
    file.read_exact(&mut buf)?;
    let mut off = 0usize;
    if from > 0 {
        match buf.iter().position(|&b| b == b'\n') {
            Some(i) => off = i + 1,
            None => return Ok(None),
        }
    }
    while off < buf.len() && from + (off as u64) < limit {
        let end = buf[off..]
            .iter()
            .position(|&b| b == b'\n')
            .map_or(buf.len(), |i| off + i);
        if let Some(t) = detect_ts(&String::from_utf8_lossy(&buf[off..end]), now) {
            if after.is_none_or(|a| t > a) {
                return Ok(Some((from + off as u64, t)));
            }
        }
        off = end + 1;
    }
    Ok(None)
}

/// Byte offset where data newer than `w.newer_cut()` starts in a plain file
/// (`len` if none): a binary search over line timestamps, ~20 probes of at
/// most `PROBE_MAX` bytes for a multi-GiB file. Assumes the file is (nearly)
/// in time order; when a probe finds no timestamp the search stops early and
/// keeps the safe (larger) bound, so nothing in the window is skipped.
fn seek_newer(file: &mut File, len: u64, w: &ScanWindow) -> std::io::Result<u64> {
    let cut = w.newer_cut();
    let (mut lo, mut hi) = (0u64, len);
    while hi - lo > PROBE_MAX as u64 {
        let mid = lo + (hi - lo) / 2;
        match probe_ts(file, mid, hi, len, w.now, None)? {
            Some((start, t)) if t > cut => hi = start,
            Some((start, _)) => lo = start + 1,
            None => break,
        }
    }
    // Refine inside the last interval: the first line newer than the cut
    // (offset 0 when the whole file is after the window).
    // `lo - 1` is the start of a line already known to be older (skipped as
    // the partial line); `lo == 0` reads the very first line too.
    if hi > lo {
        if let Some((start, _)) = probe_ts(file, lo.saturating_sub(1), hi, len, w.now, Some(cut))? {
            hi = start;
        }
    }
    Ok(hi)
}

fn scan_file(
    mut file: File,
    w: &ScanWindow,
    out: &mut ScanOutcome,
    state: &mut WalkState,
    visit: &mut impl FnMut(Visit<'_>),
) -> std::io::Result<()> {
    let meta = file.metadata()?;
    let len = meta.len();
    let mtime = meta.modified().ok().map(DateTime::<Utc>::from);
    // Skip data newer than the window without spending the budget: only
    // needed when the file was written after `until` (+ slack).
    let mut pos = if mtime.is_none_or(|m| m > w.newer_cut()) {
        seek_newer(&mut file, len, w)?
    } else {
        len
    };
    out.skipped_newer += len - pos;
    let mut carry: Vec<u8> = Vec::new();
    let mut buf: Vec<u8> = Vec::new();
    while pos > 0 {
        let remaining = w.budget.saturating_sub(out.bytes);
        if remaining == 0 {
            out.budget_hit = true;
            return Ok(());
        }
        let want = CHUNK.min(pos).min(remaining);
        pos -= want;
        file.seek(SeekFrom::Start(pos))?;
        buf.clear();
        buf.resize(want as usize, 0);
        file.read_exact(&mut buf)?;
        out.bytes += want;
        buf.extend_from_slice(&carry);
        carry.clear();
        let mut end = buf.len();
        while let Some(i) = buf[..end].iter().rposition(|&b| b == b'\n') {
            if !handle_line(&buf[i + 1..end], w, out, state, visit) {
                return Ok(());
            }
            end = i;
        }
        if pos == 0 {
            if !handle_line(&buf[..end], w, out, state, visit) {
                return Ok(());
            }
        } else if end > MAX_CARRY {
            debug!(bytes = end, "agent: dropping overlong log line");
        } else {
            carry.extend_from_slice(&buf[..end]);
        }
    }
    Ok(())
}

/// Scan a file source (with rotated copies) or a journal unit.
fn scan_origin(
    origin: &Origin,
    w: &ScanWindow,
    visit: impl FnMut(Visit<'_>),
) -> Result<ScanOutcome, AgentError> {
    match origin {
        Origin::File(path) => scan_source(path, w, visit),
        Origin::Journal(unit) => scan_journal(unit, w, visit),
    }
}

fn window_json(w: &ScanWindow, o: &ScanOutcome) -> Value {
    json!({
        "since": fmt_ts(w.since),
        "until": fmt_ts(w.until),
        "first_line_ts": o.oldest.map(fmt_ts),
        "last_line_ts": o.newest.map(fmt_ts),
        "files": o.files,
        "skipped_newer_bytes": o.skipped_newer,
    })
}

/// `timed_out` / `warnings` keys, only when there is something to say.
fn add_scan_notes(out: &mut Value, o: &ScanOutcome) {
    if o.timed_out {
        out["timed_out"] = json!(true);
    }
    if !o.warnings.is_empty() {
        out["warnings"] = json!(o.warnings);
    }
}

// ---------------------------------------------------------------------------
// Journal sources (`journal:<unit>` in logs/query, logs/stats, ip)
// ---------------------------------------------------------------------------

fn is_ssh_identity(name: &str) -> bool {
    matches!(name, "sshd" | "sshd-session" | "sshd-auth")
}

/// One token for the synthetic syslog header (no whitespace / `[` / `:`).
fn header_token(s: &str) -> String {
    s.chars()
        .take(128)
        .map(|c| {
            if c.is_whitespace() || c.is_control() || c == '[' || c == ']' || c == ':' {
                '_'
            } else {
                c
            }
        })
        .collect()
}

/// Render one `journalctl -o json` entry as a syslog-style line
/// `<RFC 3339> <host> <identifier>[<pid>]: <MESSAGE>` so the ssh / postfix /
/// syslog parsers apply unchanged. An entry that claims an sshd identifier
/// but was not logged by a root sshd process (`_COMM`, `_UID` are set by
/// journald and cannot be spoofed, unlike `SYSLOG_IDENTIFIER`) is rendered
/// as `unverified-<identifier>`, so it is never parsed as an SSH event — the
/// same rule as `source.journald`.
fn journal_entry_line(v: &Value) -> Option<(Dt, String)> {
    let us = v
        .get("__REALTIME_TIMESTAMP")
        .and_then(journal_value_text)?
        .parse::<i64>()
        .ok()?;
    let ts = Utc.timestamp_micros(us).single()?;
    let text = |k: &str| {
        v.get(k)
            .and_then(journal_value_text)
            .filter(|s| !s.is_empty())
    };
    let message = text("MESSAGE")
        .unwrap_or_default()
        .replace(['\n', '\r'], " ");
    let comm = text("_COMM");
    let mut ident = text("SYSLOG_IDENTIFIER")
        .or_else(|| comm.clone())
        .unwrap_or_else(|| "-".into());
    if is_ssh_identity(&ident)
        && !(comm.as_deref().is_some_and(is_ssh_identity) && text("_UID").as_deref() == Some("0"))
    {
        ident = format!("unverified-{ident}");
    }
    let ident = header_token(&ident);
    let host = header_token(&text("_HOSTNAME").unwrap_or_else(|| "-".into()));
    let pid = text("_PID")
        .or_else(|| text("SYSLOG_PID"))
        .filter(|p| p.bytes().all(|b| b.is_ascii_digit()));
    let line = match pid {
        Some(pid) => format!("{} {host} {ident}[{pid}]: {message}", fmt_ts(ts)),
        None => format!("{} {host} {ident}: {message}", fmt_ts(ts)),
    };
    Some((ts, line))
}

/// Arguments of the bounded journal scan: newest first, ending at `until`
/// (+1 s, the CLI has second precision; later entries are dropped here),
/// no `--since`: the scan stops itself once it has seen entries older than
/// the window, which also proves coverage.
fn journal_scan_args(unit: &str, w: &ScanWindow) -> Vec<String> {
    vec![
        "--no-pager".into(),
        "--output=json".into(),
        "--reverse".into(),
        format!("--output-fields={JOURNAL_FIELDS}"),
        format!("--unit={unit}"),
        format!("--until={}", journal_time(w.until + TimeDelta::seconds(1))),
    ]
}

/// Bounded journal scan for one allow-listed unit: `journalctl` (no shell)
/// newest-first, stopped (killed) after `JOURNAL_OLDER_STREAK_STOP` entries
/// older than `since`, after `max_scan_bytes` of JSON, after
/// `JOURNAL_SCAN_MAX_ENTRIES` entries, or by `agent.journal_timeout_secs`
/// (partial result, `timed_out`). Runs on the blocking pool.
fn scan_journal(
    unit: &str,
    w: &ScanWindow,
    mut visit: impl FnMut(Visit<'_>),
) -> Result<ScanOutcome, AgentError> {
    use std::process::{Command, Stdio};
    use std::sync::mpsc::{channel, RecvTimeoutError};

    let mut out = ScanOutcome::default();
    out.files.push(format!("journal:{unit}"));
    let (program, prefix) = w
        .journal_cmd
        .split_first()
        .ok_or_else(|| AgentError::Internal("no journalctl command".into()))?;
    let mut cmd = Command::new(program);
    cmd.args(prefix);
    // See `LogEngine::journal`: never hand systemd's notify socket to a child.
    cmd.env_remove("NOTIFY_SOCKET")
        .args(journal_scan_args(unit, w))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| AgentError::Unavailable(format!("cannot run journalctl: {e}")))?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| AgentError::Internal("journalctl without stdout".into()))?;
    // Drained from the start: journalctl blocks on a full stderr pipe (one
    // warning per damaged journal file) and would stop writing stdout. The
    // first 4 KiB are kept for the report, the rest is discarded.
    let stderr = child.stderr.take().and_then(|mut e| {
        std::thread::Builder::new()
            .name("hg-agent-journal-err".into())
            .spawn(move || {
                let mut kept = Vec::new();
                let _ = (&mut e).take(4096).read_to_end(&mut kept);
                let _ = std::io::copy(&mut e, &mut std::io::sink());
                String::from_utf8_lossy(&kept).into_owned()
            })
            .ok()
    });

    // Watchdog: kills journalctl on timeout or when the reader stopped early
    // (`true`), otherwise waits briefly for its exit; collects its stderr.
    let (stop_tx, stop_rx) = channel::<bool>();
    let timeout = w.journal_timeout;
    let watchdog = std::thread::Builder::new()
        .name("hg-agent-journal".into())
        .spawn(move || {
            let (timed_out, kill) = match stop_rx.recv_timeout(timeout) {
                Ok(stopped_early) => (false, stopped_early),
                Err(RecvTimeoutError::Timeout) => (true, true),
                Err(RecvTimeoutError::Disconnected) => (false, true),
            };
            if !kill {
                let deadline = std::time::Instant::now() + Duration::from_secs(2);
                while matches!(child.try_wait(), Ok(None)) && std::time::Instant::now() < deadline {
                    std::thread::sleep(Duration::from_millis(10));
                }
            }
            let _ = child.kill();
            let status = child.wait().ok();
            // The child is gone, so its stderr reached EOF.
            let err = stderr.and_then(|h| h.join().ok()).unwrap_or_default();
            (timed_out, status, err)
        })
        .map_err(|e| AgentError::Internal(format!("cannot start journal watchdog: {e}")))?;

    let mut reader = BufReader::with_capacity(256 << 10, stdout);
    let mut line: Vec<u8> = Vec::new();
    let mut entries = 0u64;
    let mut older_streak = 0u32;
    let mut stopped = false;
    let mut read_error: Option<std::io::Error> = None;
    loop {
        line.clear();
        let n = match (&mut reader)
            .take(JOURNAL_MAX_ENTRY as u64)
            .read_until(b'\n', &mut line)
        {
            Ok(n) => n,
            Err(e) => {
                read_error = Some(e);
                stopped = true;
                break;
            }
        };
        if n == 0 {
            break;
        }
        if out.bytes + n as u64 > w.budget {
            out.budget_hit = true;
            stopped = true;
            break;
        }
        out.bytes += n as u64;
        if !line.ends_with(b"\n") && n >= JOURNAL_MAX_ENTRY {
            // An oversized entry: stop here rather than resynchronise.
            debug!(unit, "agent: oversized journal entry, scan stopped");
            out.budget_hit = true;
            stopped = true;
            break;
        }
        entries += 1;
        if entries > JOURNAL_SCAN_MAX_ENTRIES {
            out.budget_hit = true;
            stopped = true;
            break;
        }
        let Ok(v) = serde_json::from_slice::<Value>(&line) else {
            continue;
        };
        let Some((ts, text)) = journal_entry_line(&v) else {
            continue;
        };
        out.lines += 1;
        if out.oldest.is_none_or(|o| ts < o) {
            out.oldest = Some(ts);
        }
        if out.newest.is_none_or(|nw| ts > nw) {
            out.newest = Some(ts);
        }
        if ts > w.until {
            continue;
        }
        if ts < w.since {
            older_streak += 1;
            if older_streak >= JOURNAL_OLDER_STREAK_STOP {
                out.reached_since = true;
                stopped = true;
                break;
            }
            continue;
        }
        older_streak = 0;
        visit(Visit::Line(&text, Some(ts)));
    }
    drop(reader);
    let _ = stop_tx.send(stopped);
    let (timed_out, status, err) = watchdog
        .join()
        .map_err(|_| AgentError::Internal("journal watchdog panicked".into()))?;
    let err = err.trim();
    if timed_out {
        out.timed_out = true;
        out.budget_hit = true;
        out.warnings.push(format!(
            "journalctl stopped after {}s (agent.journal_timeout_secs); results are partial",
            w.journal_timeout.as_secs()
        ));
    } else if let Some(e) = read_error {
        return Err(AgentError::Unavailable(format!(
            "error reading journalctl output: {e}"
        )));
    } else if !stopped && !status.is_some_and(|s| s.success()) {
        let status = status
            .map(|s| s.to_string())
            .unwrap_or_else(|| "unknown status".into());
        return Err(AgentError::Unavailable(format!(
            "journalctl exited with {status}: {err}"
        )));
    }
    if !err.is_empty() {
        // e.g. "Hint: You are currently not seeing messages from other users
        // and the system" when the daemon user is not in systemd-journal.
        out.warnings.push(format!("journalctl: {err}"));
    }
    Ok(out)
}

/// `true` when the data read reaches back to the window start: the scan
/// met lines older than `since` (or a rotated file older than `since`).
fn coverage_complete(o: &ScanOutcome) -> bool {
    o.reached_since
}

/// Coverage of one time bucket `[start, start + len)`:
/// `Some(true)` fully covered, `Some(false)` partially, `None` not covered.
fn bucket_coverage(start: i64, len: i64, o: &ScanOutcome) -> Option<bool> {
    if coverage_complete(o) {
        return Some(true);
    }
    let oldest = o.oldest?.timestamp();
    if start >= oldest {
        Some(true)
    } else if start + len > oldest {
        Some(false)
    } else {
        None
    }
}

fn truncate_raw(s: &str) -> String {
    if s.len() <= MAX_RAW_BYTES {
        return s.to_string();
    }
    let mut end = MAX_RAW_BYTES;
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    format!("{}…", &s[..end])
}

// ---------------------------------------------------------------------------
// Query (§3.5)
// ---------------------------------------------------------------------------

struct QueryRequest {
    src: LogSrc,
    since: Dt,
    until: Dt,
    filter: Filter,
    limit: usize,
    parse: bool,
}

impl QueryRequest {
    fn from_params(inner: &Inner, params: &Value, now: Dt) -> Result<Self, AgentError> {
        let name = opt_str(params, "source")?.ok_or_else(|| bad("`source` is required"))?;
        let src = inner.source(&name)?;
        let (since, until) = window(params, "1h", now)?;
        let filter = Filter::from_value(params, src.format)?;
        let limit = opt_usize(params, "limit")?.unwrap_or(DEFAULT_LIMIT).min(inner.max_results);
        let parse = opt_bool(params, "parse")?.unwrap_or(true);
        Ok(QueryRequest { src, since, until, filter, limit, parse })
    }
}

fn item_json(raw: &str, ts: Option<Dt>, parsed: Option<&Parsed>) -> Value {
    let mut o = Map::new();
    o.insert("ts".into(), json!(ts.map(fmt_ts)));
    if let Some(p) = parsed {
        o.insert("ip".into(), json!(p.ip.map(|i| i.to_string())));
        o.insert("event_type".into(), json!(p.event_type));
        let fields: Map<String, Value> =
            p.fields.iter().map(|(k, v)| (k.to_string(), Value::String(v.clone()))).collect();
        o.insert("fields".into(), Value::Object(fields));
    }
    o.insert("raw".into(), json!(truncate_raw(raw)));
    Value::Object(o)
}

fn run_query(inner: &Inner, req: QueryRequest, now: Dt) -> Result<Value, AgentError> {
    let w = ScanWindow::new(inner, req.since, req.until, now);
    let parsers = Parsers::new(req.src.format);
    let mut matched: u64 = 0;
    let mut items: Vec<Value> = Vec::new();
    // Forward (gzip) segment: keep its newest matches, at most the free slots.
    let mut forward: Option<VecDeque<(String, Option<Dt>)>> = None;
    let outcome = scan_origin(&req.src.origin, &w, |v| {
        let (line, ts) = match v {
            Visit::Line(line, ts) => (line, ts),
            Visit::ForwardStart => {
                forward = Some(VecDeque::new());
                return;
            }
            Visit::ForwardEnd => {
                if let Some(seg) = forward.take() {
                    for (line, ts) in seg.into_iter().rev() {
                        let parsed = req.parse.then(|| parsers.parse(&line));
                        items.push(item_json(&line, ts, parsed.as_ref()));
                    }
                }
                return;
            }
        };
        if !req.filter.grep_ok(line) {
            return;
        }
        let mut parsed = None;
        if req.filter.needs_parse() {
            let p = parsers.parse(line);
            if !req.filter.parsed_ok(line, &p) {
                return;
            }
            parsed = Some(p);
        }
        matched += 1;
        if let Some(seg) = forward.as_mut() {
            let free = req.limit.saturating_sub(items.len());
            if free > 0 {
                seg.push_back((line.to_string(), ts));
                if seg.len() > free {
                    seg.pop_front();
                }
            }
            return;
        }
        if items.len() < req.limit {
            if req.parse && parsed.is_none() {
                parsed = Some(parsers.parse(line));
            }
            items.push(item_json(line, ts, if req.parse { parsed.as_ref() } else { None }));
        }
    })?;
    items.reverse();
    debug!(source = %req.src.name, lines = outcome.lines, bytes = outcome.bytes, matched, "agent log query");
    let mut out = json!({
        "source": req.src.name,
        "format": req.src.format.as_str(),
        "scanned_lines": outcome.lines,
        "scanned_bytes": outcome.bytes,
        "matched": matched,
        "returned": items.len(),
        "truncated": outcome.budget_hit || matched > items.len() as u64,
        "scan_capped": outcome.budget_hit,
        "coverage_start": outcome.oldest.map(fmt_ts),
        "coverage_complete": coverage_complete(&outcome),
        "window": window_json(&w, &outcome),
        "items": items,
    });
    add_scan_notes(&mut out, &outcome);
    Ok(out)
}

// ---------------------------------------------------------------------------
// Stats (§3.6)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum GroupBy {
    Ip,
    Ip24,
    Ip48,
    Field(&'static str),
    EventType,
    Hour,
    Minute,
    Day,
}

impl GroupBy {
    fn parse(s: &str, format: Format) -> Result<Self, AgentError> {
        let g = match s {
            "ip" => GroupBy::Ip,
            "ip24" => GroupBy::Ip24,
            "ip48" => GroupBy::Ip48,
            "event_type" => GroupBy::EventType,
            "hour" => GroupBy::Hour,
            "minute" => GroupBy::Minute,
            "day" => GroupBy::Day,
            other => {
                let other = if other == "status_code" { "status" } else { other };
                match format.field_keys().iter().find(|k| **k == other) {
                    Some(k) => GroupBy::Field(k),
                    None => {
                        return Err(bad(format!(
                            "unknown group_by `{s}` for format `{}` (use ip, ip24, ip48, event_type, hour, minute, day{}{})",
                            format.as_str(),
                            if format.field_keys().is_empty() { "" } else { ", " },
                            format.field_keys().join(", ")
                        )))
                    }
                }
            }
        };
        Ok(g)
    }

    fn is_ip(self) -> bool {
        matches!(self, GroupBy::Ip | GroupBy::Ip24 | GroupBy::Ip48)
    }

    fn is_time(self) -> bool {
        matches!(self, GroupBy::Hour | GroupBy::Minute | GroupBy::Day)
    }

    fn needs_parse(self) -> bool {
        !self.is_time()
    }
}

struct StatsRequest {
    src: LogSrc,
    since: Dt,
    until: Dt,
    filter: Filter,
    group_by: GroupBy,
    top: usize,
    bucket_secs: Option<i64>,
}

impl StatsRequest {
    fn from_params(inner: &Inner, params: &Value, now: Dt) -> Result<Self, AgentError> {
        let name = opt_str(params, "source")?.ok_or_else(|| bad("`source` is required"))?;
        let src = inner.source(&name)?;
        let (since, until) = window(params, "1h", now)?;
        // Filters live under `filter`; top-level grep/ip/fields are accepted too.
        let filter = match params.get("filter") {
            Some(f @ Value::Object(_)) => Filter::from_value(f, src.format)?,
            None | Some(Value::Null) => Filter::from_value(params, src.format)?,
            Some(_) => return Err(bad("`filter` must be an object")),
        };
        let group_by = GroupBy::parse(opt_str(params, "group_by")?.as_deref().unwrap_or("ip"), src.format)?;
        let default_top = if group_by.is_time() { MAX_TOP } else { DEFAULT_TOP };
        let top = opt_usize(params, "top")?.unwrap_or(default_top).min(MAX_TOP);
        let bucket_secs = match opt_str(params, "buckets")? {
            Some(b) if !b.is_empty() => {
                let secs = parse_duration_secs(&b)
                    .filter(|s| *s >= 60)
                    .ok_or_else(|| bad(format!("invalid buckets `{b}` (e.g. 5m, 15m, 1h, 1d; minimum 1m)")))?;
                let span = (until - since).num_seconds() / secs + 1;
                if span > MAX_SERIES_BUCKETS {
                    return Err(bad(format!("buckets `{b}` gives {span} buckets (max {MAX_SERIES_BUCKETS})")));
                }
                Some(secs)
            }
            _ => None,
        };
        Ok(StatsRequest { src, since, until, filter, group_by, top, bucket_secs })
    }
}

/// Bounded distinct-value counter.
#[derive(Default)]
struct Capped {
    map: HashMap<String, u64>,
    capped: bool,
}

impl Capped {
    fn add(&mut self, v: &str, budget: &mut usize) {
        if let Some(c) = self.map.get_mut(v) {
            *c += 1;
        } else if self.map.len() < DISTINCT_CAP && *budget > 0 {
            *budget -= 1;
            self.map.insert(v.to_string(), 1);
        } else {
            self.capped = true;
        }
    }

    fn top(&self, n: usize) -> Vec<(String, u64)> {
        let mut v: Vec<(String, u64)> = self.map.iter().map(|(k, c)| (k.clone(), *c)).collect();
        v.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
        v.truncate(n);
        v
    }
}

/// Distinct counter that keeps hashes instead of the values themselves and only
/// the text of the most frequent one (ties: the smallest). Crawlers send
/// another URL with every request, so keeping the text of every
/// (address, path) pair took hundreds of MB per scan.
#[derive(Default)]
struct Distinct {
    counts: HashMap<u64, u32>,
    best: u32,
    sample: String,
    capped: bool,
}

impl Distinct {
    fn add(&mut self, v: &str, hasher: &RandomState, budget: &mut usize) {
        let h = hasher.hash_one(v);
        let n = if let Some(c) = self.counts.get_mut(&h) {
            *c = c.saturating_add(1);
            *c
        } else if self.counts.len() < DISTINCT_CAP && *budget > 0 {
            *budget -= 1;
            self.counts.insert(h, 1);
            1
        } else {
            self.capped = true;
            return;
        };
        if n > self.best || (n == self.best && v < self.sample.as_str()) {
            self.best = n;
            if self.sample != v {
                self.sample = v.to_string();
            }
        }
    }

    fn len(&self) -> usize {
        self.counts.len()
    }

    fn sample(&self) -> Option<&str> {
        (self.best > 0).then_some(self.sample.as_str())
    }
}

#[derive(Default)]
struct GroupAcc {
    count: u64,
    first: Option<Dt>,
    last: Option<Dt>,
    s4xx: u64,
    s5xx: u64,
    profile: Vec<Distinct>,
    ips: Distinct,
}

fn touch_times(first: &mut Option<Dt>, last: &mut Option<Dt>, ts: Option<Dt>) {
    if let Some(t) = ts {
        if first.is_none_or(|f| t < f) {
            *first = Some(t);
        }
        if last.is_none_or(|l| t > l) {
            *last = Some(t);
        }
    }
}

fn time_key(ts: Dt, g: GroupBy) -> String {
    let secs = match g {
        GroupBy::Minute => 60,
        GroupBy::Hour => 3600,
        _ => 86_400,
    };
    let start = ts.timestamp().div_euclid(secs) * secs;
    Utc.timestamp_opt(start, 0).single().map(fmt_ts).unwrap_or_default()
}

fn pct(count: u64, total: u64) -> f64 {
    if total == 0 {
        return 0.0;
    }
    ((count as f64) * 1000.0 / (total as f64)).round() / 10.0
}

fn run_stats(inner: &Inner, req: StatsRequest, now: Dt) -> Result<Value, AgentError> {
    let w = ScanWindow::new(inner, req.since, req.until, now);
    let format = req.src.format;
    let parsers = Parsers::new(format);
    let profile_fields = format.profile_fields();
    let g = req.group_by;
    let need_parse = req.filter.needs_parse() || g.needs_parse();

    let mut matched: u64 = 0;
    let mut no_key: u64 = 0;
    let mut other: u64 = 0;
    let mut groups: HashMap<String, GroupAcc> = HashMap::new();
    let mut series: BTreeMap<i64, u64> = BTreeMap::new();
    let mut budget = GLOBAL_DISTINCT_BUDGET;
    let hasher = RandomState::new();

    let outcome = scan_origin(&req.src.origin, &w, |v| {
        let Visit::Line(line, ts) = v else { return };
        if !req.filter.grep_ok(line) {
            return;
        }
        let parsed = if need_parse { Some(parsers.parse(line)) } else { None };
        if let Some(p) = &parsed {
            if !req.filter.parsed_ok(line, p) {
                return;
            }
        }
        matched += 1;
        if let (Some(b), Some(t)) = (req.bucket_secs, ts) {
            *series.entry(t.timestamp().div_euclid(b) * b).or_default() += 1;
        }
        let key = match (g, parsed.as_ref()) {
            (GroupBy::Ip, Some(p)) => p.ip.map(|i| i.to_string()),
            (GroupBy::Ip24, Some(p)) => p.ip.map(|i| ip_prefix_key(i, 24, 64)),
            (GroupBy::Ip48, Some(p)) => p.ip.map(|i| ip_prefix_key(i, 16, 48)),
            (GroupBy::EventType, Some(p)) => p.event_type.clone(),
            (GroupBy::Field(f), Some(p)) => p.get(f).map(str::to_string),
            (gb, _) if gb.is_time() => ts.map(|t| time_key(t, gb)),
            _ => None,
        };
        let Some(key) = key else {
            no_key += 1;
            return;
        };
        if !groups.contains_key(&key) && groups.len() >= MAX_GROUPS {
            other += 1;
            return;
        }
        let acc = groups.entry(key).or_insert_with(|| GroupAcc {
            profile: if g.is_ip() { profile_fields.iter().map(|_| Distinct::default()).collect() } else { Vec::new() },
            ..GroupAcc::default()
        });
        acc.count += 1;
        touch_times(&mut acc.first, &mut acc.last, ts);
        if let Some(p) = &parsed {
            if g.is_ip() {
                if format == Format::Nginx {
                    match p.get("status").and_then(|s| s.as_bytes().first()) {
                        Some(b'4') => acc.s4xx += 1,
                        Some(b'5') => acc.s5xx += 1,
                        _ => {}
                    }
                }
                for (i, f) in profile_fields.iter().enumerate() {
                    if let Some(v) = p.get(f) {
                        acc.profile[i].add(v, &hasher, &mut budget);
                    }
                }
            } else if g == GroupBy::Field("path") {
                if let Some(ip) = p.ip {
                    acc.ips.add(&ip.to_string(), &hasher, &mut budget);
                }
            }
        }
    })?;

    let distinct = groups.len();
    let mut list: Vec<(String, GroupAcc)> = groups.into_iter().collect();
    if g.is_time() {
        list.sort_by(|a, b| a.0.cmp(&b.0));
        if list.len() > req.top {
            list.drain(..list.len() - req.top);
        }
    } else {
        list.sort_by(|a, b| b.1.count.cmp(&a.1.count).then_with(|| a.0.cmp(&b.0)));
        list.truncate(req.top);
    }

    let groups_json: Vec<Value> = list
        .into_iter()
        .map(|(key, acc)| {
            let mut extras = Map::new();
            if g.is_ip() {
                if format == Format::Nginx {
                    extras.insert("status_4xx".into(), json!(acc.s4xx));
                    extras.insert("status_5xx".into(), json!(acc.s5xx));
                }
                let mut capped = false;
                for (i, f) in profile_fields.iter().enumerate() {
                    let c = &acc.profile[i];
                    capped |= c.capped;
                    extras.insert(format!("distinct_{f}s"), json!(c.len()));
                    extras.insert(format!("sample_{f}"), json!(c.sample()));
                }
                if capped {
                    extras.insert("distinct_capped".into(), json!(true));
                }
            } else if g == GroupBy::Field("path") {
                extras.insert("distinct_ips".into(), json!(acc.ips.len()));
                if acc.ips.capped {
                    extras.insert("distinct_capped".into(), json!(true));
                }
            }
            json!({
                "key": key,
                "count": acc.count,
                "pct": pct(acc.count, matched),
                "first_seen": acc.first.map(fmt_ts),
                "last_seen": acc.last.map(fmt_ts),
                "extras": extras,
            })
        })
        .collect();

    let series_json: Option<Vec<Value>> = req.bucket_secs.map(|b| {
        let start = req.since.timestamp().div_euclid(b) * b;
        let end = req.until.timestamp().div_euclid(b) * b;
        let mut v = Vec::new();
        let mut t = start;
        while t <= end {
            let count = series.get(&t).copied().unwrap_or(0);
            if let Some(dt) = Utc.timestamp_opt(t, 0).single() {
                // Before the oldest line actually read there is no data at
                // all: say so instead of reporting a misleading 0.
                v.push(match bucket_coverage(t, b, &outcome) {
                    Some(true) => json!({"bucket": fmt_ts(dt), "count": count, "covered": true}),
                    Some(false) => json!({"bucket": fmt_ts(dt), "count": count, "covered": true, "partial": true}),
                    None => json!({"bucket": fmt_ts(dt), "count": Value::Null, "covered": false}),
                });
            }
            t += b;
        }
        v
    });

    let mut out = json!({
        "source": req.src.name,
        "format": format.as_str(),
        "group_by": opt_group_name(g),
        "scanned_lines": outcome.lines,
        "scanned_bytes": outcome.bytes,
        "matched": matched,
        "distinct": distinct,
        "no_key": no_key,
        "groups": groups_json,
        "truncated": outcome.budget_hit,
        "coverage_start": outcome.oldest.map(fmt_ts),
        "coverage_complete": coverage_complete(&outcome),
        "window": window_json(&w, &outcome),
    });
    if other > 0 {
        out["other"] = json!(other);
        out["groups_capped"] = json!(true);
    }
    if let Some(s) = series_json {
        out["series"] = Value::Array(s);
    }
    add_scan_notes(&mut out, &outcome);
    Ok(out)
}

fn opt_group_name(g: GroupBy) -> &'static str {
    match g {
        GroupBy::Ip => "ip",
        GroupBy::Ip24 => "ip24",
        GroupBy::Ip48 => "ip48",
        GroupBy::Field(f) => f,
        GroupBy::EventType => "event_type",
        GroupBy::Hour => "hour",
        GroupBy::Minute => "minute",
        GroupBy::Day => "day",
    }
}

// ---------------------------------------------------------------------------
// IP profile (§3.7 "logs")
// ---------------------------------------------------------------------------

#[derive(Default)]
struct ProfileAcc {
    count: u64,
    first: Option<Dt>,
    last: Option<Dt>,
    status: BTreeMap<String, u64>,
    event_types: BTreeMap<String, u64>,
    paths: Capped,
    uas: Capped,
    vhosts: Capped,
    ports: Capped,
    users: Capped,
}

fn pairs(v: Vec<(String, u64)>) -> Value {
    Value::Array(v.into_iter().map(|(k, n)| json!([k, n])).collect())
}

fn profile_one(src: &LogSrc, ip: IpAddr, w: &ScanWindow) -> Value {
    let net = IpNet::from(ip);
    let parsers = Parsers::new(src.format);
    let ip_text = ip.to_string();
    let mut acc = ProfileAcc::default();
    let mut budget = GLOBAL_DISTINCT_BUDGET;
    let res = scan_origin(&src.origin, w, |v| {
        let Visit::Line(line, ts) = v else { return };
        // Cheap textual pre-filter (IPv6 may be written differently, so only for v4).
        if ip.is_ipv4() && !line.contains(&ip_text) {
            return;
        }
        let p = parsers.parse(line);
        if !p.ip_matches(&net, line) {
            return;
        }
        acc.count += 1;
        touch_times(&mut acc.first, &mut acc.last, ts);
        if let Some(e) = &p.event_type {
            *acc.event_types.entry(e.clone()).or_default() += 1;
        }
        if let Some(s) = p.get("status") {
            *acc.status.entry(s.to_string()).or_default() += 1;
        }
        if let Some(v) = p.get("path") {
            acc.paths.add(v, &mut budget);
        }
        if let Some(v) = p.get("user_agent") {
            acc.uas.add(v, &mut budget);
        }
        if let Some(v) = p.get("vhost") {
            acc.vhosts.add(v, &mut budget);
        }
        if let Some(v) = p.get("port") {
            acc.ports.add(v, &mut budget);
        }
        if let Some(v) = p.get("user") {
            acc.users.add(v, &mut budget);
        }
    });
    let outcome = match res {
        Ok(o) => o,
        Err(e) => return json!({"count": 0, "error": e.to_string()}),
    };
    if acc.count == 0 {
        let mut o = json!({"count": 0});
        if outcome.budget_hit {
            o["truncated"] = json!(true);
        }
        add_scan_notes(&mut o, &outcome);
        return o;
    }
    let mut o = Map::new();
    o.insert("count".into(), json!(acc.count));
    o.insert("first_seen".into(), json!(acc.first.map(fmt_ts)));
    o.insert("last_seen".into(), json!(acc.last.map(fmt_ts)));
    match src.format {
        Format::Nginx => {
            o.insert("status".into(), json!(acc.status));
            o.insert("top_paths".into(), pairs(acc.paths.top(10)));
            o.insert(
                "user_agents".into(),
                json!(acc.uas.top(5).into_iter().map(|(k, _)| k).collect::<Vec<_>>()),
            );
            if !acc.vhosts.map.is_empty() {
                o.insert("vhosts".into(), pairs(acc.vhosts.top(5)));
            }
            o.insert("event_types".into(), json!(acc.event_types));
        }
        Format::Ssh => {
            o.insert("users".into(), pairs(acc.users.top(10)));
            o.insert("event_types".into(), json!(acc.event_types));
        }
        Format::Ufw => {
            o.insert("ports".into(), pairs(acc.ports.top(20)));
            o.insert("event_types".into(), json!(acc.event_types));
        }
        Format::Postfix => {
            o.insert("event_types".into(), json!(acc.event_types));
        }
        Format::Syslog | Format::Raw => {}
    }
    if outcome.budget_hit {
        o.insert("truncated".into(), json!(true));
    }
    let mut o = Value::Object(o);
    add_scan_notes(&mut o, &outcome);
    o
}

/// Every file source plus the journal units the daemon ingests
/// (`source.journald`); `agent.journal_units` alone (e.g. the daemon's own
/// `hiveguard` unit) are not profiled.
fn run_ip_profile(inner: &Inner, ip: IpAddr, since: Dt, now: Dt) -> Result<Value, AgentError> {
    let w = ScanWindow::new(inner, since, now, now);
    let mut out = Map::new();
    for f in &inner.files {
        let src = LogSrc {
            name: f.name.clone(),
            origin: Origin::File(f.path.clone()),
            format: f.format,
        };
        out.insert(src.name.clone(), profile_one(&src, ip, &w));
    }
    for u in &inner.ingested_units {
        let src = LogSrc {
            name: format!("journal:{u}"),
            origin: Origin::Journal(u.clone()),
            format: journal_format(u),
        };
        out.insert(src.name.clone(), profile_one(&src, ip, &w));
    }
    Ok(Value::Object(out))
}

// ---------------------------------------------------------------------------
// Journal (§3.8)
// ---------------------------------------------------------------------------

struct JournalRequest {
    unit: String,
    since: Dt,
    until: Option<Dt>,
    priority: Option<u8>,
    grep: Option<Regex>,
    limit: usize,
}

fn parse_priority(s: &str) -> Option<u8> {
    let s = s.trim().to_ascii_lowercase();
    if let Ok(n) = s.parse::<u8>() {
        return (n <= 7).then_some(n);
    }
    Some(match s.as_str() {
        "emerg" => 0,
        "alert" => 1,
        "crit" => 2,
        "err" | "error" => 3,
        "warning" | "warn" => 4,
        "notice" => 5,
        "info" => 6,
        "debug" => 7,
        _ => return None,
    })
}

impl JournalRequest {
    fn from_params(inner: &Inner, params: &Value, now: Dt) -> Result<Self, AgentError> {
        let unit = opt_str(params, "unit")?.filter(|u| !u.is_empty()).unwrap_or_else(|| "hiveguard".into());
        let unit = unit.strip_prefix("journal:").map(str::to_string).unwrap_or(unit);
        if !inner.journal_units.contains(&unit) {
            return Err(AgentError::NotFound(format!(
                "journal unit `{unit}` is not allowed (allowed: {})",
                inner.journal_units.join(", ")
            )));
        }
        let since = parse_time_spec(opt_str(params, "since")?.as_deref().unwrap_or("1h"), now).map_err(bad)?;
        let until = match opt_str(params, "until")? {
            Some(u) if !u.is_empty() => Some(parse_time_spec(&u, now).map_err(bad)?),
            _ => None,
        };
        if until.is_some_and(|u| u < since) {
            return Err(bad("`since` is after `until`"));
        }
        let priority = match opt_str(params, "priority")? {
            Some(p) if !p.is_empty() => {
                Some(parse_priority(&p).ok_or_else(|| bad(format!("invalid priority `{p}`")))?)
            }
            _ => None,
        };
        let grep = match opt_str(params, "grep")? {
            Some(g) if !g.is_empty() => Some(build_regex(&g)?),
            _ => None,
        };
        let limit = opt_usize(params, "limit")?.unwrap_or(DEFAULT_LIMIT).min(inner.max_results);
        Ok(JournalRequest { unit, since, until, priority, grep, limit })
    }

    fn fetch_cap(&self) -> usize {
        if self.grep.is_some() {
            JOURNAL_FETCH_CAP
        } else {
            (self.limit + 1).min(JOURNAL_FETCH_CAP)
        }
    }
}

fn journal_time(t: Dt) -> String {
    t.format("%Y-%m-%d %H:%M:%S UTC").to_string()
}

fn journal_args(req: &JournalRequest) -> Vec<String> {
    let mut a = vec![
        "--no-pager".to_string(),
        "-o".into(),
        "json".into(),
        "-u".into(),
        req.unit.clone(),
        "--since".into(),
        journal_time(req.since),
    ];
    if let Some(u) = req.until {
        a.push("--until".into());
        a.push(journal_time(u));
    }
    if let Some(p) = req.priority {
        a.push("-p".into());
        a.push(p.to_string());
    }
    a.push("-n".into());
    a.push(req.fetch_cap().to_string());
    a
}

fn journal_value_text(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        // Non-UTF-8 / binary fields are rendered as byte arrays by `-o json`.
        Value::Array(bytes) => {
            let b: Vec<u8> = bytes.iter().filter_map(|x| x.as_u64().map(|n| n as u8)).collect();
            Some(String::from_utf8_lossy(&b).into_owned())
        }
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

/// Map one `journalctl -o json` line to `{ts, priority, message, pid}`.
fn map_journal_line(line: &str) -> Option<Value> {
    let line = line.trim();
    if !line.starts_with('{') {
        return None;
    }
    let v: Value = serde_json::from_str(line).ok()?;
    let ts = v
        .get("__REALTIME_TIMESTAMP")
        .and_then(journal_value_text)
        .and_then(|s| s.parse::<i64>().ok())
        .and_then(|us| Utc.timestamp_micros(us).single())
        .map(fmt_ts);
    let priority = v
        .get("PRIORITY")
        .and_then(journal_value_text)
        .and_then(|s| s.parse::<u8>().ok());
    let message = v.get("MESSAGE").and_then(journal_value_text).unwrap_or_default();
    let pid = v.get("_PID").and_then(journal_value_text);
    Some(json!({"ts": ts, "priority": priority, "message": message, "pid": pid}))
}

fn build_journal_response(req: &JournalRequest, stdout: &[u8]) -> Value {
    let text = String::from_utf8_lossy(stdout);
    let mut fetched = 0usize;
    let mut items: Vec<Value> = Vec::new();
    for line in text.lines() {
        let Some(item) = map_journal_line(line) else { continue };
        fetched += 1;
        if let Some(re) = &req.grep {
            if !item["message"].as_str().is_some_and(|m| re.is_match(m)) {
                continue;
            }
        }
        items.push(item);
    }
    let matched = items.len();
    if items.len() > req.limit {
        items.drain(..items.len() - req.limit);
    }
    json!({
        "unit": req.unit,
        "matched": matched,
        "returned": items.len(),
        "truncated": matched > items.len() || fetched >= req.fetch_cap(),
        "items": items,
    })
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::Timelike;
    use std::io::Write;

    fn now() -> Dt {
        DateTime::parse_from_rfc3339("2026-10-09T12:00:00Z").unwrap().with_timezone(&Utc)
    }

    fn cfg_from_yaml(extra: &str) -> HiveGuardConfig {
        let yaml = format!("node:\n  name: test\n{extra}");
        serde_yaml::from_str(&yaml).unwrap()
    }

    fn engine_for(path: &Path, format: &str, max_scan: u64, rotated: bool) -> LogEngine {
        let cfg = cfg_from_yaml(&format!(
            "agent:\n  max_scan_bytes: {max_scan}\n  include_rotated: {rotated}\n  log_sources:\n    - name: src\n      path: {}\n      format: {format}\n",
            path.display()
        ));
        LogEngine::from_config(&cfg)
    }

    fn nginx_line(ts: Dt, ip: &str, path: &str, status: u16, ua: &str) -> String {
        format!(
            "{ip} - - [{}] \"GET {path} HTTP/1.1\" {status} 123 \"-\" \"{ua}\"",
            ts.format("%d/%b/%Y:%H:%M:%S +0000")
        )
    }

    /// One line per second ending at `end`, `n` lines; ip/status vary.
    fn write_nginx(path: &Path, end: Dt, n: i64) {
        let mut f = std::io::BufWriter::new(File::create(path).unwrap());
        for i in 0..n {
            let ts = end - TimeDelta::seconds(n - 1 - i);
            let ip = format!("45.{}.{}.{}", i % 3, (i / 3) % 200, 1 + i % 7);
            let status = if i % 10 == 0 { 404 } else { 200 };
            let padding = "x".repeat(60);
            writeln!(f, "{}", nginx_line(ts, &ip, &format!("/p/{}/{padding}", i % 50), status, "curl/8")).unwrap();
        }
    }

    /// `Distinct` must report what the text-keeping counter reported.
    #[test]
    fn distinct_matches_the_exact_counter() {
        let hasher = RandomState::new();
        for (n, modulo) in [(0u64, 1u64), (1, 1), (500, 7), (3000, 401), (400, 400), (25_000, 20_000)] {
            let (mut d, mut c) = (Distinct::default(), Capped::default());
            let (mut b1, mut b2) = (15_000usize, 15_000usize);
            for i in 0..n {
                let v = format!("/p/{}", i.wrapping_mul(7919).wrapping_add(i * i) % modulo);
                d.add(&v, &hasher, &mut b1);
                c.add(&v, &mut b2);
            }
            assert_eq!(d.len(), c.map.len());
            assert_eq!(d.capped, c.capped);
            assert_eq!(b1, b2);
            assert_eq!(d.sample().map(str::to_string), c.top(1).first().map(|(k, _)| k.clone()), "{n}/{modulo}");
        }
    }

    #[test]
    fn time_spec_parsing() {
        let n = now();
        assert_eq!(
            parse_time_spec("2026-10-09T05:00:00Z", n).unwrap(),
            DateTime::parse_from_rfc3339("2026-10-09T05:00:00Z").unwrap()
        );
        assert_eq!(parse_time_spec("15m", n).unwrap(), n - TimeDelta::minutes(15));
        assert_eq!(parse_time_spec("6h", n).unwrap(), n - TimeDelta::hours(6));
        assert_eq!(parse_time_spec("7d", n).unwrap(), n - TimeDelta::days(7));
        assert_eq!(parse_time_spec("90s", n).unwrap(), n - TimeDelta::seconds(90));
        assert_eq!(parse_time_spec("now", n).unwrap(), n);
        for g in ["garbage", "", "15x", "-5m", "h", "99999999999999d"] {
            assert!(parse_time_spec(g, n).is_err(), "{g}");
        }
    }

    #[test]
    fn source_discovery() {
        let cfg = cfg_from_yaml(
            r#"
plugins:
  - id: source.file.nginx
    name: nginx-main
    config: { path: /var/log/nginx/access.log }
  - id: source.file.nginx
    config: { path: /var/log/nginx/other.log }
  - id: source.file.ssh
    config: { path: /var/log/auth.log }
  - id: source.firewall
    config: {}
  - id: source.journald
    config: { units: [ssh, nginx] }
  - id: detector.port_scan
    config: {}
agent:
  journal_units: [hiveguard, ssh]
  log_sources:
    - name: nginx_error
      path: /var/log/nginx/error.log
"#,
        );
        let e = LogEngine::from_config(&cfg);
        assert_eq!(
            e.source_names(),
            vec![
                "nginx-main",
                "nginx",
                "ssh",
                "firewall",
                "nginx_error",
                "journal:ssh",
                "journal:nginx",
                "journal:hiveguard"
            ]
        );
        let fw = e.inner.files.iter().find(|f| f.name == "firewall").unwrap();
        assert_eq!(fw.path, PathBuf::from("/var/log/ufw.log"));
        assert_eq!(fw.format, Format::Ufw);
        let err = e.inner.files.iter().find(|f| f.name == "nginx_error").unwrap();
        assert_eq!(err.format, Format::Raw);
        let list = e.list_sources();
        let arr = list["sources"].as_array().unwrap();
        assert_eq!(arr.len(), 8);
        assert_eq!(arr[0]["kind"], "file");
        assert_eq!(arr[7]["kind"], "journal");
        assert_eq!(arr[7]["units"][0], "hiveguard");
    }

    #[tokio::test]
    async fn backward_scan_window_limit_and_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let end = Utc::now();
        // ~40k lines * ~140 B ≈ 5.6 MiB, 1 line/s → 11 h of log.
        write_nginx(&path, end, 40_000);
        let size = std::fs::metadata(&path).unwrap().len();
        assert!(size > 4 << 20);
        let e = engine_for(&path, "nginx", 1 << 30, true);

        let r = e.query(json!({"source": "src", "since": "1h", "limit": 50})).await.unwrap();
        // Boundary lines may fall either side: log timestamps are whole
        // seconds and the query's `now` is taken a little after `end`.
        let m = r["matched"].as_u64().unwrap();
        assert!((3599..=3601).contains(&m), "{m}");
        assert_eq!(r["returned"], 50);
        assert_eq!(r["truncated"], true);
        assert_eq!(r["scan_capped"], false);
        assert!(r["scanned_bytes"].as_u64().unwrap() < size);
        let items = r["items"].as_array().unwrap();
        let ts: Vec<&str> = items.iter().map(|i| i["ts"].as_str().unwrap()).collect();
        let mut sorted = ts.clone();
        sorted.sort();
        assert_eq!(ts, sorted, "chronological");
        assert_eq!(*ts.last().unwrap(), fmt_ts(end.with_nanosecond(0).unwrap()));
        assert_eq!(items[0]["fields"]["method"], "GET");
        assert!(items[0]["fields"]["status"].is_string());
        assert!(items[0]["ip"].as_str().unwrap().starts_with("45."));

        // Scan cap → truncated, window shows how far back we got.
        let e2 = engine_for(&path, "nginx", 1 << 20, true);
        let r = e2.query(json!({"source": "src", "since": "1d", "limit": 10})).await.unwrap();
        assert_eq!(r["scan_capped"], true);
        assert_eq!(r["truncated"], true);
        assert_eq!(r["scanned_bytes"], 1 << 20);
        let first = parse_time_spec(r["window"]["first_line_ts"].as_str().unwrap(), end).unwrap();
        assert!(first > end - TimeDelta::hours(3));

        // Unknown source / bad regex / bad time.
        assert!(matches!(e.query(json!({"source": "nope"})).await, Err(AgentError::NotFound(_))));
        assert!(matches!(
            e.query(json!({"source": "src", "grep": "("})).await,
            Err(AgentError::BadRequest(_))
        ));
        assert!(matches!(
            e.query(json!({"source": "src", "since": "yesterday"})).await,
            Err(AgentError::BadRequest(_))
        ));
        assert!(matches!(
            e.query(json!({"source": "src", "fields": {"user": "root"}})).await,
            Err(AgentError::BadRequest(_))
        ));
    }

    #[tokio::test]
    async fn rotated_continuation() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let end = Utc::now();
        let mut live = File::create(&path).unwrap();
        let mut rot = File::create(rotated_path(&path)).unwrap();
        for i in 0..30 {
            // rotated: 60..31 min ago, live: 30..1 min ago
            let t_rot = end - TimeDelta::minutes(60 - i);
            let t_live = end - TimeDelta::minutes(30 - i);
            writeln!(rot, "{}", nginx_line(t_rot, "45.1.1.1", "/old", 200, "a")).unwrap();
            writeln!(live, "{}", nginx_line(t_live, "45.1.1.2", "/new", 200, "a")).unwrap();
        }
        drop((live, rot));
        let e = engine_for(&path, "nginx", 1 << 30, true);
        let r = e.query(json!({"source": "src", "since": "45m", "limit": 1000})).await.unwrap();
        assert!((44..=45).contains(&r["matched"].as_u64().unwrap()));
        assert_eq!(r["window"]["files"].as_array().unwrap().len(), 2);
        let items = r["items"].as_array().unwrap();
        assert_eq!(items[0]["fields"]["path"], "/old");
        assert_eq!(items.last().unwrap()["fields"]["path"], "/new");

        let e = engine_for(&path, "nginx", 1 << 30, false);
        let r = e.query(json!({"source": "src", "since": "45m"})).await.unwrap();
        assert_eq!(r["matched"], 30);
        assert_eq!(e.list_sources()["sources"][0]["rotated_available"], true);
    }

    #[tokio::test]
    async fn query_filters() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let end = Utc::now();
        let mut f = File::create(&path).unwrap();
        let lines = [
            ("45.10.0.1", "/wp-login.php", 403),
            ("45.10.0.2", "/xmlrpc.php", 404),
            ("45.10.1.3", "/wp-login.php", 200),
            ("11.0.0.1", "/index.html", 200),
            ("11.0.0.1", "/err", 502),
        ];
        for (i, (ip, p, s)) in lines.iter().enumerate() {
            let ts = end - TimeDelta::seconds(10 - i as i64);
            writeln!(f, "{}", nginx_line(ts, ip, p, *s, "python-requests/2.31")).unwrap();
        }
        writeln!(f, "garbage line mentioning 45.10.0.9 without timestamp").unwrap();
        drop(f);
        let e = engine_for(&path, "nginx", 1 << 30, false);
        let q = |v: Value| {
            let e = &e;
            async move { e.query(v).await.unwrap() }
        };
        let r = q(json!({"source": "src", "grep": "wp-login|xmlrpc"})).await;
        assert_eq!(r["matched"], 3);
        let r = q(json!({"source": "src", "ip": "45.10.0.0/24"})).await;
        // two parsed lines + the unparsed one (textual fallback)
        assert_eq!(r["matched"], 3);
        let r = q(json!({"source": "src", "ip": "45.10.0.0/24", "fields": {"status": "4xx"}})).await;
        assert_eq!(r["matched"], 2);
        let r = q(json!({"source": "src", "fields": {"status": "5xx"}})).await;
        assert_eq!(r["matched"], 1);
        assert_eq!(r["items"][0]["event_type"], "Http5xx");
        let r = q(json!({"source": "src", "fields": {"path": "^/wp-", "method": "get"}})).await;
        assert_eq!(r["matched"], 2);
        let r = q(json!({"source": "src", "ip": "11.0.0.1", "parse": false})).await;
        assert_eq!(r["matched"], 2);
        assert!(r["items"][0].get("fields").is_none());
        assert!(r["items"][0]["raw"].as_str().unwrap().starts_with("11.0.0.1"));
    }

    #[tokio::test]
    async fn stats_group_by_ip_and_buckets() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let end = Utc::now();
        let mut f = File::create(&path).unwrap();
        for i in 0..100i64 {
            let ts = end - TimeDelta::minutes(100 - i);
            let (ip, p, s) = if i % 4 == 0 {
                ("11.2.3.4", "/index.html", 200)
            } else {
                ("203.0.113.5", if i % 2 == 0 { "/wp-login.php" } else { "/.env" }, 404)
            };
            writeln!(f, "{}", nginx_line(ts, ip, p, s, "python-requests/2.31")).unwrap();
        }
        drop(f);
        let e = engine_for(&path, "nginx", 1 << 30, false);
        let r = e
            .stats(json!({"source": "src", "since": "3h", "group_by": "ip", "buckets": "1h"}))
            .await
            .unwrap();
        assert_eq!(r["matched"], 100);
        assert_eq!(r["distinct"], 2);
        let g0 = &r["groups"][0];
        assert_eq!(g0["key"], "203.0.113.5");
        assert_eq!(g0["count"], 75);
        assert_eq!(g0["pct"], 75.0);
        assert_eq!(g0["extras"]["status_4xx"], 75);
        assert_eq!(g0["extras"]["status_5xx"], 0);
        assert_eq!(g0["extras"]["distinct_paths"], 2);
        assert_eq!(g0["extras"]["distinct_user_agents"], 1);
        assert_eq!(g0["extras"]["sample_user_agent"], "python-requests/2.31");
        let series = r["series"].as_array().unwrap();
        assert!(series.len() >= 3 && series.len() <= 5);
        let total: u64 = series.iter().map(|s| s["count"].as_u64().unwrap_or(0)).sum();
        assert_eq!(total, 100);
        // The file only reaches back 100 min of the 3 h window: the oldest
        // bucket has no data at all → null / covered:false, not 0.
        assert_eq!(r["coverage_complete"], false);
        assert!(r["coverage_start"].is_string());
        assert_eq!(series[0]["covered"], false, "{series:?}");
        assert!(series[0]["count"].is_null());
        assert_eq!(series.last().unwrap()["covered"], true);
        assert!(series.iter().any(|b| b["partial"] == true), "{series:?}");

        let r = e
            .stats(json!({"source": "src", "since": "3h", "group_by": "ip24", "filter": {"fields": {"status": "4xx"}}}))
            .await
            .unwrap();
        assert_eq!(r["matched"], 75);
        assert_eq!(r["groups"][0]["key"], "203.0.113.0/24");

        let r = e.stats(json!({"source": "src", "since": "3h", "group_by": "path"})).await.unwrap();
        assert_eq!(r["groups"][0]["extras"]["distinct_ips"], 1);

        let r = e.stats(json!({"source": "src", "since": "3h", "group_by": "hour"})).await.unwrap();
        let keys: Vec<&str> = r["groups"].as_array().unwrap().iter().map(|g| g["key"].as_str().unwrap()).collect();
        let mut sorted = keys.clone();
        sorted.sort();
        assert_eq!(keys, sorted);

        assert!(matches!(
            e.stats(json!({"source": "src", "group_by": "nonsense"})).await,
            Err(AgentError::BadRequest(_))
        ));

        let prof = e.ip_profile_logs("203.0.113.5".parse().unwrap(), Some("3h")).await.unwrap();
        assert_eq!(prof["src"]["count"], 75);
        assert_eq!(prof["src"]["status"]["404"], 75);
        assert_eq!(prof["src"]["top_paths"].as_array().unwrap().len(), 2);
        let prof = e.ip_profile_logs("45.0.0.1".parse().unwrap(), None).await.unwrap();
        assert_eq!(prof["src"], json!({"count": 0}));
    }

    fn write_gz(path: &Path, lines: &[String]) {
        let f = File::create(path).unwrap();
        let mut enc = flate2::write::GzEncoder::new(f, flate2::Compression::fast());
        for l in lines {
            writeln!(enc, "{l}").unwrap();
        }
        enc.finish().unwrap();
    }

    fn minutes_lines(end: Dt, from_min: i64, to_min: i64, path: &str) -> Vec<String> {
        // one line per minute, `from_min` .. `to_min` minutes ago (oldest first)
        (to_min..=from_min).rev().map(|m| nginx_line(end - TimeDelta::minutes(m), "45.1.1.1", path, 200, "a")).collect()
    }

    #[tokio::test]
    async fn rotated_gzip_chain_is_read_in_order() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let end = Utc::now();
        std::fs::write(&path, minutes_lines(end, 30, 1, "/new").join("\n") + "\n").unwrap();
        std::fs::write(suffixed(&path, ".1"), minutes_lines(end, 60, 31, "/mid").join("\n") + "\n").unwrap();
        write_gz(&suffixed(&path, ".2.gz"), &minutes_lines(end, 90, 61, "/old"));
        write_gz(&suffixed(&path, ".3.gz"), &minutes_lines(end, 120, 91, "/older"));
        let e = engine_for(&path, "nginx", 1 << 30, true);

        let srcs = e.list_sources();
        assert_eq!(srcs["sources"][0]["rotated_files"].as_array().unwrap().len(), 3);
        assert_eq!(srcs["sources"][0]["rotated_files"][1]["gzip"], true);

        let r = e.query(json!({"source": "src", "since": "100m", "limit": 1000})).await.unwrap();
        assert!((99..=100).contains(&r["matched"].as_u64().unwrap()), "{}", r["matched"]);
        assert_eq!(r["window"]["files"].as_array().unwrap().len(), 4);
        let items = r["items"].as_array().unwrap();
        let ts: Vec<&str> = items.iter().map(|i| i["ts"].as_str().unwrap()).collect();
        let mut sorted = ts.clone();
        sorted.sort();
        assert_eq!(ts, sorted, "chronological across plain + gzip files");
        assert_eq!(items[0]["fields"]["path"], "/older");
        assert_eq!(items.last().unwrap()["fields"]["path"], "/new");
        assert_eq!(r["coverage_complete"], true);

        // Only the newest `limit` matches of a gzip segment are kept.
        let r = e.query(json!({"source": "src", "since": "100m", "grep": "/old ", "limit": 15})).await.unwrap();
        assert_eq!(r["matched"], 30);
        let items = r["items"].as_array().unwrap();
        assert_eq!(items.len(), 15);
        assert_eq!(items.last().unwrap()["ts"], fmt_ts((end - TimeDelta::minutes(61)).with_nanosecond(0).unwrap()));
        assert_eq!(items[0]["ts"], fmt_ts((end - TimeDelta::minutes(75)).with_nanosecond(0).unwrap()));

        // Stats see every file too; coverage reaches 120 min back, not 3 h.
        let r = e.stats(json!({"source": "src", "since": "3h", "group_by": "path", "buckets": "1h"})).await.unwrap();
        assert_eq!(r["matched"], 120);
        assert_eq!(r["coverage_complete"], false);
        assert_eq!(r["series"][0]["covered"], false);

        // A rotated file last modified before `since` ends the walk.
        let old = std::fs::File::options().write(true).open(suffixed(&path, ".3.gz")).unwrap();
        old.set_modified((end - TimeDelta::minutes(95)).into()).unwrap();
        drop(old);
        let r = e.query(json!({"source": "src", "since": "5430s", "limit": 1000})).await.unwrap();
        assert_eq!(r["window"]["files"].as_array().unwrap().len(), 3, "{}", r["window"]);
        assert_eq!(r["coverage_complete"], true);
    }

    #[tokio::test]
    async fn gzip_tail_is_read_when_budget_is_short() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let end = Utc::now();
        std::fs::write(&path, "").unwrap();
        // ~1000 lines (≈ 100 KB) in `<path>.1.gz` (no delaycompress).
        let lines = minutes_lines(end, 1000, 1, "/gz");
        let total: usize = lines.iter().map(|l| l.len() + 1).sum();
        write_gz(&suffixed(&path, ".1.gz"), &lines);
        let budget = (total / 4) as u64;
        let e = engine_for(&path, "nginx", budget, true);
        let r = e.query(json!({"source": "src", "since": "2d", "limit": 5000})).await.unwrap();
        assert_eq!(r["scan_capped"], true, "{r}");
        assert_eq!(r["coverage_complete"], false);
        assert!(r["scanned_bytes"].as_u64().unwrap() <= budget);
        let matched = r["matched"].as_u64().unwrap();
        assert!(matched > 150 && matched < 300, "{matched}");
        // The newest lines were read (the head was skipped), in order.
        let items = r["items"].as_array().unwrap();
        assert_eq!(items.last().unwrap()["ts"], fmt_ts((end - TimeDelta::minutes(1)).with_nanosecond(0).unwrap()));
        let first = parse_time_spec(items[0]["ts"].as_str().unwrap(), end).unwrap();
        assert!(first > end - TimeDelta::minutes(400));
    }

    #[tokio::test]
    async fn scans_are_limited_and_busy_maps_to_error() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        write_nginx(&path, Utc::now(), 10);
        let cfg = cfg_from_yaml(&format!(
            "agent:\n  max_concurrent_scans: 1\n  log_sources:\n    - name: src\n      path: {}\n      format: nginx\n",
            path.display()
        ));
        let e = LogEngine::from_config(&cfg);
        let held = e.scan_permit().unwrap();
        assert!(matches!(e.query(json!({"source": "src"})).await, Err(AgentError::Busy(_))));
        assert!(matches!(e.stats(json!({"source": "src"})).await, Err(AgentError::Busy(_))));
        assert!(matches!(e.ip_profile_logs("45.0.0.1".parse().unwrap(), None).await, Err(AgentError::Busy(_))));
        drop(held);
        assert!(e.query(json!({"source": "src"})).await.is_ok());
        assert!(e.query(json!({"source": "src"})).await.is_ok(), "permit released after a scan");
    }

    #[test]
    fn read_token_file_loading() {
        let dir = tempfile::tempdir().unwrap();
        let tok = dir.path().join("agent-token");
        std::fs::write(&tok, "  ro-token-0123456789abcdef \n").unwrap();
        let cfg = |p: &Path| cfg_from_yaml(&format!("agent:\n  read_token_file: {}\n  max_streams: 2\n", p.display()));
        let a = LogEngine::from_config(&cfg(&tok)).access();
        assert_eq!(a.read_token.as_deref(), Some("ro-token-0123456789abcdef"));
        assert_eq!(a.max_streams, 2);
        std::fs::write(&tok, " \n").unwrap();
        assert_eq!(LogEngine::from_config(&cfg(&tok)).access().read_token, None);
        assert_eq!(LogEngine::from_config(&cfg(&dir.path().join("missing"))).access().read_token, None);
        let d = LogEngine::from_config(&cfg_from_yaml("")).access();
        assert_eq!(d.read_token, None);
        assert_eq!(d.max_streams, 4);
    }

    #[test]
    fn ufw_parsing_both_timestamp_styles() {
        let n = now();
        let trad = "Oct  9 11:34:56 host kernel: [12345.678901] [UFW BLOCK] IN=eth0 OUT= MAC=00:11 SRC=203.0.113.5 DST=10.0.0.1 LEN=40 TOS=0x00 PREC=0x00 TTL=243 ID=54321 PROTO=TCP SPT=51000 DPT=23 WINDOW=1024 RES=0x00 SYN URGP=0";
        let rfc = "2026-10-05T13:13:54.213419+00:00 host kernel: [UFW BLOCK] SRC=203.0.113.9 DST=10.0.0.1 PROTO=UDP SPT=51234 DPT=5060 LEN=120";
        assert_eq!(fmt_ts(detect_ts(trad, n).unwrap()), "2026-10-09T11:34:56Z");
        assert_eq!(fmt_ts(detect_ts(rfc, n).unwrap()), "2026-10-05T13:13:54Z");
        let p = Parsers::new(Format::Ufw);
        let a = p.parse(trad);
        assert_eq!(a.ip, Some("203.0.113.5".parse().unwrap()));
        assert_eq!(a.get("port"), Some("23"));
        assert_eq!(a.get("proto"), Some("TCP"));
        assert_eq!(a.get("action"), Some("BLOCK"));
        assert_eq!(a.get("flags"), Some("SYN"));
        assert_eq!(a.get("dst"), Some("10.0.0.1"));
        assert_eq!(a.event_type.as_deref(), Some("PortAccess"));
        let b = p.parse(rfc);
        assert_eq!(b.get("proto"), Some("UDP"));
        assert_eq!(b.get("port"), Some("5060"));
        assert_eq!(b.get("spt"), Some("51234"));
    }

    #[test]
    fn traditional_syslog_year_inference() {
        let jan = DateTime::parse_from_rfc3339("2027-01-02T00:30:00Z").unwrap().with_timezone(&Utc);
        let t = detect_ts("Dec 31 23:00:00 host sshd[1]: x", jan).unwrap();
        assert_eq!(fmt_ts(t), "2026-12-31T23:00:00Z");
        let t = detect_ts("Jan  1 23:00:00 host sshd[1]: x", jan).unwrap();
        assert_eq!(fmt_ts(t), "2027-01-01T23:00:00Z");

        let p = Parsers::new(Format::Ssh);
        let line = "Oct  9 06:12:01 host sshd[123]: Failed password for invalid user admin from 45.9.8.7 port 50022 ssh2";
        let parsed = p.parse(line);
        assert_eq!(parsed.ip, Some("45.9.8.7".parse().unwrap()));
        assert_eq!(parsed.get("user"), Some("admin"));
        assert_eq!(parsed.get("invalid_user"), Some("true"));
        assert_eq!(parsed.get("src_port"), Some("50022"));
        assert_eq!(parsed.get("preauth_close"), Some("false"));
        let closed = p.parse("Oct  9 06:12:03 host sshd[124]: Connection closed by authenticating user root 192.0.2.8 port 50023 [preauth]");
        assert_eq!(closed.ip, Some("192.0.2.8".parse().unwrap()));
        assert_eq!(closed.get("preauth_close"), Some("true"));
        assert_eq!(closed.get("src_port"), Some("50023"));
        assert_eq!(closed.event_type.as_deref(), Some("AuthFailure"));
        assert_eq!(parsed.event_type.as_deref(), Some("AuthFailure"));
        assert_eq!(fmt_ts(detect_ts(line, now()).unwrap()), "2026-10-09T06:12:01Z");
        // Unparsed sshd line: best-effort IP, no event type.
        let other = p.parse("Oct  9 06:12:02 host sshd[123]: Connection closed by 45.9.8.7 port 50022 [preauth]");
        assert!(!other.structured);
        assert_eq!(other.ip, Some("45.9.8.7".parse().unwrap()));
        assert!(other.event_type.is_none());
    }

    #[test]
    fn misc_timestamp_and_ip_detection() {
        let n = now();
        assert_eq!(
            fmt_ts(detect_ts("2026-10-09 06:12:01 [error] 123#0: something", n).unwrap()),
            "2026-10-09T06:12:01Z"
        );
        assert_eq!(fmt_ts(detect_ts("2026/10/09 06:12:01 [error] x", n).unwrap()), "2026-10-09T06:12:01Z");
        assert!(detect_ts("no timestamp here", n).is_none());
        let ips: Vec<IpAddr> = extract_ips("std::io error from 2001:db8::1 and 45.1.2.3:443, MAC=00:11:22:33:44:55:66:77:88:99:aa:bb:cc:dd").collect();
        assert_eq!(ips, vec!["2001:db8::1".parse::<IpAddr>().unwrap(), "45.1.2.3".parse().unwrap()]);
        assert_eq!(ip_prefix_key("45.1.2.3".parse().unwrap(), 24, 64), "45.1.2.0/24");
        assert_eq!(ip_prefix_key("2001:db8:1:2:3::1".parse().unwrap(), 24, 64), "2001:db8:1:2::/64");
        assert_eq!(ip_prefix_key("45.1.2.3".parse().unwrap(), 16, 48), "45.1.0.0/16");
        let (h, prog, pid) = syslog_header("Oct  9 06:12:01 web1 CRON[4242]: (root) CMD (x)").unwrap();
        assert_eq!((h, prog, pid), ("web1", "CRON", Some("4242")));
    }

    #[tokio::test]
    async fn journal_smoke_real_journalctl() {
        // Works with or without journalctl on the build host.
        let e = LogEngine::from_config(&cfg_from_yaml(""));
        match e.journal(json!({"since": "10m", "limit": "3"})).await {
            Ok(v) => {
                assert_eq!(v["unit"], "hiveguard");
                assert!(v["items"].as_array().unwrap().len() <= 3);
            }
            Err(AgentError::Unavailable(_)) => {}
            Err(other) => panic!("unexpected {other}"),
        }
    }

    #[test]
    fn journal_json_mapping() {
        let l1 = r#"{"__REALTIME_TIMESTAMP":"1791547921000000","PRIORITY":"4","MESSAGE":"ban applied 45.1.2.3","_PID":"1234","_SYSTEMD_UNIT":"hiveguard.service"}"#;
        let v = map_journal_line(l1).unwrap();
        assert_eq!(v["priority"], 4);
        assert_eq!(v["message"], "ban applied 45.1.2.3");
        assert_eq!(v["pid"], "1234");
        let expected = Utc.timestamp_micros(1_791_547_921_000_000).single().unwrap();
        assert_eq!(v["ts"], fmt_ts(expected));
        let l2 = r#"{"__REALTIME_TIMESTAMP":"1791547922000000","PRIORITY":"6","MESSAGE":[104,105,255]}"#;
        let v = map_journal_line(l2).unwrap();
        assert_eq!(v["message"], "hi\u{fffd}");
        assert!(v["pid"].is_null());
        assert!(map_journal_line("-- No entries --").is_none());

        let req = JournalRequest {
            unit: "hiveguard".into(),
            since: now() - TimeDelta::hours(1),
            until: None,
            priority: Some(4),
            grep: Some(build_regex("ban").unwrap()),
            limit: 1,
        };
        let out = format!("{l1}\n{l2}\n{l1}\n");
        let r = build_journal_response(&req, out.as_bytes());
        assert_eq!(r["matched"], 2);
        assert_eq!(r["returned"], 1);
        assert_eq!(r["truncated"], true);
        let args = journal_args(&req);
        assert!(args.contains(&"2026-10-09 11:00:00 UTC".to_string()));
        assert!(args.windows(2).any(|w| w[0] == "-p" && w[1] == "4"));
        assert_eq!(parse_priority("warning"), Some(4));
        assert_eq!(parse_priority("9"), None);

        let e = LogEngine::from_config(&cfg_from_yaml(""));
        let inner = &e.inner;
        assert!(matches!(
            JournalRequest::from_params(inner, &json!({"unit": "sshd"}), now()),
            Err(AgentError::NotFound(_))
        ));
        assert!(JournalRequest::from_params(inner, &json!({"limit": "5"}), now()).is_ok());
    }

    // --- nginx vhost / remote_user ------------------------------------------

    #[tokio::test]
    async fn nginx_vhost_and_remote_user_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let end = Utc::now();
        let mut f = File::create(&path).unwrap();
        let rows = [
            (
                "203.0.113.5",
                "-",
                "/wp-login.php",
                404,
                Some("Shop.Example.org"),
            ),
            (
                "203.0.113.5",
                "-",
                "/xmlrpc.php",
                404,
                Some("blog.example.org"),
            ),
            (
                "203.0.113.6",
                "alice",
                "/admin/",
                401,
                Some("shop.example.org"),
            ),
            ("203.0.113.7", "-", "/", 200, None),
        ];
        for (i, (ip, user, p, st, vhost)) in rows.iter().enumerate() {
            let ts = (end - TimeDelta::seconds(10 - i as i64)).format("%d/%b/%Y:%H:%M:%S +0000");
            let tail = vhost.map(|v| format!(" \"{v}\"")).unwrap_or_default();
            writeln!(
                f,
                "{ip} - {user} [{ts}] \"GET {p} HTTP/1.1\" {st} 12 \"-\" \"curl/8\"{tail}"
            )
            .unwrap();
        }
        drop(f);
        let e = engine_for(&path, "nginx", 1 << 30, false);

        let r = e
            .query(json!({"source": "src", "fields": {"vhost": "shop.example.org"}}))
            .await
            .unwrap();
        assert_eq!(r["matched"], 2, "{r}");
        assert_eq!(
            r["items"][0]["fields"]["vhost"], "shop.example.org",
            "lower-cased"
        );
        let r = e
            .query(json!({"source": "src", "fields": {"remote_user": "alice"}}))
            .await
            .unwrap();
        assert_eq!(r["matched"], 1);
        assert_eq!(r["items"][0]["ip"], "203.0.113.6");
        // `-` is "no remote user", not a value.
        assert!(r["items"][0]["fields"].get("remote_user").is_some());
        let r = e
            .query(json!({"source": "src", "ip": "203.0.113.7"}))
            .await
            .unwrap();
        assert!(r["items"][0]["fields"].get("remote_user").is_none());
        assert!(r["items"][0]["fields"].get("vhost").is_none());

        let r = e
            .stats(json!({"source": "src", "group_by": "vhost"}))
            .await
            .unwrap();
        assert_eq!(r["groups"][0]["key"], "shop.example.org");
        assert_eq!(r["groups"][0]["count"], 2);
        assert_eq!(r["no_key"], 1);
        let r = e
            .stats(json!({"source": "src", "group_by": "remote_user"}))
            .await
            .unwrap();
        assert_eq!(r["distinct"], 1);
        assert_eq!(r["groups"][0]["key"], "alice");
        let r = e
            .stats(json!({"source": "src", "group_by": "ip"}))
            .await
            .unwrap();
        assert_eq!(r["groups"][0]["key"], "203.0.113.5");
        assert_eq!(r["groups"][0]["extras"]["distinct_vhosts"], 2);

        let prof = e
            .ip_profile_logs("203.0.113.5".parse().unwrap(), Some("1h"))
            .await
            .unwrap();
        assert_eq!(prof["src"]["vhosts"].as_array().unwrap().len(), 2);
    }

    // --- windows in the past ----------------------------------------------------

    #[tokio::test]
    async fn past_window_is_reached_without_spending_budget_on_newer_data() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let end = Utc::now();
        // ~11 h of log (≈ 5.6 MiB, 1 line/s); the budget (1 MiB) covers ~2 h.
        write_nginx(&path, end, 40_000);
        let size = std::fs::metadata(&path).unwrap().len();
        let e = engine_for(&path, "nginx", 1 << 20, false);
        let r = e
            .stats(json!({"source": "src", "since": "8h", "until": "7h", "group_by": "hour"}))
            .await
            .unwrap();
        let m = r["matched"].as_u64().unwrap();
        assert!((3599..=3601).contains(&m), "{m} {r}");
        assert_eq!(r["coverage_complete"], true, "{r}");
        assert_eq!(r["truncated"], false);
        let skipped = r["window"]["skipped_newer_bytes"].as_u64().unwrap();
        let scanned = r["scanned_bytes"].as_u64().unwrap();
        assert!(skipped > size / 2, "skipped {skipped} of {size}");
        assert!(scanned <= 1 << 20, "{scanned} {r}");
        let last = parse_time_spec(r["window"]["last_line_ts"].as_str().unwrap(), end).unwrap();
        assert!(
            last <= end - TimeDelta::hours(7) + TimeDelta::seconds(UNTIL_SLACK_SECS + 5),
            "{last}"
        );

        let r = e
            .query(json!({"source": "src", "since": "8h", "until": "7h", "limit": 5}))
            .await
            .unwrap();
        let newest = parse_time_spec(r["items"][4]["ts"].as_str().unwrap(), end).unwrap();
        assert!(
            newest <= end - TimeDelta::hours(7) + TimeDelta::seconds(1),
            "{newest}"
        );
        assert!(
            newest >= end - TimeDelta::hours(7) - TimeDelta::seconds(2),
            "{newest}"
        );

        // A window before the file starts: nothing read, nothing matched.
        let r = e
            .query(json!({"source": "src", "since": "2d", "until": "1d"}))
            .await
            .unwrap();
        assert_eq!(r["matched"], 0);
        assert!(r["scanned_bytes"].as_u64().unwrap() < 256 << 10, "{r}");
        assert_eq!(r["window"]["skipped_newer_bytes"].as_u64().unwrap(), size);
    }

    #[tokio::test]
    async fn past_window_in_rotated_plain_and_gzip_files() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("access.log");
        let end = Utc::now();
        let set_mtime = |p: &Path, t: Dt| {
            let f = std::fs::File::options().write(true).open(p).unwrap();
            f.set_modified(t.into()).unwrap();
        };
        // live: last 2 h, .1: 4..2 h ago, .2.gz: 6..4 h ago, one line per 2 s
        // padded to ~1 KiB so every file is ~3.5 MiB.
        let lines = |from_s: i64, to_s: i64, tag: &str| -> Vec<String> {
            let pad = "y".repeat(900);
            (0..=(from_s - to_s) / 2)
                .map(|k| from_s - 2 * k)
                .map(|s| {
                    nginx_line(
                        end - TimeDelta::seconds(s),
                        "45.1.1.1",
                        &format!("/{tag}/{pad}"),
                        200,
                        "a",
                    )
                })
                .collect()
        };
        std::fs::write(&path, lines(7199, 1, "live").join("\n") + "\n").unwrap();
        let p1 = suffixed(&path, ".1");
        std::fs::write(&p1, lines(14399, 7200, "one").join("\n") + "\n").unwrap();
        set_mtime(&p1, end - TimeDelta::seconds(7200));
        let p2 = suffixed(&path, ".2.gz");
        write_gz(&p2, &lines(21599, 14400, "two"));
        set_mtime(&p2, end - TimeDelta::seconds(14400));

        // Budget 1 MiB: far less than one file; the window sits inside each.
        let e = engine_for(&path, "nginx", 1 << 20, true);
        let r = e
            .query(json!({"source": "src", "since": "200m", "until": "190m", "grep": "/one/", "limit": 1000}))
            .await
            .unwrap();
        assert!(
            (300..=301).contains(&r["matched"].as_u64().unwrap()),
            "{}",
            r["matched"]
        );
        assert_eq!(r["coverage_complete"], true, "{}", r["window"]);
        assert_eq!(r["scan_capped"], false);

        let r = e
            .query(json!({"source": "src", "since": "320m", "until": "310m", "grep": "/two/", "limit": 1000}))
            .await
            .unwrap();
        assert!(
            (300..=301).contains(&r["matched"].as_u64().unwrap()),
            "{} {}",
            r["matched"],
            r["window"]
        );
        assert_eq!(r["coverage_complete"], true, "{}", r["window"]);
        assert!(r["window"]["files"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f.as_str().unwrap().ends_with(".2.gz")));
        let items = r["items"].as_array().unwrap();
        let last = parse_time_spec(items.last().unwrap()["ts"].as_str().unwrap(), end).unwrap();
        assert!(
            last <= end - TimeDelta::minutes(310) + TimeDelta::seconds(1),
            "{last}"
        );
    }

    // --- journal sources --------------------------------------------------------

    fn jline(ts: Dt, comm: &str, ident: &str, uid: &str, msg: &str) -> String {
        json!({
            "__REALTIME_TIMESTAMP": ts.timestamp_micros().to_string(),
            "_COMM": comm, "SYSLOG_IDENTIFIER": ident, "_UID": uid, "_PID": "77",
            "_HOSTNAME": "node-a", "MESSAGE": msg,
        })
        .to_string()
    }

    /// Engine with `source.journald` on `ssh` whose journalctl is a script
    /// printing `entries` (newest first, as `--reverse` does).
    fn journal_engine(dir: &Path, script_body: &str, timeout: u64) -> LogEngine {
        let script = dir.join("fake-journalctl.sh");
        std::fs::write(&script, script_body).unwrap();
        let cfg = cfg_from_yaml(&format!(
            "plugins:\n  - id: source.journald\n    config: {{ units: [ssh] }}\nagent:\n  journal_timeout_secs: {timeout}\n"
        ));
        let mut e = LogEngine::from_config(&cfg);
        Arc::get_mut(&mut e.inner).unwrap().journal_cmd =
            vec!["/bin/sh".into(), script.display().to_string()];
        e
    }

    fn cat_script(dir: &Path, entries: &[String]) -> String {
        let data = dir.join("entries.json");
        std::fs::write(&data, entries.join("\n") + "\n").unwrap();
        format!(
            "printf '%s\\n' \"$@\" > {}\ncat {}\n",
            dir.join("args").display(),
            data.display()
        )
    }

    #[test]
    fn journal_entry_rendering_and_trust() {
        let t = now();
        let v: Value = serde_json::from_str(&jline(
            t,
            "sshd",
            "sshd",
            "0",
            "Failed password for root from 100.64.1.2 port 4242 ssh2",
        ))
        .unwrap();
        let (ts, line) = journal_entry_line(&v).unwrap();
        assert_eq!(ts, t);
        assert_eq!(line, "2026-10-09T12:00:00Z node-a sshd[77]: Failed password for root from 100.64.1.2 port 4242 ssh2");
        let p = Parsers::new(Format::Ssh).parse(&line);
        assert!(p.structured);
        assert_eq!(p.ip, Some("100.64.1.2".parse().unwrap()));
        assert_eq!(p.get("user"), Some("root"));
        assert_eq!(p.get("src_port"), Some("4242"));

        // `logger -t sshd` (or a non-root process): not an SSH event.
        for (comm, uid) in [("logger", "1000"), ("sshd", "1000")] {
            let v: Value = serde_json::from_str(&jline(
                t,
                comm,
                "sshd",
                uid,
                "Failed password for root from 100.64.9.9 port 1 ssh2",
            ))
            .unwrap();
            let (_, line) = journal_entry_line(&v).unwrap();
            assert!(line.contains(" unverified-sshd[77]: "), "{line}");
            let p = Parsers::new(Format::Ssh).parse(&line);
            assert!(!p.structured && p.event_type.is_none(), "{line}");
        }
        // Header fields cannot inject tokens; MESSAGE newlines are flattened.
        let v = json!({"__REALTIME_TIMESTAMP": t.timestamp_micros().to_string(), "SYSLOG_IDENTIFIER": "a b[1]:", "MESSAGE": "x\ny"});
        let (_, line) = journal_entry_line(&v).unwrap();
        assert_eq!(line, "2026-10-09T12:00:00Z - a_b_1__: x y");
        assert!(journal_entry_line(&json!({"MESSAGE": "no ts"})).is_none());

        assert_eq!(journal_format("ssh"), Format::Ssh);
        assert_eq!(journal_format("sshd.service"), Format::Ssh);
        assert_eq!(journal_format("postfix@-.service"), Format::Postfix);
        assert_eq!(journal_format("hiveguard"), Format::Syslog);
    }

    #[tokio::test]
    async fn journal_source_query_stats_and_ip_profile() {
        let dir = tempfile::tempdir().unwrap();
        let end = Utc::now();
        let mut entries = Vec::new();
        for i in 0..93i64 {
            let user = if i % 3 == 0 { "admin" } else { "root" };
            entries.push(jline(
                end - TimeDelta::seconds(10 + i),
                "sshd-session",
                "sshd-session",
                "0",
                &format!(
                    "Failed password for {user} from 100.64.1.2 port {} ssh2",
                    40000 + i
                ),
            ));
        }
        entries.push(jline(
            end - TimeDelta::seconds(200),
            "logger",
            "sshd",
            "1000",
            "Failed password for root from 100.64.9.9 port 1 ssh2",
        ));
        entries.push(jline(
            end - TimeDelta::seconds(300),
            "sshd",
            "sshd",
            "0",
            "Accepted publickey for ops from 100.64.3.3 port 2 ssh2: ED25519 SHA256:abcDEF123",
        ));
        // Older than any window used below: ends the scan.
        for i in 0..30i64 {
            entries.push(jline(
                end - TimeDelta::hours(30) - TimeDelta::seconds(i),
                "sshd",
                "sshd",
                "0",
                "Failed password for root from 100.64.7.7 port 9 ssh2",
            ));
        }
        let e = journal_engine(dir.path(), &cat_script(dir.path(), &entries), 10);

        let srcs = e.list_sources();
        let j = srcs["sources"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["name"] == "journal:ssh")
            .unwrap()
            .clone();
        assert_eq!(j["format"], "ssh");
        assert_eq!(j["ingested"], true);

        let r = e.query(json!({"source": "journal:ssh", "since": "1h", "fields": {"user": "admin"}, "limit": 5})).await.unwrap();
        assert_eq!(r["format"], "ssh");
        assert_eq!(r["matched"], 31, "{r}");
        assert_eq!(r["returned"], 5);
        assert_eq!(r["coverage_complete"], true);
        assert_eq!(r["items"][0]["event_type"], "AuthFailure");
        assert_eq!(r["window"]["files"][0], "journal:ssh");
        let args = std::fs::read_to_string(dir.path().join("args")).unwrap();
        assert!(
            args.contains("--unit=ssh\n")
                && args.contains("--reverse\n")
                && args.contains("--until="),
            "{args}"
        );
        assert!(!args.contains("--since"), "{args}");

        let r = e
            .stats(json!({"source": "journal:ssh", "since": "24h", "group_by": "ip"}))
            .await
            .unwrap();
        assert_eq!(r["groups"][0]["key"], "100.64.1.2");
        assert_eq!(r["groups"][0]["count"], 93);
        assert_eq!(r["groups"][0]["extras"]["distinct_users"], 2);
        let r = e
            .stats(json!({"source": "journal:ssh", "since": "24h", "group_by": "event_type"}))
            .await
            .unwrap();
        let keys: Vec<&str> = r["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["key"].as_str().unwrap())
            .collect();
        assert_eq!(
            keys,
            vec!["AuthFailure", "AuthSuccess"],
            "spoofed entry is not an SSH event"
        );

        // A window in the past: --until moves, nothing newer is visited.
        let r = e
            .query(json!({"source": "journal:ssh", "since": "31h", "until": "29h", "limit": 100}))
            .await
            .unwrap();
        assert_eq!(r["matched"], 30);

        let prof = e
            .ip_profile_logs("100.64.1.2".parse().unwrap(), None)
            .await
            .unwrap();
        assert_eq!(prof["journal:ssh"]["count"], 93, "{prof}");
        assert_eq!(prof["journal:ssh"]["users"][0][0], "root");
        assert_eq!(prof["journal:ssh"]["event_types"]["AuthFailure"], 93);
        let prof = e
            .ip_profile_logs("100.64.9.9".parse().unwrap(), None)
            .await
            .unwrap();
        assert!(
            prof["journal:ssh"]["event_types"]
                .as_object()
                .is_none_or(|m| m.is_empty()),
            "{prof}"
        );

        assert!(matches!(
            e.query(json!({"source": "journal:nginx"})).await,
            Err(AgentError::NotFound(_))
        ));
        assert!(matches!(
            e.query(json!({"source": "journal:ssh", "fields": {"status": "4xx"}}))
                .await,
            Err(AgentError::BadRequest(_))
        ));
    }

    #[tokio::test]
    async fn journal_scan_failures_timeout_and_budget() {
        let dir = tempfile::tempdir().unwrap();
        let e = journal_engine(
            dir.path(),
            "echo 'No journal files were found.' >&2\nexit 1\n",
            10,
        );
        match e.query(json!({"source": "journal:ssh"})).await {
            Err(AgentError::Unavailable(m)) => assert!(m.contains("No journal files"), "{m}"),
            other => panic!("expected 503, got {other:?}"),
        }

        // Partial output then a hang: stopped by the timeout, partial result.
        let end = Utc::now();
        let one = jline(
            end - TimeDelta::seconds(5),
            "sshd",
            "sshd",
            "0",
            "Failed password for root from 100.64.1.2 port 1 ssh2",
        );
        let e = journal_engine(dir.path(), &format!("echo '{one}'\nexec sleep 30\n"), 1);
        let t0 = std::time::Instant::now();
        let r = e.query(json!({"source": "journal:ssh"})).await.unwrap();
        assert!(t0.elapsed() < Duration::from_secs(10));
        assert_eq!(r["timed_out"], true);
        assert_eq!(r["truncated"], true);
        assert_eq!(r["matched"], 1);
        assert!(r["warnings"][0]
            .as_str()
            .unwrap()
            .contains("journal_timeout_secs"));

        // Hint on stderr with exit 0 (daemon user not in systemd-journal) is surfaced.
        let e = journal_engine(dir.path(), "echo 'Hint: You are currently not seeing messages from other users and the system.' >&2\n", 10);
        let r = e.query(json!({"source": "journal:ssh"})).await.unwrap();
        assert!(
            r["warnings"][0]
                .as_str()
                .unwrap()
                .contains("not seeing messages"),
            "{r}"
        );

        // Byte budget stops a long stream.
        let entries: Vec<String> = (0..2000)
            .map(|i| {
                jline(
                    end - TimeDelta::seconds(i),
                    "sshd",
                    "sshd",
                    "0",
                    "Failed password for root from 100.64.1.2 port 1 ssh2",
                )
            })
            .collect();
        let mut e = journal_engine(dir.path(), &cat_script(dir.path(), &entries), 10);
        Arc::get_mut(&mut e.inner).unwrap().max_scan_bytes = 20_000;
        let r = e
            .query(json!({"source": "journal:ssh", "since": "1d"}))
            .await
            .unwrap();
        assert_eq!(r["scan_capped"], true);
        assert!(r["scanned_bytes"].as_u64().unwrap() <= 20_000);
        assert!(r["matched"].as_u64().unwrap() < 2000);
    }

    #[tokio::test]
    async fn journal_source_smoke_real_journalctl() {
        // Works with or without journalctl / journal access on the build host.
        let e = LogEngine::from_config(&cfg_from_yaml(""));
        match e
            .query(json!({"source": "journal:hiveguard", "since": "10m", "limit": 3}))
            .await
        {
            Ok(v) => assert!(v["items"].as_array().unwrap().len() <= 3),
            Err(AgentError::Unavailable(_)) => {}
            Err(other) => panic!("unexpected {other}"),
        }
    }
}
