//! Offline replay of the request-shape detectors that answer agentic attack
//! tooling (`path_probe`, `scanner_fingerprint`, `ua_rotation`) over an
//! access log export, to see what a new binary would signal on real traffic
//! before it is installed.
//!
//! ```text
//! cargo run --release -p hiveguard-core --example agentic_replay -- requests.tsv [--all] [--site-paths]
//! ```
//!
//! Input: one request per line, TAB-separated, in time order (`-` = empty):
//! `unix_ts  ip  method  path  status  referer  user_agent  vhost`.
//!
//! Output (stdout, TAB-separated): one line per signal
//! `unix_ts  source  detector  points  reason`. Without `--all` only the
//! rule families added for agentic tooling are printed (control requests,
//! agent markers, proxy probes, account enumeration, identity mixing, agent
//! User-Agent marks). A per-family summary goes to stderr. All detectors run
//! with their defaults; no whitelist is applied.
//!
//! `--site-paths` runs `path_probe` the way a host that serves a WordPress of
//! its own does: `/wp-admin`, `/wp-login` and `/xmlrpc.php` taken out of the
//! prefix list (`paths:` in the plugin config), 20-minute reconnaissance
//! window. Use it to replay what logged-in editors send.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};
use std::time::Duration;

use chrono::DateTime;
use hiveguard_core::detector::Detector;
use hiveguard_core::detectors::agent_marks::{agent_user_agent, default_agent_signatures};
use hiveguard_core::detectors::path_probe::{
    default_exact_paths, default_probe_paths, default_query_patterns, default_segment_paths, default_soft_paths,
    default_soft_query_patterns, default_upload_script_dirs, DEFAULT_SOFT_BAN_SECS,
};
use hiveguard_core::detectors::{PathProbeDetector, ScannerFingerprintDetector, UaRotationDetector};
use hiveguard_core::models::{EventType, NormalizedEvent};

fn field(s: &str) -> Option<&str> {
    let s = s.trim();
    (!s.is_empty() && s != "-").then_some(s)
}

/// The rule family of a signal, `None` for rules that predate this work.
fn family(detector: &str, reason: &str, ua: &str, points: u32) -> Option<&'static str> {
    match detector {
        "path_probe" => [
            ("control request", "control request"),
            ("control-like request", "control-like request (scored)"),
            ("agent-like name", "agent-like name (scored)"),
            ("wordlist word", "wordlist word"),
            ("agent marker", "agent marker"),
            ("open-proxy probe", "proxy probe"),
            ("proxy request for", "proxy request (scored)"),
            ("'wp user", "account enumeration (scored)"),
            ("'wp author", "account enumeration (scored)"),
        ]
        .iter()
        .find(|(needle, _)| reason.contains(needle))
        .map(|(_, f)| *f),
        "ua_rotation" if reason.contains("identity mixing") => {
            Some(if points >= 100 { "identity mixing (ban)" } else { "identity mixing (scored)" })
        }
        "scanner_fingerprint" if reason.contains("truncated browser") => Some("truncated user-agent (scored)"),
        "scanner_fingerprint" => {
            let l = ua.to_lowercase();
            (default_agent_signatures().iter().any(|s| l.contains(s.as_str()))
                || agent_user_agent(l.trim()).is_some())
            .then_some("agent user-agent mark")
        }
        _ => None,
    }
}

fn main() {
    let mut file = None;
    let mut all = false;
    let mut site_paths = false;
    for a in std::env::args().skip(1) {
        match a.as_str() {
            "--all" => all = true,
            "--site-paths" => site_paths = true,
            "-h" | "--help" => {
                eprintln!("usage: agentic_replay <file.tsv> [--all] [--site-paths]");
                std::process::exit(2);
            }
            _ => file = Some(a),
        }
    }
    let Some(file) = file else {
        eprintln!("usage: agentic_replay <file.tsv> [--all] [--site-paths]");
        std::process::exit(2);
    };
    let path_probe = if site_paths {
        let paths = default_probe_paths()
            .into_iter()
            .filter(|p| !["/wp-admin", "/wp-login", "/xmlrpc.php"].iter().any(|w| p.starts_with(w)))
            .collect();
        // The chain the plugin builds from a config that only sets `paths`.
        PathProbeDetector::with_config(paths, Duration::from_secs(259_200))
            .with_extended_matching(default_segment_paths(), default_query_patterns(), default_exact_paths())
            .with_upload_script_dirs(default_upload_script_dirs())
            .with_traversal_detection(true)
            .with_agent_marks(true)
            .with_user_enumeration(true)
            .with_soft_tier(
                default_soft_paths(),
                default_soft_query_patterns(),
                Duration::from_secs(1200),
                Duration::from_secs(DEFAULT_SOFT_BAN_SECS),
            )
            .with_ipv6_prefix(64)
    } else {
        PathProbeDetector::new()
    };
    let scanner = ScannerFingerprintDetector::new();
    let ua_rotation = UaRotationDetector::new();

    let reader = BufReader::new(std::fs::File::open(&file).expect("open input"));
    let out = std::io::stdout();
    let mut out = out.lock();
    let mut lines = 0u64;
    let mut signals: BTreeMap<&'static str, (u64, HashSet<String>)> = BTreeMap::new();
    for line in reader.lines() {
        let Ok(line) = line else { continue };
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 7 {
            continue;
        }
        let Some(ts) = cols[0].trim().parse::<f64>().ok().and_then(|v| DateTime::from_timestamp(v as i64, 0)) else {
            continue;
        };
        let Ok(ip) = cols[1].trim().parse() else { continue };
        let status: u16 = cols[4].trim().parse().unwrap_or(0);
        let ua = field(cols[6]).unwrap_or("");
        let mut metadata = HashMap::new();
        metadata.insert("method".to_string(), cols[2].trim().to_string());
        metadata.insert("path".to_string(), cols[3].trim().to_string());
        metadata.insert("status_code".to_string(), status.to_string());
        metadata.insert("user_agent".to_string(), ua.to_string());
        if let Some(r) = field(cols[5]) {
            metadata.insert("referer".to_string(), r.to_string());
        }
        if let Some(v) = cols.get(7).and_then(|v| field(v)) {
            metadata.insert("vhost".to_string(), v.to_string());
        }
        let event = NormalizedEvent {
            timestamp: ts,
            source_ip: ip,
            event_type: match status {
                400..=499 => EventType::Http4xx,
                500..=599 => EventType::Http5xx,
                _ => EventType::HttpRequest,
            },
            source_name: "replay".into(),
            raw_line: String::new(),
            metadata,
        };
        lines += 1;
        let found = [
            path_probe.process(&event),
            scanner.process(&event),
            ua_rotation.process(&event),
        ];
        for s in found.into_iter().flatten() {
            let points = (s.severity as f32 * s.confidence).round() as u32;
            let fam = family(&s.detector_name, &s.reason, ua, points);
            if let Some(f) = fam {
                let e = signals.entry(f).or_default();
                e.0 += 1;
                e.1.insert(s.source_ip.to_string());
            }
            if all || fam.is_some() {
                let _ = writeln!(
                    out,
                    "{}\t{}\t{}\t{}\t{}",
                    ts.timestamp(),
                    s.source_ip,
                    s.detector_name,
                    points,
                    s.reason.replace(['\t', '\n'], " ")
                );
            }
        }
    }
    eprintln!("{lines} requests replayed");
    for (f, (n, sources)) in &signals {
        eprintln!("  {f}: {n} signals from {} sources", sources.len());
    }
}
