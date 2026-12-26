//! Offline replay of `detector.ua_rotation` over an access log export.
//!
//! ```text
//! cargo run --release -p hiveguard-core --example ua_rotation_replay -- \
//!     requests.tsv [--json-config '{"window_secs": 1800}'] [--whitelist cidrs.txt]
//! ```
//!
//! Input: one request per line, TAB-separated, in time order (`-` = empty),
//! the format of `distributed_scan_replay`:
//! `unix_ts  ip  method  path  status  referer  user_agent  vhost`.
//!
//! Output (stdout, TAB-separated), one line per signal:
//! `unix_ts  subject  ban_secs  whitelisted(yes|no)  reason`; a summary line
//! on stderr. `--whitelist` takes one address / CIDR per line and marks
//! signals the scoring engine would drop (overlap with the whitelist).

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};

use chrono::{DateTime, Utc};
use hiveguard_core::detector::Detector;
use hiveguard_core::detectors::ua_rotation::{UaRotationConfig, UaRotationDetector};
use hiveguard_core::models::{Action, EventType, NormalizedEvent};
use ipnet::IpNet;

fn usage() -> ! {
    eprintln!("usage: ua_rotation_replay <file.tsv> [--json-config '{{...}}'] [--whitelist cidrs.txt]");
    std::process::exit(2);
}

fn field(s: &str) -> Option<&str> {
    let s = s.trim();
    if s.is_empty() || s == "-" {
        None
    } else {
        Some(s)
    }
}

fn parse_ts(s: &str) -> Option<DateTime<Utc>> {
    let v: f64 = s.trim().parse().ok()?;
    let secs = v.floor() as i64;
    let nanos = ((v - v.floor()) * 1e9) as u32;
    DateTime::from_timestamp(secs, nanos)
}

fn overlaps(a: &IpNet, b: &IpNet) -> bool {
    a.contains(&b.network()) || b.contains(&a.network())
}

fn main() {
    let mut args = std::env::args().skip(1);
    let (mut file, mut json, mut wl_file) = (None, None, None);
    while let Some(a) = args.next() {
        match a.as_str() {
            "--json-config" => json = Some(args.next().unwrap_or_else(|| usage())),
            "--whitelist" => wl_file = Some(args.next().unwrap_or_else(|| usage())),
            "-h" | "--help" => usage(),
            _ if file.is_none() => file = Some(a),
            _ => usage(),
        }
    }
    let Some(file) = file else { usage() };
    let cfg: UaRotationConfig = match json {
        Some(j) => serde_json::from_str(&j).unwrap_or_else(|e| {
            eprintln!("bad --json-config: {e}");
            std::process::exit(2);
        }),
        None => UaRotationConfig::default(),
    };
    let det = UaRotationDetector::with_config(cfg).unwrap_or_else(|e| {
        eprintln!("invalid config: {e}");
        std::process::exit(2);
    });
    let whitelist: Vec<IpNet> = wl_file
        .map(|f| {
            std::fs::read_to_string(&f)
                .unwrap_or_else(|e| {
                    eprintln!("{f}: {e}");
                    std::process::exit(1);
                })
                .lines()
                .filter_map(|l| {
                    let l = l.trim();
                    if l.is_empty() || l.starts_with('#') {
                        return None;
                    }
                    l.parse::<IpNet>()
                        .ok()
                        .or_else(|| l.parse::<std::net::IpAddr>().ok().map(IpNet::from))
                })
                .collect()
        })
        .unwrap_or_default();

    let reader = BufReader::new(std::fs::File::open(&file).unwrap_or_else(|e| {
        eprintln!("{file}: {e}");
        std::process::exit(1);
    }));
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let (mut events, mut bad_lines, mut signals, mut dropped) = (0u64, 0u64, 0u64, 0u64);
    let mut per_subject: HashMap<IpNet, u64> = HashMap::new();
    let started = std::time::Instant::now();

    for line in reader.lines() {
        let Ok(line) = line else {
            bad_lines += 1;
            continue;
        };
        let cols: Vec<&str> = line.split('\t').collect();
        if cols.len() < 8 {
            bad_lines += 1;
            continue;
        }
        let (Some(ts), Ok(ip)) = (parse_ts(cols[0]), cols[1].trim().parse()) else {
            bad_lines += 1;
            continue;
        };
        let Ok(status) = cols[4].trim().parse::<u16>() else {
            bad_lines += 1;
            continue;
        };
        let mut metadata = HashMap::new();
        metadata.insert("method".to_string(), cols[2].trim().to_string());
        metadata.insert("path".to_string(), cols[3].trim().to_string());
        metadata.insert("status_code".to_string(), status.to_string());
        metadata.insert("user_agent".to_string(), field(cols[6]).unwrap_or("").to_string());
        if let Some(r) = field(cols[5]) {
            metadata.insert("referer".to_string(), r.to_string());
        }
        if let Some(v) = field(cols[7]) {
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
            source_name: "nginx".into(),
            raw_line: String::new(),
            metadata,
        };
        events += 1;
        if let Some(s) = det.process(&event) {
            let wl = whitelist.iter().any(|w| overlaps(w, &s.source_ip));
            if wl {
                dropped += 1;
            } else {
                signals += 1;
                *per_subject.entry(s.source_ip).or_insert(0) += 1;
            }
            let ban = match s.suggested_action {
                Action::Ban(d) => d.as_secs(),
                _ => 0,
            };
            let _ = writeln!(
                out,
                "{}\t{}\t{ban}\t{}\t{}",
                s.timestamp.timestamp(),
                s.source_ip,
                if wl { "yes" } else { "no" },
                s.reason
            );
        }
    }
    let _ = out.flush();
    let (a, n) = det.key_counts();
    eprintln!(
        "events={events} bad_lines={bad_lines} signals={signals} whitelisted_dropped={dropped} subjects={} keys_address={a} keys_subnet={n} evictions={} elapsed_ms={}",
        per_subject.len(),
        det.stats.evictions.load(std::sync::atomic::Ordering::Relaxed),
        started.elapsed().as_millis()
    );
}
