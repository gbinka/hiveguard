//! Offline replay of `detector.distributed_scan` over an access log export.
//!
//! ```text
//! cargo run --release -p hiveguard-core --example distributed_scan_replay -- \
//!     requests.tsv [--json-config '{"window_secs": 600}']
//! ```
//!
//! Input: one request per line, TAB-separated, in time order (`-` = empty):
//! `unix_ts  ip  method  path  status  referer  user_agent  vhost`.
//!
//! Output (stdout, TAB-separated): one line per signal
//! `unix_ts  source  level(source|group)  ban_secs  reason`, one line per
//! state transition `unix_ts  STATE  on|off  description`; a summary line on
//! stderr. The whitelist is empty (nothing is exempt but the configured
//! User-Agent / path rules); `evaluate` runs every 5 s of event time.

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Write};

use chrono::{DateTime, Utc};
use hiveguard_core::detector::Detector;
use hiveguard_core::detectors::distributed_scan::{
    DistributedScanConfig, DistributedScanDetector, ScanTransition,
};
use hiveguard_core::models::{Action, EventType, NormalizedEvent};
use hiveguard_core::whitelist::SharedWhitelist;

const EVAL_EVERY_SECS: i64 = 5;

fn usage() -> ! {
    eprintln!("usage: distributed_scan_replay <file.tsv> [--json-config '{{...}}']");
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

fn main() {
    let mut args = std::env::args().skip(1);
    let mut file = None;
    let mut json = None;
    while let Some(a) = args.next() {
        match a.as_str() {
            "--json-config" => json = Some(args.next().unwrap_or_else(|| usage())),
            "-h" | "--help" => usage(),
            _ if file.is_none() => file = Some(a),
            _ => usage(),
        }
    }
    let Some(file) = file else { usage() };
    let cfg: DistributedScanConfig = match json {
        Some(j) => serde_json::from_str(&j).unwrap_or_else(|e| {
            eprintln!("bad --json-config: {e}");
            std::process::exit(2);
        }),
        None => DistributedScanConfig::default(),
    };
    let det = DistributedScanDetector::with_config_and_whitelist(cfg, SharedWhitelist::new())
        .unwrap_or_else(|e| {
            eprintln!("invalid config: {e}");
            std::process::exit(2);
        });
    let reader = BufReader::new(std::fs::File::open(&file).unwrap_or_else(|e| {
        eprintln!("{file}: {e}");
        std::process::exit(1);
    }));

    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let (mut events, mut bad_lines, mut transitions) = (0u64, 0u64, 0u64);
    let mut per_level: HashMap<&'static str, u64> = HashMap::new();
    let mut next_eval: Option<i64> = None;
    let mut last_ts: Option<DateTime<Utc>> = None;

    let evaluate = |now: DateTime<Utc>, out: &mut dyn Write, transitions: &mut u64| {
        let st = det.evaluate(now);
        match st.transition {
            Some(ScanTransition::On { hottest }) => {
                *transitions += 1;
                let _ = writeln!(out, "{}\tSTATE\ton\t{hottest}", now.timestamp());
            }
            Some(ScanTransition::Off { duration_secs }) => {
                *transitions += 1;
                let _ = writeln!(
                    out,
                    "{}\tSTATE\toff\tafter {duration_secs}s",
                    now.timestamp()
                );
            }
            None => {}
        }
    };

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
        // Periodic evaluation in event time, before the event is applied.
        let t = ts.timestamp();
        let due = *next_eval.get_or_insert(t);
        if t >= due {
            evaluate(ts, &mut out, &mut transitions);
            next_eval = Some(t + EVAL_EVERY_SECS);
        }

        let mut metadata = HashMap::new();
        metadata.insert("method".to_string(), cols[2].trim().to_string());
        metadata.insert("path".to_string(), cols[3].trim().to_string());
        metadata.insert("status_code".to_string(), status.to_string());
        metadata.insert(
            "user_agent".to_string(),
            field(cols[6]).unwrap_or("").to_string(),
        );
        metadata.insert(
            "vhost".to_string(),
            field(cols[7]).unwrap_or("").to_string(),
        );
        if let Some(r) = field(cols[5]) {
            metadata.insert("referer".to_string(), r.to_string());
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
        last_ts = Some(ts);
        for s in det.process_multi(&event) {
            let level = if s.reason.starts_with("Scan:") {
                "source"
            } else {
                "group"
            };
            *per_level.entry(level).or_insert(0) += 1;
            let ban = match s.suggested_action {
                Action::Ban(d) => d.as_secs(),
                _ => 0,
            };
            let _ = writeln!(
                out,
                "{}\t{}\t{level}\t{ban}\t{}",
                s.timestamp.timestamp(),
                s.source_ip,
                s.reason
            );
        }
    }
    if let Some(ts) = last_ts {
        evaluate(ts, &mut out, &mut transitions);
    }
    let _ = out.flush();
    let c = det.counters();
    eprintln!(
        "events={events} bad_lines={bad_lines} observations={} signals_source={} signals_group={} suppressed={} keys_turned_hot={} transitions={transitions} pending_retro={} evicted={} referers_unverified={}",
        c.observations,
        per_level.get("source").copied().unwrap_or(0),
        per_level.get("group").copied().unwrap_or(0),
        c.signals_suppressed,
        c.keys_turned_hot,
        c.pending_retro,
        c.evicted,
        c.referers_unverified
    );
}
