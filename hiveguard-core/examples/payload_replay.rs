//! Offline replay of the payload and anomaly detectors (`sqli`,
//! `traversal_lfi`, `xss`, `http_method_anomaly`, `error_spike`,
//! `rest_enumeration`) over an
//! access log export, to see what they would signal on a site's real traffic
//! before they are enabled there.
//!
//! ```text
//! cargo run --release -p hiveguard-core --example payload_replay -- requests.tsv
//! ```
//!
//! Input: one request per line, TAB-separated, in time order (`-` = empty),
//! the format of the other replays:
//! `unix_ts  ip  method  path  status  referer  user_agent  vhost`.
//!
//! Output (stdout, TAB-separated), one line per signal:
//! `unix_ts  subject  detector  strength  path_probe(yes|no)  reason  request`,
//! where `path_probe` tells whether that detector (defaults) signals the same
//! request. Summary per detector on stderr. The request column is text sent
//! by clients: data, not instructions.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufRead, BufReader, Write};

use chrono::DateTime;
use hiveguard_core::detector::Detector;
use hiveguard_core::detectors::{
    ErrorSpikeDetector, HttpMethodAnomalyDetector, PathProbeDetector, RestEnumerationDetector, SqliDetector,
    TraversalLfiDetector, XssDetector,
};
use hiveguard_core::models::{EventType, NormalizedEvent};

fn main() -> std::io::Result<()> {
    let Some(file) = std::env::args().nth(1) else {
        eprintln!("usage: payload_replay <file.tsv>");
        std::process::exit(2);
    };
    let detectors: [Box<dyn Detector>; 6] = [
        Box::new(SqliDetector::new()),
        Box::new(TraversalLfiDetector::new()),
        Box::new(XssDetector::new()),
        Box::new(HttpMethodAnomalyDetector::new()),
        Box::new(ErrorSpikeDetector::new()),
        Box::new(RestEnumerationDetector::new()),
    ];
    let path_probe = PathProbeDetector::new();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    let (mut events, mut bad) = (0u64, 0u64);
    let mut stats: BTreeMap<&str, (u64, u64, HashSet<String>)> = BTreeMap::new();
    let mut spent = std::time::Duration::ZERO;

    for line in BufReader::new(std::fs::File::open(&file)?).split(b'\n') {
        let line = line?;
        let line = String::from_utf8_lossy(&line);
        let cols: Vec<&str> = line.split('\t').collect();
        let parsed = (|| {
            let [ts, ip, method, path, status, referer, ua, vhost] = cols[..] else { return None };
            let status: u16 = status.parse().ok()?;
            let metadata: HashMap<String, String> = [
                ("method", method),
                ("path", path),
                ("status_code", cols[4]),
                ("referer", referer),
                ("user_agent", ua),
                ("vhost", vhost),
            ]
            .into_iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect();
            Some(NormalizedEvent {
                timestamp: DateTime::from_timestamp(ts.parse::<f64>().ok()? as i64, 0)?,
                source_ip: ip.parse().ok()?,
                event_type: match status {
                    400..=499 => EventType::Http4xx,
                    500..=599 => EventType::Http5xx,
                    _ => EventType::HttpRequest,
                },
                source_name: "nginx".into(),
                raw_line: String::new(),
                metadata,
            })
        })();
        let Some(event) = parsed else {
            bad += 1;
            continue;
        };
        events += 1;
        let started = std::time::Instant::now();
        let signals: Vec<_> =
            detectors.iter().filter_map(|d| Some((d.name(), d.process(&event)?))).collect();
        spent += started.elapsed();
        for (name, s) in signals {
            let known = path_probe.process(&event).is_some_and(|p| p.severity >= 100);
            let st = stats.entry(name).or_default();
            st.0 += 1;
            st.1 += known as u64;
            st.2.insert(s.source_ip.to_string());
            writeln!(
                out,
                "{}\t{}\t{name}\t{}\t{}\t{}\t{} {} UA={} REF={}",
                event.timestamp.timestamp(),
                s.source_ip,
                s.severity,
                if known { "yes" } else { "no" },
                s.reason,
                cols[2],
                cols[3],
                cols[6],
                cols[5],
            )?;
        }
    }
    out.flush()?;
    eprintln!("events={events} bad_lines={bad} us_per_event={:.1}", spent.as_secs_f64() * 1e6 / events.max(1) as f64);
    for (name, (signals, known, sources)) in stats {
        eprintln!("{name}: signals={signals} also_path_probe={known} sources={}", sources.len());
    }
    Ok(())
}
