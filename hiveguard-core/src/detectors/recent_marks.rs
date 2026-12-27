//! "Once per source and window" memory of weak evidence.
//!
//! The scoring engine adds up every signal inside its window, so a weak mark
//! that one client produces on every request (a broken gallery page, an
//! application using `PUT`) would add up to a ban. Detectors ask
//! [`RecentMarks::first`] and signal a mark only when it is new for the
//! source; *different* marks still add up.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ipnet::IpNet;

/// Marks remembered per source; a source with more has been signalled often
/// enough.
const MAX_MARKS: usize = 32;
/// Entries inspected when a full map has to evict one.
const EVICT_SAMPLE: usize = 64;

/// See the module documentation.
pub struct RecentMarks {
    window: chrono::Duration,
    max_keys: usize,
    /// Per source: mark ids with the time each was signalled (newest last).
    seen: Mutex<HashMap<IpNet, Vec<(u64, DateTime<Utc>)>>>,
}

impl RecentMarks {
    pub fn new(window: Duration, max_keys: usize) -> Self {
        Self {
            window: chrono::Duration::from_std(window).unwrap_or(chrono::Duration::days(365)),
            max_keys: max_keys.max(1),
            seen: Mutex::new(HashMap::new()),
        }
    }

    /// `true` (and remembered) when `source` has not shown `mark` within the
    /// window.
    pub fn first(&self, source: IpNet, mark: u64, now: DateTime<Utc>) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(|e| e.into_inner());
        if !seen.contains_key(&source) && seen.len() >= self.max_keys {
            let last = |m: &Vec<(u64, DateTime<Utc>)>| m.last().map(|(_, t)| *t);
            seen.retain(|_, m| last(m).is_some_and(|t| now - t < self.window));
            // Still full of live sources: free a tenth, so that the scan
            // above does not run for every new one.
            let excess = (seen.len() + 1).saturating_sub(self.max_keys);
            if excess > 0 {
                for _ in 0..(self.max_keys / 10).max(excess) {
                    let oldest =
                        seen.iter().take(EVICT_SAMPLE).min_by_key(|(_, m)| last(m)).map(|(k, _)| *k);
                    let Some(k) = oldest else { break };
                    seen.remove(&k);
                }
            }
        }
        let marks = seen.entry(source).or_default();
        marks.retain(|(_, t)| now - *t < self.window);
        if marks.len() >= MAX_MARKS || marks.iter().any(|(m, _)| *m == mark) {
            return false;
        }
        marks.push((mark, now));
        true
    }

    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn at(s: i64) -> DateTime<Utc> {
        DateTime::from_timestamp(1_800_000_000 + s, 0).unwrap()
    }

    #[test]
    fn once_per_source_mark_and_window() {
        let r = RecentMarks::new(Duration::from_secs(60), 10);
        let (a, b): (IpNet, IpNet) =
            ("203.0.113.1/32".parse().unwrap(), "203.0.113.2/32".parse().unwrap());
        assert!(r.first(a, 1, at(0)));
        assert!(!r.first(a, 1, at(59)), "repeating does not extend the window");
        assert!(r.first(a, 2, at(59)));
        assert!(r.first(b, 1, at(59)));
        assert!(r.first(a, 1, at(60)));
    }

    #[test]
    fn bounded() {
        let r = RecentMarks::new(Duration::from_secs(60), 100);
        for i in 0..1000u32 {
            let ip = std::net::Ipv4Addr::from(0x0a00_0000 + i);
            assert!(r.first(IpNet::from(std::net::IpAddr::V4(ip)), 1, at(0)));
        }
        assert!(r.len() <= 100);
        let a: IpNet = "203.0.113.1/32".parse().unwrap();
        assert_eq!((0..1000).filter(|m| r.first(a, *m, at(1))).count(), MAX_MARKS);
    }
}
