//! "Payload wave" — an under-attack state for exploit payloads arriving from
//! many networks at once. **Never bans by itself.**
//!
//! A payload-carrying request (SQL injection, LFI, template injection, …)
//! already gets its sender banned by `path_probe`, but when the campaign
//! rotates residential proxies every request comes from a new address and
//! the bans never catch up: the payload is answered before each ban lands.
//! What is visible is the *wave*: payload hits from many distinct networks
//! within a few minutes. While the wave lasts this module keeps a flag file
//! (for the web server, e.g. nginx switches on a challenge or refuses query
//! strings on dynamic endpoints), publishes the `payload_wave` attack state
//! (gauge `hiveguard_under_attack{detector="payload_wave"}`) and logs a WARN
//! on every change.
//!
//! Sources are counted per network (`/v4_prefix`, `/v6_prefix`, default /24
//! and /48), so one scanner rotating inside its own /24 is one source. The
//! state switches on when at least `min_sources` distinct networks sent a
//! payload within `window`, and off when fewer than that were seen for
//! `cooldown` after the last moment the condition held.
//!
//! Whitelisted sources ([`SharedWhitelist`], incl. loopback and private
//! ranges) never count: a search-engine crawler following SQL-injection
//! links planted elsewhere, or the operator's own test requests, must not
//! raise the state.

use std::collections::VecDeque;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::Duration;

use chrono::{DateTime, Utc};
use ipnet::IpNet;
use tracing::{error, info, warn};

use crate::detectors::attack_state::{self, AttackState};
use crate::detectors::netkey::subnet_of;
use crate::whitelist::SharedWhitelist;

/// Name of the published attack state (gauge label `detector`).
pub const STATE_NAME: &str = "payload_wave";
/// Default flag file (next to `distributed_crawl`'s `/run/hiveguard/under_attack`).
pub const DEFAULT_FLAG_FILE: &str = "/run/hiveguard/under_attack_payload";
/// Hits remembered at most (bounded memory under a flood).
const MAX_HITS: usize = 10_000;

/// Tunables of [`PayloadWave`].
#[derive(Debug, Clone)]
pub struct PayloadWaveConfig {
    pub min_sources: usize,
    pub window: Duration,
    pub cooldown: Duration,
    pub v4_prefix: u8,
    pub v6_prefix: u8,
    /// `None` = state and gauge only, no file.
    pub flag_file: Option<PathBuf>,
}

impl Default for PayloadWaveConfig {
    fn default() -> Self {
        Self {
            min_sources: 5,
            window: Duration::from_secs(600),
            cooldown: Duration::from_secs(1800),
            v4_prefix: 24,
            v6_prefix: 48,
            flag_file: Some(PathBuf::from(DEFAULT_FLAG_FILE)),
        }
    }
}

#[derive(Debug)]
struct Inner {
    hits: VecDeque<(DateTime<Utc>, IpNet)>,
    on: bool,
    /// Last time `distinct >= min_sources` held.
    last_condition: Option<DateTime<Utc>>,
    last_tick: Option<DateTime<Utc>>,
}

/// Transition reported by [`PayloadWave::record`] / [`PayloadWave::tick`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WaveTransition {
    On { sources: usize },
    Off { sources: usize },
}

/// The wave state machine (see the module documentation).
pub struct PayloadWave {
    cfg: PayloadWaveConfig,
    inner: Mutex<Inner>,
    whitelist: SharedWhitelist,
}

impl std::fmt::Debug for PayloadWave {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PayloadWave").field("cfg", &self.cfg).field("on", &self.is_on()).finish()
    }
}

/// Atomically create `path` (temp file in the same directory, 0644,
/// rename) so a reader never sees a half-written flag.
pub fn write_flag(path: &Path, content: &str) -> std::io::Result<()> {
    use std::io::Write;
    let dir = path.parent().unwrap_or_else(|| Path::new("/"));
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let tmp = dir.join(format!(".{name}.tmp.{}", std::process::id()));
    {
        let mut f = std::fs::File::create(&tmp)?;
        f.write_all(content.as_bytes())?;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    }
    std::fs::rename(&tmp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&tmp);
    })
}

/// Remove `path`; `Ok(false)` when it did not exist.
pub fn remove_flag(path: &Path) -> std::io::Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

impl PayloadWave {
    /// New state machine in the normal state; removes a stale flag file left
    /// by a previous run and publishes the initial state.
    pub fn new(cfg: PayloadWaveConfig) -> Self {
        if let Some(ref p) = cfg.flag_file {
            match remove_flag(p) {
                Ok(true) => info!(flag = %p.display(), "payload_wave: removed stale flag (starting in normal state)"),
                Ok(false) => {}
                Err(e) => warn!(flag = %p.display(), error = %e, "payload_wave: cannot remove stale flag file"),
            }
        }
        attack_state::publish(
            STATE_NAME,
            AttackState { on: false, value: 0, since: Utc::now() },
        );
        Self {
            cfg,
            inner: Mutex::new(Inner {
                hits: VecDeque::new(),
                on: false,
                last_condition: None,
                last_tick: None,
            }),
            whitelist: SharedWhitelist::global().clone(),
        }
    }

    /// Use `whitelist` instead of the daemon-wide [`SharedWhitelist::global`]
    /// (tests).
    pub fn with_whitelist(mut self, whitelist: SharedWhitelist) -> Self {
        self.whitelist = whitelist;
        self
    }

    pub fn config(&self) -> &PayloadWaveConfig {
        &self.cfg
    }

    fn network(&self, ip: IpAddr) -> IpNet {
        subnet_of(ip, self.cfg.v4_prefix, self.cfg.v6_prefix).unwrap_or_else(|| IpNet::from(ip))
    }

    /// A payload hit from `ip` at `ts`; evaluates the state.
    pub fn record(&self, ip: IpAddr, ts: DateTime<Utc>) -> Option<WaveTransition> {
        let local = match ip {
            IpAddr::V4(v4) => v4.is_loopback() || v4.is_private() || v4.is_link_local(),
            IpAddr::V6(v6) => v6.is_loopback() || (v6.segments()[0] & 0xfe00) == 0xfc00,
        };
        if local || self.whitelist.contains(&ip) {
            return None;
        }
        let net = self.network(ip);
        let mut g = self.inner.lock().ok()?;
        if g.hits.len() >= MAX_HITS {
            g.hits.pop_front();
        }
        g.hits.push_back((ts, net));
        let t = self.evaluate(&mut g, ts);
        drop(g);
        self.apply(t);
        t
    }

    /// Time passes (called for every event; evaluates at most once a
    /// second) — lets the state switch off without further hits.
    pub fn tick(&self, now: DateTime<Utc>) -> Option<WaveTransition> {
        let mut g = self.inner.lock().ok()?;
        if g.last_tick.is_some_and(|t| (now - t).num_seconds() < 1) {
            return None;
        }
        g.last_tick = Some(now);
        if !g.on && g.hits.is_empty() {
            return None;
        }
        let t = self.evaluate(&mut g, now);
        drop(g);
        self.apply(t);
        t
    }

    /// Whether the wave state is currently on.
    pub fn is_on(&self) -> bool {
        self.inner.lock().map(|g| g.on).unwrap_or(false)
    }

    fn evaluate(&self, g: &mut Inner, now: DateTime<Utc>) -> Option<WaveTransition> {
        let window = chrono::Duration::from_std(self.cfg.window).unwrap_or(chrono::Duration::zero());
        let cutoff = now - window;
        while g.hits.front().is_some_and(|(t, _)| *t < cutoff) {
            g.hits.pop_front();
        }
        let mut nets: Vec<IpNet> = g.hits.iter().map(|(_, n)| *n).collect();
        nets.sort();
        nets.dedup();
        let sources = nets.len();
        if sources >= self.cfg.min_sources.max(1) {
            g.last_condition = Some(now);
            if !g.on {
                g.on = true;
                return Some(WaveTransition::On { sources });
            }
        } else if g.on {
            let cooldown =
                chrono::Duration::from_std(self.cfg.cooldown).unwrap_or(chrono::Duration::zero());
            if g.last_condition.is_none_or(|t| now - t >= cooldown) {
                g.on = false;
                return Some(WaveTransition::Off { sources });
            }
        }
        attack_state::update_value(STATE_NAME, sources as u64);
        None
    }

    fn apply(&self, t: Option<WaveTransition>) {
        match t {
            Some(WaveTransition::On { sources }) => {
                warn!(
                    sources,
                    min_sources = self.cfg.min_sources,
                    window_secs = self.cfg.window.as_secs(),
                    flag = ?self.cfg.flag_file,
                    "payload_wave: UNDER ATTACK — exploit payloads from many networks (senders are banned individually; flag for the web server set)"
                );
                attack_state::publish(
                    STATE_NAME,
                    AttackState { on: true, value: sources as u64, since: Utc::now() },
                );
                if let Some(ref p) = self.cfg.flag_file {
                    let body = format!(
                        "under_attack payload_wave since={} sources={} window_secs={}\n",
                        Utc::now().to_rfc3339(),
                        sources,
                        self.cfg.window.as_secs()
                    );
                    if let Err(e) = write_flag(p, &body) {
                        error!(flag = %p.display(), error = %e, "payload_wave: cannot write flag file");
                    }
                }
            }
            Some(WaveTransition::Off { sources }) => {
                warn!(sources, "payload_wave: wave over — back to normal state");
                attack_state::publish(
                    STATE_NAME,
                    AttackState { on: false, value: sources as u64, since: Utc::now() },
                );
                if let Some(ref p) = self.cfg.flag_file {
                    if let Err(e) = remove_flag(p) {
                        error!(flag = %p.display(), error = %e, "payload_wave: cannot remove flag file");
                    }
                }
            }
            None => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wave(dir: &Path) -> PayloadWave {
        PayloadWave::new(PayloadWaveConfig {
            min_sources: 3,
            window: Duration::from_secs(600),
            cooldown: Duration::from_secs(900),
            flag_file: Some(dir.join("flag")),
            ..Default::default()
        })
    }

    #[test]
    fn switches_on_for_distinct_networks_and_off_after_cooldown() {
        let dir = tempfile::tempdir().unwrap();
        let w = wave(dir.path());
        let t0 = Utc::now();
        let flag = dir.path().join("flag");
        // Three hosts of one /24 are one source.
        for i in 1..=3 {
            assert!(w.record(format!("100.64.1.{i}").parse().unwrap(), t0).is_none());
        }
        assert!(!flag.exists());
        assert!(w.record("100.64.2.1".parse().unwrap(), t0).is_none());
        assert_eq!(
            w.record("100.64.3.1".parse().unwrap(), t0),
            Some(WaveTransition::On { sources: 3 })
        );
        assert!(flag.exists() && w.is_on());
        // Window expires, but the cooldown keeps it on.
        let t1 = t0 + chrono::Duration::seconds(700);
        assert!(w.tick(t1).is_none());
        assert!(w.is_on());
        let t2 = t0 + chrono::Duration::seconds(901);
        assert!(matches!(w.tick(t2), Some(WaveTransition::Off { .. })));
        assert!(!flag.exists() && !w.is_on());
    }

    #[test]
    fn whitelisted_and_local_sources_do_not_count() {
        let dir = tempfile::tempdir().unwrap();
        let wl = SharedWhitelist::new();
        let mut m = crate::whitelist::WhitelistManager::new();
        m.add("100.64.9.0/24".parse().unwrap());
        wl.publish(&m);
        let w = wave(dir.path()).with_whitelist(wl);
        let t0 = Utc::now();
        for a in ["127.0.0.1", "10.1.2.3", "192.168.1.1", "100.64.9.1", "fd00::1"] {
            assert!(w.record(a.parse().unwrap(), t0).is_none());
        }
        assert!(w.record("100.64.1.1".parse().unwrap(), t0).is_none());
        assert!(w.record("100.64.2.1".parse().unwrap(), t0).is_none());
        assert!(!w.is_on(), "local / whitelisted sources must not add up");
    }

    #[test]
    fn stale_flag_is_removed_on_start() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("flag"), "old").unwrap();
        let _w = wave(dir.path());
        assert!(!dir.path().join("flag").exists());
    }

    #[test]
    fn ipv6_counts_per_48() {
        let dir = tempfile::tempdir().unwrap();
        let w = wave(dir.path());
        let t0 = Utc::now();
        for a in ["2001:db8:1:1::1", "2001:db8:1:2::1", "2001:db8:1:3::1"] {
            assert!(w.record(a.parse().unwrap(), t0).is_none());
        }
        assert!(w.record("2001:db8:2::1".parse().unwrap(), t0).is_none());
        assert!(w.record("2001:db8:3::1".parse().unwrap(), t0).is_some());
    }
}
