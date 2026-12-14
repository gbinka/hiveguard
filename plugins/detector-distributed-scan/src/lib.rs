#![cfg_attr(test, recursion_limit = "256")]
//! `detector.distributed_scan` — path scans stitched across rotating source
//! addresses with a sequential probability ratio test. Bans single-source
//! scanners and the participants of a stitched `(vhost, User-Agent)` scan,
//! and raises an "under attack" state (flag file, gauge, WARN) while a group
//! or vhost key is hot. Logic: `hiveguard_core::detectors::distributed_scan`.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use chrono::Utc;
use hiveguard_core::detectors::attack_state::{self, AttackState};
use hiveguard_core::detectors::distributed_scan::{
    DistributedScanConfig, DistributedScanDetector, HotKey, ScanCounters, ScanStatus,
    ScanTransition,
};
use hiveguard_core::models::NormalizedEvent;
use hiveguard_core::Detector;
use hiveguard_plugin_api::prelude::*;
use tracing::{error, info, warn};

pub const PLUGIN_ID: &str = "detector.distributed_scan";
pub const PLUGIN_VERSION: &str = "0.1.0";
/// Name under which the state is published (gauge label `detector`).
pub const STATE_NAME: &str = "distributed_scan";
pub const DEFAULT_FLAG_FILE: &str = "/run/hiveguard/under_attack_scan";
const DEFAULT_EVAL_INTERVAL_SECS: u64 = 5;

/// Plugin-only keys; everything else is the core detector's config.
const PLUGIN_KEYS: [&str; 2] = ["flag_file", "eval_interval_secs"];

struct Settings {
    detector: DistributedScanConfig,
    flag_file: Option<PathBuf>,
    eval_interval: Duration,
}

fn settings(cfg: serde_json::Value) -> PluginResult<Settings> {
    let bad = |m: String| PluginError::ConfigValidation(m);
    let mut obj = match cfg {
        serde_json::Value::Object(o) => o,
        serde_json::Value::Null => serde_json::Map::new(),
        _ => return Err(bad("config must be an object".into())),
    };
    let flag_file = match obj.remove(PLUGIN_KEYS[0]) {
        None => Some(PathBuf::from(DEFAULT_FLAG_FILE)),
        Some(serde_json::Value::String(s)) if s.trim().is_empty() => None,
        Some(serde_json::Value::String(s)) => {
            let p = PathBuf::from(s);
            if !p.is_absolute() || p.file_name().is_none() {
                return Err(bad("flag_file must be an absolute file path".into()));
            }
            Some(p)
        }
        Some(_) => return Err(bad("flag_file must be a string".into())),
    };
    let eval_interval = match obj.remove(PLUGIN_KEYS[1]) {
        None => DEFAULT_EVAL_INTERVAL_SECS,
        Some(v) => match v.as_u64() {
            Some(n) if (1..=300).contains(&n) => n,
            _ => {
                return Err(bad(
                    "eval_interval_secs must be an integer in 1..=300".into()
                ))
            }
        },
    };
    let detector: DistributedScanConfig =
        serde_json::from_value(serde_json::Value::Object(obj)).map_err(|e| bad(e.to_string()))?;
    detector.validate().map_err(bad)?;
    Ok(Settings {
        detector,
        flag_file,
        eval_interval: Duration::from_secs(eval_interval),
    })
}

/// Atomically create `path` (temp file in the same directory, chmod 0644,
/// rename) so a reader never sees a half-written flag.
fn write_flag(path: &Path, content: &str) -> std::io::Result<()> {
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

fn remove_flag(path: &Path) -> std::io::Result<bool> {
    match std::fs::remove_file(path) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e),
    }
}

/// Owns the side effects of the state (flag file, gauge, logs).
struct StateSink {
    flag_file: Option<PathBuf>,
    /// `keys_turned_hot` at the last tick (INFO line per new hot key).
    hot_seen: AtomicU64,
    /// `quiet_keys_turned_hot` at the last tick.
    quiet_seen: AtomicU64,
}

impl StateSink {
    fn new(flag_file: Option<PathBuf>) -> Self {
        Self {
            flag_file,
            hot_seen: AtomicU64::new(0),
            quiet_seen: AtomicU64::new(0),
        }
    }

    fn startup(&self) {
        if let Some(ref p) = self.flag_file {
            match remove_flag(p) {
                Ok(true) => {
                    info!(flag = %p.display(), "distributed_scan: removed stale under-attack flag (starting in normal state)")
                }
                Ok(false) => {}
                Err(e) => {
                    warn!(flag = %p.display(), error = %e, "distributed_scan: cannot remove stale flag file")
                }
            }
        }
        attack_state::publish(
            STATE_NAME,
            AttackState {
                on: false,
                value: 0,
                since: Utc::now(),
            },
        );
    }

    fn flag_content(status: &ScanStatus) -> String {
        format!(
            "under_attack since={} alarm_keys={} hot_groups={} hot_vhosts={} participants={}\n",
            Utc::now().to_rfc3339(),
            status.alarm_keys,
            status.hot_groups,
            status.hot_vhosts,
            status.participants
        )
    }

    /// INFO with the counters whenever a key turned hot since the last tick.
    fn log_counters(&self, c: &ScanCounters) {
        let prev = self.hot_seen.swap(c.keys_turned_hot, Ordering::Relaxed);
        if c.keys_turned_hot > prev {
            info!(
                new_hot_keys = c.keys_turned_hot - prev,
                hot_keys = c.hot_keys,
                signals_emitted = c.signals_emitted,
                signals_suppressed = c.signals_suppressed,
                source_signals = c.source_signals,
                group_signals = c.group_signals,
                pending_retro = c.pending_retro,
                tracked_sources = c.tracked_sources,
                tracked_keys = c.tracked_keys,
                evicted = c.evicted,
                referers_unverified = c.referers_unverified,
                "distributed_scan: key turned hot"
            );
        }
    }

    /// INFO when a key turned hot on the slow horizon without raising the
    /// state (so a slow campaign is visible in the journal). `quiet` is
    /// called only then.
    fn log_quiet(&self, c: &ScanCounters, quiet: impl FnOnce() -> Option<HotKey>) {
        let prev = self
            .quiet_seen
            .swap(c.quiet_keys_turned_hot, Ordering::Relaxed);
        if c.quiet_keys_turned_hot > prev {
            match quiet() {
                Some(k) => info!(
                    "distributed_scan: slow distributed scan — key hot, state not raised (state_on_slow=false): {k}"
                ),
                None => info!(
                    "distributed_scan: slow distributed scan — key hot, state not raised (state_on_slow=false)"
                ),
            }
        }
    }

    fn apply(&self, status: &ScanStatus) {
        match &status.transition {
            Some(ScanTransition::On { hottest }) => {
                warn!(
                    hot_groups = status.hot_groups,
                    hot_vhosts = status.hot_vhosts,
                    participants = status.participants,
                    flag = ?self.flag_file,
                    "distributed_scan: UNDER ATTACK — distributed path scan: {hottest}"
                );
                attack_state::publish(
                    STATE_NAME,
                    AttackState {
                        on: true,
                        value: status.participants as u64,
                        since: Utc::now(),
                    },
                );
                if let Some(ref p) = self.flag_file {
                    if let Err(e) = write_flag(p, &Self::flag_content(status)) {
                        error!(flag = %p.display(), error = %e, "distributed_scan: cannot write under-attack flag file");
                    }
                }
            }
            Some(ScanTransition::Off { duration_secs }) => {
                warn!(
                    duration_secs,
                    "distributed_scan: attack over — no hot scan key, back to normal state"
                );
                attack_state::publish(
                    STATE_NAME,
                    AttackState {
                        on: false,
                        value: 0,
                        since: Utc::now(),
                    },
                );
                if let Some(ref p) = self.flag_file {
                    if let Err(e) = remove_flag(p) {
                        error!(flag = %p.display(), error = %e, "distributed_scan: cannot remove under-attack flag file");
                    }
                }
            }
            None => {
                attack_state::update_value(STATE_NAME, status.participants as u64);
                // Re-assert the flag if something removed it while on.
                if status.under_attack {
                    if let Some(ref p) = self.flag_file {
                        if !p.exists() {
                            let _ = write_flag(p, &Self::flag_content(status));
                        }
                    }
                }
            }
        }
    }

    fn shutdown(&self) {
        if let Some(ref p) = self.flag_file {
            let _ = remove_flag(p);
        }
        attack_state::clear(STATE_NAME);
    }
}

pub struct DistributedScanPlugin {
    manifest: PluginManifest,
    detector: Arc<DistributedScanDetector>,
    sink: Arc<StateSink>,
    eval_interval: Duration,
}

impl DistributedScanPlugin {
    pub fn manifest_fn() -> PluginManifest {
        PluginManifest {
            id: PLUGIN_ID,
            version: PLUGIN_VERSION,
            description: "Distributed path scan detector: sequential test over single sources and stitched (vhost, User-Agent) sessions; bans participants, under-attack flag + gauge.",
            kind: PluginKind::Detector,
            author: "HiveGuard",
            docs_url: Some("https://github.com/anthropics/hiveguard/blob/main/plugins/detector-distributed-scan/README.md"),
        }
    }

    pub fn create(
        ctx: PluginContext,
        cfg: serde_json::Value,
    ) -> BoxFuture<'static, PluginResult<Box<dyn DetectorPlugin>>> {
        Box::pin(async move {
            let s = settings(cfg)?;
            let detector =
                DistributedScanDetector::new(s.detector).map_err(PluginError::ConfigValidation)?;
            let plugin = DistributedScanPlugin {
                manifest: Self::manifest_fn(),
                detector: Arc::new(detector),
                sink: Arc::new(StateSink::new(s.flag_file)),
                eval_interval: s.eval_interval,
            };
            plugin.sink.startup();
            plugin.spawn_ticker(ctx.shutdown.clone());
            Ok(Box::new(plugin) as Box<dyn DetectorPlugin>)
        })
    }

    fn spawn_ticker(&self, shutdown: CancellationToken) {
        let detector = self.detector.clone();
        let sink = self.sink.clone();
        let every = self.eval_interval;
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(every);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tokio::select! {
                    _ = shutdown.cancelled() => {
                        sink.shutdown();
                        break;
                    }
                    _ = tick.tick() => {
                        let now = Utc::now();
                        let status = detector.evaluate(now);
                        let counters = detector.counters();
                        sink.log_counters(&counters);
                        sink.log_quiet(&counters, || detector.hottest_quiet_key(now));
                        sink.apply(&status);
                    }
                }
            }
        });
    }
}

#[async_trait]
impl Plugin for DistributedScanPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    async fn init(&mut self, cfg: serde_json::Value) -> PluginResult<()> {
        let s = settings(cfg)?;
        self.detector = Arc::new(
            DistributedScanDetector::new(s.detector).map_err(PluginError::ConfigValidation)?,
        );
        self.sink = Arc::new(StateSink::new(s.flag_file));
        self.eval_interval = s.eval_interval;
        Ok(())
    }

    async fn shutdown(&mut self) -> PluginResult<()> {
        self.sink.shutdown();
        Ok(())
    }
}

impl DetectorPlugin for DistributedScanPlugin {
    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        self.detector.process(event)
    }

    fn process_multi(&self, event: &NormalizedEvent) -> Vec<DetectionSignal> {
        self.detector.process_multi(event)
    }
}

inventory::submit! {
    PluginDescriptor {
        id: PLUGIN_ID,
        kind: PluginKind::Detector,
        api_version: API_VERSION,
        manifest: DistributedScanPlugin::manifest_fn,
        config_schema: include_str!("../schema.json"),
        factory: PluginFactory::Detector(DistributedScanPlugin::create),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    use hiveguard_core::detectors::distributed_scan::{HotKey, ScanLevel};
    use hiveguard_core::models::EventType;
    use hiveguard_plugin_api::context::parking_lot_compat::RegistryHandle;
    use hiveguard_plugin_api::secrets::SecretResolver;
    use hiveguard_plugin_api::validate_against_schema;

    const SCHEMA: &str = include_str!("../schema.json");

    fn test_ctx(token: CancellationToken) -> PluginContext {
        PluginContext::new(
            PLUGIN_ID.to_string(),
            std::env::temp_dir(),
            Arc::new(SecretResolver::new()),
            PluginMetrics {
                registry: Arc::new(RegistryHandle::default()),
                plugin_id: PLUGIN_ID.to_string(),
            },
            token,
        )
    }

    /// Config used by tests that create the plugin: no flag file outside a
    /// tempdir.
    fn no_flag(mut cfg: serde_json::Value) -> serde_json::Value {
        cfg.as_object_mut()
            .unwrap()
            .entry("flag_file")
            .or_insert(serde_json::json!(""));
        cfg
    }

    fn probe(i: u32, t: chrono::DateTime<Utc>) -> NormalizedEvent {
        let mut metadata = HashMap::new();
        metadata.insert("method".to_string(), "GET".to_string());
        metadata.insert("path".to_string(), format!("/backup-{i}.zip"));
        metadata.insert("status_code".to_string(), "404".to_string());
        metadata.insert(
            "user_agent".to_string(),
            "Mozilla/5.0 (X11; Linux x86_64)".to_string(),
        );
        metadata.insert("vhost".to_string(), "shop.example.org".to_string());
        NormalizedEvent {
            timestamp: t,
            source_ip: format!("100.{}.{}.7", 64 + i / 256, i % 256)
                .parse()
                .unwrap(),
            event_type: EventType::Http4xx,
            source_name: "nginx".into(),
            raw_line: String::new(),
            metadata,
        }
    }

    fn full_config() -> serde_json::Value {
        serde_json::json!({
            "window_secs": 600,
            "slow_window_secs": 21600,
            "hot_secs": 3600,
            "dead_statuses": [400, 403, 404, 405, 444],
            "p_dead_benign": 0.15,
            "p_dead_scan": 0.75,
            "false_positive_rate": 0.0001,
            "miss_rate": 0.05,
            "source_min_paths": 6,
            "group_min_sources": 4,
            "group_min_networks": 3,
            "group_min_paths": 5,
            "vhost_min_sources": 8,
            "vhost_min_networks": 6,
            "vhost_min_paths": 10,
            "participant_min_paths": 2,
            "ban_duration_secs": 86400,
            "participant_ban_secs": 3600,
            "max_signals_per_hour": 600,
            "max_total_signals_per_hour": 3000,
            "retro_batch": 20,
            "max_retro_bans": 500,
            "ignore_user_agents": ["Googlebot"],
            "extra_ignore_user_agents": ["site-monitor"],
            "ignore_user_agents_asns": [15169],
            "ignore_user_agents_unverified": false,
            "ignore_declared_bots": true,
            "declared_bot_min_networks": 10,
            "ignore_extensions": [".css", ".js"],
            "extra_ignore_extensions": [".webp"],
            "ignore_paths": ["/robots.txt"],
            "extra_ignore_paths": ["/healthz"],
            "trust_same_site_referer": true,
            "live_memory_secs": 604800,
            "max_live_paths": 400000,
            "ipv6_prefix": 64,
            "max_sources": 100000,
            "max_keys": 20000,
            "max_sources_per_key": 2048,
            "state_on_slow": false,
            "flag_file": "",
            "eval_interval_secs": 5
        })
    }

    #[test]
    fn manifest_has_correct_id_and_kind() {
        let m = DistributedScanPlugin::manifest_fn();
        assert_eq!(m.id, PLUGIN_ID);
        assert_eq!(m.kind, PluginKind::Detector);
    }

    #[test]
    fn default_config_loads() {
        let s = settings(serde_json::json!({})).unwrap();
        assert_eq!(s.detector, DistributedScanConfig::default());
        assert_eq!(s.flag_file, Some(PathBuf::from(DEFAULT_FLAG_FILE)));
        assert_eq!(s.eval_interval, Duration::from_secs(5));
        assert!(settings(serde_json::Value::Null).is_ok());
        validate_against_schema(SCHEMA, &serde_json::json!({})).unwrap();
        // Conservative mode is a valid setting.
        let zero = serde_json::json!({"participant_ban_secs": 0});
        validate_against_schema(SCHEMA, &zero).unwrap();
        assert_eq!(settings(zero).unwrap().detector.participant_ban_secs, 0);
    }

    #[tokio::test]
    async fn factory_accepts_defaults_and_full_config() {
        let token = CancellationToken::new();
        assert!(DistributedScanPlugin::create(
            test_ctx(token.clone()),
            no_flag(serde_json::json!({}))
        )
        .await
        .is_ok());
        validate_against_schema(SCHEMA, &full_config()).unwrap();
        let s = settings(full_config()).unwrap();
        assert_eq!(s.flag_file, None);
        assert_eq!(s.detector.extra_ignore_paths, vec!["/healthz".to_string()]);
        assert!(
            DistributedScanPlugin::create(test_ctx(token.clone()), full_config())
                .await
                .is_ok()
        );
        token.cancel();
    }

    #[test]
    fn schema_lists_exactly_the_config_keys() {
        let v: serde_json::Value = serde_json::from_str(SCHEMA).unwrap();
        assert_eq!(v["additionalProperties"], serde_json::json!(false));
        let props = v["properties"].as_object().unwrap();
        let full = full_config();
        let keys = full.as_object().unwrap();
        assert_eq!(props.len(), keys.len());
        for k in keys.keys() {
            assert!(props.contains_key(k), "schema lacks {k}");
        }
    }

    #[test]
    fn unknown_key_is_rejected_by_schema_and_plugin() {
        let cfg = serde_json::json!({"window_secs": 600, "unknown_key": 1});
        assert!(validate_against_schema(SCHEMA, &cfg).is_err());
        assert!(settings(cfg).is_err());
    }

    #[test]
    fn every_validation_error_is_reported() {
        for bad in [
            serde_json::json!({"p_dead_benign": 0.8}),
            serde_json::json!({"p_dead_benign": 0.0}),
            serde_json::json!({"p_dead_scan": 1.0}),
            serde_json::json!({"false_positive_rate": 0}),
            serde_json::json!({"false_positive_rate": 1.0}),
            serde_json::json!({"miss_rate": 0}),
            serde_json::json!({"miss_rate": 1.2}),
            serde_json::json!({"slow_window_secs": 300}),
            serde_json::json!({"window_secs": 600, "slow_window_secs": 600}),
            serde_json::json!({"dead_statuses": [404, 302]}),
            serde_json::json!({"dead_statuses": []}),
            serde_json::json!({"ipv6_prefix": 32}),
            serde_json::json!({"participant_min_paths": 0}),
            serde_json::json!({"participant_min_paths": 17}),
            serde_json::json!({"source_min_paths": 65}),
            serde_json::json!({"group_min_sources": 5000}),
            serde_json::json!({"retro_batch": 0}),
            serde_json::json!({"ban_duration_secs": 0}),
            serde_json::json!({"window_secs": "abc"}),
            serde_json::json!({"window_secs": -1}),
            serde_json::json!({"ignore_declared_bots": "yes"}),
            serde_json::json!({"state_on_slow": 1}),
            serde_json::json!({"ignore_user_agents_asns": ["AS15169"]}),
            serde_json::json!({"flag_file": "relative/flag"}),
            serde_json::json!({"flag_file": 7}),
            serde_json::json!({"eval_interval_secs": 0}),
            serde_json::json!({"eval_interval_secs": 301}),
        ] {
            assert!(settings(bad.clone()).is_err(), "plugin must reject {bad}");
            assert!(
                validate_against_schema(SCHEMA, &bad).is_err() || {
                    // Relations / gaps the schema cannot express are left to
                    // the plugin (ipv6_prefix: 0 or 48..=128).
                    let rel = [
                        "p_dead_benign",
                        "slow_window_secs",
                        "group_min_sources",
                        "ipv6_prefix",
                    ];
                    rel.iter().any(|k| bad.get(*k).is_some())
                },
                "schema must reject {bad}"
            );
        }
    }

    #[tokio::test]
    async fn factory_rejects_bad_config() {
        let p = DistributedScanPlugin::create(
            test_ctx(CancellationToken::new()),
            serde_json::json!({"p_dead_benign": 0.9, "flag_file": ""}),
        )
        .await;
        assert!(p.is_err());
    }

    fn on_status() -> ScanStatus {
        ScanStatus {
            under_attack: true,
            hot_groups: 1,
            hot_vhosts: 1,
            alarm_keys: 2,
            participants: 7,
            transition: Some(ScanTransition::On {
                hottest: HotKey {
                    level: ScanLevel::Group,
                    vhost: "shop.example.org".into(),
                    user_agent: "Mozilla/5.0".into(),
                    sources: 6,
                    networks: 6,
                    paths: 6,
                    participants: 7,
                    horizon_secs: 600,
                    samples: vec!["/a.zip".into()],
                },
            }),
        }
    }

    #[test]
    fn flag_file_written_on_on_removed_on_off_and_stale_flag_removed() {
        let dir = tempfile::tempdir().unwrap();
        let flag = dir.path().join("under_attack_scan");
        std::fs::write(&flag, "stale").unwrap();
        let sink = StateSink::new(Some(flag.clone()));

        sink.startup();
        assert!(!flag.exists(), "stale flag removed on startup");

        sink.apply(&on_status());
        assert!(flag.exists());
        let body = std::fs::read_to_string(&flag).unwrap();
        assert!(body.contains("alarm_keys=2") && body.contains("participants=7"));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&flag).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o644);
        }
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            1,
            "no temp files"
        );

        // Re-asserted while on if removed externally.
        std::fs::remove_file(&flag).unwrap();
        let mut still = on_status();
        still.transition = None;
        sink.apply(&still);
        assert!(flag.exists());

        sink.apply(&ScanStatus {
            under_attack: false,
            hot_groups: 0,
            hot_vhosts: 0,
            alarm_keys: 0,
            participants: 0,
            transition: Some(ScanTransition::Off { duration_secs: 60 }),
        });
        assert!(!flag.exists());
        sink.shutdown();
    }

    #[test]
    fn quiet_key_line_only_when_a_quiet_key_appeared() {
        let sink = StateSink::new(None);
        let mut c = ScanCounters::default();
        let mut calls = 0;
        sink.log_quiet(&c, || {
            calls += 1;
            None
        });
        c.quiet_keys_turned_hot = 1;
        for _ in 0..3 {
            sink.log_quiet(&c, || {
                calls += 1;
                None
            });
        }
        assert_eq!(calls, 1);
    }

    #[tokio::test]
    async fn plugin_startup_removes_stale_flag_and_ticker_raises_it() {
        let dir = tempfile::tempdir().unwrap();
        let flag = dir.path().join("scan");
        std::fs::write(&flag, "stale").unwrap();
        let token = CancellationToken::new();
        let p = DistributedScanPlugin::create(
            test_ctx(token.clone()),
            serde_json::json!({
                "flag_file": flag.to_string_lossy(),
                "eval_interval_secs": 1
            }),
        )
        .await
        .unwrap();
        assert!(!flag.exists(), "stale flag removed at start");
        let now = Utc::now();
        for i in 0..8 {
            p.process_multi(&probe(i, now + chrono::Duration::seconds(i as i64)));
        }
        for _ in 0..30 {
            if flag.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(
            flag.exists(),
            "flag written by the ticker while the group is hot"
        );
        token.cancel();
        for _ in 0..30 {
            if !flag.exists() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(!flag.exists(), "flag removed on shutdown");
    }

    #[tokio::test]
    async fn process_multi_forwards_retro_signals() {
        let token = CancellationToken::new();
        let p = DistributedScanPlugin::create(
            test_ctx(token.clone()),
            no_flag(serde_json::json!({"retro_batch": 100, "participant_ban_secs": 900})),
        )
        .await
        .unwrap();
        let t0 = Utc::now();
        let mut banned = std::collections::HashSet::new();
        let mut per_event = Vec::new();
        for i in 0..8 {
            let out = p.process_multi(&probe(i, t0 + chrono::Duration::seconds(i as i64)));
            per_event.push(out.len());
            for s in out {
                assert_eq!(s.detector_name, "distributed_scan");
                assert_eq!(s.source_ip.prefix_len(), 32);
                assert!(matches!(
                    s.suggested_action,
                    hiveguard_core::models::Action::Ban(d) if d.as_secs() == 900
                ));
                banned.insert(s.source_ip);
            }
        }
        // Trigger at the 6th probe, the 5 earlier participants on the 7th.
        assert_eq!(per_event, vec![0, 0, 0, 0, 0, 1, 6, 1]);
        assert_eq!(banned.len(), 8);
        token.cancel();
    }
}
