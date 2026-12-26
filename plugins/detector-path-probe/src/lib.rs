use std::time::Duration;

use chrono::Utc;
use hiveguard_core::Detector;
use hiveguard_core::detectors::netkey::validate_ipv6_prefix;
use hiveguard_core::detectors::path_probe::{
    default_exact_paths, default_probe_paths, default_query_patterns, default_segment_paths,
    default_soft_paths, default_soft_query_patterns, default_upload_script_dirs,
    DEFAULT_QUERY_BAN_SECS, DEFAULT_SOFT_BAN_SECS, DEFAULT_SOFT_WINDOW_SECS,
};
use hiveguard_core::detectors::payload_wave::{PayloadWave, PayloadWaveConfig, DEFAULT_FLAG_FILE};
use hiveguard_core::detectors::PathProbeDetector;
use hiveguard_core::models::EventType;
use hiveguard_plugin_api::prelude::*;
use serde::Deserialize;

pub const PLUGIN_ID: &str = "detector.path_probe";
pub const PLUGIN_VERSION: &str = "0.1.0";

#[derive(Debug, Deserialize, Default)]
struct Config {
    paths: Option<Vec<String>>,
    ban_duration_secs: Option<u64>,
    /// Ban for a `query_patterns` match (default 6 h, never longer than
    /// `ban_duration_secs` unless set explicitly).
    query_ban_duration_secs: Option<u64>,
    /// Segment patterns anywhere in the path (default list; `[]` = off).
    segment_paths: Option<Vec<String>>,
    /// Query substrings after ≤ 2 percent-decodes (default list; `[]` = off).
    query_patterns: Option<Vec<String>>,
    /// Exact paths (default MCP/LLM recon list; `[]` = off).
    exact_paths: Option<Vec<String>>,
    /// IPv6 ban prefix (default 128 = per address).
    ipv6_prefix: Option<u8>,
    /// Appended to `paths` (or to the defaults when `paths` is unset).
    #[serde(default)]
    extra_paths: Vec<String>,
    /// Appended to `segment_paths` (or to the defaults).
    #[serde(default)]
    extra_segment_paths: Vec<String>,
    /// Appended to `query_patterns` (or to the defaults).
    #[serde(default)]
    extra_query_patterns: Vec<String>,
    /// Appended to `exact_paths` (or to the defaults).
    #[serde(default)]
    extra_exact_paths: Vec<String>,
    /// Directories where a script request is a probe (default list; `[]` = off).
    upload_script_dirs: Option<Vec<String>>,
    /// Flag `..` climbing above the root (default true).
    detect_traversal: Option<bool>,
    /// Match payloads inside decoded base64 tokens (default true).
    inspect_base64: Option<bool>,
    /// Match payloads in a non-URL Referer (default true).
    inspect_referer: Option<bool>,
    /// Built-in marks of agentic tooling: control requests, brand tokens,
    /// open-proxy probes (default on).
    agent_marks: Option<bool>,
    /// Count account enumeration per enumerated value (default on).
    user_enumeration: Option<bool>,
    /// Soft reconnaissance exact paths (default list; `[]` = off).
    soft_paths: Option<Vec<String>>,
    #[serde(default)]
    extra_soft_paths: Vec<String>,
    /// Soft query substrings on `&` + decoded query (default list; `[]` = off).
    soft_query_patterns: Option<Vec<String>>,
    #[serde(default)]
    extra_soft_query_patterns: Vec<String>,
    soft_window_secs: Option<u64>,
    soft_ban_duration_secs: Option<u64>,
    /// Under-attack state for payload waves (absent = off).
    payload_wave: Option<WaveConfig>,
}

#[derive(Debug, Deserialize, Default)]
struct WaveConfig {
    min_sources: Option<usize>,
    window_secs: Option<u64>,
    cooldown_secs: Option<u64>,
    v4_prefix: Option<u8>,
    v6_prefix: Option<u8>,
    /// Absolute path; `""` = no file (gauge and log only).
    flag_file: Option<String>,
}

fn wave_config(w: &WaveConfig) -> Result<PayloadWaveConfig, String> {
    let d = PayloadWaveConfig::default();
    let flag_file = match w.flag_file.as_deref() {
        None => Some(std::path::PathBuf::from(DEFAULT_FLAG_FILE)),
        Some(s) if s.trim().is_empty() => None,
        Some(s) => {
            let p = std::path::PathBuf::from(s);
            if !p.is_absolute() || p.file_name().is_none() {
                return Err("payload_wave.flag_file must be an absolute file path".into());
            }
            Some(p)
        }
    };
    let v6 = w.v6_prefix.unwrap_or(d.v6_prefix);
    validate_ipv6_prefix("payload_wave.v6_prefix", v6)?;
    Ok(PayloadWaveConfig {
        min_sources: w.min_sources.unwrap_or(d.min_sources).max(1),
        window: w.window_secs.map(Duration::from_secs).unwrap_or(d.window),
        cooldown: w.cooldown_secs.map(Duration::from_secs).unwrap_or(d.cooldown),
        v4_prefix: w.v4_prefix.unwrap_or(d.v4_prefix).min(32),
        v6_prefix: v6,
        flag_file,
    })
}

pub struct PathProbePlugin {
    manifest: PluginManifest,
    detector: PathProbeDetector,
}

impl PathProbePlugin {
    pub fn manifest_fn() -> PluginManifest {
        PluginManifest {
            id: PLUGIN_ID,
            version: PLUGIN_VERSION,
            description: "HTTP path probe detector.",
            kind: PluginKind::Detector,
            author: "HiveGuard",
            docs_url: Some("https://github.com/anthropics/hiveguard/blob/main/plugins/detector-path-probe/README.md"),
        }
    }

    pub fn create(
        ctx: PluginContext,
        cfg: serde_json::Value,
    ) -> BoxFuture<'static, PluginResult<Box<dyn DetectorPlugin>>> {
        Box::pin(async move {
            let mut plugin = PathProbePlugin {
                manifest: Self::manifest_fn(),
                detector: PathProbeDetector::new(),
            };
            <PathProbePlugin as Plugin>::init(&mut plugin, cfg).await?;
            let _ = ctx;
            Ok(Box::new(plugin) as Box<dyn DetectorPlugin>)
        })
    }

    fn from_config(cfg: Config) -> PathProbeDetector {
        // A configured list replaces the defaults; `extra_*` always extends
        // whatever list is in effect, so operators can add patterns without
        // copying (and later missing updates of) the built-in lists.
        let extend = |mut base: Vec<String>, extra: Vec<String>| {
            for e in extra {
                if !base.contains(&e) {
                    base.push(e);
                }
            }
            base
        };
        let paths = extend(
            cfg.paths.unwrap_or_else(default_probe_paths),
            cfg.extra_paths,
        );
        let ban_secs = cfg.ban_duration_secs.unwrap_or(259_200);
        let query_ban_secs = cfg
            .query_ban_duration_secs
            .unwrap_or(DEFAULT_QUERY_BAN_SECS.min(ban_secs));
        PathProbeDetector::with_config(paths, Duration::from_secs(ban_secs))
            .with_query_ban_duration(Duration::from_secs(query_ban_secs))
            .with_extended_matching(
                extend(
                    cfg.segment_paths.unwrap_or_else(default_segment_paths),
                    cfg.extra_segment_paths,
                ),
                extend(
                    cfg.query_patterns.unwrap_or_else(default_query_patterns),
                    cfg.extra_query_patterns,
                ),
                extend(
                    cfg.exact_paths.unwrap_or_else(default_exact_paths),
                    cfg.extra_exact_paths,
                ),
            )
            .with_upload_script_dirs(
                cfg.upload_script_dirs.unwrap_or_else(default_upload_script_dirs),
            )
            .with_traversal_detection(cfg.detect_traversal.unwrap_or(true))
            .with_base64_inspection(cfg.inspect_base64.unwrap_or(true))
            .with_referer_inspection(cfg.inspect_referer.unwrap_or(true))
            .with_agent_marks(cfg.agent_marks.unwrap_or(true))
            .with_user_enumeration(cfg.user_enumeration.unwrap_or(true))
            .with_soft_tier(
                extend(
                    cfg.soft_paths.unwrap_or_else(default_soft_paths),
                    cfg.extra_soft_paths,
                ),
                extend(
                    cfg.soft_query_patterns.unwrap_or_else(default_soft_query_patterns),
                    cfg.extra_soft_query_patterns,
                ),
                Duration::from_secs(cfg.soft_window_secs.unwrap_or(DEFAULT_SOFT_WINDOW_SECS)),
                Duration::from_secs(cfg.soft_ban_duration_secs.unwrap_or(DEFAULT_SOFT_BAN_SECS)),
            )
            .with_payload_wave(
                cfg.payload_wave
                    .as_ref()
                    .map(|w| PayloadWave::new(wave_config(w).expect("validated in init"))),
            )
            .with_ipv6_prefix(cfg.ipv6_prefix.unwrap_or(128))
    }
}

#[async_trait]
impl Plugin for PathProbePlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    async fn init(&mut self, cfg: serde_json::Value) -> PluginResult<()> {
        let cfg: Config = serde_json::from_value(cfg)
            .map_err(|e| PluginError::ConfigValidation(e.to_string()))?;
        validate_ipv6_prefix("ipv6_prefix", cfg.ipv6_prefix.unwrap_or(128))
            .map_err(PluginError::ConfigValidation)?;
        if let Some(w) = &cfg.payload_wave {
            wave_config(w).map_err(PluginError::ConfigValidation)?;
        }
        self.detector = Self::from_config(cfg);
        Ok(())
    }
}

impl DetectorPlugin for PathProbePlugin {
    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        self.detector.process(event)
    }
}

inventory::submit! {
    PluginDescriptor {
        id: PLUGIN_ID,
        kind: PluginKind::Detector,
        api_version: API_VERSION,
        manifest: PathProbePlugin::manifest_fn,
        config_schema: include_str!("../schema.json"),
        factory: PluginFactory::Detector(PathProbePlugin::create),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Arc;

    use hiveguard_core::models::Action;
    use hiveguard_plugin_api::context::parking_lot_compat::RegistryHandle;
    use hiveguard_plugin_api::secrets::SecretResolver;
    use hiveguard_plugin_api::validate_against_schema;

    fn test_ctx() -> PluginContext {
        PluginContext::new(
            PLUGIN_ID.to_string(),
            std::env::temp_dir(),
            Arc::new(SecretResolver::new()),
            PluginMetrics {
                registry: Arc::new(RegistryHandle::default()),
                plugin_id: PLUGIN_ID.to_string(),
            },
            CancellationToken::new(),
        )
    }

    fn unrelated_event() -> NormalizedEvent {
        NormalizedEvent {
            timestamp: Utc::now(),
            source_ip: "10.0.0.1".parse().unwrap(),
            event_type: EventType::AuthSuccess,
            source_name: "ssh".into(),
            raw_line: "ok".into(),
            metadata: HashMap::new(),
        }
    }

    fn path_probe_event(ip: &str, path: &str) -> NormalizedEvent {
        let mut metadata = HashMap::new();
        metadata.insert("path".to_string(), path.to_string());
        NormalizedEvent {
            timestamp: Utc::now(),
            source_ip: ip.parse().unwrap(),
            event_type: EventType::Http4xx,
            source_name: "nginx".into(),
            raw_line: format!("GET {}", path),
            metadata,
        }
    }

    #[test]
    fn manifest_has_correct_id_and_kind() {
        let p = PathProbePlugin {
            manifest: PathProbePlugin::manifest_fn(),
            detector: PathProbeDetector::new(),
        };
        assert_eq!(p.manifest().id, PLUGIN_ID);
        assert_eq!(p.manifest().kind, PluginKind::Detector);
    }

    #[tokio::test]
    async fn factory_accepts_defaults() {
        let plugin = PathProbePlugin::create(test_ctx(), serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(plugin.manifest().id, PLUGIN_ID);
    }

    #[tokio::test]
    async fn factory_accepts_full_config() {
        let plugin = PathProbePlugin::create(
            test_ctx(),
            serde_json::json!({
                "paths": ["/wp-login.php", "/xmlrpc.php", "/.env"],
                "ban_duration_secs": 7200,
                "agent_marks": false,
                "user_enumeration": false
            }),
        )
        .await;
        assert!(plugin.is_ok());
    }

    #[tokio::test]
    async fn agent_marks_and_enumeration_are_on_unless_switched_off() {
        use hiveguard_plugin_api::validate_against_schema;
        let schema = include_str!("../schema.json");
        let off = serde_json::json!({ "agent_marks": false, "user_enumeration": false });
        validate_against_schema(schema, &off).unwrap();
        assert!(validate_against_schema(schema, &serde_json::json!({ "agent_marks": "yes" })).is_err());

        let probe = |path: &str, method: &str, status: u16| {
            let mut metadata = HashMap::new();
            metadata.insert("path".to_string(), path.to_string());
            metadata.insert("method".to_string(), method.to_string());
            metadata.insert("status_code".to_string(), status.to_string());
            NormalizedEvent {
                timestamp: Utc::now(),
                source_ip: "100.64.0.21".parse().unwrap(),
                event_type: EventType::Http4xx,
                source_name: "nginx".into(),
                raw_line: String::new(),
                metadata,
            }
        };
        // A host that pins its own `paths` still gets the built-in marks.
        let pinned = serde_json::json!({ "paths": ["/.env"] });
        let on = PathProbePlugin::create(test_ctx(), pinned).await.unwrap();
        assert!(on.process(&probe("/zzz-nonexistent-404", "GET", 404)).is_some());
        assert!(on.process(&probe("proxy-check.example.net:443", "CONNECT", 400)).is_some());
        assert!(on.process(&probe("/?author=1", "GET", 301)).is_some());
        let off = PathProbePlugin::create(test_ctx(), off).await.unwrap();
        assert!(off.process(&probe("/zzz-nonexistent-404", "GET", 404)).is_none());
        assert!(off.process(&probe("proxy-check.example.net:443", "CONNECT", 400)).is_none());
    }

    #[tokio::test]
    async fn process_returns_none_for_unrelated_event() {
        let plugin = PathProbePlugin::create(test_ctx(), serde_json::json!({}))
            .await
            .unwrap();
        assert!(plugin.process(&unrelated_event()).is_none());
    }

    #[tokio::test]
    async fn process_emits_signal_when_triggered() {
        let plugin = PathProbePlugin::create(
            test_ctx(),
            serde_json::json!({ "paths": ["/wp-login.php"] }),
        )
        .await
        .unwrap();
        assert!(plugin
            .process(&path_probe_event("1.2.3.4", "/wp-login.php"))
            .is_some());
    }

    #[tokio::test]
    async fn default_extended_matching_is_on_even_with_custom_paths() {
        let plugin = PathProbePlugin::create(test_ctx(), serde_json::json!({ "paths": ["/secret"] }))
            .await
            .unwrap();
        for p in [
            "/kontakt/.git/config",
            "/?pagename=templates%252f%252e%252e%252fusr/lib/php/peclcmd",
            "/mcp",
        ] {
            assert!(plugin.process(&path_probe_event("100.64.0.5", p)).is_some(), "{p}");
        }
        assert!(plugin.process(&path_probe_event("100.64.0.5", "/llms.txt")).is_none());
        assert!(plugin.process(&path_probe_event("100.64.0.5", "/wp-json/batch/v1")).is_none());
    }

    #[tokio::test]
    async fn empty_lists_disable_extended_matching() {
        let plugin = PathProbePlugin::create(
            test_ctx(),
            serde_json::json!({
                "paths": ["/secret"],
                "segment_paths": [],
                "query_patterns": [],
                "exact_paths": [],
                "ipv6_prefix": 64,
                "ban_duration_secs": 3600
            }),
        )
        .await
        .unwrap();
        assert!(plugin.process(&path_probe_event("100.64.0.5", "/kontakt/.git/config")).is_none());
        assert!(plugin.process(&path_probe_event("100.64.0.5", "/x?f=/etc/passwd")).is_none());
        assert!(plugin.process(&path_probe_event("100.64.0.5", "/mcp")).is_none());
        let s = plugin.process(&path_probe_event("2001:db8:5::9", "/secret")).unwrap();
        assert_eq!(s.source_ip.to_string(), "2001:db8:5::/64");
    }

    #[tokio::test]
    async fn extra_lists_extend_defaults_and_overrides() {
        let cfg = serde_json::json!({
            "extra_paths": ["/backup.zip"],
            "extra_segment_paths": ["/.kube"],
            "extra_query_patterns": ["file:///"],
            "detect_traversal": true
        });
        validate_against_schema(include_str!("../schema.json"), &cfg).unwrap();
        let plugin = PathProbePlugin::create(test_ctx(), cfg).await.unwrap();
        for p in [
            "/backup.zip",
            "/wp-login.php",
            "/x/.kube/config",
            "/.claude/settings.json",
            "/?u=file:///etc/hostname",
            "/?q=1+union+all+select+null",
        ] {
            assert!(
                plugin.process(&path_probe_event("100.64.0.5", p)).is_some(),
                "{p}"
            );
        }
        // Overridden lists are extended, not replaced, by extra_*.
        let plugin = PathProbePlugin::create(
            test_ctx(),
            serde_json::json!({
                "paths": ["/secret"],
                "extra_paths": ["/other"],
                "segment_paths": ["/.git"],
                "extra_segment_paths": ["/.claude"],
                "query_patterns": ["jndi:"],
                "extra_query_patterns": ["pg_sleep("]
            }),
        )
        .await
        .unwrap();
        for p in [
            "/secret",
            "/other",
            "/.git/HEAD",
            "/.claude/x",
            "/?q=${jndi:x}",
            "/?q=1;select+pg_sleep(5)",
        ] {
            assert!(
                plugin.process(&path_probe_event("100.64.0.5", p)).is_some(),
                "{p}"
            );
        }
        for p in ["/wp-login.php", "/.env", "/?f=/etc/passwd"] {
            assert!(
                plugin.process(&path_probe_event("100.64.0.5", p)).is_none(),
                "{p}"
            );
        }
    }

    #[tokio::test]
    async fn traversal_detection_can_be_switched_off() {
        let cfg = serde_json::json!({ "detect_traversal": false });
        validate_against_schema(include_str!("../schema.json"), &cfg).unwrap();
        let plugin = PathProbePlugin::create(test_ctx(), cfg).await.unwrap();
        assert!(plugin
            .process(&path_probe_event("100.64.0.5", "/icons/../../../srv/x"))
            .is_none());
        let plugin = PathProbePlugin::create(test_ctx(), serde_json::json!({}))
            .await
            .unwrap();
        assert!(plugin
            .process(&path_probe_event("100.64.0.5", "/icons/../../../srv/x"))
            .is_some());
    }

    #[test]
    fn schema_rejects_unknown_keys_and_accepts_old_configs() {
        let schema = include_str!("../schema.json");
        assert!(
            validate_against_schema(schema, &serde_json::json!({ "extra_pathz": ["/x"] })).is_err()
        );
        // A pre-2026-10-22 production config must still load.
        validate_against_schema(
            schema,
            &serde_json::json!({
                "paths": ["/phpmyadmin", "/.env"],
                "segment_paths": ["/.git", "/.env"],
                "query_patterns": ["pearcmd", "..%2f"],
                "exact_paths": [],
                "ipv6_prefix": 64,
                "ban_duration_secs": 259200
            }),
        )
        .unwrap();
        validate_against_schema(
            schema,
            &serde_json::json!({ "ban_duration_secs": 259200, "query_ban_duration_secs": 21600 }),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn query_pattern_bans_are_short_by_default() {
        let action = |p: &PathProbePlugin, path: &str| {
            p.detector
                .process(&path_probe_event("100.64.0.9", path))
                .unwrap_or_else(|| panic!("{path} must signal"))
                .suggested_action
        };
        let sqli = "/catalogsearch/result/?q=x%27%20AND%20UPDATEXML(1%2CCONCAT(0x7e)%2C1)--";
        let mut p = PathProbePlugin {
            manifest: PathProbePlugin::manifest_fn(),
            detector: PathProbeDetector::new(),
        };
        // Defaults: 72 h for paths, 6 h for query patterns.
        p.init(serde_json::json!({})).await.unwrap();
        assert_eq!(
            action(&p, "/.env"),
            Action::Ban(Duration::from_secs(259_200))
        );
        assert_eq!(action(&p, sqli), Action::Ban(Duration::from_secs(21_600)));
        // A production config with only ban_duration_secs: query bans 6 h.
        p.init(serde_json::json!({ "ban_duration_secs": 259200 }))
            .await
            .unwrap();
        assert_eq!(action(&p, sqli), Action::Ban(Duration::from_secs(21_600)));
        // A shorter ban_duration_secs caps the default query ban.
        p.init(serde_json::json!({ "ban_duration_secs": 3600 }))
            .await
            .unwrap();
        assert_eq!(action(&p, sqli), Action::Ban(Duration::from_secs(3600)));
        // Explicit key wins (here: the pre-2026-10-22 behaviour).
        let cfg = serde_json::json!({ "query_ban_duration_secs": 259200 });
        validate_against_schema(include_str!("../schema.json"), &cfg).unwrap();
        p.init(cfg).await.unwrap();
        assert_eq!(action(&p, sqli), Action::Ban(Duration::from_secs(259_200)));
        assert!(validate_against_schema(
            include_str!("../schema.json"),
            &serde_json::json!({ "query_ban_duration_secs": 0 })
        )
        .is_err());
    }

    #[tokio::test]
    async fn rejects_too_wide_ipv6_prefix() {
        assert!(PathProbePlugin::create(test_ctx(), serde_json::json!({ "ipv6_prefix": 8 }))
            .await
            .is_err());
    }
}
