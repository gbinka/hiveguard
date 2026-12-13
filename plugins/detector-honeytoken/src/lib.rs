//! `detector.honeytoken` — canary tokens with cross-IP linkage.
//! Logic: `hiveguard_core::detectors::honeytoken`.

use std::time::Duration;

use hiveguard_core::detectors::honeytoken::{
    HoneytokenConfig, HoneytokenDetector, HoneytokenStats,
};
use hiveguard_core::models::NormalizedEvent;
use hiveguard_core::Detector;
use hiveguard_plugin_api::prelude::*;
use serde::Deserialize;

pub const PLUGIN_ID: &str = "detector.honeytoken";
pub const PLUGIN_VERSION: &str = "0.1.0";

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default)]
    tokens: Vec<String>,
    ip_token_prefix: Option<String>,
    #[serde(default)]
    lure_paths: Vec<String>,
    ban_duration_secs: Option<u64>,
    url_ban_duration_secs: Option<u64>,
    origin_ban_secs: Option<u64>,
    link_memory_secs: Option<u64>,
    max_lure_fetchers: Option<usize>,
    ipv6_prefix: Option<u8>,
}

pub struct HoneytokenPlugin {
    manifest: PluginManifest,
    detector: HoneytokenDetector,
}

impl HoneytokenPlugin {
    pub fn manifest_fn() -> PluginManifest {
        PluginManifest {
            id: PLUGIN_ID,
            version: PLUGIN_VERSION,
            description: "Honeytoken (canary token) detector with cross-IP linkage.",
            kind: PluginKind::Detector,
            author: "HiveGuard",
            docs_url: Some("https://github.com/anthropics/hiveguard/blob/main/plugins/detector-honeytoken/README.md"),
        }
    }

    pub fn create(
        ctx: PluginContext,
        cfg: serde_json::Value,
    ) -> BoxFuture<'static, PluginResult<Box<dyn DetectorPlugin>>> {
        Box::pin(async move {
            let mut plugin = HoneytokenPlugin {
                manifest: Self::manifest_fn(),
                // Matches nothing until `init` installs the real config.
                detector: HoneytokenDetector::new(HoneytokenConfig::default()),
            };
            <HoneytokenPlugin as Plugin>::init(&mut plugin, cfg).await?;
            let _ = ctx;
            Ok(Box::new(plugin) as Box<dyn DetectorPlugin>)
        })
    }

    fn core_config(cfg: Config) -> HoneytokenConfig {
        let d = HoneytokenConfig::default();
        HoneytokenConfig {
            tokens: cfg.tokens,
            ip_token_prefix: cfg.ip_token_prefix,
            lure_paths: cfg.lure_paths,
            ban_duration: cfg
                .ban_duration_secs
                .map(Duration::from_secs)
                .unwrap_or(d.ban_duration),
            url_ban_duration: cfg
                .url_ban_duration_secs
                .map(Duration::from_secs)
                .unwrap_or(d.url_ban_duration),
            origin_ban: cfg
                .origin_ban_secs
                .map(Duration::from_secs)
                .unwrap_or(d.origin_ban),
            link_memory: cfg
                .link_memory_secs
                .map(Duration::from_secs)
                .unwrap_or(d.link_memory),
            max_lure_fetchers: cfg.max_lure_fetchers.unwrap_or(d.max_lure_fetchers),
            ipv6_prefix: cfg.ipv6_prefix.unwrap_or(d.ipv6_prefix),
        }
    }

    /// Counters of the detector (sightings, linkages, origins, …).
    pub fn stats(&self) -> HoneytokenStats {
        self.detector.stats()
    }
}

#[async_trait]
impl Plugin for HoneytokenPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    async fn init(&mut self, cfg: serde_json::Value) -> PluginResult<()> {
        // serde errors name the key / type, never a token value.
        let cfg: Config = serde_json::from_value(cfg)
            .map_err(|e| PluginError::ConfigValidation(e.to_string()))?;
        let core = Self::core_config(cfg);
        core.validate().map_err(PluginError::ConfigValidation)?;
        self.detector = HoneytokenDetector::new(core);
        Ok(())
    }
}

impl DetectorPlugin for HoneytokenPlugin {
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
        manifest: HoneytokenPlugin::manifest_fn,
        config_schema: include_str!("../schema.json"),
        factory: PluginFactory::Detector(HoneytokenPlugin::create),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Arc;

    use chrono::Utc;
    use hiveguard_core::models::{Action, EventType};
    use hiveguard_plugin_api::context::parking_lot_compat::RegistryHandle;
    use hiveguard_plugin_api::secrets::SecretResolver;
    use hiveguard_plugin_api::validate_against_schema;

    // Placeholders only — never real canaries.
    const TOK: &str = "HGTEST_canary_key_A1";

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

    fn get(ip: &str, path: &str) -> NormalizedEvent {
        let mut metadata = HashMap::new();
        metadata.insert("path".to_string(), path.to_string());
        NormalizedEvent {
            timestamp: Utc::now(),
            source_ip: ip.parse().unwrap(),
            event_type: EventType::HttpRequest,
            source_name: "nginx".into(),
            raw_line: String::new(),
            metadata,
        }
    }

    fn full() -> serde_json::Value {
        serde_json::json!({
            "tokens": [TOK, "svc-decoy.user-B2"],
            "ip_token_prefix": "hgc",
            "lure_paths": ["/panel-backup/"],
            "ban_duration_secs": 604800,
            "url_ban_duration_secs": 86400,
            "origin_ban_secs": 43200,
            "link_memory_secs": 604800,
            "max_lure_fetchers": 50000,
            "ipv6_prefix": 64
        })
    }

    async fn create(cfg: serde_json::Value) -> PluginResult<Box<dyn DetectorPlugin>> {
        HoneytokenPlugin::create(test_ctx(), cfg).await
    }

    #[test]
    fn manifest_has_correct_id_and_kind() {
        let m = HoneytokenPlugin::manifest_fn();
        assert_eq!(m.id, PLUGIN_ID);
        assert_eq!(m.kind, PluginKind::Detector);
    }

    #[tokio::test]
    async fn factory_accepts_full_and_minimal_configs() {
        assert!(create(full()).await.is_ok());
        assert!(create(serde_json::json!({ "tokens": [TOK] })).await.is_ok());
        assert!(create(serde_json::json!({ "ip_token_prefix": "hgc" }))
            .await
            .is_ok());
        validate_against_schema(include_str!("../schema.json"), &full()).unwrap();
    }

    #[tokio::test]
    async fn validation_errors_in_init() {
        let err = |v: serde_json::Value| async move {
            match create(v).await {
                Err(PluginError::ConfigValidation(m)) => m,
                Err(e) => panic!("unexpected error kind: {e}"),
                Ok(_) => panic!("config must be rejected"),
            }
        };
        // nothing configured
        assert!(err(serde_json::json!({}))
            .await
            .contains("nothing to detect"));
        assert!(err(serde_json::json!({ "tokens": [] }))
            .await
            .contains("nothing to detect"));
        // short token, bad charset — message names the index, not the value
        let m = err(serde_json::json!({ "tokens": ["short"] })).await;
        assert!(m.contains("tokens[0]") && !m.contains("short"), "{m}");
        let m = err(serde_json::json!({ "tokens": [TOK, "bad token/value"] })).await;
        assert!(m.contains("tokens[1]") && !m.contains("bad token"), "{m}");
        // too many tokens
        let many: Vec<String> = (0..65).map(|i| format!("token_{i:04}")).collect();
        assert!(err(serde_json::json!({ "tokens": many }))
            .await
            .contains("at most 64"));
        // bad prefix
        assert!(err(serde_json::json!({ "ip_token_prefix": "hg" }))
            .await
            .contains("ip_token_prefix"));
        assert!(err(serde_json::json!({ "ip_token_prefix": "hg c" }))
            .await
            .contains("ip_token_prefix"));
        // other keys
        assert!(
            err(serde_json::json!({ "tokens": [TOK], "ipv6_prefix": 32 }))
                .await
                .contains("ipv6_prefix")
        );
        assert!(
            err(serde_json::json!({ "tokens": [TOK], "lure_paths": ["x"] }))
                .await
                .contains("lure_paths[0]")
        );
        assert!(
            !err(serde_json::json!({ "tokens": [TOK], "ban_duration_secs": "x" }))
                .await
                .is_empty()
        );
        // unknown key, even past the schema
        assert!(err(serde_json::json!({ "tokens": [TOK], "token": TOK }))
            .await
            .contains("unknown field"));
    }

    #[test]
    fn schema_enforces_the_same_limits() {
        let schema = include_str!("../schema.json");
        let v: serde_json::Value = serde_json::from_str(schema).unwrap();
        assert_eq!(v["additionalProperties"], serde_json::json!(false));
        let many: Vec<String> = (0..65).map(|i| format!("token_{i:04}")).collect();
        for bad in [
            serde_json::json!({}),
            serde_json::json!({ "tokens": [TOK], "unknown_key": 1 }),
            serde_json::json!({ "tokens": ["short"] }),
            serde_json::json!({ "tokens": ["has space 123"] }),
            serde_json::json!({ "tokens": [TOK, TOK] }),
            serde_json::json!({ "tokens": many }),
            serde_json::json!({ "ip_token_prefix": "hg" }),
            serde_json::json!({ "ip_token_prefix": "hg.c" }),
            serde_json::json!({ "tokens": [TOK], "lure_paths": ["panel/"] }),
            serde_json::json!({ "tokens": [TOK], "origin_ban_secs": -1 }),
            serde_json::json!({ "tokens": [TOK], "max_lure_fetchers": 1 }),
        ] {
            assert!(validate_against_schema(schema, &bad).is_err(), "{bad}");
        }
        // Violation messages never echo the token value.
        let e = validate_against_schema(schema, &serde_json::json!({ "tokens": ["sh0rt"] }))
            .unwrap_err()
            .to_string();
        assert!(!e.contains("sh0rt"), "{e}");
        validate_against_schema(
            schema,
            &serde_json::json!({ "tokens": [TOK], "origin_ban_secs": 0 }),
        )
        .unwrap();
    }

    #[tokio::test]
    async fn process_multi_forwards_two_signals() {
        let p = create(full()).await.unwrap();
        assert!(p
            .process_multi(&get("100.64.20.2", "/panel-backup/config.bak"))
            .is_empty());
        let out = p.process_multi(&get("100.64.10.1", "/staging-admin/?key=hgc100x64x20x2z"));
        assert_eq!(out.len(), 2);
        assert_eq!(out[0].source_ip.to_string(), "100.64.10.1/32");
        assert_eq!(out[1].source_ip.to_string(), "100.64.20.2/32");
        assert_eq!(
            out[1].suggested_action,
            Action::Ban(Duration::from_secs(43200))
        );
        // `process` = first signal; a static token in the URL = url ban.
        let s = p
            .process(&get("100.64.10.3", &format!("/x?k={TOK}")))
            .unwrap();
        assert_eq!(s.suggested_action, Action::Ban(Duration::from_secs(86400)));
        assert_eq!(s.detector_name, "honeytoken");
        assert!(!s.reason.contains(TOK));
    }
}
