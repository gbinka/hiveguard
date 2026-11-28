use std::time::Duration;

use chrono::Utc;
use hiveguard_core::Detector;
use hiveguard_core::detectors::http_4xx_flood::{default_ignore_paths, default_ignore_statuses};
use hiveguard_core::detectors::Http4xxFloodDetector;
use hiveguard_core::models::EventType;
use hiveguard_core::detectors::netkey::{validate_ipv6_prefix, DEFAULT_IPV6_PREFIX};
use hiveguard_core::detectors::http_4xx_flood::DEFAULT_MAX_TRACKED_IPS;
use hiveguard_plugin_api::prelude::*;
use serde::Deserialize;

pub const PLUGIN_ID: &str = "detector.http_4xx_flood";
pub const PLUGIN_VERSION: &str = "0.1.0";

#[derive(Debug, Deserialize, Default)]
struct Config {
    threshold: Option<u32>,
    window_secs: Option<u64>,
    ban_duration_secs: Option<u64>,
    /// Status codes that are not counted (default [499]; [] = count all).
    ignore_statuses: Option<Vec<u16>>,
    /// Normalised-path prefixes whose 4xx are not counted (default: browser
    /// icon / manifest files; [] = count all).
    ignore_paths: Option<Vec<String>>,
    /// Cap of sources tracked at once (memory bound; default 50000).
    max_tracked_ips: Option<usize>,
    /// IPv6 counting/ban prefix (default 64; 0/128 = per address).
    ipv6_prefix: Option<u8>,
}

pub struct Http4xxFloodPlugin {
    manifest: PluginManifest,
    detector: Http4xxFloodDetector,
}

impl Http4xxFloodPlugin {
    pub fn manifest_fn() -> PluginManifest {
        PluginManifest {
            id: PLUGIN_ID,
            version: PLUGIN_VERSION,
            description: "HTTP 4xx flood detector.",
            kind: PluginKind::Detector,
            author: "HiveGuard",
            docs_url: Some("https://github.com/anthropics/hiveguard/blob/main/plugins/detector-http-4xx-flood/README.md"),
        }
    }

    pub fn create(
        ctx: PluginContext,
        cfg: serde_json::Value,
    ) -> BoxFuture<'static, PluginResult<Box<dyn DetectorPlugin>>> {
        Box::pin(async move {
            let mut plugin = Http4xxFloodPlugin {
                manifest: Self::manifest_fn(),
                detector: Http4xxFloodDetector::new(),
            };
            <Http4xxFloodPlugin as Plugin>::init(&mut plugin, cfg).await?;
            let _ = ctx;
            Ok(Box::new(plugin) as Box<dyn DetectorPlugin>)
        })
    }

    fn from_config(cfg: Config) -> Http4xxFloodDetector {
        let threshold = cfg.threshold.unwrap_or(50);
        let window = Duration::from_secs(cfg.window_secs.unwrap_or(60));
        let ban = Duration::from_secs(cfg.ban_duration_secs.unwrap_or(3_600));
        Http4xxFloodDetector::with_config(threshold, window, ban)
            .with_ignore_statuses(cfg.ignore_statuses.unwrap_or_else(default_ignore_statuses))
            .with_ignore_paths(cfg.ignore_paths.unwrap_or_else(default_ignore_paths))
            .with_ipv6_prefix(cfg.ipv6_prefix.unwrap_or(DEFAULT_IPV6_PREFIX))
            .with_max_tracked_ips(cfg.max_tracked_ips.unwrap_or(DEFAULT_MAX_TRACKED_IPS))
    }
}

#[async_trait]
impl Plugin for Http4xxFloodPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    async fn init(&mut self, cfg: serde_json::Value) -> PluginResult<()> {
        let cfg: Config = serde_json::from_value(cfg)
            .map_err(|e| PluginError::ConfigValidation(e.to_string()))?;
        validate_ipv6_prefix("ipv6_prefix", cfg.ipv6_prefix.unwrap_or(DEFAULT_IPV6_PREFIX))
            .map_err(PluginError::ConfigValidation)?;
        self.detector = Self::from_config(cfg);
        Ok(())
    }
}

impl DetectorPlugin for Http4xxFloodPlugin {
    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        self.detector.process(event)
    }
}

inventory::submit! {
    PluginDescriptor {
        id: PLUGIN_ID,
        kind: PluginKind::Detector,
        api_version: API_VERSION,
        manifest: Http4xxFloodPlugin::manifest_fn,
        config_schema: include_str!("../schema.json"),
        factory: PluginFactory::Detector(Http4xxFloodPlugin::create),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Arc;

    use hiveguard_plugin_api::context::parking_lot_compat::RegistryHandle;
    use hiveguard_plugin_api::secrets::SecretResolver;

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

    #[test]
    fn manifest_has_correct_id_and_kind() {
        let p = Http4xxFloodPlugin {
            manifest: Http4xxFloodPlugin::manifest_fn(),
            detector: Http4xxFloodDetector::new(),
        };
        assert_eq!(p.manifest().id, PLUGIN_ID);
        assert_eq!(p.manifest().kind, PluginKind::Detector);
    }

    #[tokio::test]
    async fn factory_accepts_defaults() {
        let plugin = Http4xxFloodPlugin::create(test_ctx(), serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(plugin.manifest().id, PLUGIN_ID);
    }

    #[tokio::test]
    async fn factory_accepts_full_config() {
        let plugin = Http4xxFloodPlugin::create(
            test_ctx(),
            serde_json::json!({
                "threshold": 75,
                "window_secs": 120,
                "ban_duration_secs": 7200
            }),
        )
        .await;
        assert!(plugin.is_ok());
    }

    #[tokio::test]
    async fn process_returns_none_for_unrelated_event() {
        let plugin = Http4xxFloodPlugin::create(test_ctx(), serde_json::json!({}))
            .await
            .unwrap();
        assert!(plugin.process(&unrelated_event()).is_none());
    }

    fn status_event(ip: &str, status: u16, ms: i64) -> NormalizedEvent {
        let mut metadata = HashMap::new();
        metadata.insert("path".to_string(), "/img/a.jpg".to_string());
        metadata.insert("status_code".to_string(), status.to_string());
        NormalizedEvent {
            timestamp: Utc::now() + chrono::Duration::milliseconds(ms),
            source_ip: ip.parse().unwrap(),
            event_type: EventType::Http4xx,
            source_name: "nginx".into(),
            raw_line: String::new(),
            metadata,
        }
    }

    #[tokio::test]
    async fn ignores_499_by_default_and_honours_ignore_statuses() {
        let schema = include_str!("../schema.json");
        let plugin = Http4xxFloodPlugin::create(test_ctx(), serde_json::json!({}))
            .await
            .unwrap();
        assert!((0..200).all(|i| plugin
            .process(&status_event("100.64.40.1", 499, i))
            .is_none()));
        assert!((0..50).any(|i| plugin
            .process(&status_event("100.64.40.2", 444, i))
            .is_some()));

        for cfg in [
            serde_json::json!({ "ignore_statuses": [] }),
            serde_json::json!({ "ignore_statuses": [404, 499] }),
        ] {
            hiveguard_plugin_api::validate_against_schema(schema, &cfg).unwrap();
        }
        let plugin =
            Http4xxFloodPlugin::create(test_ctx(), serde_json::json!({ "ignore_statuses": [] }))
                .await
                .unwrap();
        assert!((0..50).any(|i| plugin
            .process(&status_event("100.64.40.3", 499, i))
            .is_some()));
        // Old production configs still validate; typos and bad codes do not.
        hiveguard_plugin_api::validate_against_schema(
            schema,
            &serde_json::json!({ "threshold": 50, "window_secs": 60, "ban_duration_secs": 3600 }),
        )
        .unwrap();
        assert!(hiveguard_plugin_api::validate_against_schema(
            schema,
            &serde_json::json!({ "ignore_status": [499] })
        )
        .is_err());
        assert!(hiveguard_plugin_api::validate_against_schema(
            schema,
            &serde_json::json!({ "ignore_statuses": [42] })
        )
        .is_err());
    }

    fn path_event(ip: &str, path: &str, ms: i64) -> NormalizedEvent {
        let mut e = status_event(ip, 404, ms);
        e.metadata.insert("path".to_string(), path.to_string());
        e
    }

    #[tokio::test]
    async fn ignore_paths_default_and_override() {
        let schema = include_str!("../schema.json");
        let plugin = Http4xxFloodPlugin::create(test_ctx(), serde_json::json!({}))
            .await
            .unwrap();
        assert!((0..200).all(|i| plugin
            .process(&path_event(
                "100.64.41.1",
                "/apple-touch-icon-152x152-precomposed.png",
                i
            ))
            .is_none()));
        assert!((0..50).any(|i| plugin
            .process(&path_event("100.64.41.2", "/.well-known/core.php", i))
            .is_some()));

        let cfg = serde_json::json!({ "ignore_paths": ["/thumbs/"] });
        hiveguard_plugin_api::validate_against_schema(schema, &cfg).unwrap();
        let plugin = Http4xxFloodPlugin::create(test_ctx(), cfg).await.unwrap();
        assert!((0..200).all(|i| plugin
            .process(&path_event("100.64.41.3", "/thumbs/a.jpg", i))
            .is_none()));
        assert!((0..50).any(|i| plugin
            .process(&path_event("100.64.41.4", "/apple-touch-icon.png", i))
            .is_some()));

        let cfg = serde_json::json!({ "ignore_paths": [] });
        hiveguard_plugin_api::validate_against_schema(schema, &cfg).unwrap();
        // Old configs still validate (no ignore_paths); bad entries do not.
        hiveguard_plugin_api::validate_against_schema(
            schema,
            &serde_json::json!({ "threshold": 50, "window_secs": 60, "ban_duration_secs": 3600, "ignore_statuses": [499] }),
        )
        .unwrap();
        for bad in [
            serde_json::json!({ "ignore_paths": ["favicon.ico"] }),
            serde_json::json!({ "ignore_paths": [""] }),
            serde_json::json!({ "ignore_path": ["/x"] }),
        ] {
            assert!(
                hiveguard_plugin_api::validate_against_schema(schema, &bad).is_err(),
                "{bad}"
            );
        }
    }

    #[tokio::test]
    async fn memory_bound_keys_are_accepted_and_validated() {
        let p = Http4xxFloodPlugin::create(
            test_ctx(),
            serde_json::json!({ "max_tracked_ips": 1000, "ipv6_prefix": 64 }),
        )
        .await;
        assert!(p.is_ok());
        assert!(Http4xxFloodPlugin::create(test_ctx(), serde_json::json!({ "ipv6_prefix": 0 }))
            .await
            .is_ok());
        assert!(Http4xxFloodPlugin::create(test_ctx(), serde_json::json!({ "ipv6_prefix": 16 }))
            .await
            .is_err());
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../schema.json")).unwrap();
        for key in ["max_tracked_ips", "ipv6_prefix"] {
            assert!(schema["properties"].get(key).is_some(), "schema lacks {key}");
        }
    }
}
