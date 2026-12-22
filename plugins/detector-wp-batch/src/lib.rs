//! `detector.wp_batch` — anonymous use of the WordPress REST batch endpoint,
//! including routes hidden by percent-encoding or in the POST body. Logic:
//! `hiveguard_core::detectors::wp_batch`.

use hiveguard_core::detectors::wp_batch::{WpBatchConfig, WpBatchDetector};
use hiveguard_core::models::NormalizedEvent;
use hiveguard_core::Detector;
use hiveguard_plugin_api::prelude::*;

pub const PLUGIN_ID: &str = "detector.wp_batch";
pub const PLUGIN_VERSION: &str = "0.1.0";

pub struct WpBatchPlugin {
    manifest: PluginManifest,
    detector: WpBatchDetector,
}

fn parse(cfg: serde_json::Value) -> PluginResult<WpBatchConfig> {
    let cfg = match cfg {
        serde_json::Value::Null => serde_json::json!({}),
        v => v,
    };
    let c: WpBatchConfig = serde_json::from_value(cfg)
        .map_err(|e| PluginError::ConfigValidation(e.to_string()))?;
    c.validate().map_err(PluginError::ConfigValidation)?;
    Ok(c)
}

impl WpBatchPlugin {
    pub fn manifest_fn() -> PluginManifest {
        PluginManifest {
            id: PLUGIN_ID,
            version: PLUGIN_VERSION,
            description: "WordPress REST batch detector (anonymous, encoded and body-hidden batch/v1 requests).",
            kind: PluginKind::Detector,
            author: "HiveGuard",
            docs_url: Some("https://github.com/anthropics/hiveguard/blob/main/plugins/detector-wp-batch/README.md"),
        }
    }

    pub fn create(
        ctx: PluginContext,
        cfg: serde_json::Value,
    ) -> BoxFuture<'static, PluginResult<Box<dyn DetectorPlugin>>> {
        Box::pin(async move {
            let mut plugin = WpBatchPlugin {
                manifest: Self::manifest_fn(),
                detector: WpBatchDetector::new(),
            };
            <WpBatchPlugin as Plugin>::init(&mut plugin, cfg).await?;
            let _ = ctx;
            Ok(Box::new(plugin) as Box<dyn DetectorPlugin>)
        })
    }
}

#[async_trait]
impl Plugin for WpBatchPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    async fn init(&mut self, cfg: serde_json::Value) -> PluginResult<()> {
        let cfg = parse(cfg)?;
        self.detector =
            WpBatchDetector::with_config(cfg).map_err(PluginError::ConfigValidation)?;
        Ok(())
    }
}

impl DetectorPlugin for WpBatchPlugin {
    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        self.detector.process(event)
    }
}

inventory::submit! {
    PluginDescriptor {
        id: PLUGIN_ID,
        kind: PluginKind::Detector,
        api_version: API_VERSION,
        manifest: WpBatchPlugin::manifest_fn,
        config_schema: include_str!("../schema.json"),
        factory: PluginFactory::Detector(WpBatchPlugin::create),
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

    fn full_config() -> serde_json::Value {
        serde_json::json!({
            "ban_duration_secs": 3600,
            "severity": 150,
            "batch_status": [207],
            "guard_status": [418, 499],
            "editor_max_requests": 10,
            "window_secs": 300,
            "ignore_paths": ["/bulk/"],
            "ignore_vhosts": ["intranet.example"],
            "ipv6_prefix": 64,
            "max_keys": 1000
        })
    }

    #[test]
    fn manifest_has_correct_id_and_kind() {
        let m = WpBatchPlugin::manifest_fn();
        assert_eq!(m.id, PLUGIN_ID);
        assert_eq!(m.kind, PluginKind::Detector);
    }

    #[tokio::test]
    async fn factory_accepts_defaults_null_and_full_config() {
        for cfg in [serde_json::json!({}), serde_json::Value::Null, full_config()] {
            assert!(WpBatchPlugin::create(test_ctx(), cfg).await.is_ok());
        }
    }

    #[tokio::test]
    async fn rejects_bad_config() {
        for bad in [
            serde_json::json!({"unknown": 1}),
            serde_json::json!({"batch_status": [200]}),
            serde_json::json!({"guard_status": [403]}),
            serde_json::json!({"ipv6_prefix": 32}),
        ] {
            assert!(WpBatchPlugin::create(test_ctx(), bad.clone()).await.is_err(), "{bad}");
        }
    }

    #[test]
    fn schema_matches_config_keys() {
        let schema = include_str!("../schema.json");
        validate_against_schema(schema, &full_config()).unwrap();
        validate_against_schema(schema, &serde_json::json!({})).unwrap();
        for bad in [
            serde_json::json!({"unknown": 1}),
            serde_json::json!({"batch_status": [200]}),
            serde_json::json!({"ignore_paths": ["/"]}),
            serde_json::json!({"window_secs": 1}),
        ] {
            assert!(validate_against_schema(schema, &bad).is_err(), "{bad}");
        }
        let v: serde_json::Value = serde_json::from_str(schema).unwrap();
        let mut props: Vec<&String> = v["properties"].as_object().unwrap().keys().collect();
        let full = full_config();
        let mut keys: Vec<&String> = full.as_object().unwrap().keys().collect();
        props.sort();
        keys.sort();
        assert_eq!(props, keys);
    }

    #[tokio::test]
    async fn hidden_batch_call_reaches_the_core_detector() {
        let p = WpBatchPlugin::create(test_ctx(), serde_json::json!({})).await.unwrap();
        let mut metadata = HashMap::new();
        metadata.insert("method".to_string(), "POST".to_string());
        metadata.insert("path".to_string(), "/".to_string());
        metadata.insert("status_code".to_string(), "207".to_string());
        let s = p
            .process(&NormalizedEvent {
                timestamp: Utc::now(),
                source_ip: "203.0.113.7".parse().unwrap(),
                event_type: EventType::HttpRequest,
                source_name: "nginx".into(),
                raw_line: String::new(),
                metadata,
            })
            .expect("fires");
        assert_eq!(s.detector_name, "wp_batch");
        assert_eq!(s.suggested_action, Action::Ban(std::time::Duration::from_secs(86_400)));
    }
}
