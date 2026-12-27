//! `detector.rest_enumeration` — WordPress REST API mapping: many different wp/v2 endpoints or accounts asked by one source.
//! Logic: `hiveguard_core::detectors::rest_enumeration`.

use hiveguard_core::detectors::rest_enumeration::{RestEnumerationConfig, RestEnumerationDetector};
use hiveguard_core::models::NormalizedEvent;
use hiveguard_core::Detector;
use hiveguard_plugin_api::prelude::*;

pub const PLUGIN_ID: &str = "detector.rest_enumeration";
pub const PLUGIN_VERSION: &str = "0.1.0";

pub struct RestEnumerationPlugin {
    manifest: PluginManifest,
    detector: RestEnumerationDetector,
}

/// Build the detector from the plugin's `config:` value; the core validates.
fn build(cfg: serde_json::Value) -> PluginResult<RestEnumerationDetector> {
    let cfg: RestEnumerationConfig = match cfg {
        serde_json::Value::Null => RestEnumerationConfig::default(),
        v => serde_json::from_value(v).map_err(|e| PluginError::ConfigValidation(e.to_string()))?,
    };
    RestEnumerationDetector::with_config(cfg).map_err(PluginError::ConfigValidation)
}

impl RestEnumerationPlugin {
    pub fn manifest_fn() -> PluginManifest {
        PluginManifest {
            id: PLUGIN_ID,
            version: PLUGIN_VERSION,
            description: "WordPress REST API mapping: many different wp/v2 endpoints or accounts asked by one source.",
            kind: PluginKind::Detector,
            author: "HiveGuard",
            docs_url: Some("https://github.com/anthropics/hiveguard/blob/main/plugins/detector-rest-enumeration/README.md"),
        }
    }

    pub fn create(
        _ctx: PluginContext,
        cfg: serde_json::Value,
    ) -> BoxFuture<'static, PluginResult<Box<dyn DetectorPlugin>>> {
        Box::pin(async move {
            let plugin = RestEnumerationPlugin { manifest: Self::manifest_fn(), detector: build(cfg)? };
            Ok(Box::new(plugin) as Box<dyn DetectorPlugin>)
        })
    }
}

#[async_trait]
impl Plugin for RestEnumerationPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    async fn init(&mut self, cfg: serde_json::Value) -> PluginResult<()> {
        self.detector = build(cfg)?;
        Ok(())
    }
}

impl DetectorPlugin for RestEnumerationPlugin {
    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        self.detector.process(event)
    }
}

inventory::submit! {
    PluginDescriptor {
        id: PLUGIN_ID,
        kind: PluginKind::Detector,
        api_version: API_VERSION,
        manifest: RestEnumerationPlugin::manifest_fn,
        config_schema: include_str!("../schema.json"),
        factory: PluginFactory::Detector(RestEnumerationPlugin::create),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    use hiveguard_core::models::EventType;
    use hiveguard_plugin_api::context::parking_lot_compat::RegistryHandle;
    use hiveguard_plugin_api::secrets::SecretResolver;
    use hiveguard_plugin_api::validate_against_schema;

    const SCHEMA: &str = include_str!("../schema.json");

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

    /// Every key, none at its default.
    fn full_config() -> serde_json::Value {
        serde_json::json!({
                "window_secs": 600,
                "min_endpoints": 12,
                "min_accounts": 6,
                "confidence": 0.8,
                "ban_duration_secs": 3600,
                "editor_memory_secs": 3600,
                "ignore_user_agents": [
                    "Googlebot"
                ],
                "ignore_user_agents_asns": [
                    15169
                ],
                "ignore_user_agents_unverified": false,
                "ignore_vhosts": [
                    "intranet.example"
                ],
                "ipv6_prefix": 64,
                "max_keys": 1000
        })
    }

    fn event(method: &str, path: &str, status: u16) -> NormalizedEvent {
        NormalizedEvent {
            timestamp: chrono::Utc::now(),
            source_ip: "203.0.113.7".parse().unwrap(),
            event_type: if status >= 500 { EventType::Http5xx } else { EventType::HttpRequest },
            source_name: "nginx".into(),
            raw_line: String::new(),
            metadata: [("method", method), ("path", path), ("status_code", &status.to_string())]
                .into_iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect(),
        }
    }

    #[test]
    fn manifest_has_correct_id_and_kind() {
        let m = RestEnumerationPlugin::manifest_fn();
        assert_eq!(m.id, PLUGIN_ID);
        assert_eq!(m.kind, PluginKind::Detector);
    }

    #[tokio::test]
    async fn factory_and_schema_accept_defaults_and_full_config() {
        for cfg in [serde_json::json!({}), full_config()] {
            validate_against_schema(SCHEMA, &cfg).unwrap();
            assert!(RestEnumerationPlugin::create(test_ctx(), cfg).await.is_ok());
        }
        assert!(RestEnumerationPlugin::create(test_ctx(), serde_json::Value::Null).await.is_ok());
    }

    #[tokio::test]
    async fn factory_and_schema_reject_bad_config() {
        for bad in [
            serde_json::json!({"unknown": 1}),
            serde_json::json!({"severity": 60}),
            serde_json::json!({"min_endpoints": 1}),
            serde_json::json!({"min_accounts": 33}),
            serde_json::json!({"window_secs": 1}),
        ] {
            assert!(validate_against_schema(SCHEMA, &bad).is_err(), "schema: {bad}");
            assert!(RestEnumerationPlugin::create(test_ctx(), bad.clone()).await.is_err(), "{bad}");
        }
    }

    #[test]
    fn schema_lists_every_config_key() {
        // `full_config` is accepted by the core (deny_unknown_fields), so the
        // two sets being equal ties the schema to the core's fields.
        let schema: serde_json::Value = serde_json::from_str(SCHEMA).unwrap();
        let keys = |v: &serde_json::Value| -> std::collections::BTreeSet<String> {
            v.as_object().unwrap().keys().cloned().collect()
        };
        assert_eq!(keys(&schema["properties"]), keys(&full_config()));
    }

    #[tokio::test]
    async fn attack_reaches_the_core_detector() {
        let p = RestEnumerationPlugin::create(test_ctx(), serde_json::json!({})).await.unwrap();
        let mut signals = (1..=5).filter_map(|i| p.process(&event("GET", &format!("/wp-json/wp/v2/posts?author={i}&n={i}").replace("x/", &format!("{i}/")), 200)));
        let s = signals.next().expect("fires");
        assert_eq!((s.detector_name.as_str(), s.severity), ("rest_enumeration", 100));
        assert!(p.process(&event("GET", "/", 200)).is_none());
    }
}
