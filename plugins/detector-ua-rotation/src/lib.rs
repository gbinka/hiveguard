//! `detector.ua_rotation` — addresses and subnets that send a new
//! User-Agent with almost every request (scrapers rotating a UA list behind
//! a block of proxy addresses). Logic: `hiveguard_core::detectors::ua_rotation`.

use hiveguard_core::detectors::ua_rotation::{UaRotationConfig, UaRotationDetector};
use hiveguard_core::models::NormalizedEvent;
use hiveguard_core::Detector;
use hiveguard_plugin_api::prelude::*;

pub const PLUGIN_ID: &str = "detector.ua_rotation";
pub const PLUGIN_VERSION: &str = "0.1.0";

pub struct UaRotationPlugin {
    manifest: PluginManifest,
    detector: UaRotationDetector,
}

fn parse(cfg: serde_json::Value) -> PluginResult<UaRotationConfig> {
    let cfg = match cfg {
        serde_json::Value::Null => serde_json::json!({}),
        v => v,
    };
    let c: UaRotationConfig = serde_json::from_value(cfg)
        .map_err(|e| PluginError::ConfigValidation(e.to_string()))?;
    c.validate().map_err(PluginError::ConfigValidation)?;
    Ok(c)
}

impl UaRotationPlugin {
    pub fn manifest_fn() -> PluginManifest {
        PluginManifest {
            id: PLUGIN_ID,
            version: PLUGIN_VERSION,
            description: "User-Agent rotation detector (new UA on almost every request, per address and per subnet).",
            kind: PluginKind::Detector,
            author: "HiveGuard",
            docs_url: Some("https://github.com/anthropics/hiveguard/blob/main/plugins/detector-ua-rotation/README.md"),
        }
    }

    pub fn create(
        ctx: PluginContext,
        cfg: serde_json::Value,
    ) -> BoxFuture<'static, PluginResult<Box<dyn DetectorPlugin>>> {
        Box::pin(async move {
            let mut plugin = UaRotationPlugin {
                manifest: Self::manifest_fn(),
                detector: UaRotationDetector::new(),
            };
            <UaRotationPlugin as Plugin>::init(&mut plugin, cfg).await?;
            let _ = ctx;
            Ok(Box::new(plugin) as Box<dyn DetectorPlugin>)
        })
    }
}

#[async_trait]
impl Plugin for UaRotationPlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    async fn init(&mut self, cfg: serde_json::Value) -> PluginResult<()> {
        let cfg = parse(cfg)?;
        self.detector =
            UaRotationDetector::with_config(cfg).map_err(PluginError::ConfigValidation)?;
        Ok(())
    }
}

impl DetectorPlugin for UaRotationPlugin {
    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        self.detector.process(event)
    }
}

inventory::submit! {
    PluginDescriptor {
        id: PLUGIN_ID,
        kind: PluginKind::Detector,
        api_version: API_VERSION,
        manifest: UaRotationPlugin::manifest_fn,
        config_schema: include_str!("../schema.json"),
        factory: PluginFactory::Detector(UaRotationPlugin::create),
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

    fn req(ip: &str, ua: &str, secs: i64) -> NormalizedEvent {
        let mut metadata = HashMap::new();
        metadata.insert("path".into(), "/catalog/record".into());
        metadata.insert("status_code".into(), "302".into());
        metadata.insert("user_agent".into(), ua.into());
        NormalizedEvent {
            timestamp: Utc::now() + chrono::Duration::seconds(secs),
            source_ip: ip.parse().unwrap(),
            event_type: EventType::HttpRequest,
            source_name: "nginx".into(),
            raw_line: String::new(),
            metadata,
        }
    }

    fn full_config() -> serde_json::Value {
        serde_json::json!({
            "window_secs": 1800,
            "ip_min_user_agents": 12,
            "ip_min_ratio": 0.5,
            "subnet_min_user_agents": 25,
            "subnet_min_addresses": 4,
            "subnet_min_ratio": 0.35,
            "subnet_v4_prefix": 24,
            "subnet_v6_prefix": 48,
            "ipv6_prefix": 64,
            "mix_min_user_agents": 6,
            "mix_min_requests": 10,
            "mix_min_paths": 6,
            "mix_max_referer_ratio": 0.05,
            "mix_max_asset_ratio": 0.05,
            "mix_min_error_ratio": 0.2,
            "mix_min_error_paths": 2,
            "mix_score_severity": 90,
            "ban_duration_secs": 3600,
            "subnet_ban_duration_secs": 43200,
            "severity": 150,
            "ignore_user_agents": ["site-monitor"],
            "ignore_vhosts": ["intranet.example"],
            "max_keys": 20000,
            "max_tracked_user_agents": 64
        })
    }

    #[test]
    fn manifest_has_correct_id_and_kind() {
        let m = UaRotationPlugin::manifest_fn();
        assert_eq!(m.id, PLUGIN_ID);
        assert_eq!(m.kind, PluginKind::Detector);
    }

    #[tokio::test]
    async fn factory_accepts_defaults_null_and_full_config() {
        for cfg in [serde_json::json!({}), serde_json::Value::Null, full_config()] {
            assert!(UaRotationPlugin::create(test_ctx(), cfg).await.is_ok());
        }
    }

    #[tokio::test]
    async fn rejects_bad_config() {
        for bad in [
            serde_json::json!({"window_secs": "x"}),
            serde_json::json!({"unknown": 1}),
            serde_json::json!({"ip_min_user_agents": 0, "subnet_min_user_agents": 0, "mix_min_user_agents": 0}),
            serde_json::json!({"subnet_v4_prefix": 8}),
            serde_json::json!({"subnet_min_user_agents": 300, "max_tracked_user_agents": 64}),
        ] {
            assert!(UaRotationPlugin::create(test_ctx(), bad.clone()).await.is_err(), "{bad}");
        }
    }

    #[test]
    fn schema_matches_config_keys() {
        let schema = include_str!("../schema.json");
        validate_against_schema(schema, &full_config()).unwrap();
        validate_against_schema(schema, &serde_json::json!({})).unwrap();
        for bad in [
            serde_json::json!({"unknown": 1}),
            serde_json::json!({"ip_min_ratio": 0}),
            serde_json::json!({"subnet_v6_prefix": 32}),
            serde_json::json!({"window_secs": 10}),
        ] {
            assert!(validate_against_schema(schema, &bad).is_err(), "{bad}");
        }
        // every schema property is a config key and vice versa
        let v: serde_json::Value = serde_json::from_str(schema).unwrap();
        let props: Vec<&String> = v["properties"].as_object().unwrap().keys().collect();
        let full = full_config();
        let keys: Vec<&String> = full.as_object().unwrap().keys().collect();
        let mut a = props.clone();
        let mut b = keys.clone();
        a.sort();
        b.sort();
        assert_eq!(a, b);
    }

    #[tokio::test]
    async fn subnet_rotation_reaches_the_core_detector() {
        let p = UaRotationPlugin::create(test_ctx(), serde_json::json!({}))
            .await
            .unwrap();
        let mut out = None;
        for i in 0..40 {
            let ip = format!("203.0.113.{}", 20 + i % 15);
            let ua = format!("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/{}.0.0.0", 100 + i);
            if let Some(s) = p.process(&req(&ip, &ua, i * 90)) {
                out = Some(s);
                break;
            }
        }
        let s = out.expect("fires");
        assert_eq!(s.source_ip.to_string(), "203.0.113.0/24");
        assert_eq!(s.detector_name, "ua_rotation");
        assert_eq!(s.suggested_action, Action::Ban(std::time::Duration::from_secs(21_600)));
    }
}
