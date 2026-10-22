//! `detector.http_auth_failure` — bans sources that collect many HTTP
//! authentication failures (401 by default): Basic-Auth credential stuffing
//! and token guessing. Logic lives in
//! `hiveguard_core::detectors::http_auth_failure`.

use std::time::Duration;

use hiveguard_core::detectors::http_auth_failure::{
    HttpAuthFailureConfig, HttpAuthFailureDetector, DEFAULT_BAN_SECS, DEFAULT_STATUSES,
    DEFAULT_THRESHOLD, DEFAULT_WINDOW_SECS,
};
use hiveguard_core::detectors::netkey::{validate_ipv6_prefix, DEFAULT_IPV6_PREFIX};
use hiveguard_core::Detector;
use hiveguard_plugin_api::prelude::*;
use serde::Deserialize;

pub const PLUGIN_ID: &str = "detector.http_auth_failure";
pub const PLUGIN_VERSION: &str = "0.1.0";

#[derive(Debug, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Config {
    statuses: Option<Vec<u16>>,
    paths: Option<Vec<String>>,
    vhosts: Option<Vec<String>>,
    threshold: Option<u32>,
    window_secs: Option<u64>,
    ban_duration_secs: Option<u64>,
    ipv6_prefix: Option<u8>,
}

pub struct HttpAuthFailurePlugin {
    manifest: PluginManifest,
    detector: HttpAuthFailureDetector,
}

impl HttpAuthFailurePlugin {
    pub fn manifest_fn() -> PluginManifest {
        PluginManifest {
            id: PLUGIN_ID,
            version: PLUGIN_VERSION,
            description: "HTTP authentication-failure (401 / Basic Auth stuffing) detector.",
            kind: PluginKind::Detector,
            author: "HiveGuard",
            docs_url: Some("https://github.com/anthropics/hiveguard/blob/main/plugins/detector-http-auth-failure/README.md"),
        }
    }

    pub fn create(
        ctx: PluginContext,
        cfg: serde_json::Value,
    ) -> BoxFuture<'static, PluginResult<Box<dyn DetectorPlugin>>> {
        Box::pin(async move {
            let mut plugin = HttpAuthFailurePlugin {
                manifest: Self::manifest_fn(),
                detector: HttpAuthFailureDetector::default(),
            };
            <HttpAuthFailurePlugin as Plugin>::init(&mut plugin, cfg).await?;
            let _ = ctx;
            Ok(Box::new(plugin) as Box<dyn DetectorPlugin>)
        })
    }

    fn from_config(cfg: Config) -> HttpAuthFailureDetector {
        HttpAuthFailureDetector::new(HttpAuthFailureConfig {
            statuses: cfg.statuses.unwrap_or_else(|| DEFAULT_STATUSES.to_vec()),
            paths: cfg.paths.unwrap_or_default(),
            vhosts: cfg.vhosts.unwrap_or_default(),
            threshold: cfg.threshold.unwrap_or(DEFAULT_THRESHOLD),
            window: Duration::from_secs(cfg.window_secs.unwrap_or(DEFAULT_WINDOW_SECS)),
            ban_duration: Duration::from_secs(cfg.ban_duration_secs.unwrap_or(DEFAULT_BAN_SECS)),
            ipv6_prefix: cfg.ipv6_prefix.unwrap_or(DEFAULT_IPV6_PREFIX),
        })
    }
}

#[async_trait]
impl Plugin for HttpAuthFailurePlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    async fn init(&mut self, cfg: serde_json::Value) -> PluginResult<()> {
        let cfg: Config = serde_json::from_value(cfg)
            .map_err(|e| PluginError::ConfigValidation(e.to_string()))?;
        validate_ipv6_prefix(
            "ipv6_prefix",
            cfg.ipv6_prefix.unwrap_or(DEFAULT_IPV6_PREFIX),
        )
        .map_err(PluginError::ConfigValidation)?;
        if cfg.statuses.as_ref().is_some_and(|s| s.is_empty()) {
            return Err(PluginError::ConfigValidation(
                "statuses must not be empty".into(),
            ));
        }
        self.detector = Self::from_config(cfg);
        Ok(())
    }
}

impl DetectorPlugin for HttpAuthFailurePlugin {
    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        self.detector.process(event)
    }
}

inventory::submit! {
    PluginDescriptor {
        id: PLUGIN_ID,
        kind: PluginKind::Detector,
        api_version: API_VERSION,
        manifest: HttpAuthFailurePlugin::manifest_fn,
        config_schema: include_str!("../schema.json"),
        factory: PluginFactory::Detector(HttpAuthFailurePlugin::create),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::sync::Arc;

    use hiveguard_core::models::{Action, EventType};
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

    fn unauthorized(ip: &str, path: &str) -> NormalizedEvent {
        NormalizedEvent {
            timestamp: chrono::Utc::now(),
            source_ip: ip.parse().unwrap(),
            event_type: EventType::Http4xx,
            source_name: "nginx".into(),
            raw_line: String::new(),
            metadata: HashMap::from([
                ("method".to_string(), "GET".to_string()),
                ("path".to_string(), path.to_string()),
                ("status_code".to_string(), "401".to_string()),
            ]),
        }
    }

    #[tokio::test]
    async fn manifest_and_defaults() {
        let plugin = HttpAuthFailurePlugin::create(test_ctx(), serde_json::json!({}))
            .await
            .unwrap();
        assert_eq!(plugin.manifest().id, PLUGIN_ID);
        assert_eq!(plugin.manifest().kind, PluginKind::Detector);
        let mut last = None;
        for _ in 0..10 {
            last = plugin.process(&unauthorized("100.64.80.1", "/"));
        }
        let s = last.expect("10 x 401 bans by default");
        assert_eq!(s.detector_name, "http_auth_failure");
        assert_eq!(s.suggested_action, Action::Ban(Duration::from_secs(86_400)));
    }

    #[tokio::test]
    async fn full_config_is_applied() {
        let plugin = HttpAuthFailurePlugin::create(
            test_ctx(),
            serde_json::json!({
                "statuses": [401], "paths": ["/admin"], "vhosts": [],
                "threshold": 2, "window_secs": 60, "ban_duration_secs": 600, "ipv6_prefix": 64
            }),
        )
        .await
        .unwrap();
        assert!(plugin
            .process(&unauthorized("100.64.80.2", "/api"))
            .is_none());
        assert!(plugin
            .process(&unauthorized("100.64.80.2", "/api"))
            .is_none());
        assert!(plugin
            .process(&unauthorized("100.64.80.2", "/admin"))
            .is_none());
        let s = plugin
            .process(&unauthorized("100.64.80.2", "/admin/x"))
            .expect("2 on /admin");
        assert_eq!(s.suggested_action, Action::Ban(Duration::from_secs(600)));
    }

    #[tokio::test]
    async fn bad_config_is_rejected() {
        for bad in [
            serde_json::json!({ "ipv6_prefix": 16 }),
            serde_json::json!({ "statuses": [] }),
            serde_json::json!({ "unknown": 1 }),
        ] {
            assert!(
                HttpAuthFailurePlugin::create(test_ctx(), bad.clone())
                    .await
                    .is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn schema_accepts_documented_keys() {
        let schema = include_str!("../schema.json");
        let full = serde_json::json!({
            "statuses": [401, 407], "paths": ["/"], "vhosts": ["panel.node-a.example.org"],
            "threshold": 10, "window_secs": 600, "ban_duration_secs": 86400, "ipv6_prefix": 64
        });
        assert!(hiveguard_plugin_api::validate_against_schema(schema, &full).is_ok());
        assert!(
            hiveguard_plugin_api::validate_against_schema(schema, &serde_json::json!({})).is_ok()
        );
        assert!(hiveguard_plugin_api::validate_against_schema(
            schema,
            &serde_json::json!({ "statuses": [42] })
        )
        .is_err());
        assert!(hiveguard_plugin_api::validate_against_schema(
            schema,
            &serde_json::json!({ "extra": true })
        )
        .is_err());
    }
}
