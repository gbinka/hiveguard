//! `detector.http_auth_failure` — bans sources that collect many HTTP
//! authentication failures (401 by default): Basic-Auth credential stuffing
//! and token guessing. Logic lives in
//! `hiveguard_core::detectors::http_auth_failure`.

use std::time::Duration;

use hiveguard_core::detectors::http_auth_failure::{
    HttpAuthFailureConfig, HttpAuthFailureDetector, DEFAULT_BAN_SECS, DEFAULT_STATUSES,
    DEFAULT_SUBNET_MIN_DISTINCT_IPS, DEFAULT_SUBNET_V4_PREFIX, DEFAULT_SUBNET_V6_PREFIX,
    DEFAULT_SUBNET_WINDOW_SECS, DEFAULT_THRESHOLD, DEFAULT_WINDOW_SECS,
};
use hiveguard_core::detectors::netkey::{
    validate_ipv6_prefix, validate_v4_subnet_prefix, DEFAULT_IPV6_PREFIX,
};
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
    /// Subnet tier (0 / absent = off).
    subnet_threshold: Option<u32>,
    subnet_window_secs: Option<u64>,
    subnet_ban_duration_secs: Option<u64>,
    subnet_v4_prefix: Option<u8>,
    subnet_v6_prefix: Option<u8>,
    subnet_min_distinct_ips: Option<usize>,
    /// Distinct-username tiers (0 / absent = off).
    distinct_users_threshold: Option<u32>,
    subnet_distinct_users_threshold: Option<u32>,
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
        let ban_secs = cfg.ban_duration_secs.unwrap_or(DEFAULT_BAN_SECS);
        HttpAuthFailureDetector::new(HttpAuthFailureConfig {
            statuses: cfg.statuses.unwrap_or_else(|| DEFAULT_STATUSES.to_vec()),
            paths: cfg.paths.unwrap_or_default(),
            vhosts: cfg.vhosts.unwrap_or_default(),
            threshold: cfg.threshold.unwrap_or(DEFAULT_THRESHOLD),
            window: Duration::from_secs(cfg.window_secs.unwrap_or(DEFAULT_WINDOW_SECS)),
            ban_duration: Duration::from_secs(ban_secs),
            ipv6_prefix: cfg.ipv6_prefix.unwrap_or(DEFAULT_IPV6_PREFIX),
            subnet_threshold: cfg.subnet_threshold.unwrap_or(0),
            subnet_window: Duration::from_secs(
                cfg.subnet_window_secs.unwrap_or(DEFAULT_SUBNET_WINDOW_SECS),
            ),
            subnet_ban_duration: Duration::from_secs(
                cfg.subnet_ban_duration_secs.unwrap_or(ban_secs),
            ),
            subnet_v4_prefix: cfg.subnet_v4_prefix.unwrap_or(DEFAULT_SUBNET_V4_PREFIX),
            subnet_v6_prefix: cfg.subnet_v6_prefix.unwrap_or(DEFAULT_SUBNET_V6_PREFIX),
            subnet_min_distinct_ips: cfg
                .subnet_min_distinct_ips
                .unwrap_or(DEFAULT_SUBNET_MIN_DISTINCT_IPS),
            distinct_users_threshold: cfg.distinct_users_threshold.unwrap_or(0),
            subnet_distinct_users_threshold: cfg.subnet_distinct_users_threshold.unwrap_or(0),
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
        validate_v4_subnet_prefix(
            "subnet_v4_prefix",
            cfg.subnet_v4_prefix.unwrap_or(DEFAULT_SUBNET_V4_PREFIX),
        )
        .map_err(PluginError::ConfigValidation)?;
        validate_ipv6_prefix(
            "subnet_v6_prefix",
            cfg.subnet_v6_prefix.unwrap_or(DEFAULT_SUBNET_V6_PREFIX),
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

    fn process_multi(&self, event: &NormalizedEvent) -> Vec<DetectionSignal> {
        self.detector.process_multi(event)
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
        let subnet = serde_json::json!({
            "subnet_threshold": 15, "subnet_window_secs": 86400, "subnet_ban_duration_secs": 86400,
            "subnet_v4_prefix": 24, "subnet_v6_prefix": 64, "subnet_min_distinct_ips": 2,
            "distinct_users_threshold": 4, "subnet_distinct_users_threshold": 8
        });
        assert!(hiveguard_plugin_api::validate_against_schema(schema, &subnet).is_ok());
        for bad in [
            serde_json::json!({ "subnet_window_secs": 0 }),
            serde_json::json!({ "subnet_min_distinct_ips": 0 }),
            serde_json::json!({ "subnet_v4_prefix": 33 }),
        ] {
            assert!(
                hiveguard_plugin_api::validate_against_schema(schema, &bad).is_err(),
                "{bad}"
            );
        }
    }

    fn with_user(mut ev: NormalizedEvent, user: &str) -> NormalizedEvent {
        ev.metadata.insert("remote_user".into(), user.into());
        ev
    }

    #[tokio::test]
    async fn subnet_and_user_keys_reach_the_detector() {
        let plugin = HttpAuthFailurePlugin::create(
            test_ctx(),
            serde_json::json!({
                "subnet_threshold": 4, "subnet_min_distinct_ips": 2,
                "subnet_ban_duration_secs": 7200, "distinct_users_threshold": 3
            }),
        )
        .await
        .unwrap();
        // Distinct usernames: the 3rd bans the source (before 10 failures).
        assert!(plugin
            .process(&with_user(unauthorized("100.64.81.1", "/"), "a"))
            .is_none());
        assert!(plugin
            .process(&with_user(unauthorized("100.64.81.1", "/"), "b"))
            .is_none());
        let multi = plugin.process_multi(&with_user(unauthorized("100.64.81.1", "/"), "c"));
        assert_eq!(multi.len(), 1);
        assert_eq!(multi[0].source_ip.to_string(), "100.64.81.1/32");
        // 4th credentialed failure of the /24, 2nd address: subnet ban.
        let multi = plugin.process_multi(&with_user(unauthorized("100.64.81.2", "/"), "a"));
        assert_eq!(multi[0].source_ip.to_string(), "100.64.81.0/24");
        assert_eq!(
            multi[0].suggested_action,
            Action::Ban(Duration::from_secs(7200))
        );
    }

    #[tokio::test]
    async fn defaults_keep_the_subnet_tiers_off() {
        let plugin = HttpAuthFailurePlugin::create(test_ctx(), serde_json::json!({}))
            .await
            .unwrap();
        for i in 1..=200u32 {
            let ip = format!("100.64.85.{}", i % 50 + 1);
            for s in plugin.process_multi(&with_user(unauthorized(&ip, "/"), &format!("u{i}"))) {
                assert_eq!(s.source_ip.prefix_len(), 32, "no subnet signal by default");
            }
        }
    }

    #[tokio::test]
    async fn too_wide_subnet_prefixes_are_rejected() {
        for bad in [
            serde_json::json!({ "subnet_v4_prefix": 8 }),
            serde_json::json!({ "subnet_v6_prefix": 32 }),
        ] {
            assert!(
                HttpAuthFailurePlugin::create(test_ctx(), bad.clone())
                    .await
                    .is_err(),
                "{bad}"
            );
        }
    }
}
