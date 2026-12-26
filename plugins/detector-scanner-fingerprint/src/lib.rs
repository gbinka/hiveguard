use std::collections::HashMap;
use std::time::Duration;

use chrono::Utc;
use hiveguard_core::Detector;
use hiveguard_core::detectors::netkey::{validate_ipv6_prefix, DEFAULT_IPV6_PREFIX};
use hiveguard_core::detectors::scanner_fingerprint::default_scanner_signatures;
use hiveguard_core::detectors::ScannerFingerprintDetector;
use hiveguard_core::models::{EventType, NormalizedEvent};
use hiveguard_plugin_api::prelude::*;
use serde::Deserialize;

pub const PLUGIN_ID: &str = "detector.scanner_fingerprint";
pub const PLUGIN_VERSION: &str = "0.1.0";

#[derive(Debug, Deserialize, Default)]
struct Config {
    scanners: Option<Vec<String>>,
    /// Appended to `scanners` (or to the defaults) — lets a config add
    /// signatures without copying the default list.
    #[serde(default)]
    extra_scanners: Vec<String>,
    ban_duration_secs: Option<u64>,
    /// IPv6 ban prefix (default 64; 0/128 = per address).
    ipv6_prefix: Option<u8>,
    /// Built-in marks of agentic attack tooling, applied on top of
    /// `scanners` even when a host sets that list (default on).
    agent_marks: Option<bool>,
}

pub struct ScannerFingerprintPlugin {
    manifest: PluginManifest,
    detector: ScannerFingerprintDetector,
}

impl ScannerFingerprintPlugin {
    pub fn manifest_fn() -> PluginManifest {
        PluginManifest {
            id: PLUGIN_ID,
            version: PLUGIN_VERSION,
            description: "Scanner fingerprint detector.",
            kind: PluginKind::Detector,
            author: "HiveGuard",
            docs_url: Some("https://github.com/anthropics/hiveguard/blob/main/plugins/detector-scanner-fingerprint/README.md"),
        }
    }

    pub fn create(
        ctx: PluginContext,
        cfg: serde_json::Value,
    ) -> BoxFuture<'static, PluginResult<Box<dyn DetectorPlugin>>> {
        Box::pin(async move {
            let mut plugin = ScannerFingerprintPlugin {
                manifest: Self::manifest_fn(),
                detector: ScannerFingerprintDetector::new(),
            };
            <ScannerFingerprintPlugin as Plugin>::init(&mut plugin, cfg).await?;
            let _ = ctx;
            Ok(Box::new(plugin) as Box<dyn DetectorPlugin>)
        })
    }

    fn from_config(cfg: Config) -> ScannerFingerprintDetector {
        let mut scanners = cfg.scanners.unwrap_or_else(default_scanner_signatures);
        scanners.extend(cfg.extra_scanners);
        let ban_duration = Duration::from_secs(cfg.ban_duration_secs.unwrap_or(259_200));
        ScannerFingerprintDetector::with_config(scanners, ban_duration)
            .with_ipv6_prefix(cfg.ipv6_prefix.unwrap_or(DEFAULT_IPV6_PREFIX))
            .with_agent_signatures(cfg.agent_marks.unwrap_or(true))
    }
}

#[async_trait]
impl Plugin for ScannerFingerprintPlugin {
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

impl DetectorPlugin for ScannerFingerprintPlugin {
    fn process(&self, event: &NormalizedEvent) -> Option<DetectionSignal> {
        self.detector.process(event)
    }
}

inventory::submit! {
    PluginDescriptor {
        id: PLUGIN_ID,
        kind: PluginKind::Detector,
        api_version: API_VERSION,
        manifest: ScannerFingerprintPlugin::manifest_fn,
        config_schema: include_str!("../schema.json"),
        factory: PluginFactory::Detector(ScannerFingerprintPlugin::create),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
        let p = ScannerFingerprintPlugin {
            manifest: ScannerFingerprintPlugin::manifest_fn(),
            detector: ScannerFingerprintDetector::new(),
        };
        assert_eq!(p.manifest().id, PLUGIN_ID);
        assert_eq!(p.manifest().kind, PluginKind::Detector);
    }

    #[tokio::test]
    async fn factory_accepts_defaults() {
        let p = ScannerFingerprintPlugin::create(test_ctx(), serde_json::json!({})).await;
        assert!(p.is_ok());
    }

    #[tokio::test]
    async fn factory_accepts_full_config() {
        let p = ScannerFingerprintPlugin::create(
            test_ctx(),
            serde_json::json!({
                "scanners": ["nikto", "sqlmap", "nuclei"],
                "ban_duration_secs": 7200,
                "agent_marks": false
            }),
        )
        .await;
        assert!(p.is_ok());
    }

    #[tokio::test]
    async fn agent_marks_survive_a_pinned_scanner_list() {
        use hiveguard_plugin_api::validate_against_schema;
        let schema = include_str!("../schema.json");
        validate_against_schema(schema, &serde_json::json!({ "agent_marks": false })).unwrap();
        assert!(validate_against_schema(schema, &serde_json::json!({ "agent_marks": 1 })).is_err());

        let with_ua = |ua: &str| {
            let mut metadata = HashMap::new();
            metadata.insert("user_agent".to_string(), ua.to_string());
            NormalizedEvent {
                timestamp: Utc::now(),
                source_ip: "100.64.0.22".parse().unwrap(),
                event_type: EventType::HttpRequest,
                source_name: "nginx".into(),
                raw_line: String::new(),
                metadata,
            }
        };
        let pinned = serde_json::json!({ "scanners": ["nikto"] });
        let on = ScannerFingerprintPlugin::create(test_ctx(), pinned).await.unwrap();
        assert!(on.process(&with_ua("Mozilla/5.0 (artex-recon)")).is_some());
        assert!(on.process(&with_ua("Fuzz Faster U Fool v2.3.0")).is_some());
        let off = serde_json::json!({ "scanners": ["nikto"], "agent_marks": false });
        let off = ScannerFingerprintPlugin::create(test_ctx(), off).await.unwrap();
        assert!(off.process(&with_ua("Mozilla/5.0 (artex-recon)")).is_none());
    }

    #[tokio::test]
    async fn process_returns_none_for_unrelated_event() {
        let p = ScannerFingerprintPlugin::create(test_ctx(), serde_json::json!({}))
            .await
            .unwrap();
        assert!(p.process(&unrelated_event()).is_none());
    }

    fn ua_event(ip: &str, ua: &str) -> NormalizedEvent {
        let mut metadata = HashMap::new();
        metadata.insert("path".to_string(), "/".to_string());
        metadata.insert("user_agent".to_string(), ua.to_string());
        NormalizedEvent {
            timestamp: Utc::now(),
            source_ip: ip.parse().unwrap(),
            event_type: EventType::HttpRequest,
            source_name: "nginx".into(),
            raw_line: String::new(),
            metadata,
        }
    }

    #[tokio::test]
    async fn extra_scanners_extend_an_overridden_list() {
        let p = ScannerFingerprintPlugin::create(
            test_ctx(),
            serde_json::json!({ "scanners": ["nikto"], "extra_scanners": ["L9Scan"], "ipv6_prefix": 128 }),
        )
        .await
        .unwrap();
        assert!(p.process(&ua_event("100.64.0.1", "Nikto/2.5")).is_some());
        assert!(p.process(&ua_event("100.64.0.1", "l9scan/2.0")).is_some());
        assert!(p.process(&ua_event("100.64.0.1", "wp2shell")).is_none(), "override drops defaults");
        let s = p.process(&ua_event("2001:db8::5", "nikto")).unwrap();
        assert_eq!(s.source_ip.prefix_len(), 128);
    }

    #[tokio::test]
    async fn defaults_include_new_signatures() {
        let p = ScannerFingerprintPlugin::create(test_ctx(), serde_json::json!({})).await.unwrap();
        assert!(p.process(&ua_event("100.64.0.1", "wp2shell/1.0")).is_some());
        assert!(p.process(&ua_event("100.64.0.1", "${jndi:ldap://x}")).is_some());
        assert!(ScannerFingerprintPlugin::create(test_ctx(), serde_json::json!({"ipv6_prefix": 20}))
            .await
            .is_err());
    }
}
