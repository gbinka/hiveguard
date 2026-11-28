use std::time::Duration;

use serde::Deserialize;

use hiveguard_enforce::enforcer::Enforcer as LegacyEnforcer;
use hiveguard_enforce::NftablesEnforcer;
use hiveguard_plugin_api::prelude::*;

const PLUGIN_ID: &str = "enforcer.nftables";
const PLUGIN_VERSION: &str = "0.1.0";

#[derive(Debug, Deserialize)]
struct Config {
    table: String,
    set_name: String,
    #[serde(default = "default_batch_interval")]
    batch_interval_secs: u64,
    /// Also drop banned sources on a `prerouting` hook chain (priority -300),
    /// covering DNAT-ed traffic such as Docker published ports. Default off.
    #[serde(default)]
    prerouting_hook: bool,
    /// Apply single bans/unbans as one `add element`/`delete element`
    /// transaction (falls back to a full set rewrite on any error). Default on.
    #[serde(default = "default_incremental_updates")]
    incremental_updates: bool,
    /// WARN when the number of active bans exceeds this (0 = off). Alarm only.
    #[serde(default = "default_ban_count_warn_threshold")]
    ban_count_warn_threshold: usize,
    /// Accept replies to connections opened by this host before the `input`
    /// drop rules (`ct state established,related ct direction reply`). Off.
    #[serde(default)]
    accept_outbound_replies: bool,
}

fn default_ban_count_warn_threshold() -> usize {
    hiveguard_enforce::nftables::DEFAULT_BAN_COUNT_WARN
}

fn default_incremental_updates() -> bool {
    true
}

fn default_batch_interval() -> u64 {
    1
}

pub struct NftablesPlugin {
    manifest: PluginManifest,
    inner: Option<NftablesEnforcer>,
}

impl NftablesPlugin {
    pub fn manifest_fn() -> PluginManifest {
        PluginManifest {
            id: PLUGIN_ID,
            version: PLUGIN_VERSION,
            description: "nftables firewall enforcer.",
            kind: PluginKind::Enforcer,
            author: "HiveGuard",
            docs_url: Some("https://github.com/anthropics/hiveguard/blob/main/plugins/enforcer-nftables/README.md"),
        }
    }

    pub fn create(
        _ctx: PluginContext,
        cfg: serde_json::Value,
    ) -> BoxFuture<'static, PluginResult<Box<dyn EnforcerPlugin>>> {
        Box::pin(async move {
            let mut plugin = NftablesPlugin {
                manifest: Self::manifest_fn(),
                inner: None,
            };
            <NftablesPlugin as Plugin>::init(&mut plugin, cfg).await?;
            Ok(Box::new(plugin) as Box<dyn EnforcerPlugin>)
        })
    }

    fn inner_mut(&mut self) -> PluginResult<&mut NftablesEnforcer> {
        self.inner
            .as_mut()
            .ok_or_else(|| PluginError::Runtime("plugin used before init".into()))
    }

    fn inner_ref(&self) -> PluginResult<&NftablesEnforcer> {
        self.inner
            .as_ref()
            .ok_or_else(|| PluginError::Runtime("plugin used before init".into()))
    }
}

#[async_trait]
impl Plugin for NftablesPlugin {
    fn manifest(&self) -> &PluginManifest { &self.manifest }

    async fn init(&mut self, cfg: serde_json::Value) -> PluginResult<()> {
        let parsed: Config = serde_json::from_value(cfg)
            .map_err(|e| PluginError::ConfigValidation(e.to_string()))?;

        self.inner = Some(
            NftablesEnforcer::new(
                parsed.table,
                parsed.set_name,
                Duration::from_secs(parsed.batch_interval_secs),
            )
            .with_prerouting_hook(parsed.prerouting_hook)
            .with_incremental_updates(parsed.incremental_updates)
            .with_ban_count_warn(parsed.ban_count_warn_threshold)
            .with_accept_outbound_replies(parsed.accept_outbound_replies),
        );
        Ok(())
    }
}

#[async_trait]
impl EnforcerPlugin for NftablesPlugin {
    async fn setup(&mut self) -> PluginResult<()> {
        self.inner_mut()?.setup().await.map_err(|e| PluginError::Runtime(e.to_string()))
    }

    async fn apply_ban(&mut self, subject: &ipnet::IpNet) -> PluginResult<()> {
        self.inner_mut()?.apply_ban(subject).await.map_err(|e| PluginError::Runtime(e.to_string()))
    }

    async fn remove_ban(&mut self, subject: &ipnet::IpNet) -> PluginResult<()> {
        self.inner_mut()?.remove_ban(subject).await.map_err(|e| PluginError::Runtime(e.to_string()))
    }

    async fn sync_full(&mut self, banned: &[ipnet::IpNet]) -> PluginResult<()> {
        self.inner_mut()?.sync_full(banned).await.map_err(|e| PluginError::Runtime(e.to_string()))
    }

    async fn get_current_bans(&self) -> PluginResult<Vec<ipnet::IpNet>> {
        self.inner_ref()?.get_current_bans().await.map_err(|e| PluginError::Runtime(e.to_string()))
    }
}

inventory::submit! {
    PluginDescriptor {
        id: PLUGIN_ID,
        kind: PluginKind::Enforcer,
        api_version: API_VERSION,
        manifest: NftablesPlugin::manifest_fn,
        config_schema: include_str!("../schema.json"),
        factory: PluginFactory::Enforcer(NftablesPlugin::create),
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

    #[test]
    fn manifest_has_correct_id_and_kind() {
        let manifest = NftablesPlugin::manifest_fn();
        assert_eq!(manifest.id, PLUGIN_ID);
        assert_eq!(manifest.kind, PluginKind::Enforcer);
    }

    #[tokio::test]
    async fn factory_accepts_valid_config() {
        let cfg = serde_json::json!({
            "table": "hiveguard",
            "set_name": "hiveguard_blocklist",
            "batch_interval_secs": 1
        });
        let _plugin = NftablesPlugin::create(test_ctx(), cfg).await.unwrap();
    }

    #[tokio::test]
    async fn prerouting_hook_defaults_off_and_can_be_enabled() {
        let mut plugin = NftablesPlugin {
            manifest: NftablesPlugin::manifest_fn(),
            inner: None,
        };
        let base = serde_json::json!({"table": "hiveguard", "set_name": "hiveguard_blocklist"});
        plugin.init(base.clone()).await.unwrap();
        assert!(!plugin.inner_ref().unwrap().prerouting_hook());
        let mut enabled = base;
        enabled["prerouting_hook"] = serde_json::json!(true);
        plugin.init(enabled).await.unwrap();
        assert!(plugin.inner_ref().unwrap().prerouting_hook());
    }

    #[tokio::test]
    async fn incremental_updates_default_on_and_can_be_disabled() {
        let mut plugin = NftablesPlugin {
            manifest: NftablesPlugin::manifest_fn(),
            inner: None,
        };
        let base = serde_json::json!({"table": "hiveguard", "set_name": "hiveguard_blocklist"});
        plugin.init(base.clone()).await.unwrap();
        assert!(plugin.inner_ref().unwrap().incremental_updates());
        assert!(!plugin.inner_ref().unwrap().accept_outbound_replies());
        let mut disabled = base;
        disabled["incremental_updates"] = serde_json::json!(false);
        disabled["accept_outbound_replies"] = serde_json::json!(true);
        disabled["ban_count_warn_threshold"] = serde_json::json!(0);
        plugin.init(disabled).await.unwrap();
        assert!(!plugin.inner_ref().unwrap().incremental_updates());
        assert!(plugin.inner_ref().unwrap().accept_outbound_replies());
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../schema.json")).unwrap();
        assert_eq!(
            schema["properties"]["incremental_updates"]["type"],
            serde_json::json!("boolean")
        );
    }

    #[test]
    fn schema_accepts_prerouting_hook_boolean_only() {
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../schema.json")).unwrap();
        assert_eq!(
            schema["properties"]["prerouting_hook"]["type"],
            serde_json::json!("boolean")
        );
        assert_eq!(schema["additionalProperties"], serde_json::json!(false));
    }

    #[tokio::test]
    async fn factory_rejects_invalid_config() {
        let bad_cfg = serde_json::json!({ "batch_interval_secs": 1 });
        match NftablesPlugin::create(test_ctx(), bad_cfg).await {
            Err(PluginError::ConfigValidation(_)) => {}
            Err(other) => panic!("expected ConfigValidation, got {other:?}"),
            Ok(_) => panic!("expected error"),
        }
    }
}
