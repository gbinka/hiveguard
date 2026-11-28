mod netdev_parser;
mod parsers;
mod source;
mod syslog_parser;
mod syslog_router;

use ipnet::IpNet;
use std::sync::Arc;

use serde::Deserialize;

use hiveguard_core::config::{
    SyslogRouteConfig, SyslogRouteParser, SyslogTcpConfig, SyslogTlsConfig, SyslogUdpConfig,
};
use hiveguard_plugin_api::prelude::*;

use crate::source::{run_tcp, run_tls, run_udp};
use crate::syslog_router::SyslogRouter;

pub const UDP_PLUGIN_ID: &str = "source.syslog.udp";
pub const TCP_PLUGIN_ID: &str = "source.syslog.tcp";
pub const TLS_PLUGIN_ID: &str = "source.syslog.tls";
const PLUGIN_VERSION: &str = "0.1.0";

#[derive(Debug, Clone, Deserialize)]
struct UdpPluginConfig {
    #[serde(flatten)]
    transport: SyslogUdpConfig,
    #[serde(default)]
    trusted_senders: Option<Vec<IpNet>>,
    #[serde(default)]
    routes: Vec<SyslogRouteConfig>,
}

#[derive(Debug, Clone, Deserialize)]
struct TcpPluginConfig {
    #[serde(flatten)]
    transport: SyslogTcpConfig,
    #[serde(default)]
    trusted_senders: Option<Vec<IpNet>>,
    #[serde(default)]
    routes: Vec<SyslogRouteConfig>,
}

#[derive(Debug, Clone, Deserialize)]
struct TlsPluginConfig {
    #[serde(flatten)]
    transport: SyslogTlsConfig,
    #[serde(default)]
    trusted_senders: Option<Vec<IpNet>>,
    #[serde(default)]
    routes: Vec<SyslogRouteConfig>,
}

enum Mode {
    Udp(SyslogUdpConfig),
    Tcp(SyslogTcpConfig),
    Tls(SyslogTlsConfig),
}

/// Transport peer authorization, independent of attacker-controlled syslog
/// hostname/app-name and the source IP contained in the log payload.
pub(crate) struct SenderPolicy {
    networks: Option<Vec<IpNet>>,
}

impl SenderPolicy {
    fn new(networks: Option<Vec<IpNet>>, mutual_tls: bool) -> Self {
        Self {
            networks: networks.or_else(|| {
                if mutual_tls {
                    None
                } else {
                    Some(vec![
                        "127.0.0.0/8".parse().unwrap(),
                        "::1/128".parse().unwrap(),
                    ])
                }
            }),
        }
    }

    fn allows(&self, ip: std::net::IpAddr) -> bool {
        // Canonicalize mapped IPv4 peers before applying IPv4 ACLs.
        let ip = match ip {
            std::net::IpAddr::V6(v6) => v6.to_ipv4_mapped().map(std::net::IpAddr::V4).unwrap_or(ip),
            _ => ip,
        };
        self.networks
            .as_ref()
            .map_or(true, |nets| nets.iter().any(|net| net.contains(&ip)))
    }
}

/// What the routes do with messages whose app-name is `sshd`.
#[derive(Debug, PartialEq, Eq)]
enum SshdRoute {
    /// No explicit route: the built-in default parses them as SSH.
    Default,
    /// An explicit route decides (`parser: ssh` accepts, `drop` ignores, ...).
    Explicit(SyslogRouteParser),
}

fn sshd_route(routes: &[SyslogRouteConfig]) -> SshdRoute {
    routes
        .iter()
        .find(|r| {
            r.r#match.app_name.as_deref().is_some_and(|a| a.eq_ignore_ascii_case("sshd"))
                && r.r#match.hostname_pattern.is_none()
                && r.r#match.facility.is_none()
        })
        .map_or(SshdRoute::Default, |r| SshdRoute::Explicit(r.parser.clone()))
}

/// The syslog app-name is chosen by the sender: any process allowed to reach
/// the listener (by default every local process, via loopback or the local
/// rsyslog that forwards `logger -t sshd ...`) can claim to be sshd and get an
/// arbitrary address banned. Warn unless a route makes the choice explicit.
fn log_sshd_tag_trust(plugin_id: &str, routes: &[SyslogRouteConfig]) {
    if sshd_route(routes) == SshdRoute::Default {
        tracing::warn!(
            plugin = plugin_id,
            "messages with app-name sshd are parsed as SSH events, but the app-name is set by \
             the sender and any local process can forge it; prefer source.journald for SSH \
             (verifies _COMM and _UID=0). Add a route {{match: {{app_name: sshd}}, parser: drop}} \
             to ignore them, or parser: ssh to keep them and silence this warning"
        );
    }
}

struct State {
    mode: Mode,
    senders: Arc<SenderPolicy>,
    router: Arc<SyslogRouter>,
}

pub struct SyslogSourcePlugin {
    manifest: PluginManifest,
    state: Option<State>,
}

impl SyslogSourcePlugin {
    fn manifest_for(id: &'static str, description: &'static str) -> PluginManifest {
        PluginManifest {
            id,
            version: PLUGIN_VERSION,
            description,
            kind: PluginKind::LogSource,
            author: "HiveGuard",
            docs_url: Some(
                "https://github.com/anthropics/hiveguard/blob/main/plugins/source-syslog/README.md",
            ),
        }
    }

    fn create_with_manifest(
        cfg: serde_json::Value,
        manifest: PluginManifest,
    ) -> BoxFuture<'static, PluginResult<Box<dyn LogSourcePlugin>>> {
        Box::pin(async move {
            let mut plugin = SyslogSourcePlugin {
                manifest,
                state: None,
            };
            <SyslogSourcePlugin as Plugin>::init(&mut plugin, cfg).await?;
            Ok(Box::new(plugin) as Box<dyn LogSourcePlugin>)
        })
    }

    pub fn create_udp(
        _ctx: PluginContext,
        cfg: serde_json::Value,
    ) -> BoxFuture<'static, PluginResult<Box<dyn LogSourcePlugin>>> {
        Self::create_with_manifest(
            cfg,
            Self::manifest_for(UDP_PLUGIN_ID, "Network syslog source over UDP (RFC 5426)."),
        )
    }

    pub fn create_tcp(
        _ctx: PluginContext,
        cfg: serde_json::Value,
    ) -> BoxFuture<'static, PluginResult<Box<dyn LogSourcePlugin>>> {
        Self::create_with_manifest(
            cfg,
            Self::manifest_for(TCP_PLUGIN_ID, "Network syslog source over TCP (RFC 6587)."),
        )
    }

    pub fn create_tls(
        _ctx: PluginContext,
        cfg: serde_json::Value,
    ) -> BoxFuture<'static, PluginResult<Box<dyn LogSourcePlugin>>> {
        Self::create_with_manifest(
            cfg,
            Self::manifest_for(TLS_PLUGIN_ID, "Network syslog source over TLS (RFC 5425)."),
        )
    }

    fn build_state(plugin_id: &str, cfg: serde_json::Value) -> PluginResult<State> {
        match plugin_id {
            UDP_PLUGIN_ID => {
                let cfg: UdpPluginConfig = serde_json::from_value(cfg)
                    .map_err(|e| PluginError::ConfigValidation(e.to_string()))?;
                log_sshd_tag_trust(plugin_id, &cfg.routes);
                Ok(State {
                    senders: Arc::new(SenderPolicy::new(cfg.trusted_senders, false)),
                    mode: Mode::Udp(cfg.transport),
                    router: Arc::new(SyslogRouter::from_config(&cfg.routes)?),
                })
            }
            TCP_PLUGIN_ID => {
                let cfg: TcpPluginConfig = serde_json::from_value(cfg)
                    .map_err(|e| PluginError::ConfigValidation(e.to_string()))?;
                log_sshd_tag_trust(plugin_id, &cfg.routes);
                Ok(State {
                    senders: Arc::new(SenderPolicy::new(cfg.trusted_senders, false)),
                    mode: Mode::Tcp(cfg.transport),
                    router: Arc::new(SyslogRouter::from_config(&cfg.routes)?),
                })
            }
            TLS_PLUGIN_ID => {
                let cfg: TlsPluginConfig = serde_json::from_value(cfg)
                    .map_err(|e| PluginError::ConfigValidation(e.to_string()))?;
                log_sshd_tag_trust(plugin_id, &cfg.routes);
                Ok(State {
                    senders: Arc::new(SenderPolicy::new(
                        cfg.trusted_senders,
                        cfg.transport.ca_cert.is_some(),
                    )),
                    mode: Mode::Tls(cfg.transport),
                    router: Arc::new(SyslogRouter::from_config(&cfg.routes)?),
                })
            }
            other => Err(PluginError::Runtime(format!(
                "unsupported plugin id: {other}"
            ))),
        }
    }
}

#[async_trait]
impl Plugin for SyslogSourcePlugin {
    fn manifest(&self) -> &PluginManifest {
        &self.manifest
    }

    async fn init(&mut self, cfg: serde_json::Value) -> PluginResult<()> {
        self.state = Some(Self::build_state(self.manifest.id, cfg)?);
        Ok(())
    }

    async fn shutdown(&mut self) -> PluginResult<()> {
        self.state = None;
        Ok(())
    }
}

#[async_trait]
impl LogSourcePlugin for SyslogSourcePlugin {
    async fn run(&mut self, sink: EventSink, shutdown: CancellationToken) -> PluginResult<()> {
        let state = self
            .state
            .as_ref()
            .ok_or_else(|| PluginError::Runtime("log source used before init".into()))?;
        match &state.mode {
            Mode::Udp(config) => {
                run_udp(
                    config.clone(),
                    state.router.clone(),
                    state.senders.clone(),
                    self.manifest.id.to_string(),
                    sink,
                    shutdown,
                )
                .await
            }
            Mode::Tcp(config) => {
                run_tcp(
                    config.clone(),
                    state.router.clone(),
                    state.senders.clone(),
                    self.manifest.id.to_string(),
                    sink,
                    shutdown,
                )
                .await
            }
            Mode::Tls(config) => {
                run_tls(
                    config.clone(),
                    state.router.clone(),
                    state.senders.clone(),
                    self.manifest.id.to_string(),
                    sink,
                    shutdown,
                )
                .await
            }
        }
    }
}

inventory::submit! {
    PluginDescriptor {
        id: UDP_PLUGIN_ID,
        kind: PluginKind::LogSource,
        api_version: API_VERSION,
        manifest: || SyslogSourcePlugin::manifest_for(UDP_PLUGIN_ID, "Network syslog source over UDP (RFC 5426)."),
        config_schema: include_str!("../schema-udp.json"),
        factory: PluginFactory::LogSource(SyslogSourcePlugin::create_udp),
    }
}

inventory::submit! {
    PluginDescriptor {
        id: TCP_PLUGIN_ID,
        kind: PluginKind::LogSource,
        api_version: API_VERSION,
        manifest: || SyslogSourcePlugin::manifest_for(TCP_PLUGIN_ID, "Network syslog source over TCP (RFC 6587)."),
        config_schema: include_str!("../schema-tcp.json"),
        factory: PluginFactory::LogSource(SyslogSourcePlugin::create_tcp),
    }
}

inventory::submit! {
    PluginDescriptor {
        id: TLS_PLUGIN_ID,
        kind: PluginKind::LogSource,
        api_version: API_VERSION,
        manifest: || SyslogSourcePlugin::manifest_for(TLS_PLUGIN_ID, "Network syslog source over TLS (RFC 5425)."),
        config_schema: include_str!("../schema-tls.json"),
        factory: PluginFactory::LogSource(SyslogSourcePlugin::create_tls),
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use hiveguard_plugin_api::context::parking_lot_compat::RegistryHandle;
    use hiveguard_plugin_api::secrets::SecretResolver;

    use super::*;

    fn test_context(plugin_id: &str) -> PluginContext {
        PluginContext::new(
            plugin_id.to_string(),
            std::env::temp_dir().join("hg-source-syslog-tests"),
            Arc::new(SecretResolver::new()),
            PluginMetrics {
                registry: Arc::new(RegistryHandle::default()),
                plugin_id: plugin_id.to_string(),
            },
            CancellationToken::new(),
        )
    }

    #[tokio::test]
    async fn init_accepts_udp_config() {
        let plugin = SyslogSourcePlugin::create_udp(
            test_context(UDP_PLUGIN_ID),
            serde_json::json!({
                "listen": "127.0.0.1:5514",
                "routes": [
                    {
                        "match": { "app_name": "kernel" },
                        "parser": "iptables"
                    }
                ]
            }),
        )
        .await
        .unwrap();
        assert_eq!(plugin.manifest().id, UDP_PLUGIN_ID);
    }

    #[test]
    fn sshd_route_detects_explicit_operator_choice() {
        let routes = |v: serde_json::Value| -> Vec<SyslogRouteConfig> { serde_json::from_value(v).unwrap() };
        assert_eq!(sshd_route(&[]), SshdRoute::Default);
        assert_eq!(
            sshd_route(&routes(serde_json::json!([{ "match": { "app_name": "kernel" }, "parser": "iptables" }]))),
            SshdRoute::Default
        );
        // A route limited to one host does not decide for every sender.
        assert_eq!(
            sshd_route(&routes(serde_json::json!([{ "match": { "app_name": "sshd", "hostname_pattern": "web-*" }, "parser": "drop" }]))),
            SshdRoute::Default
        );
        assert_eq!(
            sshd_route(&routes(serde_json::json!([{ "match": { "app_name": "SSHD" }, "parser": "drop" }]))),
            SshdRoute::Explicit(SyslogRouteParser::Drop)
        );
        assert_eq!(
            sshd_route(&routes(serde_json::json!([{ "match": { "app_name": "sshd" }, "parser": "ssh" }]))),
            SshdRoute::Explicit(SyslogRouteParser::Ssh)
        );
    }

    /// What a local `logger -t sshd` relayed by rsyslog looks like: parsed as
    /// SSH by default, ignored once the recommended drop route is configured.
    #[test]
    fn sshd_drop_route_ignores_forged_sshd_messages() {
        let forged = "<38>Apr  8 14:30:22 host sshd[123]: Failed password for root from 100.64.31.1 port 22 ssh2";
        let route = |routes: Vec<SyslogRouteConfig>| {
            let msg = crate::syslog_parser::parse_syslog(forged).unwrap();
            SyslogRouter::from_config(&routes).unwrap().route(msg, UDP_PLUGIN_ID, None)
        };
        let ev = route(vec![]).expect("built-in default parses app-name sshd");
        assert_eq!(ev.source_ip, "100.64.31.1".parse::<std::net::IpAddr>().unwrap());
        let drop: Vec<SyslogRouteConfig> =
            serde_json::from_value(serde_json::json!([{ "match": { "app_name": "sshd" }, "parser": "drop" }])).unwrap();
        assert!(route(drop).is_none());
    }

    #[test]
    fn unauthenticated_syslog_requires_explicit_remote_sender_trust() {
        for plugin_id in [UDP_PLUGIN_ID, TCP_PLUGIN_ID, TLS_PLUGIN_ID] {
            let cfg =
                serde_json::json!({"listen": "0.0.0.0:5514", "cert": "unused", "key": "unused"});
            let state = SyslogSourcePlugin::build_state(plugin_id, cfg).unwrap();
            assert!(state.senders.allows("127.0.0.1".parse().unwrap()));
            assert!(state.senders.allows("::1".parse().unwrap()));
            assert!(!state.senders.allows("11.22.33.44".parse().unwrap()));
        }
    }

    #[test]
    fn explicit_sender_acl_is_applied_even_with_mutual_tls() {
        let networks = vec!["11.22.33.0/24".parse().unwrap()];
        for mutual_tls in [false, true] {
            let policy = SenderPolicy::new(Some(networks.clone()), mutual_tls);
            assert!(policy.allows("11.22.33.44".parse().unwrap()));
            assert!(policy.allows("::ffff:11.22.33.44".parse().unwrap()));
            assert!(!policy.allows("11.22.34.44".parse().unwrap()));
            assert!(!policy.allows("127.0.0.1".parse().unwrap()));
        }
        assert!(SenderPolicy::new(None, true).allows("11.22.33.44".parse().unwrap()));
        assert!(!SenderPolicy::new(Some(vec![]), true).allows("11.22.33.44".parse().unwrap()));
    }

    #[test]
    fn malformed_sender_network_rejected_at_init() {
        assert!(SyslogSourcePlugin::build_state(
            TCP_PLUGIN_ID,
            serde_json::json!({
                "listen": "0.0.0.0:5514", "trusted_senders": ["not-a-network"]
            })
        )
        .is_err());
    }

    #[test]
    fn invalid_custom_route_rejected() {
        let result = SyslogSourcePlugin::build_state(
            UDP_PLUGIN_ID,
            serde_json::json!({
                "listen": "127.0.0.1:5514",
                "routes": [
                    {
                        "match": { "app_name": "myapp" },
                        "parser": "custom",
                        "pattern": "[broken"
                    }
                ]
            }),
        );
        assert!(matches!(
            result,
            Err(PluginError::Other(_)) | Err(PluginError::ConfigValidation(_))
        ));
    }
}
