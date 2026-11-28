//! Whitelist ⇄ ban-store reconciliation.
//!
//! The whitelist is only consulted on the *new signal* path, so a ban that is
//! already in the store survives any whitelist entry added afterwards — it is
//! re-pushed to the firewall by the enforcer sync on every restart, until it
//! expires. These helpers close that gap: whenever the whitelist grows, the
//! bans it now covers are revoked from the store (and from the firewall, if a
//! live enforcer is supplied).
//!
//! Ordering matters at startup: the config whitelist must be in the state
//! *before* `sync_full`, otherwise covered bans reach nftables regardless.
//!
//! The node's own infrastructure (cluster seeds and peers, DNS resolvers) is
//! protected the same way but only for the running process
//! (`node.protect_infrastructure`, see [`infrastructure_nets`]).

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use tokio::sync::Mutex;
use tracing::{info, warn};

use hiveguard_core::ban_store::BanStore;
use hiveguard_core::config::{HiveGuardConfig, SeedPeer};
use hiveguard_core::persistence::StateManager;
use hiveguard_enforce::Enforcer;

/// Load the config whitelist into the state and revoke the bans it covers.
///
/// Returns the revoked ban subjects. Call this **before** syncing the ban
/// store to the enforcer.
pub async fn apply_config_whitelist(
    state: &Arc<Mutex<StateManager>>,
    nets: impl IntoIterator<Item = IpNet>,
) -> Result<Vec<IpNet>, hiveguard_core::errors::HiveGuardError> {
    let mut st = state.lock().await;
    for net in nets {
        if !st.whitelist().covers(&net) {
            st.add_whitelist(net)?;
        }
    }
    st.revoke_bans_covered_by_whitelist()
}

/// Load the config whitelist, revoke the bans it covers, and only then push
/// what remains to the enforcer.
///
/// The two steps live in one function because their order is the fix for the
/// startup half of the bug: the snapshot carries the *previous* whitelist, so
/// syncing first hands the firewall bans the current config forbids.
pub async fn init_whitelist_and_sync(
    state: &Arc<Mutex<StateManager>>,
    nets: impl IntoIterator<Item = IpNet>,
    enforcer: &mut dyn Enforcer,
) -> Result<(), hiveguard_core::errors::HiveGuardError> {
    apply_config_whitelist(state, nets).await?;

    let st = state.lock().await;
    let current_bans: Vec<IpNet> = st
        .ban_store()
        .get_all_bans()
        .iter()
        .filter(|b| b.expires_at.is_none_or(|exp| exp > chrono::Utc::now()))
        .map(|b| b.subject)
        .collect();
    info!(
        count = current_bans.len(),
        "Syncing existing bans to enforcer"
    );
    enforcer.sync_full(&current_bans).await
}

/// Drop revoked subjects from a live enforcer. Used on the runtime path
/// (`whitelist add` via socket or REST); at startup the subsequent `sync_full`
/// already rewrites the whole set, so there is nothing to remove.
pub async fn drop_from_enforcer(
    enforcer: &Arc<Mutex<Box<dyn Enforcer>>>,
    revoked: &[IpNet],
) -> Result<(), hiveguard_core::errors::HiveGuardError> {
    if revoked.is_empty() {
        return Ok(());
    }
    let mut enf = enforcer.lock().await;
    let mut failure = None;
    for subject in revoked {
        if let Err(e) = enf.remove_ban(subject).await {
            warn!(subject = %subject, "whitelist revoke: enforcer remove failed: {}", e);
            failure = Some(e);
        }
    }
    match failure {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

// --- Infrastructure protection (`node.protect_infrastructure`) ---

/// resolv.conf files read once at startup. On systemd-resolved hosts
/// `/etc/resolv.conf` names only the 127.0.0.53 stub (loopback, protected
/// anyway); the real upstream resolvers are in the second file.
pub const RESOLV_CONF_PATHS: &[&str] = &["/etc/resolv.conf", "/run/systemd/resolve/resolv.conf"];

/// Budget for resolving seed host names at startup.
const SEED_RESOLVE_TIMEOUT: Duration = Duration::from_secs(3);

/// One address as a host network; an IPv4-mapped IPv6 address (dual-stack
/// socket) becomes the IPv4 host it stands for.
pub fn host_net(ip: IpAddr) -> IpNet {
    IpNet::from(ip.to_canonical())
}

/// `nameserver` addresses of a resolv.conf text (zone ids dropped).
pub fn parse_resolv_conf(text: &str) -> Vec<IpNet> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            if words.next()? != "nameserver" {
                return None;
            }
            let addr = words.next()?.split('%').next()?;
            addr.parse::<IpAddr>().ok().map(host_net)
        })
        .collect()
}

/// Host part of a seed address: `ip:port`, `[v6]:port`, a bare address,
/// `name:port` or a bare name.
fn seed_host(raw: &str) -> &str {
    let raw = raw.trim();
    if let Some(rest) = raw.strip_prefix('[') {
        return rest.split(']').next().unwrap_or(rest);
    }
    match raw.rsplit_once(':') {
        // Exactly one colon: host:port. More: a bare IPv6 address.
        Some((host, port)) if !host.contains(':') && port.parse::<u16>().is_ok() => host,
        _ => raw,
    }
}

/// Addresses of the configured seeds; host names are resolved once
/// (unresolvable ones are skipped with a warning).
pub async fn seed_nets(seeds: &[SeedPeer]) -> Vec<IpNet> {
    let mut out = Vec::new();
    for seed in seeds {
        let host = seed_host(seed.address());
        if host.is_empty() {
            continue;
        }
        if let Ok(ip) = host.parse::<IpAddr>() {
            out.push(host_net(ip));
            continue;
        }
        match tokio::time::timeout(SEED_RESOLVE_TIMEOUT, tokio::net::lookup_host((host, 0))).await {
            Ok(Ok(addrs)) => out.extend(addrs.map(|a| host_net(a.ip()))),
            Ok(Err(e)) => warn!(seed = %seed.address(), "infrastructure protection: cannot resolve seed: {e}"),
            Err(_) => warn!(seed = %seed.address(), "infrastructure protection: seed resolution timed out"),
        }
    }
    out
}

/// Networks protected by `node.protect_infrastructure`: seed addresses and
/// DNS resolvers (read once). Connected cluster peers are added at runtime
/// by the cluster. Loopback and unspecified addresses are left out (the
/// immutable whitelist covers them).
pub async fn infrastructure_nets(config: &HiveGuardConfig) -> Vec<IpNet> {
    let mut nets = seed_nets(&config.node.seeds).await;
    for path in RESOLV_CONF_PATHS {
        if let Ok(text) = std::fs::read_to_string(path) {
            nets.extend(parse_resolv_conf(&text));
        }
    }
    nets.retain(|n| !n.addr().is_loopback() && !n.addr().is_unspecified());
    nets.sort();
    nets.dedup();
    nets
}

/// Protect `nets` for this run (see [`StateManager::protect_runtime`]) and,
/// on the runtime path, drop the bans they revoke from the live enforcer.
/// At startup pass `None`: the following `sync_full` rewrites the sets.
pub async fn protect_infrastructure(
    state: &Arc<Mutex<StateManager>>,
    enforcer: Option<&Arc<Mutex<Box<dyn Enforcer>>>>,
    nets: Vec<IpNet>,
    what: &str,
) {
    if nets.is_empty() {
        return;
    }
    let revoked = {
        let mut st = state.lock().await;
        let new: Vec<IpNet> = nets
            .iter()
            .copied()
            .filter(|n| !st.whitelist().protected_entries().contains(&n.trunc()))
            .collect();
        if new.is_empty() {
            return;
        }
        let list = new.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", ");
        info!(kind = what, nets = %list, "infrastructure protection: never banning these addresses");
        match st.protect_runtime(new) {
            Ok(revoked) => revoked,
            Err(e) => {
                warn!(kind = what, "infrastructure protection: revoking covered bans failed: {e}");
                return;
            }
        }
    };
    if !revoked.is_empty() {
        let list = revoked.iter().map(|n| n.to_string()).collect::<Vec<_>>().join(", ");
        info!(kind = what, revoked = %list, "infrastructure protection: revoked bans");
        if let Some(enforcer) = enforcer {
            if let Err(e) = drop_from_enforcer(enforcer, &revoked).await {
                warn!(kind = what, "infrastructure protection: enforcer remove failed: {e}");
            }
        }
    }
}

#[cfg(test)]
mod infra_tests {
    use super::*;
    use hiveguard_core::models::{BanRecord, BanSource};
    use hiveguard_core::persistence::wal::WalSyncMode;

    #[test]
    fn resolv_conf_nameservers_are_parsed() {
        let text = "# generated\n; comment\nnameserver 192.0.2.53\nnameserver  2001:db8::53\n\
                    nameserver fe80::1%eth0\nnameserver ::ffff:198.51.100.7\nsearch example.org\n\
                    options edns0\nnameserver not-an-ip\n";
        let got: Vec<String> = parse_resolv_conf(text).iter().map(|n| n.to_string()).collect();
        assert_eq!(
            got,
            ["192.0.2.53/32", "2001:db8::53/128", "fe80::1/128", "198.51.100.7/32"]
        );
    }

    #[test]
    fn seed_hosts_are_extracted() {
        for (raw, host) in [
            ("192.0.2.10:7946", "192.0.2.10"),
            ("[2001:db8::7]:7946", "2001:db8::7"),
            ("2001:db8::7", "2001:db8::7"),
            ("192.0.2.10", "192.0.2.10"),
            ("node-a.example.org:7946", "node-a.example.org"),
            ("node-a.example.org", "node-a.example.org"),
        ] {
            assert_eq!(seed_host(raw), host, "{raw}");
        }
    }

    fn ban(subject: &str) -> BanRecord {
        let now = chrono::Utc::now();
        BanRecord {
            subject: subject.parse().unwrap(),
            created_at: now,
            expires_at: Some(now + chrono::Duration::hours(1)),
            severity: 200,
            reason: "port scan".into(),
            evidence_hash: [1; 32],
            source: BanSource::LocalDetector("port_scan".into()),
            geo_info: None,
        }
    }

    /// Audit A-02 criterion: a cluster seed never gets banned, whatever the
    /// detector, and a ban held before startup is revoked.
    #[tokio::test]
    async fn cluster_seed_is_never_banned() {
        let dir = tempfile::TempDir::new().unwrap();
        let state = Arc::new(Mutex::new(
            StateManager::new(dir.path(), WalSyncMode::None).unwrap(),
        ));
        state.lock().await.add_ban(ban("100.64.60.0/24")).unwrap();
        let seeds = vec![
            SeedPeer::WithFingerprint {
                address: "100.64.60.7:7946".into(),
                fingerprint: "00".into(),
            },
            SeedPeer::Address("[::ffff:100.64.61.8]:7946".into()),
        ];
        let nets = seed_nets(&seeds).await;
        assert_eq!(
            nets.iter().map(|n| n.to_string()).collect::<Vec<_>>(),
            ["100.64.60.7/32", "100.64.61.8/32"]
        );
        protect_infrastructure(&state, None, nets, "cluster seeds").await;
        let mut st = state.lock().await;
        assert!(st.ban_store().get_all_bans().is_empty(), "covering ban revoked");
        for subject in ["100.64.60.7/32", "100.64.60.0/24", "100.64.61.8/32"] {
            assert!(st.add_ban(ban(subject)).is_err(), "{subject}");
            assert!(!st.accepts_remote_ban(&ban(subject)), "{subject}");
        }
        assert!(st.add_ban(ban("100.64.62.1/32")).is_ok(), "others still banned");
    }
}
