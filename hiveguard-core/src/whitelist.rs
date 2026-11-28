use std::collections::HashSet;
use std::net::IpAddr;

use ipnet::IpNet;

/// Hard-coded networks that can NEVER be banned, regardless of cluster messages.
///
/// Includes RFC 1918 private ranges, loopback, link-local, documentation ranges,
/// and IANA-reserved special-purpose blocks.  These are checked independently of
/// the user-configured whitelist entries and cannot be overridden at runtime.
const IMMUTABLE_PROTECTED: &[&str] = &[
    // Loopback
    "127.0.0.0/8",
    "::1/128",
    // RFC 1918 private ranges
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    // Link-local
    "169.254.0.0/16",
    "fe80::/10",
    // RFC 5737 documentation ranges (should never appear in production traffic)
    "192.0.2.0/24",
    "198.51.100.0/24",
    "203.0.113.0/24",
    // RFC 3927 / 4291 unspecified
    "0.0.0.0/8",
    "::/128",
    // Multicast
    "224.0.0.0/4",
    "ff00::/8",
    // Unique Local (IPv6 RFC 4193)
    "fc00::/7",
];

/// Manages a whitelist of IP networks that should never be banned.
///
/// Two layers:
/// 1. **Immutable** — hard-coded ranges (`IMMUTABLE_PROTECTED`) that cannot be
///    removed or overridden, protecting RFC 1918, loopback and similar ranges
///    from Self-DoS cluster attacks.
/// 2. **Configured** — user/admin-defined entries loaded from YAML config or
///    added at runtime via the API.
/// 3. **Protected** — this node's infrastructure (cluster peers, DNS
///    resolvers), derived at runtime by the daemon. Consulted like configured
///    entries but never persisted and not part of [`Self::entries`], so it
///    disappears with the configuration that produced it.
#[derive(Clone)]
pub struct WhitelistManager {
    entries: HashSet<IpNet>,
    immutable: Vec<IpNet>,
    protected: HashSet<IpNet>,
}

impl WhitelistManager {
    pub fn new() -> Self {
        let immutable: Vec<IpNet> = IMMUTABLE_PROTECTED
            .iter()
            .filter_map(|s| s.parse::<IpNet>().ok())
            .collect();
        Self {
            entries: HashSet::new(),
            immutable,
            protected: HashSet::new(),
        }
    }

    /// Add a runtime-only protected network (see the type docs). Returns
    /// `false` if it was already present.
    pub fn add_protected(&mut self, net: IpNet) -> bool {
        self.protected.insert(crate::ip::canonical_net(net.trunc()))
    }

    /// Runtime-only protected networks (not persisted).
    pub fn protected_entries(&self) -> &HashSet<IpNet> {
        &self.protected
    }

    /// Entries are kept in canonical form: event sources are canonicalised
    /// (`::ffff:a.b.c.d` → `a.b.c.d`, see [`crate::ip`]), so an IPv4-mapped
    /// entry from the config, the WAL or the CLI must match the IPv4 address.
    pub fn add(&mut self, net: IpNet) {
        self.entries.insert(crate::ip::canonical_net(net));
    }

    pub fn remove(&mut self, net: &IpNet) -> bool {
        self.entries.remove(&crate::ip::canonical_net(*net))
    }

    /// Check if an IP is covered by any network in the immutable protected list.
    /// These bans are always rejected regardless of source.
    pub fn is_immutably_protected(&self, ip: &IpAddr) -> bool {
        self.immutable.iter().any(|net| net.contains(ip))
    }

    /// Check if an IP is covered by any whitelisted network (CIDR containment).
    /// Returns true for both immutable and configured entries.
    ///
    /// Only valid for subjects that really are a single address. Ban subjects
    /// are `IpNet` and may be *wider* than a whitelist entry (`ban_scope: /24`
    /// against a `/32` admin entry) — reducing them with `.addr()` and calling
    /// this silently misses the overlap. Use [`Self::overlaps`] for those.
    pub fn is_whitelisted(&self, ip: &IpAddr) -> bool {
        self.is_immutably_protected(ip)
            || self.entries.iter().any(|net| net.contains(ip))
            || self.protected.iter().any(|net| net.contains(ip))
    }

    /// True if `net` shares any address with a whitelisted (or immutable)
    /// network — in either direction of containment.
    ///
    /// This is the predicate to use for ban subjects. Two CIDR blocks either
    /// nest or are disjoint, so testing each network address against the other
    /// block is exact, not an approximation.
    pub fn overlaps(&self, net: &IpNet) -> bool {
        self.immutable
            .iter()
            .chain(self.entries.iter())
            .chain(self.protected.iter())
            .any(|w| nets_overlap(w, net))
    }

    /// True if the whitelist covers **all** of `net` (a single entry contains
    /// it entirely). Used for de-duplicating config entries at startup, where
    /// mere overlap must not suppress adding a wider entry. Runtime-protected
    /// networks are ignored here: they must not stop a persistent entry.
    pub fn covers(&self, net: &IpNet) -> bool {
        self.immutable
            .iter()
            .chain(self.entries.iter())
            .any(|w| w.contains(&net.addr()) && w.prefix_len() <= net.prefix_len())
    }

    pub fn entries(&self) -> &HashSet<IpNet> {
        &self.entries
    }

    /// Immutable protected ranges (read-only).
    pub fn immutable_entries(&self) -> &[IpNet] {
        &self.immutable
    }
}

/// Read-only, process-wide copy of the daemon's whitelist for code that has
/// no access to the `StateManager` — detector plugins in particular.
///
/// Signals from whitelisted sources are dropped by the pipeline before
/// scoring, but detectors with side effects of their own (e.g.
/// `distributed_crawl`, which raises an "under attack" flag instead of
/// signalling) must check the whitelist themselves. The `StateManager`
/// publishes a fresh copy into [`SharedWhitelist::global`] whenever the
/// whitelist changes (load, add, remove); readers take a cheap `Arc` clone.
///
/// Until something is published, nothing is whitelisted (`contains` returns
/// `false`). Tests use their own handle ([`SharedWhitelist::new`]) so they do
/// not race with other tests publishing to the global one.
#[derive(Clone, Default)]
pub struct SharedWhitelist {
    inner: std::sync::Arc<std::sync::RwLock<Option<std::sync::Arc<WhitelistManager>>>>,
}

impl SharedWhitelist {
    /// A new, empty handle (nothing published yet).
    pub fn new() -> Self {
        Self::default()
    }

    /// The handle the `StateManager` publishes into.
    pub fn global() -> &'static SharedWhitelist {
        static GLOBAL: std::sync::OnceLock<SharedWhitelist> = std::sync::OnceLock::new();
        GLOBAL.get_or_init(SharedWhitelist::new)
    }

    /// Replace the published copy with `wl` (configured + immutable entries).
    pub fn publish(&self, wl: &WhitelistManager) {
        let snapshot = std::sync::Arc::new(wl.clone());
        match self.inner.write() {
            Ok(mut g) => *g = Some(snapshot),
            Err(poisoned) => *poisoned.into_inner() = Some(snapshot),
        }
    }

    /// Is `ip` covered by the published whitelist (configured or immutable
    /// entries)? `false` while nothing has been published.
    pub fn contains(&self, ip: &IpAddr) -> bool {
        let snapshot = match self.inner.read() {
            Ok(g) => g.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        };
        snapshot.is_some_and(|wl| wl.is_whitelisted(ip))
    }
}

/// Do two CIDR blocks intersect? Blocks either nest or are disjoint, so it is
/// enough to test each block's network address against the other.
fn nets_overlap(a: &IpNet, b: &IpNet) -> bool {
    a.contains(&b.addr()) || b.contains(&a.addr())
}

impl Default for WhitelistManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shared_whitelist_reflects_published_copy() {
        let shared = SharedWhitelist::new();
        let ip: IpAddr = "100.64.3.4".parse().unwrap();
        assert!(!shared.contains(&ip), "nothing published yet");
        assert!(!shared.contains(&"127.0.0.1".parse().unwrap()));

        let mut wl = WhitelistManager::new();
        wl.add("100.64.3.0/24".parse().unwrap());
        shared.publish(&wl);
        assert!(shared.contains(&ip));
        assert!(
            shared.contains(&"127.0.0.1".parse().unwrap()),
            "immutable ranges too"
        );
        assert!(!shared.contains(&"100.64.4.4".parse().unwrap()));

        // Later changes are invisible until published again.
        wl.remove(&"100.64.3.0/24".parse().unwrap());
        assert!(shared.contains(&ip));
        shared.publish(&wl);
        assert!(!shared.contains(&ip));
    }

    /// Defect B: a whitelist entry narrower than the ban subject.
    /// `is_whitelisted(ban.addr())` misses it — `overlaps` must not.
    #[test]
    fn whitelist_32_blocks_ban_on_containing_24() {
        let mut wl = WhitelistManager::new();
        wl.add("100.64.229.178/32".parse().unwrap());

        let ban: IpNet = "100.64.229.0/24".parse().unwrap();

        // The old address-based check is blind here — this is the bug.
        assert!(!wl.is_whitelisted(&ban.addr()));
        // The network-based check catches it.
        assert!(wl.overlaps(&ban));

        // A neighbouring /24 with no protected address stays bannable.
        let other: IpNet = "100.64.230.0/24".parse().unwrap();
        assert!(!wl.overlaps(&other));
    }

    #[test]
    fn overlaps_matches_in_both_containment_directions() {
        let mut wl = WhitelistManager::new();
        wl.add("17.0.0.0/8".parse().unwrap());

        // Whitelist wider than the subject.
        assert!(wl.overlaps(&"17.166.20.0/24".parse().unwrap()));
        // Whitelist narrower than the subject.
        assert!(wl.overlaps(&"17.0.0.0/4".parse().unwrap()));
        // Disjoint.
        assert!(!wl.overlaps(&"18.0.0.0/8".parse().unwrap()));
    }

    #[test]
    fn overlaps_protects_immutable_ranges_from_wider_subjects() {
        let wl = WhitelistManager::new();
        // 172.0.0.0/8 contains the RFC 1918 block 172.16.0.0/12 but its own
        // network address is outside it — the address check let this through.
        let subject: IpNet = "172.0.0.0/8".parse().unwrap();
        assert!(!wl.is_whitelisted(&subject.addr()));
        assert!(wl.overlaps(&subject));
    }

    #[test]
    fn overlaps_does_not_cross_address_families() {
        let mut wl = WhitelistManager::new();
        wl.add("2001:db8::/32".parse().unwrap());
        assert!(!wl.overlaps(&"100.64.229.0/24".parse().unwrap()));
        assert!(wl.overlaps(&"2001:db8:1::/48".parse().unwrap()));
    }

    #[test]
    fn covers_requires_full_containment() {
        let mut wl = WhitelistManager::new();
        wl.add("100.64.229.178/32".parse().unwrap());

        let wide: IpNet = "100.64.229.0/24".parse().unwrap();
        // Overlapping but not covered — a wider config entry must still be added.
        assert!(wl.overlaps(&wide));
        assert!(!wl.covers(&wide));

        wl.add(wide);
        assert!(wl.covers(&"100.64.229.178/32".parse().unwrap()));
        assert!(wl.covers(&wide));
    }

    #[test]
    fn test_whitelist_basic() {
        let mut wl = WhitelistManager::new();
        wl.add("8.8.0.0/16".parse().unwrap());

        assert!(wl.is_whitelisted(&"8.8.8.8".parse().unwrap()));
        // 1.1.1.1 is not in the configured or immutable list
        assert!(!wl.is_whitelisted(&"1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn test_whitelist_remove() {
        let mut wl = WhitelistManager::new();
        let net: IpNet = "8.8.0.0/16".parse().unwrap();
        wl.add(net);
        assert!(wl.remove(&net));
        assert!(!wl.remove(&net));

        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        assert!(!wl.is_whitelisted(&ip));
    }

    // --- Phase 10: comprehensive coverage ---

    #[test]
    fn test_cidr_containment_8() {
        let mut wl = WhitelistManager::new();
        wl.add("5.0.0.0/8".parse().unwrap());

        assert!(wl.is_whitelisted(&"5.1.2.3".parse().unwrap()));
        assert!(wl.is_whitelisted(&"5.0.0.1".parse().unwrap()));
        assert!(wl.is_whitelisted(&"5.255.255.255".parse().unwrap()));

        // Outside /8
        assert!(!wl.is_whitelisted(&"6.0.0.1".parse().unwrap()));
        assert!(!wl.is_whitelisted(&"4.255.255.255".parse().unwrap()));
    }

    #[test]
    fn test_cidr_containment_24() {
        let mut wl = WhitelistManager::new();
        wl.add("203.0.114.0/24".parse().unwrap());

        assert!(wl.is_whitelisted(&"203.0.114.0".parse().unwrap()));
        assert!(wl.is_whitelisted(&"203.0.114.128".parse().unwrap()));
        assert!(wl.is_whitelisted(&"203.0.114.255".parse().unwrap()));

        assert!(!wl.is_whitelisted(&"203.0.115.1".parse().unwrap()));
    }

    #[test]
    fn test_cidr_containment_16() {
        let mut wl = WhitelistManager::new();
        wl.add("8.8.0.0/16".parse().unwrap());

        assert!(wl.is_whitelisted(&"8.8.0.1".parse().unwrap()));
        assert!(wl.is_whitelisted(&"8.8.255.255".parse().unwrap()));
        assert!(!wl.is_whitelisted(&"8.9.0.1".parse().unwrap()));
    }

    #[test]
    fn test_ipv6_whitelist() {
        let mut wl = WhitelistManager::new();
        wl.add("2001:db8::/32".parse().unwrap());

        assert!(wl.is_whitelisted(&"2001:db8::1".parse().unwrap()));
        assert!(wl.is_whitelisted(&"2001:db8:ffff::1".parse().unwrap()));
        assert!(!wl.is_whitelisted(&"2001:db9::1".parse().unwrap()));
    }

    #[test]
    fn test_single_ip_whitelist() {
        let mut wl = WhitelistManager::new();
        wl.add("1.2.3.4/32".parse().unwrap());

        assert!(wl.is_whitelisted(&"1.2.3.4".parse().unwrap()));
        assert!(!wl.is_whitelisted(&"1.2.3.5".parse().unwrap()));
    }

    #[test]
    fn test_single_ipv6_whitelist() {
        let mut wl = WhitelistManager::new();
        wl.add("2001:db8::1/128".parse().unwrap());

        assert!(wl.is_whitelisted(&"2001:db8::1".parse().unwrap()));
        assert!(!wl.is_whitelisted(&"2001:db8::2".parse().unwrap()));
    }

    #[test]
    fn test_multiple_whitelist_entries() {
        let mut wl = WhitelistManager::new();
        wl.add("5.0.0.0/8".parse().unwrap());
        wl.add("6.0.0.0/8".parse().unwrap());
        wl.add("2001:db8::/32".parse().unwrap());

        assert!(wl.is_whitelisted(&"5.5.5.5".parse().unwrap()));
        assert!(wl.is_whitelisted(&"6.99.1.1".parse().unwrap()));
        assert!(wl.is_whitelisted(&"2001:db8::1".parse().unwrap()));
        assert!(!wl.is_whitelisted(&"7.0.0.1".parse().unwrap()));
    }

    #[test]
    fn test_entries_returns_all() {
        let mut wl = WhitelistManager::new();
        wl.add("5.0.0.0/8".parse().unwrap());
        wl.add("6.0.0.0/8".parse().unwrap());

        assert_eq!(wl.entries().len(), 2);
    }

    #[test]
    fn test_duplicate_add() {
        let mut wl = WhitelistManager::new();
        wl.add("5.0.0.0/8".parse().unwrap());
        wl.add("5.0.0.0/8".parse().unwrap());

        assert_eq!(wl.entries().len(), 1);
    }

    #[test]
    fn test_empty_whitelist() {
        let wl = WhitelistManager::new();
        assert!(!wl.is_whitelisted(&"1.2.3.4".parse().unwrap()));
        assert!(wl.entries().is_empty());
    }

    #[test]
    fn test_default_constructor() {
        let wl = WhitelistManager::default();
        assert!(wl.entries().is_empty());
    }

    #[test]
    fn test_remove_nonexistent() {
        let mut wl = WhitelistManager::new();
        assert!(!wl.remove(&"5.0.0.0/8".parse().unwrap()));
    }

    #[test]
    fn test_remove_only_exact_cidr() {
        let mut wl = WhitelistManager::new();
        wl.add("5.0.0.0/8".parse().unwrap());

        assert!(!wl.remove(&"5.0.0.0/16".parse().unwrap()));
        assert_eq!(wl.entries().len(), 1);
        assert!(wl.is_whitelisted(&"5.5.5.5".parse().unwrap()));

        assert!(wl.remove(&"5.0.0.0/8".parse().unwrap()));
        assert!(!wl.is_whitelisted(&"5.5.5.5".parse().unwrap()));
    }

    #[test]
    fn test_clone() {
        let mut wl = WhitelistManager::new();
        wl.add("5.0.0.0/8".parse().unwrap());

        let cloned = wl.clone();
        assert!(cloned.is_whitelisted(&"5.5.5.5".parse().unwrap()));
        assert_eq!(cloned.entries().len(), 1);
    }

    // ----- Immutable protection tests -----

    #[test]
    fn ipv4_mapped_entry_matches_the_canonical_ipv4_source() {
        let mut wl = WhitelistManager::new();
        wl.add("::ffff:100.64.1.2/128".parse().unwrap());
        assert!(wl.is_whitelisted(&"100.64.1.2".parse().unwrap()));
        assert!(wl.remove(&"::ffff:100.64.1.2/128".parse().unwrap()));
        assert!(!wl.is_whitelisted(&"100.64.1.2".parse().unwrap()));
        assert!(wl.add_protected("::ffff:100.64.9.0/120".parse().unwrap()));
        assert!(wl.is_whitelisted(&"100.64.9.7".parse().unwrap()));
    }

    #[test]
    fn loopback_always_protected() {
        let wl = WhitelistManager::new();
        assert!(wl.is_immutably_protected(&"127.0.0.1".parse().unwrap()));
        assert!(wl.is_whitelisted(&"127.0.0.1".parse().unwrap()));
    }

    #[test]
    fn rfc1918_always_protected() {
        let wl = WhitelistManager::new();
        for ip in &["10.1.2.3", "172.20.0.1", "192.168.100.1"] {
            let parsed: IpAddr = ip.parse().unwrap();
            assert!(
                wl.is_immutably_protected(&parsed),
                "{ip} should be immutably protected"
            );
        }
    }

    #[test]
    fn public_ip_not_immutably_protected() {
        let wl = WhitelistManager::new();
        let ip: IpAddr = "8.8.8.8".parse().unwrap();
        assert!(!wl.is_immutably_protected(&ip));
    }

    #[test]
    fn rfc1918_protected_even_without_configured_entry() {
        let wl = WhitelistManager::new();
        // No configured entries — but RFC 1918 must still be protected
        assert!(wl.is_whitelisted(&"10.0.0.1".parse().unwrap()));
        assert!(wl.is_whitelisted(&"192.168.0.1".parse().unwrap()));
        assert!(wl.is_whitelisted(&"172.16.0.1".parse().unwrap()));
    }

    #[test]
    fn rfc1918_cannot_be_banned_via_cluster() {
        let wl = WhitelistManager::new();
        // Simulate a cluster ban attempt on an RFC 1918 address —
        // the whitelist check always blocks it.
        let targets = ["10.42.0.1", "172.31.255.254", "192.168.1.1"];
        for t in &targets {
            let ip: IpAddr = t.parse().unwrap();
            assert!(
                wl.is_whitelisted(&ip),
                "Cluster ban on {t} must be blocked by whitelist"
            );
        }
    }

    #[test]
    fn immutable_entries_list_is_non_empty() {
        let wl = WhitelistManager::new();
        assert!(!wl.immutable_entries().is_empty());
    }

    #[test]
    fn ipv6_loopback_protected() {
        let wl = WhitelistManager::new();
        assert!(wl.is_immutably_protected(&"::1".parse().unwrap()));
    }

    #[test]
    fn link_local_protected() {
        let wl = WhitelistManager::new();
        assert!(wl.is_immutably_protected(&"169.254.1.1".parse().unwrap()));
    }

    #[test]
    fn protected_layer_blocks_bans_but_is_not_an_entry() {
        let mut wl = WhitelistManager::new();
        assert!(wl.add_protected("100.64.90.5/32".parse().unwrap()));
        assert!(!wl.add_protected("100.64.90.5/32".parse().unwrap()));
        assert!(wl.is_whitelisted(&"100.64.90.5".parse().unwrap()));
        assert!(wl.overlaps(&"100.64.90.0/24".parse().unwrap()));
        assert!(!wl.overlaps(&"100.64.91.0/24".parse().unwrap()));
        assert!(wl.entries().is_empty());
        // A persistent entry for the same address must still be recorded.
        assert!(!wl.covers(&"100.64.90.5/32".parse().unwrap()));
    }
}
